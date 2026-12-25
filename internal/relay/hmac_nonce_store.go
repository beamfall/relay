package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	hmacNonceLockRetry = 10 * time.Millisecond

	// maxPersistedNonceEntryBytes is the widest encoding of one persisted
	// entry: a quoted 32-hex-digit key, a colon, a signed 19-digit int64, and
	// a comma.
	maxPersistedNonceEntryBytes = 56
	maxHMACNonceStateBytes      = MaxNonceStoreCapacity*maxPersistedNonceEntryBytes + 128

	walHeaderPrefix           = "w1 "
	defaultWALCompactEntries  = 1024
	defaultWALCompactInterval = 30 * time.Second
	// maxWALLineBytes is a 32-hex-digit nonce, a space, a signed 19-digit
	// int64 (plus sign), and a newline.
	maxWALLineBytes = 54
	maxWALBytes     = maxHMACNonceStateBytes
)

type snapshotMeta struct {
	valid   bool
	info    os.FileInfo
	size    int64
	modTime time.Time
}

type walMeta struct {
	valid bool
	info  os.FileInfo
	size  int64
}

type walEntry struct {
	key    string
	expiry int64
}

type walReplayResult struct {
	consumed   int64
	entries    int
	token      string
	superseded bool
	added      []walEntry
}

// FileHMACNonceStore persists replay state in one atomically replaced snapshot
// file paired with an append-only write-ahead log (WAL), serialized by a
// separate advisory lock file. Each admission appends and fsyncs one WAL line
// instead of rewriting the full JSON snapshot on every call; the WAL is
// compacted into the snapshot on reopen, after capacity sweeps, and every
// compactThreshold admissions. The last compacted WAL token is stored in a
// separate sidecar file so the JSON snapshot keeps the legacy schema
// {"version":1,"nonces":{...}} readable by older decoders.
//
// Rolling upgrade: older binaries read only the JSON snapshot and ignore .wal.
// Stop older replicas before enabling WAL-only writes, or call
// SetSnapshotSync(true) (relayd: --hmac-nonce-snapshot-sync /
// RELAYD_HMAC_NONCE_SNAPSHOT_SYNC=1) until every replica runs this version.
//
// The path may be placed on a filesystem shared by relay hosts only when that
// filesystem preserves POSIX advisory-lock and atomic-rename semantics. Hosted
// deployments without those guarantees should implement HMACNonceStore on their
// transactional database instead.
type FileHMACNonceStore struct {
	dir              string
	snapName         string
	lockName         string
	walName          string
	walTokenName     string
	path             string
	lockPath         string
	walPath          string
	capacity         int
	compactThreshold int  // <=0 selects defaultWALCompactEntries
	snapshotSync     bool // true compacts every admission into the JSON snapshot for legacy readers

	// mu guards the hydrated in-memory mirror and file metadata. Lock order is
	// always flock -> mu -> obsMu.
	mu             sync.Mutex
	hydrated       bool
	nonces         map[string]int64
	minExpiry      int64
	lastCompactNow time.Time
	snapMeta       snapshotMeta
	snapWALToken   string
	walMeta        walMeta
	walToken       string
	walOffset      int64
	walEntries     int

	// observed holds the expiries of the nonces this instance last read under
	// the lock, keyed by nonce so overwrites and replayed updates never
	// double-count entries. It feeds the fill gauge only, so a scrape never
	// touches flock, mu, or the state files.
	obsMu    sync.Mutex
	observed map[string]int64
}

// NewFileHMACNonceStore prepares a persistent nonce store at path with
// DefaultNonceStoreCapacity. The containing directory is created private to the
// current user when absent.
func NewFileHMACNonceStore(path string) (*FileHMACNonceStore, error) {
	return NewFileHMACNonceStoreWithCapacity(path, DefaultNonceStoreCapacity)
}

// NewFileHMACNonceStoreWithCapacity prepares a persistent nonce store at path
// that admits at most capacity live nonces; once full, Admit refuses with
// ErrNonceStoreFull until entries expire. Every instance sharing path should use
// the same capacity. capacity must be in [1, MaxNonceStoreCapacity].
func NewFileHMACNonceStoreWithCapacity(path string, capacity int) (*FileHMACNonceStore, error) {
	if path == "" {
		return nil, errors.New("hmac nonce store path is required")
	}
	if capacity < 1 || capacity > MaxNonceStoreCapacity {
		return nil, fmt.Errorf("hmac nonce store capacity %d is outside [1, %d]", capacity, MaxNonceStoreCapacity)
	}
	path = filepath.Clean(path)
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return nil, errors.New("hmac nonce store path must name a file")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create hmac nonce store directory: %w", err)
	}
	store := &FileHMACNonceStore{
		dir:          dir,
		snapName:     base,
		lockName:     base + ".lock",
		walName:      base + ".wal",
		walTokenName: base + ".wal.token",
		path:         path,
		lockPath:     path + ".lock",
		walPath:      path + ".wal",
		capacity:     capacity,
	}
	if err := store.initialize(); err != nil {
		return nil, err
	}
	return store, nil
}

// SetSnapshotSync configures whether every Admit compacts directly into the
// legacy JSON snapshot instead of appending WAL-only entries. Enable it during
// a rolling upgrade while older replicas that do not read .wal still share the
// store path; disable it once all replicas support the WAL.
func (s *FileHMACNonceStore) SetSnapshotSync(enabled bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.snapshotSync = enabled
	s.mu.Unlock()
}

func (s *FileHMACNonceStore) openRoot() (*os.Root, error) {
	root, err := os.OpenRoot(s.dir)
	if err != nil {
		return nil, fmt.Errorf("open hmac nonce store directory: %w", err)
	}
	return root, nil
}

func (s *FileHMACNonceStore) openLock(root *os.Root) (*os.File, error) {
	lock, err := root.OpenFile(s.lockName, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open hmac nonce store lock: %w", err)
	}
	info, err := lock.Stat()
	if err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("stat hmac nonce store lock: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = lock.Close()
		return nil, errors.New("hmac nonce store lock must be a regular file")
	}
	return lock, nil
}

// initialize validates the snapshot and replays any WAL under the same lock
// used by Admit, then durably compacts the snapshot and removes the WAL.
// Callers therefore learn about corrupt state or unwritable storage at startup,
// before a relay listener can accept a carrier.
func (s *FileHMACNonceStore) initialize() error {
	root, err := s.openRoot()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	lock, err := s.openLock(root)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := lockFileContext(context.Background(), lock); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()

	s.mu.Lock()
	defer s.mu.Unlock()
	state, _, _, _, walToken, err := s.readFullState(root)
	if err != nil {
		return err
	}
	if walToken != "" {
		state.WALToken = walToken
	}
	if err := s.persistSnapshotAndWALTokenInRoot(root, state, state.WALToken); err != nil {
		return err
	}
	if err := s.removeWALLocked(root); err != nil {
		return err
	}
	meta, err := statSnapshot(root, s.snapName)
	if err != nil {
		return fmt.Errorf("stat hmac nonce store: %w", err)
	}
	s.nonces = state.Nonces
	s.recomputeMinExpiryLocked()
	s.lastCompactNow = time.Time{}
	s.snapMeta = meta
	s.snapWALToken = state.WALToken
	s.walMeta = walMeta{}
	s.walToken = ""
	s.walOffset = 0
	s.walEntries = 0
	s.hydrated = true
	s.observe(state.Nonces)
	return nil
}

// A fast replica can lead a slow one by twice the permitted clock skew.
// Extend only replay retention; admission still checks the signed expiry.
const nonceRetentionSkew = 2 * MaxIssuedAtSkew

// Admit implements HMACNonceStore. The lock covers syncing from the snapshot
// and WAL, expiry checks, and durable append (or compaction), so concurrent
// processes cannot both admit the same nonce.
func (s *FileHMACNonceStore) Admit(ctx context.Context, nonce string, expiresAt, now time.Time) (bool, error) {
	if s == nil || s.dir == "" || s.snapName == "" || s.lockName == "" || s.walName == "" {
		return false, errors.New("hmac nonce store is not initialized")
	}
	if !now.Before(expiresAt) {
		return false, nil
	}
	if !validHMACNonce(nonce) {
		return false, errors.New("hmac nonce must be exactly 16 bytes of hexadecimal")
	}

	root, err := s.openRoot()
	if err != nil {
		return false, err
	}
	defer func() { _ = root.Close() }()

	lock, err := s.openLock(root)
	if err != nil {
		return false, err
	}
	defer func() { _ = lock.Close() }()
	if err := lockFileContext(ctx, lock); err != nil {
		return false, err
	}
	defer func() { _ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN) }()

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.syncLocked(root); err != nil {
		return false, err
	}

	nowUnixNano := now.Add(-nonceRetentionSkew).UnixNano()
	if expiryUnixNano, exists := s.nonces[nonce]; exists && expiryUnixNano > nowUnixNano {
		return false, nil
	}
	swept := false
	if len(s.nonces) >= s.capacity {
		for key, expiryUnixNano := range s.nonces {
			if expiryUnixNano <= nowUnixNano {
				delete(s.nonces, key)
				swept = true
			}
		}
		s.observe(s.nonces)
		if len(s.nonces) >= s.capacity {
			return false, fmt.Errorf("hmac %w", ErrNonceStoreFull)
		}
	}

	expiryUnixNano := expiresAt.UnixNano()
	threshold := s.compactThreshold
	if threshold <= 0 {
		threshold = defaultWALCompactEntries
	}
	shouldCompact := s.snapshotSync || swept || s.walEntries+1 >= threshold || s.walOffset+int64(maxWALLineBytes) > maxWALBytes
	if !shouldCompact && nowUnixNano >= s.minExpiry {
		if s.lastCompactNow.IsZero() || now.Sub(s.lastCompactNow) >= defaultWALCompactInterval {
			shouldCompact = true
		}
	}
	if shouldCompact {
		if err := s.compactWithNewNonceLocked(root, nonce, expiryUnixNano, nowUnixNano, now); err != nil {
			return false, err
		}
		return true, nil
	}
	if s.lastCompactNow.IsZero() {
		s.lastCompactNow = now
	}
	if err := s.appendWALLocked(root, nonce, expiryUnixNano); err != nil {
		s.hydrated = false
		return false, err
	}
	s.nonces[nonce] = expiryUnixNano
	if expiryUnixNano < s.minExpiry {
		s.minExpiry = expiryUnixNano
	}
	s.observeAppend(nonce, expiryUnixNano)
	return true, nil
}

// syncLocked brings the in-memory map up to date with any snapshot compaction
// or WAL appends performed by other instances sharing s.path. Caller holds
// flock and s.mu.
func (s *FileHMACNonceStore) syncLocked(root *os.Root) error {
	snap, err := statSnapshot(root, s.snapName)
	if err != nil {
		s.hydrated = false
		return err
	}
	wal, err := statWAL(root, s.walName)
	if err != nil {
		s.hydrated = false
		return err
	}

	needReload := !s.hydrated ||
		!sameSnapshotMeta(s.snapMeta, snap) ||
		(s.walMeta.valid && !wal.valid) ||
		(s.walMeta.valid && wal.valid && (!os.SameFile(s.walMeta.info, wal.info) || wal.size < s.walOffset))

	if needReload {
		state, loadedWAL, walOffset, walEntries, walToken, err := s.readFullState(root)
		if err != nil {
			s.hydrated = false
			return err
		}
		s.nonces = state.Nonces
		s.recomputeMinExpiryLocked()
		s.snapMeta = snap
		s.snapWALToken = state.WALToken
		s.walMeta = loadedWAL
		s.walToken = walToken
		s.walOffset = walOffset
		s.walEntries = walEntries
		s.hydrated = true
		s.observe(s.nonces)
		return nil
	}

	if !wal.valid {
		return nil
	}
	if s.walMeta.valid && wal.size == s.walOffset {
		return nil
	}

	readOffset := s.walOffset
	if !s.walMeta.valid {
		readOffset = 0
	}
	res, err := s.replayWAL(root, readOffset, s.snapWALToken, s.nonces)
	if err != nil {
		s.hydrated = false
		return err
	}
	if res.superseded {
		if err := s.removeWALLocked(root); err != nil {
			s.hydrated = false
			return err
		}
		s.walMeta = walMeta{}
		s.walToken = ""
		s.walOffset = 0
		s.walEntries = 0
		return nil
	}
	wal.size = readOffset + res.consumed
	s.walMeta = wal
	if readOffset == 0 {
		s.walToken = res.token
	}
	s.walOffset = readOffset + res.consumed
	s.walEntries += res.entries
	for _, entry := range res.added {
		if entry.expiry < s.minExpiry {
			s.minExpiry = entry.expiry
		}
	}
	s.observeAppendEntries(res.added)
	return nil
}

func (s *FileHMACNonceStore) recomputeMinExpiryLocked() {
	minExp := int64(math.MaxInt64)
	for _, exp := range s.nonces {
		if exp < minExp {
			minExp = exp
		}
	}
	s.minExpiry = minExp
}

func (s *FileHMACNonceStore) compactWithNewNonceLocked(root *os.Root, nonce string, expiryUnixNano, nowUnixNano int64, now time.Time) error {
	next := make(map[string]int64, len(s.nonces)+1)
	for key, exp := range s.nonces {
		if exp > nowUnixNano {
			next[key] = exp
		}
	}
	next[nonce] = expiryUnixNano
	snapWALToken := s.walToken
	if err := s.persistSnapshotAndWALTokenInRoot(root, fileHMACNonceState{Version: 1, Nonces: next}, snapWALToken); err != nil {
		s.hydrated = false
		return err
	}
	if err := s.removeWALLocked(root); err != nil {
		s.hydrated = false
		return err
	}
	meta, err := statSnapshot(root, s.snapName)
	if err != nil {
		s.hydrated = false
		return fmt.Errorf("stat hmac nonce store: %w", err)
	}
	s.nonces = next
	s.recomputeMinExpiryLocked()
	s.lastCompactNow = now
	s.snapMeta = meta
	s.snapWALToken = snapWALToken
	s.walMeta = walMeta{}
	s.walToken = ""
	s.walOffset = 0
	s.walEntries = 0
	s.hydrated = true
	s.observe(next)
	return nil
}

func (s *FileHMACNonceStore) appendWALLocked(root *os.Root, nonce string, expiryUnixNano int64) error {
	line := nonce + " " + strconv.FormatInt(expiryUnixNano, 10) + "\n"
	if !s.walMeta.valid {
		var rawToken [16]byte
		if _, err := rand.Read(rawToken[:]); err != nil {
			return fmt.Errorf("create hmac nonce wal token: %w", err)
		}
		token := hex.EncodeToString(rawToken[:])
		buf := walHeaderPrefix + token + "\n" + line
		f, err := root.OpenFile(s.walName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return fmt.Errorf("create hmac nonce wal: %w", err)
		}
		_, writeErr := io.WriteString(f, buf)
		syncErr := f.Sync()
		closeErr := f.Close()
		if writeErr != nil || syncErr != nil || closeErr != nil {
			_ = root.Remove(s.walName)
			_ = syncRoot(root)
			if writeErr != nil {
				return fmt.Errorf("write hmac nonce wal: %w", writeErr)
			}
			if syncErr != nil {
				return fmt.Errorf("sync hmac nonce wal: %w", syncErr)
			}
			return fmt.Errorf("close hmac nonce wal: %w", closeErr)
		}
		if err := syncRoot(root); err != nil {
			return fmt.Errorf("sync hmac nonce store directory: %w", err)
		}
		meta, err := statWAL(root, s.walName)
		if err != nil {
			return fmt.Errorf("stat hmac nonce wal: %w", err)
		}
		if !meta.valid {
			return errors.New("stat hmac nonce wal: wal missing after create")
		}
		s.walMeta = meta
		s.walToken = token
		s.walOffset = int64(len(buf))
		s.walEntries = 1
		return nil
	}

	f, err := root.OpenFile(s.walName, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open hmac nonce wal: %w", err)
	}
	_, writeErr := io.WriteString(f, line)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil {
		return fmt.Errorf("append hmac nonce wal: %w", writeErr)
	}
	if syncErr != nil {
		return fmt.Errorf("sync hmac nonce wal: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close hmac nonce wal: %w", closeErr)
	}
	s.walOffset += int64(len(line))
	s.walEntries++
	s.walMeta.size = s.walOffset
	return nil
}

func (s *FileHMACNonceStore) removeWALLocked(root *os.Root) error {
	info, err := root.Lstat(s.walName)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat hmac nonce wal: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("hmac nonce wal must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return errors.New("hmac nonce wal must be a regular file")
	}
	err = root.Remove(s.walName)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("remove hmac nonce wal: %w", err)
	}
	if err := syncRoot(root); err != nil {
		return fmt.Errorf("sync hmac nonce store directory: %w", err)
	}
	return nil
}

// observe records the expiries of nonces for fill. The caller holds the file lock.
func (s *FileHMACNonceStore) observe(nonces map[string]int64) {
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	s.observed = make(map[string]int64, len(nonces))
	for key, expiryUnixNano := range nonces {
		s.observed[key] = expiryUnixNano
	}
}

func (s *FileHMACNonceStore) observeAppend(nonce string, expiryUnixNano int64) {
	s.obsMu.Lock()
	if s.observed == nil {
		s.observed = make(map[string]int64)
	}
	s.observed[nonce] = expiryUnixNano
	s.obsMu.Unlock()
}

func (s *FileHMACNonceStore) observeAppendEntries(entries []walEntry) {
	if len(entries) == 0 {
		return
	}
	s.obsMu.Lock()
	if s.observed == nil {
		s.observed = make(map[string]int64, len(entries))
	}
	for _, entry := range entries {
		s.observed[entry.key] = entry.expiry
	}
	s.obsMu.Unlock()
}

// fill reports the nonces still live at now among those this instance last
// observed. Entries other instances admitted since this instance's last
// admission are not counted until its next one.
func (s *FileHMACNonceStore) fill(now time.Time) nonceStoreFill {
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	nowUnixNano := now.Add(-nonceRetentionSkew).UnixNano()
	live := 0
	for _, expiryUnixNano := range s.observed {
		if expiryUnixNano > nowUnixNano {
			live++
		}
	}
	return nonceStoreFill{Entries: live, Capacity: s.capacity}
}

type fileHMACNonceState struct {
	Version  int              `json:"version"`
	WALToken string           `json:"wal_token,omitempty"`
	Nonces   map[string]int64 `json:"nonces"`
}

func (s *FileHMACNonceStore) readFullState(root *os.Root) (fileHMACNonceState, walMeta, int64, int, string, error) {
	state, err := s.readStateInRoot(root)
	if err != nil {
		return fileHMACNonceState{}, walMeta{}, 0, 0, "", err
	}
	meta, err := statWAL(root, s.walName)
	if err != nil {
		return fileHMACNonceState{}, walMeta{}, 0, 0, "", err
	}
	if !meta.valid {
		return state, walMeta{}, 0, 0, "", nil
	}
	res, err := s.replayWAL(root, 0, state.WALToken, state.Nonces)
	if err != nil {
		return fileHMACNonceState{}, walMeta{}, 0, 0, "", err
	}
	if res.superseded {
		if err := s.removeWALLocked(root); err != nil {
			return fileHMACNonceState{}, walMeta{}, 0, 0, "", err
		}
		return state, walMeta{}, 0, 0, "", nil
	}
	meta.size = res.consumed
	return state, meta, res.consumed, res.entries, res.token, nil
}

func (s *FileHMACNonceStore) replayWAL(root *os.Root, offset int64, snapshotWALToken string, nonces map[string]int64) (walReplayResult, error) {
	f, err := root.OpenFile(s.walName, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return walReplayResult{}, fmt.Errorf("read hmac nonce wal: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return walReplayResult{}, fmt.Errorf("stat hmac nonce wal: %w", err)
	}
	if !info.Mode().IsRegular() {
		return walReplayResult{}, errors.New("read hmac nonce wal: wal must be a regular file")
	}
	if info.Size() > maxWALBytes {
		return walReplayResult{}, errors.New("read hmac nonce wal: wal exceeds byte limit")
	}
	if offset > info.Size() {
		return walReplayResult{}, errors.New("read hmac nonce wal: wal offset exceeds size")
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return walReplayResult{}, fmt.Errorf("seek hmac nonce wal: %w", err)
		}
	}
	limit := maxWALBytes - offset
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return walReplayResult{}, fmt.Errorf("read hmac nonce wal: %w", err)
	}
	if int64(len(raw)) > limit {
		return walReplayResult{}, errors.New("read hmac nonce wal: wal exceeds byte limit")
	}
	if len(raw) == 0 {
		if offset == 0 {
			// A zero-byte WAL left by a crash between O_EXCL creation and the
			// first write is uninitialized; discard it before admitting more.
			return walReplayResult{superseded: true}, nil
		}
		return walReplayResult{}, nil
	}
	truncated := false
	validBytes := raw
	if raw[len(raw)-1] != '\n' {
		lastNL := bytes.LastIndexByte(raw, '\n')
		if lastNL < 0 {
			if offset == 0 {
				return walReplayResult{}, errors.New("decode hmac nonce wal: invalid header")
			}
			if err := s.truncateWAL(root, info, offset); err != nil {
				return walReplayResult{}, err
			}
			return walReplayResult{}, nil
		}
		truncated = true
		validBytes = raw[:lastNL+1]
	}
	lines := bytes.Split(validBytes[:len(validBytes)-1], []byte{'\n'})
	start := 0
	var token string
	if offset == 0 {
		header := string(lines[0])
		if !strings.HasPrefix(header, walHeaderPrefix) || !validHMACNonce(header[len(walHeaderPrefix):]) {
			return walReplayResult{}, errors.New("decode hmac nonce wal: invalid header")
		}
		token = header[len(walHeaderPrefix):]
		if snapshotWALToken != "" && token == snapshotWALToken {
			return walReplayResult{token: token, superseded: true}, nil
		}
		start = 1
	}
	parsed := make([]walEntry, 0, len(lines)-start)
	var newKeys map[string]struct{}
	for _, rawLine := range lines[start:] {
		line := string(rawLine)
		key, expStr, ok := strings.Cut(line, " ")
		if !ok || !validHMACNonce(key) || strings.Contains(expStr, " ") {
			return walReplayResult{}, errors.New("decode hmac nonce wal: invalid record")
		}
		expiry, err := strconv.ParseInt(expStr, 10, 64)
		if err != nil {
			return walReplayResult{}, errors.New("decode hmac nonce wal: invalid expiry")
		}
		if _, exists := nonces[key]; !exists {
			if _, seen := newKeys[key]; !seen {
				if len(nonces)+len(newKeys) >= MaxNonceStoreCapacity {
					return walReplayResult{}, errors.New("decode hmac nonce wal: nonce cardinality exceeds limit")
				}
				if newKeys == nil {
					newKeys = make(map[string]struct{})
				}
				newKeys[key] = struct{}{}
			}
		}
		parsed = append(parsed, walEntry{key: key, expiry: expiry})
	}
	if truncated {
		if err := s.truncateWAL(root, info, offset+int64(len(validBytes))); err != nil {
			return walReplayResult{}, err
		}
	}
	for _, entry := range parsed {
		nonces[entry.key] = entry.expiry
	}
	return walReplayResult{
		consumed: int64(len(validBytes)),
		entries:  len(parsed),
		token:    token,
		added:    parsed,
	}, nil
}

func (s *FileHMACNonceStore) truncateWAL(root *os.Root, expected os.FileInfo, size int64) error {
	wf, err := root.OpenFile(s.walName, os.O_WRONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("truncate hmac nonce wal: %w", err)
	}
	info, statErr := wf.Stat()
	if statErr != nil || !info.Mode().IsRegular() || !os.SameFile(expected, info) {
		_ = wf.Close()
		if statErr != nil {
			return fmt.Errorf("truncate hmac nonce wal: stat: %w", statErr)
		}
		return errors.New("truncate hmac nonce wal: wal changed before truncate")
	}
	truncErr := wf.Truncate(size)
	syncErr := wf.Sync()
	closeErr := wf.Close()
	if truncErr != nil {
		return fmt.Errorf("truncate hmac nonce wal: %w", truncErr)
	}
	if syncErr != nil {
		return fmt.Errorf("sync truncated hmac nonce wal: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close truncated hmac nonce wal: %w", closeErr)
	}
	return nil
}

func statSnapshot(root *os.Root, name string) (snapshotMeta, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return snapshotMeta{}, nil
	}
	if err != nil {
		return snapshotMeta{}, fmt.Errorf("stat hmac nonce store: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return snapshotMeta{}, errors.New("hmac nonce store snapshot must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return snapshotMeta{}, errors.New("hmac nonce store snapshot must be a regular file")
	}
	return snapshotMeta{
		valid:   true,
		info:    info,
		size:    info.Size(),
		modTime: info.ModTime(),
	}, nil
}

func sameSnapshotMeta(a, b snapshotMeta) bool {
	if !a.valid && !b.valid {
		return true
	}
	return a.valid && b.valid &&
		os.SameFile(a.info, b.info) &&
		a.size == b.size &&
		a.modTime.Equal(b.modTime)
}

func statWAL(root *os.Root, name string) (walMeta, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return walMeta{}, nil
	}
	if err != nil {
		return walMeta{}, fmt.Errorf("stat hmac nonce wal: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return walMeta{}, errors.New("hmac nonce wal must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return walMeta{}, errors.New("hmac nonce wal must be a regular file")
	}
	return walMeta{
		valid: true,
		info:  info,
		size:  info.Size(),
	}, nil
}

func syncRoot(root *os.Root) error {
	dirHandle, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = dirHandle.Close() }()
	return dirHandle.Sync()
}

func (s *FileHMACNonceStore) readState() (fileHMACNonceState, error) {
	root, err := s.openRoot()
	if err != nil {
		return fileHMACNonceState{}, err
	}
	defer func() { _ = root.Close() }()
	return s.readStateInRoot(root)
}

func (s *FileHMACNonceStore) readStateInRoot(root *os.Root) (fileHMACNonceState, error) {
	state := fileHMACNonceState{Version: 1, Nonces: map[string]int64{}}
	f, err := root.OpenFile(s.snapName, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return fileHMACNonceState{}, fmt.Errorf("read hmac nonce store: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fileHMACNonceState{}, fmt.Errorf("stat hmac nonce store: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fileHMACNonceState{}, errors.New("hmac nonce store snapshot must be a regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxHMACNonceStateBytes+1))
	if err != nil {
		return fileHMACNonceState{}, fmt.Errorf("read hmac nonce store: %w", err)
	}
	if len(raw) > maxHMACNonceStateBytes {
		return fileHMACNonceState{}, errors.New("read hmac nonce store: state exceeds byte limit")
	}
	state = fileHMACNonceState{Nonces: map[string]int64{}}
	if err := decodeFileHMACNonceState(raw, &state); err != nil {
		return fileHMACNonceState{}, fmt.Errorf("decode hmac nonce store: %w", err)
	}
	if state.Version != 1 || state.Nonces == nil {
		return fileHMACNonceState{}, errors.New("decode hmac nonce store: unsupported state")
	}
	snapHash := sha256.Sum256(raw)
	if sidecarToken, err := s.readWALTokenInRoot(root, hex.EncodeToString(snapHash[:])); err != nil {
		return fileHMACNonceState{}, err
	} else if sidecarToken != "" {
		state.WALToken = sidecarToken
	}
	return state, nil
}

func isLowerHex64(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func (s *FileHMACNonceStore) readWALTokenInRoot(root *os.Root, actualSnapHashHex string) (string, error) {
	f, err := root.OpenFile(s.walTokenName, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read hmac nonce wal token: %w", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat hmac nonce wal token: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("hmac nonce wal token must be a regular file")
	}
	const maxWALTokenBytes = 128
	raw, err := io.ReadAll(io.LimitReader(f, maxWALTokenBytes+1))
	if err != nil {
		return "", fmt.Errorf("read hmac nonce wal token: %w", err)
	}
	if len(raw) > maxWALTokenBytes {
		return "", errors.New("decode hmac nonce wal token: exceeds byte limit")
	}
	fields := strings.Fields(string(raw))
	switch len(fields) {
	case 1:
		// Legacy sidecar format without a snapshot hash binding.
		if !validHMACNonce(fields[0]) {
			return "", errors.New("decode hmac nonce wal token: invalid token")
		}
		return fields[0], nil
	case 2:
		if !validHMACNonce(fields[0]) || !isLowerHex64(fields[1]) {
			return "", errors.New("decode hmac nonce wal token: invalid token")
		}
		// If the hash does not match the snapshot currently on disk, a crash
		// occurred after writing the marker and before renaming the new
		// snapshot; the WAL is still live and must be replayed.
		if fields[1] != actualSnapHashHex {
			return "", nil
		}
		return fields[0], nil
	default:
		return "", errors.New("decode hmac nonce wal token: invalid token")
	}
}

func (s *FileHMACNonceStore) writeWALTokenInRoot(root *os.Root, token, snapHashHex string) error {
	if !validHMACNonce(token) {
		return errors.New("invalid hmac nonce wal token")
	}
	if !isLowerHex64(snapHashHex) {
		return errors.New("invalid hmac nonce wal token snapshot hash")
	}
	var randBytes [16]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return fmt.Errorf("create hmac nonce wal token temp name: %w", err)
	}
	tmpName := ".hmac-wal-token-" + hex.EncodeToString(randBytes[:])
	tmp, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create hmac nonce wal token temp file: %w", err)
	}
	defer func() { _ = root.Remove(tmpName) }()

	_, writeErr := io.WriteString(tmp, token+" "+snapHashHex+"\n")
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if writeErr != nil {
		return fmt.Errorf("write hmac nonce wal token: %w", writeErr)
	}
	if syncErr != nil {
		return fmt.Errorf("sync hmac nonce wal token: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close hmac nonce wal token: %w", closeErr)
	}
	if err := root.Rename(tmpName, s.walTokenName); err != nil {
		return fmt.Errorf("replace hmac nonce wal token: %w", err)
	}
	if err := syncRoot(root); err != nil {
		return fmt.Errorf("sync hmac nonce store directory: %w", err)
	}
	return nil
}

func decodeFileHMACNonceState(raw []byte, state *fileHMACNonceState) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return errors.New("invalid state object")
	}
	seenVersion, seenWALToken, seenNonces := false, false, false
	for decoder.More() {
		field, err := decoder.Token()
		if err != nil {
			return err
		}
		switch field {
		case "version":
			if seenVersion {
				return errors.New("duplicate version field")
			}
			seenVersion = true
			if err := decoder.Decode(&state.Version); err != nil {
				return err
			}
		case "wal_token":
			if seenWALToken {
				return errors.New("duplicate wal_token field")
			}
			seenWALToken = true
			if err := decoder.Decode(&state.WALToken); err != nil {
				return err
			}
			if state.WALToken != "" && !validHMACNonce(state.WALToken) {
				return errors.New("invalid wal_token")
			}
		case "nonces":
			if seenNonces {
				return errors.New("duplicate nonces field")
			}
			seenNonces = true
			open, err := decoder.Token()
			if err != nil || open != json.Delim('{') {
				return errors.New("nonces must be an object")
			}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok || !validHMACNonce(key) {
					return errors.New("invalid persisted nonce")
				}
				if len(state.Nonces) >= MaxNonceStoreCapacity {
					return errors.New("nonce cardinality exceeds limit")
				}
				if _, duplicate := state.Nonces[key]; duplicate {
					return errors.New("duplicate persisted nonce")
				}
				var expiry int64
				if err := decoder.Decode(&expiry); err != nil {
					return err
				}
				state.Nonces[key] = expiry
			}
			if closeToken, err := decoder.Token(); err != nil || closeToken != json.Delim('}') {
				return errors.New("invalid nonces object")
			}
		default:
			return fmt.Errorf("unknown field %q", field)
		}
	}
	if closeToken, err := decoder.Token(); err != nil || closeToken != json.Delim('}') {
		return errors.New("invalid state object")
	}
	if !seenVersion || !seenNonces {
		return errors.New("state fields are required")
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing state data")
	}
	return nil
}

func (s *FileHMACNonceStore) writeState(state fileHMACNonceState) error {
	root, err := s.openRoot()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return s.writeStateInRoot(root, state)
}

func (s *FileHMACNonceStore) marshalSnapshot(state fileHMACNonceState) ([]byte, error) {
	// Never emit wal_token in the JSON snapshot so older decoders (which reject
	// unknown fields) can still read the snapshot before and after compaction.
	persisted := fileHMACNonceState{Version: state.Version, Nonces: state.Nonces}
	if persisted.Nonces == nil {
		persisted.Nonces = map[string]int64{}
	}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(persisted); err != nil {
		return nil, fmt.Errorf("encode hmac nonce store: %w", err)
	}
	return buf.Bytes(), nil
}

func (s *FileHMACNonceStore) persistSnapshotAndWALTokenInRoot(root *os.Root, state fileHMACNonceState, walToken string) error {
	snapBytes, err := s.marshalSnapshot(state)
	if err != nil {
		return err
	}
	// Write and fsync the hash-bound marker BEFORE renaming the snapshot so a
	// crash between snapshot rename and WAL removal can safely discard the
	// superseded WAL (hash matches), while a crash before snapshot rename
	// safely replays the live WAL (hash mismatch).
	if walToken != "" {
		snapHash := sha256.Sum256(snapBytes)
		if err := s.writeWALTokenInRoot(root, walToken, hex.EncodeToString(snapHash[:])); err != nil {
			return err
		}
	}
	return s.writeStateBytesInRoot(root, snapBytes)
}

func (s *FileHMACNonceStore) writeStateInRoot(root *os.Root, state fileHMACNonceState) error {
	snapBytes, err := s.marshalSnapshot(state)
	if err != nil {
		return err
	}
	return s.writeStateBytesInRoot(root, snapBytes)
}

func (s *FileHMACNonceStore) writeStateBytesInRoot(root *os.Root, snapBytes []byte) error {
	var randBytes [16]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return fmt.Errorf("create hmac nonce store temp name: %w", err)
	}
	tmpName := ".hmac-nonces-" + hex.EncodeToString(randBytes[:])
	tmp, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("create hmac nonce store temp file: %w", err)
	}
	defer func() { _ = root.Remove(tmpName) }()

	_, writeErr := tmp.Write(snapBytes)
	syncErr := tmp.Sync()
	closeErr := tmp.Close()
	if writeErr != nil {
		return fmt.Errorf("encode hmac nonce store: %w", writeErr)
	}
	if syncErr != nil {
		return fmt.Errorf("sync hmac nonce store: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close hmac nonce store: %w", closeErr)
	}
	if err := root.Rename(tmpName, s.snapName); err != nil {
		return fmt.Errorf("replace hmac nonce store: %w", err)
	}
	if err := syncRoot(root); err != nil {
		return fmt.Errorf("sync hmac nonce store directory: %w", err)
	}
	return nil
}

func lockFileContext(ctx context.Context, lock *os.File) error {
	for {
		err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return fmt.Errorf("lock hmac nonce store: %w", err)
		}
		timer := time.NewTimer(hmacNonceLockRetry)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return ctx.Err()
		case <-timer.C:
		}
	}
}

package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const hmacNonceCrashHelperEnv = "BEAMFALL_HMAC_NONCE_CRASH_HELPER"

// TestFileHMACNonceStoreSurvivesSubprocessCrash proves an admitted nonce is
// durable even when the admitting process exits abruptly without running any
// deferred cleanup. A fresh process reopening the path must reject the replay.
func TestFileHMACNonceStoreSurvivesSubprocessCrash(t *testing.T) {
	if os.Getenv(hmacNonceCrashHelperEnv) == "1" {
		store, err := NewFileHMACNonceStore(os.Getenv("BEAMFALL_HMAC_NONCE_PATH"))
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err)
			os.Exit(24)
		}
		nowUnixNano, err := strconv.ParseInt(os.Getenv("BEAMFALL_HMAC_NONCE_NOW"), 10, 64)
		if err != nil {
			os.Exit(25)
		}
		now := time.Unix(0, nowUnixNano)
		admitted, err := store.Admit(context.Background(), strings.Repeat("ab", hmacNonceBytes), now.Add(time.Minute), now)
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err)
			os.Exit(26)
		}
		if admitted {
			os.Exit(0) // Deliberately bypass all defers: model a process crash.
		}
		os.Exit(23)
	}

	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	now := time.Now()
	run := func(wantExit int) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestFileHMACNonceStoreSurvivesSubprocessCrash$")
		cmd.Env = append(os.Environ(),
			hmacNonceCrashHelperEnv+"=1",
			"BEAMFALL_HMAC_NONCE_PATH="+path,
			"BEAMFALL_HMAC_NONCE_NOW="+strconv.FormatInt(now.UnixNano(), 10),
		)
		err := cmd.Run()
		gotExit := 0
		if err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("run crash helper: %v", err)
			}
			gotExit = exitErr.ExitCode()
		}
		if gotExit != wantExit {
			t.Fatalf("crash helper exit = %d, want %d", gotExit, wantExit)
		}
	}
	run(0)
	run(23)
}

func TestFileHMACNonceStoreRejectsReplayAcrossVerifiersAndReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	firstStore, err := NewFileHMACNonceStore(path)
	if err != nil {
		t.Fatalf("new first store: %v", err)
	}
	secret := []byte("secret")
	hosts := []string{"home.relay.test"}
	token, err := MintHMACTunnelToken(secret, hosts, time.Minute)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	firstVerifier := &HMACTokenVerifier{Secret: secret, Hostnames: hosts, NonceStore: firstStore}
	if _, err := firstVerifier.VerifyTunnelToken(context.Background(), token, hosts); err != nil {
		t.Fatalf("first verifier: %v", err)
	}

	// Constructing a distinct store value from the same path models another
	// process opening the persistent state after the first admission.
	reopenedStore, err := NewFileHMACNonceStore(path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	reopenedVerifier := &HMACTokenVerifier{Secret: secret, Hostnames: hosts, NonceStore: reopenedStore}
	if _, err := reopenedVerifier.VerifyTunnelToken(context.Background(), token, hosts); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("reopened verifier err = %v, want ErrUnauthorized (persistent replay)", err)
	}
}

func TestFileHMACNonceStoreAdmissionIsAtomicAcrossInstances(t *testing.T) {
	const instances = 12
	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	stores := make([]*FileHMACNonceStore, instances)
	for i := range stores {
		store, err := NewFileHMACNonceStore(path)
		if err != nil {
			t.Fatalf("new store %d: %v", i, err)
		}
		stores[i] = store
	}

	now := time.Now()
	start := make(chan struct{})
	results := make(chan bool, instances)
	errs := make(chan error, instances)
	var wg sync.WaitGroup
	for _, store := range stores {
		wg.Add(1)
		go func(store *FileHMACNonceStore) {
			defer wg.Done()
			<-start
			admitted, err := store.Admit(context.Background(), strings.Repeat("bc", hmacNonceBytes), now.Add(time.Minute), now)
			if err != nil {
				errs <- err
				return
			}
			results <- admitted
		}(store)
	}
	close(start)
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Errorf("admit: %v", err)
	}
	admitted := 0
	for result := range results {
		if result {
			admitted++
		}
	}
	if admitted != 1 {
		t.Fatalf("admitted = %d, want exactly 1", admitted)
	}
}

func TestFileHMACNonceStoreExpiresPersistedNonce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	store, err := NewFileHMACNonceStore(path)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	now := time.Now()
	nonce := strings.Repeat("cd", hmacNonceBytes)
	if admitted, err := store.Admit(context.Background(), nonce, now.Add(time.Minute), now); err != nil || !admitted {
		t.Fatalf("first admit = %t, %v; want true, nil", admitted, err)
	}

	reopened, err := NewFileHMACNonceStore(path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	exp := now.Add(time.Minute)
	fast := exp.Add(2*MaxIssuedAtSkew - time.Millisecond)
	if ok, err := reopened.Admit(t.Context(), strings.Repeat("12", hmacNonceBytes), fast.Add(time.Minute), fast); err != nil || !ok {
		t.Fatalf("fast replica sweep: %v, %v", ok, err)
	}
	if ok, err := store.Admit(t.Context(), nonce, exp, fast.Add(-2*MaxIssuedAtSkew)); err != nil || ok {
		t.Fatalf("slow replica replay: %v, %v", ok, err)
	}
	later := exp.Add(2 * MaxIssuedAtSkew)
	if admitted, err := reopened.Admit(t.Context(), nonce, later.Add(time.Minute), later); err != nil || !admitted {
		t.Fatalf("post-expiry admit = %t, %v; want true, nil", admitted, err)
	}
}

func TestHMACV2RejectsOversizedNonceBeforePersistence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	store, err := NewFileHMACNonceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("secret")
	hosts := []string{"home.relay.test"}
	now := time.Now().Truncate(time.Second)
	issuedAt, expiresAt := now.Add(-time.Second), now.Add(time.Minute)
	nonce := strings.Repeat("ab", hmacNonceBytes+1)
	token := strings.Join([]string{
		hmacTokenV2Prefix,
		strconv.FormatInt(issuedAt.Unix(), 10),
		strconv.FormatInt(expiresAt.Unix(), 10),
		nonce,
		macV2(secret, hosts, issuedAt, expiresAt, nonce),
	}, ".")
	verifier := &HMACTokenVerifier{Secret: secret, Hostnames: hosts, Now: func() time.Time { return now }, NonceStore: store}
	if _, err := verifier.VerifyTunnelToken(context.Background(), []byte(token), hosts); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("oversized nonce error = %v, want ErrUnauthorized", err)
	}
	state, err := store.readState()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Nonces) != 0 {
		t.Fatalf("oversized nonce mutated persistent state: %d entries", len(state.Nonces))
	}
}

func TestFileHMACNonceStoreRejectsOversizedStateBeforeDecode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	if err := os.WriteFile(path, bytes.Repeat([]byte{'x'}, maxHMACNonceStateBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileHMACNonceStore(path); err == nil || !strings.Contains(err.Error(), "byte limit") {
		t.Fatalf("oversized state error = %v, want byte-limit error", err)
	}
}

func TestFileHMACNonceStoreFailsClosedWhenFull(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	now := time.Now()
	state := fileHMACNonceState{Version: 1, Nonces: make(map[string]int64, DefaultNonceStoreCapacity)}
	for i := 0; i < DefaultNonceStoreCapacity; i++ {
		state.Nonces[fmt.Sprintf("%032x", i)] = now.Add(time.Minute).UnixNano()
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewFileHMACNonceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := store.Admit(context.Background(), strings.Repeat("ff", hmacNonceBytes), now.Add(time.Minute), now)
	if admitted || err == nil || !strings.Contains(err.Error(), "full") {
		t.Fatalf("full-store admission = %t, %v; want false, full error", admitted, err)
	}
}

func TestFileHMACNonceStoreWALAvoidsSnapshotRewriteAndCompacts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	storeA, err := NewFileHMACNonceStoreWithCapacity(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	storeA.compactThreshold = 4
	storeB, err := NewFileHMACNonceStoreWithCapacity(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	storeB.compactThreshold = 4

	initialStat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	exp := now.Add(time.Minute)

	// Admissions 1..3 stay on the append-only WAL path without rewriting the snapshot.
	for i := 1; i <= 3; i++ {
		nonce := fmt.Sprintf("%032x", i)
		admitted, err := storeA.Admit(context.Background(), nonce, exp, now)
		if err != nil || !admitted {
			t.Fatalf("admit %d = %t, %v", i, admitted, err)
		}
	}
	afterWALStat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(initialStat, afterWALStat) || afterWALStat.Size() != initialStat.Size() {
		t.Fatalf("snapshot was rewritten before WAL compaction threshold (initial size=%d, after=%d)", initialStat.Size(), afterWALStat.Size())
	}
	if _, err := os.Stat(path + ".wal"); err != nil {
		t.Fatalf("expected WAL file before compaction: %v", err)
	}

	// storeB tails the WAL written by storeA and rejects replays.
	if admitted, err := storeB.Admit(context.Background(), fmt.Sprintf("%032x", 2), exp, now); err != nil || admitted {
		t.Fatalf("storeB replay via WAL tail = %t, %v; want false, nil", admitted, err)
	}

	// Admission 4 hits compactThreshold, rewrites the snapshot, and removes the WAL.
	if admitted, err := storeB.Admit(context.Background(), fmt.Sprintf("%032x", 4), exp, now); err != nil || !admitted {
		t.Fatalf("admit 4 (compact) = %t, %v", admitted, err)
	}
	if _, err := os.Stat(path + ".wal"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected WAL file removed after compaction, got err=%v", err)
	}
	state, err := storeA.readState()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Nonces) != 4 {
		t.Fatalf("compacted snapshot has %d nonces, want 4", len(state.Nonces))
	}

	// storeA detects the compaction done by storeB and rejects all replayed nonces.
	for i := 1; i <= 4; i++ {
		if admitted, err := storeA.Admit(context.Background(), fmt.Sprintf("%032x", i), exp, now); err != nil || admitted {
			t.Fatalf("storeA post-compaction replay %d = %t, %v; want false, nil", i, admitted, err)
		}
	}

	// Admission 5 starts a fresh WAL cleanly.
	if admitted, err := storeA.Admit(context.Background(), fmt.Sprintf("%032x", 5), exp, now); err != nil || !admitted {
		t.Fatalf("admit 5 (new WAL) = %t, %v", admitted, err)
	}
	if _, err := os.Stat(path + ".wal"); err != nil {
		t.Fatalf("expected fresh WAL file after post-compaction admit: %v", err)
	}
}

func TestFileHMACNonceStoreRejectsCorruptAndOversizedWAL(t *testing.T) {
	t.Run("bad header", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "hmac-nonces.json")
		if err := os.WriteFile(path+".wal", []byte("badheader\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewFileHMACNonceStore(path); err == nil || !strings.Contains(err.Error(), "header") {
			t.Fatalf("bad WAL header err = %v, want header error", err)
		}
	})
	t.Run("torn trailing record recovers complete entries", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "hmac-nonces.json")
		now := time.Now()
		exp := now.Add(time.Minute)
		nonce := strings.Repeat("11", hmacNonceBytes)
		content := "w1 " + strings.Repeat("aa", hmacNonceBytes) + "\n" +
			nonce + " " + strconv.FormatInt(exp.UnixNano(), 10) + "\n" +
			strings.Repeat("bb", hmacNonceBytes)
		if err := os.WriteFile(path+".wal", []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		store, err := NewFileHMACNonceStore(path)
		if err != nil {
			t.Fatalf("torn trailing WAL record bricked startup: %v", err)
		}
		// Complete entry prior to torn line must be preserved.
		if admitted, err := store.Admit(context.Background(), nonce, exp, now); err != nil || admitted {
			t.Fatalf("prior complete nonce replay = %t, %v; want false, nil", admitted, err)
		}
		// Subsequent admissions proceed cleanly.
		nextNonce := strings.Repeat("22", hmacNonceBytes)
		if admitted, err := store.Admit(context.Background(), nextNonce, exp, now); err != nil || !admitted {
			t.Fatalf("post-recovery admit = %t, %v; want true, nil", admitted, err)
		}
	})
	t.Run("torn trailing append during sync truncates without losing prior entries", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "hmac-nonces.json")
		store, err := NewFileHMACNonceStoreWithCapacity(path, 100)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		exp := now.Add(time.Minute)
		firstNonce := strings.Repeat("33", hmacNonceBytes)
		if admitted, err := store.Admit(context.Background(), firstNonce, exp, now); err != nil || !admitted {
			t.Fatalf("first admit = %t, %v", admitted, err)
		}
		// Append a partial line simulating a crash mid-append.
		f, err := os.OpenFile(path+".wal", os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(strings.Repeat("44", hmacNonceBytes) + " 123"); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		// Sibling store (and original store) recover cleanly by truncating the torn tail.
		second, err := NewFileHMACNonceStoreWithCapacity(path, 100)
		if err != nil {
			t.Fatalf("reopen after torn append: %v", err)
		}
		if admitted, err := second.Admit(context.Background(), firstNonce, exp, now); err != nil || admitted {
			t.Fatalf("replay of first nonce = %t, %v; want false, nil", admitted, err)
		}
		// Original store also handles the already-truncated file and admits a new nonce.
		thirdNonce := strings.Repeat("55", hmacNonceBytes)
		if admitted, err := store.Admit(context.Background(), thirdNonce, exp, now); err != nil || !admitted {
			t.Fatalf("store admit after recovery = %t, %v; want true, nil", admitted, err)
		}
	})
	t.Run("bad header with torn tail still fails closed", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "hmac-nonces.json")
		if err := os.WriteFile(path+".wal", []byte("badheader\npartial"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewFileHMACNonceStore(path); err == nil || !strings.Contains(err.Error(), "header") {
			t.Fatalf("bad WAL header with torn tail err = %v, want header error", err)
		}
	})
	t.Run("corrupt interior record with torn tail still fails closed", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "hmac-nonces.json")
		content := "w1 " + strings.Repeat("aa", hmacNonceBytes) + "\nnot-a-valid-record\npartial"
		if err := os.WriteFile(path+".wal", []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewFileHMACNonceStore(path); err == nil || !strings.Contains(err.Error(), "invalid record") {
			t.Fatalf("corrupt interior WAL record err = %v, want invalid record error", err)
		}
	})
	t.Run("unterminated header fails closed", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "hmac-nonces.json")
		if err := os.WriteFile(path+".wal", []byte("w1 "+strings.Repeat("aa", hmacNonceBytes)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewFileHMACNonceStore(path); err == nil || !strings.Contains(err.Error(), "header") {
			t.Fatalf("unterminated WAL header err = %v, want header error", err)
		}
	})
	t.Run("oversized", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "hmac-nonces.json")
		if err := os.WriteFile(path+".wal", bytes.Repeat([]byte{'x'}, maxWALBytes+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewFileHMACNonceStore(path); err == nil || !strings.Contains(err.Error(), "byte limit") {
			t.Fatalf("oversized WAL err = %v, want byte-limit error", err)
		}
	})
}

func TestFileHMACNonceStorePostCompactionCrashSkipsSupersededWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	token := strings.Repeat("ab", hmacNonceBytes)
	now := time.Now()
	liveExp := now.Add(time.Minute).UnixNano()
	expiredExp := now.Add(-time.Hour).UnixNano()

	// Snapshot at MaxNonceStoreCapacity recording wal_token after compaction.
	state := fileHMACNonceState{
		Version:  1,
		WALToken: token,
		Nonces:   make(map[string]int64, MaxNonceStoreCapacity),
	}
	for i := 0; i < MaxNonceStoreCapacity; i++ {
		state.Nonces[fmt.Sprintf("%032x", i)] = liveExp
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate a crash between writeState and removeWALLocked: the superseded
	// WAL with the matching token still contains an expired nonce that would
	// push cardinality past MaxNonceStoreCapacity if replayed.
	extraExpired := strings.Repeat("ff", hmacNonceBytes)
	walContent := walHeaderPrefix + token + "\n" + extraExpired + " " + strconv.FormatInt(expiredExp, 10) + "\n"
	if err := os.WriteFile(path+".wal", []byte(walContent), 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := NewFileHMACNonceStoreWithCapacity(path, MaxNonceStoreCapacity)
	if err != nil {
		t.Fatalf("post-compaction crash replay bricked startup: %v", err)
	}
	if _, err := os.Stat(path + ".wal"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected superseded WAL removed on recovery, got err=%v", err)
	}
	if got := store.fill(now).Entries; got != MaxNonceStoreCapacity {
		t.Fatalf("recovered fill entries = %d, want %d", got, MaxNonceStoreCapacity)
	}
	// Live entry from snapshot must still be rejected as a replay.
	if admitted, err := store.Admit(context.Background(), fmt.Sprintf("%032x", 0), now.Add(time.Minute), now); err != nil || admitted {
		t.Fatalf("snapshot live nonce replay = %t, %v; want false, nil", admitted, err)
	}

	// End-to-end: capture a live WAL, trigger compaction, restore the stale WAL
	// to simulate crashing between writeState and removeWALLocked, then reopen.
	e2ePath := filepath.Join(t.TempDir(), "hmac-nonces.json")
	e2eStore, err := NewFileHMACNonceStoreWithCapacity(e2ePath, 10)
	if err != nil {
		t.Fatal(err)
	}
	e2eStore.compactThreshold = 2
	if ok, err := e2eStore.Admit(context.Background(), strings.Repeat("10", hmacNonceBytes), now.Add(time.Minute), now); err != nil || !ok {
		t.Fatalf("e2e admit 1 = %t, %v", ok, err)
	}
	staleWAL, err := os.ReadFile(e2ePath + ".wal")
	if err != nil {
		t.Fatalf("read live WAL: %v", err)
	}
	if ok, err := e2eStore.Admit(context.Background(), strings.Repeat("20", hmacNonceBytes), now.Add(time.Minute), now); err != nil || !ok {
		t.Fatalf("e2e admit 2 (compact) = %t, %v", ok, err)
	}
	snapState, err := e2eStore.readState()
	if err != nil {
		t.Fatal(err)
	}
	if snapState.WALToken == "" {
		t.Fatal("expected compacted snapshot to record wal_token")
	}
	if err := os.WriteFile(e2ePath+".wal", staleWAL, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewFileHMACNonceStoreWithCapacity(e2ePath, 10)
	if err != nil {
		t.Fatalf("reopen after live compaction crash: %v", err)
	}
	if _, err := os.Stat(e2ePath + ".wal"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected restored superseded WAL removed, got err=%v", err)
	}
	if got := reopened.fill(now).Entries; got != 2 {
		t.Fatalf("reopened fill = %d, want 2", got)
	}
}

func TestFileHMACNonceStoreRefusesSymlinks(t *testing.T) {
	t.Run("snapshot symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.json")
		if err := os.WriteFile(target, []byte(`{"version":1,"nonces":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "hmac-nonces.json")
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if _, err := NewFileHMACNonceStore(path); err == nil {
			t.Fatal("expected snapshot symlink to be refused")
		}
	})
	t.Run("wal symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.wal")
		if err := os.WriteFile(target, []byte("w1 "+strings.Repeat("aa", hmacNonceBytes)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "hmac-nonces.json")
		if err := os.Symlink(target, path+".wal"); err != nil {
			t.Fatal(err)
		}
		if _, err := NewFileHMACNonceStore(path); err == nil {
			t.Fatal("expected WAL symlink to be refused")
		}
	})
	t.Run("lock symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.lock")
		if err := os.WriteFile(target, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "hmac-nonces.json")
		if err := os.Symlink(target, path+".lock"); err != nil {
			t.Fatal(err)
		}
		if _, err := NewFileHMACNonceStore(path); err == nil {
			t.Fatal("expected lock symlink to be refused")
		}
	})
}

func TestFileHMACNonceStoreFillDeduplicatesUpdatedNonces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	storeA, err := NewFileHMACNonceStoreWithCapacity(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	storeA.compactThreshold = 100
	storeB, err := NewFileHMACNonceStoreWithCapacity(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	storeB.compactThreshold = 100

	now := time.Now()
	nonce := strings.Repeat("aa", hmacNonceBytes)
	exp1 := now.Add(time.Minute)
	exp2 := now.Add(2 * time.Minute)
	if ok, err := storeA.Admit(context.Background(), nonce, exp1, now); err != nil || !ok {
		t.Fatalf("initial admit = %t, %v", ok, err)
	}
	// Sync storeB so it observes nonce.
	if ok, err := storeB.Admit(context.Background(), nonce, exp1, now); err != nil || ok {
		t.Fatalf("storeB replay = %t, %v", ok, err)
	}
	// Append an updated expiry for the same nonce in the WAL.
	f, err := os.OpenFile(path+".wal", os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(nonce + " " + strconv.FormatInt(exp2.UnixNano(), 10) + "\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	// Trigger incremental WAL tail on storeB.
	if ok, err := storeB.Admit(context.Background(), nonce, exp2, now); err != nil || ok {
		t.Fatalf("storeB replay after WAL update = %t, %v", ok, err)
	}
	if got := storeB.fill(now).Entries; got != 1 {
		t.Fatalf("fill entries after duplicate WAL nonce = %d, want 1", got)
	}
	// Re-admitting after expiry also must not double-count.
	later := exp2.Add(2 * MaxIssuedAtSkew)
	if ok, err := storeA.Admit(context.Background(), nonce, later.Add(time.Minute), later); err != nil || !ok {
		t.Fatalf("post-expiry admit = %t, %v", ok, err)
	}
	if got := storeA.fill(later).Entries; got != 1 {
		t.Fatalf("fill entries after re-admit = %d, want 1", got)
	}
}

func TestFileHMACNonceStoreRecoversEmptyWALAndProtectsReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	store, err := NewFileHMACNonceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	store.compactThreshold = 100
	// Simulate a peer crashing between O_CREAT|O_EXCL and writing the w1 header.
	if err := os.WriteFile(path+".wal", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	exp := now.Add(time.Minute)
	nonce := strings.Repeat("77", hmacNonceBytes)
	if ok, err := store.Admit(context.Background(), nonce, exp, now); err != nil || !ok {
		t.Fatalf("admit after empty WAL = %t, %v; want true, nil", ok, err)
	}
	reopened, err := NewFileHMACNonceStore(path)
	if err != nil {
		t.Fatalf("reopen after empty WAL recovery: %v", err)
	}
	if ok, err := reopened.Admit(context.Background(), nonce, exp, now); err != nil || ok {
		t.Fatalf("replay after reopen = %t, %v; want false, nil", ok, err)
	}
}

func TestFileHMACNonceStoreCompactsAfterCapacitySweep(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	store, err := NewFileHMACNonceStoreWithCapacity(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	store.compactThreshold = 100
	now := time.Now()
	exp1 := now.Add(10 * time.Second)
	n1 := strings.Repeat("11", hmacNonceBytes)
	n2 := strings.Repeat("22", hmacNonceBytes)
	n3 := strings.Repeat("33", hmacNonceBytes)
	if ok, err := store.Admit(context.Background(), n1, exp1, now); err != nil || !ok {
		t.Fatalf("admit n1 = %t, %v", ok, err)
	}
	if ok, err := store.Admit(context.Background(), n2, exp1, now); err != nil || !ok {
		t.Fatalf("admit n2 = %t, %v", ok, err)
	}
	// Advance just past retention skew while staying within defaultWALCompactInterval (30s)
	// relative to lastCompactNow; capacity sweep deletes n1/n2 and must compact before adding n3.
	later := exp1.Add(2*MaxIssuedAtSkew + time.Millisecond)
	store.lastCompactNow = later
	if ok, err := store.Admit(context.Background(), n3, later.Add(time.Minute), later); err != nil || !ok {
		t.Fatalf("admit n3 after sweep = %t, %v", ok, err)
	}
	if _, err := os.Stat(path + ".wal"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected WAL to be compacted away after capacity sweep, stat err = %v", err)
	}
	reopened, err := NewFileHMACNonceStoreWithCapacity(path, 2)
	if err != nil {
		t.Fatalf("reopen after capacity sweep compaction: %v", err)
	}
	if ok, err := reopened.Admit(context.Background(), n3, later.Add(time.Minute), later); err != nil || ok {
		t.Fatalf("replay n3 after reopen = %t, %v; want false, nil", ok, err)
	}
}

func TestFileHMACNonceStoreSnapshotCompatAndSnapshotSync(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	store, err := NewFileHMACNonceStoreWithCapacity(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	store.SetSnapshotSync(true)
	now := time.Now()
	exp := now.Add(time.Minute)
	n1 := strings.Repeat("aa", hmacNonceBytes)
	if ok, err := store.Admit(context.Background(), n1, exp, now); err != nil || !ok {
		t.Fatalf("snapshot-sync admit = %t, %v", ok, err)
	}
	if _, err := os.Stat(path + ".wal"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no WAL file in snapshot-sync mode, stat err = %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "wal_token") {
		t.Fatalf("snapshot JSON must not emit wal_token for legacy decoder compatibility: %s", string(raw))
	}
	if !strings.Contains(string(raw), n1) {
		t.Fatalf("snapshot JSON missing admitted nonce %s: %s", n1, string(raw))
	}
	// Switching to WAL mode compacts without emitting wal_token in JSON either.
	store.SetSnapshotSync(false)
	store.compactThreshold = 1
	n2 := strings.Repeat("bb", hmacNonceBytes)
	if ok, err := store.Admit(context.Background(), n2, exp, now); err != nil || !ok {
		t.Fatalf("wal admit = %t, %v", ok, err)
	}
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "wal_token") {
		t.Fatalf("post-compaction snapshot JSON must not emit wal_token: %s", string(raw))
	}
}

func TestFileHMACNonceStoreCrashBeforeSnapshotRenameReplaysWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	store, err := NewFileHMACNonceStoreWithCapacity(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	store.compactThreshold = 100
	now := time.Now()
	exp := now.Add(time.Minute)
	walNonce := strings.Repeat("aa", hmacNonceBytes)
	if ok, err := store.Admit(context.Background(), walNonce, exp, now); err != nil || !ok {
		t.Fatalf("admit walNonce = %t, %v", ok, err)
	}
	// Simulate crashing after writing .wal.token bound to the next snapshot's
	// hash, but BEFORE renaming the new snapshot over the old one on disk.
	walTokenRaw, err := os.ReadFile(path + ".wal")
	if err != nil {
		t.Fatalf("read WAL: %v", err)
	}
	firstLine, _, _ := strings.Cut(string(walTokenRaw), "\n")
	token := strings.TrimPrefix(firstLine, walHeaderPrefix)
	futureHash := strings.Repeat("0", 64)
	if err := os.WriteFile(path+".wal.token", []byte(token+" "+futureHash+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	reopened, err := NewFileHMACNonceStoreWithCapacity(path, 10)
	if err != nil {
		t.Fatalf("reopen after pre-rename crash: %v", err)
	}
	// Hash mismatch must ignore the premature .wal.token and replay the WAL.
	if ok, err := reopened.Admit(context.Background(), walNonce, exp, now); err != nil || ok {
		t.Fatalf("replay walNonce after pre-rename crash = %t, %v; want false, nil", ok, err)
	}
}

func TestFileHMACNonceStoreCrashAfterSnapshotRenameAtCapacity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hmac-nonces.json")
	token := strings.Repeat("cd", hmacNonceBytes)
	now := time.Now()
	liveExp := now.Add(time.Minute).UnixNano()
	expiredExp := now.Add(-time.Hour).UnixNano()

	store, err := NewFileHMACNonceStoreWithCapacity(path, MaxNonceStoreCapacity)
	if err != nil {
		t.Fatal(err)
	}
	full := fileHMACNonceState{
		Version: 1,
		Nonces:  make(map[string]int64, MaxNonceStoreCapacity),
	}
	for i := 0; i < MaxNonceStoreCapacity; i++ {
		full.Nonces[fmt.Sprintf("%032x", i)] = liveExp
	}
	root, err := store.openRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.persistSnapshotAndWALTokenInRoot(root, full, token); err != nil {
		_ = root.Close()
		t.Fatal(err)
	}
	_ = root.Close()

	// Snapshot JSON must stay free of wal_token for legacy readers.
	snapRaw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(snapRaw), "wal_token") {
		t.Fatalf("snapshot JSON unexpectedly contains wal_token")
	}

	// Simulate crash after snapshot rename and before WAL removal: the old WAL
	// still holds an expired nonce that would push cardinality over the limit
	// if replayed.
	extraExpired := strings.Repeat("ee", hmacNonceBytes)
	walContent := walHeaderPrefix + token + "\n" + extraExpired + " " + strconv.FormatInt(expiredExp, 10) + "\n"
	if err := os.WriteFile(path+".wal", []byte(walContent), 0o600); err != nil {
		t.Fatal(err)
	}

	reopened, err := NewFileHMACNonceStoreWithCapacity(path, MaxNonceStoreCapacity)
	if err != nil {
		t.Fatalf("reopen after post-rename crash at capacity failed: %v", err)
	}
	if _, err := os.Stat(path + ".wal"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected superseded WAL removed on recovery, got err=%v", err)
	}
	if got := reopened.fill(now).Entries; got != MaxNonceStoreCapacity {
		t.Fatalf("recovered fill entries = %d, want %d", got, MaxNonceStoreCapacity)
	}
	if ok, err := reopened.Admit(context.Background(), fmt.Sprintf("%032x", 0), now.Add(time.Minute), now); err != nil || ok {
		t.Fatalf("live snapshot nonce replay = %t, %v; want false, nil", ok, err)
	}
}

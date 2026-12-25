package relay

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func newTestRedisFairUseStore(t *testing.T, backend *miniredis.Miniredis, windowHours int64) *redisFairUseStore {
	t.Helper()
	store, err := newRedisFairUseStore(context.Background(), "redis://"+backend.Addr(), windowHours)
	if err != nil {
		t.Fatalf("new redis fair-use store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestRedisFairUseFleetWideReservationAndCrashExpiry(t *testing.T) {
	backend := miniredis.RunT(t)
	now := time.Unix(1_800_000_000, 0)
	backend.SetTime(now)
	first := newTestRedisFairUseStore(t, backend, 24)
	second := newTestRedisFairUseStore(t, backend, 24)
	ctx := context.Background()

	for i := 0; i < 3; i++ {
		store := first
		if i%2 == 1 {
			store = second
		}
		allowed, _, _, err := store.Reserve(ctx, "opaque-server", "lease-"+string(rune('a'+i)), 3, 100, 1, fairUseLeaseTTL)
		if err != nil || !allowed {
			t.Fatalf("reservation %d: allowed=%v err=%v", i, allowed, err)
		}
	}
	allowed, _, _, err := second.Reserve(ctx, "opaque-server", "lease-d", 3, 100, 1, fairUseLeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Fatal("fourth fleet-wide reservation succeeded above ADR-0018 three-stream cap")
	}
	if err := first.Release(ctx, "opaque-server", "lease-a"); err != nil {
		t.Fatal(err)
	}
	allowed, _, _, err = second.Reserve(ctx, "opaque-server", "lease-d", 3, 100, 1, fairUseLeaseTTL)
	if err != nil || !allowed {
		t.Fatalf("reservation after release: allowed=%v err=%v", allowed, err)
	}

	backend.FastForward(fairUseLeaseTTL + time.Second)
	backend.SetTime(now.Add(fairUseLeaseTTL + time.Second))
	for i := 0; i < 3; i++ {
		allowed, _, _, err = first.Reserve(ctx, "opaque-server", "after-crash-"+string(rune('a'+i)), 3, 100, 1, fairUseLeaseTTL)
		if err != nil || !allowed {
			t.Fatalf("post-crash reservation %d: allowed=%v err=%v", i, allowed, err)
		}
	}
}

func TestRedisFairUseAtomicTotalsPersistAcrossRestartAndThrottle(t *testing.T) {
	backend := miniredis.RunT(t)
	store := newTestRedisFairUseStore(t, backend, 24)
	ctx := context.Background()
	const workers = 16
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := store.Add(ctx, "opaque-server", "batch-"+newTestID(), 10); err != nil {
				t.Errorf("add: %v", err)
			}
		}()
	}
	wg.Wait()
	_ = store.Close()

	restarted := newTestRedisFairUseStore(t, backend, 24)
	allowed, total, _, err := restarted.Reserve(ctx, "opaque-server", "restart-lease", 3, 100, 1, fairUseLeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	if total != workers*10 {
		t.Fatalf("rolling total after restart = %d, want %d", total, workers*10)
	}
	if !allowed {
		t.Fatal("first hard-limited reservation should be admitted")
	}
	allowed, _, _, err = restarted.Reserve(ctx, "opaque-server", "restart-lease-2", 3, 100, 1, fairUseLeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Fatal("second instance decision exceeded hard-limit cap")
	}
}

func TestRedisFairUseBatchRetryIsIdempotent(t *testing.T) {
	backend := miniredis.RunT(t)
	store := newTestRedisFairUseStore(t, backend, 24)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		total, err := store.Add(ctx, "opaque-server", "same-ambiguous-batch", 1024)
		if err != nil {
			t.Fatal(err)
		}
		if total != 1024 {
			t.Fatalf("retry %d total = %d, want 1024", i, total)
		}
	}
}

func TestRedisServerTimeControlsRollingExpiry(t *testing.T) {
	backend := miniredis.RunT(t)
	base := time.Unix(1_800_000_000, 0)
	backend.SetTime(base)
	store := newTestRedisFairUseStore(t, backend, 24)
	ctx := context.Background()
	if _, err := store.Add(ctx, "opaque-server", "first", 40); err != nil {
		t.Fatal(err)
	}
	backend.SetTime(base.Add(23 * time.Hour))
	if _, err := store.Add(ctx, "opaque-server", "second", 2); err != nil {
		t.Fatal(err)
	}
	_, total, _, err := store.Reserve(ctx, "opaque-server", "before-expiry", 3, 100, 1, fairUseLeaseTTL)
	if err != nil || total != 42 {
		t.Fatalf("total before server-time expiry = %d err=%v, want 42", total, err)
	}
	backend.SetTime(base.Add(25 * time.Hour))
	_, total, _, err = store.Reserve(ctx, "opaque-server", "after-expiry", 3, 100, 1, fairUseLeaseTTL)
	if err != nil || total != 2 {
		t.Fatalf("total after server-time expiry = %d err=%v, want 2", total, err)
	}
}

func TestSharedStoreLossMakesReadinessFailClosed(t *testing.T) {
	backend := miniredis.RunT(t)
	store := newTestRedisFairUseStore(t, backend, 24)
	limiter := newFairUseLimiter(FairUseConfig{Enabled: true}, nil)
	limiter.store = store
	m := &metrics{fairUse: limiter}
	m.carriersConnected.Store(1)
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rr := httptest.NewRecorder()
	m.readyz(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("healthy shared store readiness = %d, want 200", rr.Code)
	}
	backend.Close()
	if err := store.Ping(context.Background()); err == nil {
		t.Fatal("ping unexpectedly succeeded after backend close")
	}
	rr = httptest.NewRecorder()
	m.readyz(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("failed shared store readiness = %d, want 503", rr.Code)
	}
}

func TestRedisFairUseStorageContainsOnlyOpaqueBoundedData(t *testing.T) {
	backend := miniredis.RunT(t)
	store := newTestRedisFairUseStore(t, backend, 24)
	const rawID = "server-private-do-not-persist"
	if _, err := store.Add(context.Background(), rawID, "batch-private", 42); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := store.Reserve(context.Background(), rawID, "0123456789abcdef0123456789abcdef", 3, 100, 1, fairUseLeaseTTL); err != nil {
		t.Fatal(err)
	}
	for _, key := range backend.Keys() {
		if strings.Contains(key, rawID) {
			t.Fatalf("Redis key contains raw server identifier: %q", key)
		}
		if ttl := backend.TTL(key); ttl <= 0 || ttl > 25*time.Hour {
			t.Fatalf("key %q TTL = %v, want bounded positive retention", key, ttl)
		}
	}
}

func newTestID() string {
	id, _ := newLeaseID()
	return id
}

type deadlineFairUseStore struct {
	countingFairUseStore
	refreshDeadline chan time.Time
	missingLease    bool
}

func (s *deadlineFairUseStore) Refresh(ctx context.Context, _ string, _ string, _ time.Duration) (time.Time, bool, error) {
	if s.missingLease {
		return time.Now(), false, nil
	}
	deadline, _ := ctx.Deadline()
	s.refreshDeadline <- deadline
	<-ctx.Done()
	return time.Time{}, false, ctx.Err()
}

func TestRedisFairUseHonorsContextDuringSocketIO(t *testing.T) {
	backend, pause := pauseableMiniredis(t)
	store := newTestRedisFairUseStore(t, backend, 24)
	pause.pause()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- store.Ping(ctx) }()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("paused Redis unexpectedly replied")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Redis socket I/O outlived the request deadline")
	}
}

func TestFairUseRefreshCannotWaitPastLeaseFence(t *testing.T) {
	store := &deadlineFairUseStore{refreshDeadline: make(chan time.Time, 1)}
	store.healthy.Store(true)
	limiter := newFairUseLimiter(FairUseConfig{Enabled: true}, nil)
	t.Cleanup(limiter.close)
	limiter.store = store
	limiter.heartbeatInterval = time.Millisecond
	limiter.leaseTTL = 500 * time.Millisecond
	limiter.fenceMargin = 250 * time.Millisecond
	reservation, err := limiter.tunnel("refresh-deadline").reserve(3)
	if err != nil {
		t.Fatal(err)
	}
	fenceAt := reservation.confirmed.Add(limiter.leaseTTL - limiter.fenceMargin)
	fenced := make(chan struct{})
	reservation.start(func() { close(fenced) })
	select {
	case deadline := <-store.refreshDeadline:
		if deadline.IsZero() || deadline.After(fenceAt) {
			t.Fatalf("refresh deadline = %v, must be at or before fence %v", deadline, fenceAt)
		}
	case <-time.After(time.Second):
		t.Fatal("lease refresh did not run")
	}
	waitTestSignal(t, fenced, "refresh failure did not fence the stream")
}

func TestFairUseFencesWhenRedisReportsLeaseMissing(t *testing.T) {
	store := &deadlineFairUseStore{missingLease: true}
	store.healthy.Store(true)
	limiter := newFairUseLimiter(FairUseConfig{Enabled: true}, nil)
	t.Cleanup(limiter.close)
	limiter.store = store
	limiter.heartbeatInterval = time.Millisecond
	reservation, err := limiter.tunnel("missing-lease").reserve(3)
	if err != nil {
		t.Fatal(err)
	}
	fenced := make(chan struct{})
	reservation.start(func() { close(fenced) })
	waitTestSignal(t, fenced, "stream remained open after Redis reported its lease missing")
}

func TestQuietStreamIsFencedBeforeUnconfirmedLeaseExpiry(t *testing.T) {
	backend := miniredis.RunT(t)
	store := newTestRedisFairUseStore(t, backend, 24)
	limiter := newFairUseLimiter(FairUseConfig{Enabled: true, WindowDays: 1}, nil)
	limiter.store = store
	defer limiter.close()
	usage := limiter.tunnel("opaque-server")
	fenced := make(chan struct{}, 1)
	reservation := &fairUseReservation{
		usage: usage, id: "quiet", streamCap: 3,
		confirmed: time.Now().Add(-fairUseLeaseTTL), done: make(chan struct{}),
	}
	limiter.reservationsMu.Lock()
	limiter.reservations[reservation] = true
	limiter.reservationsMu.Unlock()
	reservation.start(func() { fenced <- struct{}{} })
	select {
	case <-fenced:
	case <-time.After(time.Second):
		t.Fatal("quiet stream outlived its unconfirmed reservation")
	}
	reservation.release()
}

func TestFairUseEvictionAndShutdownOwnWorkers(t *testing.T) {
	t.Run("eviction flushes and joins exactly once", func(t *testing.T) {
		clock := &fakeClock{now: time.Unix(1_900_000_000, 0)}
		store := &countingFairUseStore{}
		store.healthy.Store(true)
		limiter := newFairUseLimiter(FairUseConfig{
			Enabled:    true,
			WindowDays: 1,
			Clock:      clock.Now,
		}, nil)
		limiter.store = store
		usage := limiter.tunnel("evicted")
		if usage.workerDone == nil {
			t.Fatal("shared-store tunnel has no owned flush worker")
		}
		if !usage.add(123) {
			t.Fatal("healthy usage add was rejected")
		}

		clock.Advance(25 * time.Hour)
		_ = limiter.snapshot()
		assertWorkerStopped(t, usage)
		if got := store.addedBytes.Load(); got != 123 {
			t.Fatalf("persisted bytes after eviction = %d, want 123", got)
		}
		if got := store.addCalls.Load(); got != 1 {
			t.Fatalf("store adds after eviction = %d, want 1", got)
		}

		_ = limiter.snapshot()
		limiter.close()
		limiter.close()
		if got := store.addCalls.Load(); got != 1 {
			t.Fatalf("repeated eviction/shutdown added the final delta %d times, want 1", got)
		}
	})

	t.Run("shutdown drains batches before cancel and rejects new workers", func(t *testing.T) {
		store := &countingFairUseStore{}
		store.healthy.Store(true)
		limiter := newFairUseLimiter(FairUseConfig{Enabled: true}, nil)
		limiter.store = store
		usage := limiter.tunnel("shutdown")
		const finalBytes = fairUseBatchBytes + 123
		if !usage.add(finalBytes) {
			t.Fatal("healthy usage add was rejected")
		}

		var closes sync.WaitGroup
		closes.Add(2)
		go func() {
			defer closes.Done()
			limiter.close()
		}()
		go func() {
			defer closes.Done()
			limiter.close()
		}()
		closes.Wait()

		assertWorkerStopped(t, usage)
		if got := store.addedBytes.Load(); got != finalBytes {
			t.Fatalf("persisted bytes after shutdown = %d, want %d", got, finalBytes)
		}
		if got := store.addCalls.Load(); got != 2 {
			t.Fatalf("store adds after batched shutdown = %d, want 2", got)
		}
		if got := store.closeCalls.Load(); got != 1 {
			t.Fatalf("store closes after concurrent shutdown = %d, want 1", got)
		}

		late := limiter.tunnel("after-shutdown")
		if late.workerDone != nil {
			t.Fatal("shutdown admitted a new flush worker")
		}
		if late.add(1) {
			t.Fatal("shutdown tunnel accepted usage with no persistence worker")
		}
	})

	t.Run("failed final flush retries before cancellation and persists exactly once", func(t *testing.T) {
		store := newInterruptibleFairUseStore()
		limiter := newFairUseLimiter(FairUseConfig{Enabled: true}, nil)
		limiter.store = store
		usage := limiter.tunnel("interrupted")
		if !usage.add(456) {
			t.Fatal("usage add was rejected before shutdown")
		}

		closed := make(chan struct{})
		go func() {
			limiter.close()
			close(closed)
		}()
		select {
		case <-store.addStarted:
		case <-time.After(time.Second):
			t.Fatal("shutdown did not attempt the final flush")
		}
		select {
		case <-store.addContextCanceled:
			t.Fatal("owner context was canceled before the final flush completed")
		default:
		}
		close(store.releaseAdd)
		select {
		case <-closed:
		case <-time.After(time.Second):
			t.Fatal("shutdown did not recover the interrupted final flush")
		}
		assertWorkerStopped(t, usage)
		if got := store.addCalls.Load(); got != 2 {
			t.Fatalf("final delta attempts = %d, want failure plus retry", got)
		}
		if got := store.addedBytes.Load(); got != 456 {
			t.Fatalf("persisted bytes after recovery = %d, want 456", got)
		}
		if got := store.uniqueBatchIDs(); got != 1 {
			t.Fatalf("final delta used %d batch IDs, want one idempotent replay authority", got)
		}
		if got := store.closeCalls.Load(); got != 1 {
			t.Fatalf("store closes after interrupted shutdown = %d, want 1", got)
		}
	})

	t.Run("permanent failure has a bounded shutdown and leaves no worker", func(t *testing.T) {
		store := &countingFairUseStore{failAdd: true}
		store.healthy.Store(true)
		limiter := newFairUseLimiter(FairUseConfig{Enabled: true}, nil)
		limiter.store = store
		outboxPath := testFairUseOutboxPath(t)
		limiter.outbox = openTestFairUseOutbox(t, outboxPath)
		limiter.finalFlushTimeout = 25 * time.Millisecond
		usage := limiter.tunnel("permanent-outage")
		const acceptedBytes = fairUseBatchBytes + 789
		if !usage.add(acceptedBytes) {
			t.Fatal("usage add was rejected before shutdown")
		}

		closed := make(chan struct{})
		go func() {
			limiter.close()
			close(closed)
		}()
		select {
		case <-closed:
		case <-time.After(time.Second):
			t.Fatal("permanent store failure hung shutdown")
		}
		assertWorkerStopped(t, usage)
		if got := store.addCalls.Load(); got < 2 {
			t.Fatalf("final delta attempts = %d, want at least one retry", got)
		}
		if got := store.closeCalls.Load(); got != 1 {
			t.Fatalf("store closes after permanent failure = %d, want 1", got)
		}
		restarted := openTestFairUseOutbox(t, outboxPath)
		records, err := restarted.records()
		if err != nil {
			t.Fatal(err)
		}
		var durableBytes int64
		batchIDs := make(map[string]struct{}, len(records))
		for _, record := range records {
			durableBytes += record.Bytes
			batchIDs[record.BatchID] = struct{}{}
		}
		if len(records) != 2 || durableBytes != acceptedBytes || len(batchIDs) != 2 {
			t.Fatalf("durable final records = %+v, want two stable batches totaling %d", records, acceptedBytes)
		}
		for _, record := range records {
			if strings.Contains(record.TunnelDigest, "permanent-outage") {
				t.Fatal("durable record contains the raw tunnel id")
			}
		}
	})

	t.Run("one global shutdown deadline still attempts every tunnel", func(t *testing.T) {
		store := &countingFairUseStore{failAdd: true}
		store.healthy.Store(true)
		limiter := newFairUseLimiter(FairUseConfig{Enabled: true}, nil)
		limiter.store = store
		outboxPath := testFairUseOutboxPath(t)
		limiter.outbox = openTestFairUseOutbox(t, outboxPath)
		// With an outbox, a failed final flush spools at once instead of
		// waiting, so this deadline does not lengthen the test. It must outlast
		// the outbox fsyncs, though: close() skips the replay that makes each
		// tunnel's second attempt once the shared deadline has passed, and
		// 25ms was too short under gate load.
		limiter.finalFlushTimeout = 5 * time.Second
		usages := []*tunnelUsage{
			limiter.tunnel("outage-a"),
			limiter.tunnel("outage-b"),
			limiter.tunnel("outage-c"),
		}
		for _, usage := range usages {
			if !usage.add(1) {
				t.Fatal("usage add was rejected before shutdown")
			}
		}

		limiter.close()

		for _, usage := range usages {
			assertWorkerStopped(t, usage)
		}
		if got := store.addCalls.Load(); got < int64(2*len(usages)) {
			t.Fatalf("final attempts across all tunnels = %d, want at least two per tunnel", got)
		}
		restarted := openTestFairUseOutbox(t, outboxPath)
		if got := restarted.count(); got != len(usages) {
			t.Fatalf("durable final records = %d, want %d", got, len(usages))
		}
	})

	t.Run("outbox replayer is owned joined and closes the store once", func(t *testing.T) {
		store := &countingFairUseStore{}
		store.healthy.Store(true)
		limiter := newFairUseLimiter(FairUseConfig{Enabled: true}, nil)
		limiter.store = store
		outboxPath := testFairUseOutboxPath(t)
		limiter.outbox = openTestFairUseOutbox(t, outboxPath)
		limiter.startReplayer()
		usage := limiter.tunnel("owned-replayer")
		if !usage.add(51) {
			t.Fatal("usage add was rejected")
		}
		limiter.close()
		limiter.close()
		assertWorkerStopped(t, usage)
		select {
		case <-limiter.replayDone:
		default:
			t.Fatal("outbox replayer was not joined")
		}
		if got := store.closeCalls.Load(); got != 1 {
			t.Fatalf("store close calls = %d, want 1", got)
		}
		reopened := openTestFairUseOutbox(t, outboxPath)
		if reopened.count() != 0 {
			t.Fatal("joined replayer left confirmed durable state")
		}
	})
}

func TestFairUseAmbiguousRedisFinalFlushReplaysExactlyOnce(t *testing.T) {
	backend := miniredis.RunT(t)
	redisStore := newTestRedisFairUseStore(t, backend, 24)
	store := &ambiguousDigestStore{sharedFairUseStore: redisStore, digestStore: redisStore}
	limiter := newFairUseLimiter(FairUseConfig{Enabled: true}, nil)
	limiter.store = store
	usage := limiter.tunnel("ambiguous-commit")
	if !usage.add(789) {
		t.Fatal("usage add was rejected before shutdown")
	}

	limiter.close()
	limiter.close()

	if got := store.calls.Load(); got != 2 {
		t.Fatalf("Redis final delta attempts = %d, want ambiguous commit plus replay", got)
	}
	if got := store.uniqueBatchIDs(); got != 1 {
		t.Fatalf("Redis final delta used %d batch IDs, want one", got)
	}
	_, total, _, err := redisStore.Reserve(context.Background(), "ambiguous-commit", "verify-total", 3, 1<<20, 1, fairUseLeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	if total != 789 {
		t.Fatalf("Redis total after ambiguous replay = %d, want 789", total)
	}
	assertWorkerStopped(t, usage)
}

func assertWorkerStopped(t *testing.T, usage *tunnelUsage) {
	t.Helper()
	select {
	case <-usage.workerDone:
	case <-time.After(time.Second):
		t.Fatal("fair-use flush worker was not joined")
	}
}

func TestFairUseAbruptCrashLossBound(t *testing.T) {
	store := &countingFairUseStore{failAdd: true}
	store.healthy.Store(true)
	limiter := newFairUseLimiter(FairUseConfig{Enabled: true}, nil)
	limiter.store = store
	defer limiter.close()
	usage := limiter.tunnel("opaque-server")
	for usage.add(fairUseCopyChunkMax) {
	}
	usage.mu.Lock()
	got := usage.pending + usage.retryBytes
	usage.mu.Unlock()
	if got >= fairUseCrashLossMax {
		t.Fatalf("uncommitted bytes = %d, must remain strictly below 2 MiB", got)
	}
	if store.addCalls.Load() == 0 {
		t.Fatal("test did not exercise failed shared-store flush")
	}
}

func TestSharedFairUseBatchesCopyHotPath(t *testing.T) {
	store := &countingFairUseStore{}
	store.healthy.Store(true)
	limiter := newFairUseLimiter(FairUseConfig{Enabled: true}, nil)
	limiter.store = store
	defer limiter.close()
	usage := limiter.tunnel("opaque-server")
	for i := 0; i < 100; i++ {
		if !usage.add(fairUseCopyChunkMax) {
			t.Fatal("healthy store unexpectedly exceeded pending bound")
		}
	}
	// Full batches commit on the tunnel's flush worker, off the copy path.
	waitFairUseCondition(t, 5*time.Second, "flush worker never drained full batches", func() bool {
		usage.mu.Lock()
		defer usage.mu.Unlock()
		return usage.pending < fairUseBatchBytes
	})
	// Drain the final partial batch and join the worker before checking committed bytes.
	limiter.close()
	if got, want := store.addedBytes.Load(), int64(100*fairUseCopyChunkMax); got != want {
		t.Fatalf("Redis committed bytes = %d for 100 copied chunks, want %d", got, want)
	}
}

type countingFairUseStore struct {
	addCalls   atomic.Int64
	addedBytes atomic.Int64
	closeCalls atomic.Int64
	healthy    atomic.Bool
	failAdd    bool
}

func (s *countingFairUseStore) Add(ctx context.Context, _ string, _ string, bytes int64) (int64, error) {
	s.addCalls.Add(1)
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if s.failAdd {
		s.healthy.Store(false)
		return 0, errors.New("backend unavailable")
	}
	return s.addedBytes.Add(bytes), nil
}
func (s *countingFairUseStore) Reserve(context.Context, string, string, int, int64, int, time.Duration) (bool, int64, time.Time, error) {
	return true, 0, time.Now(), nil
}
func (s *countingFairUseStore) Refresh(context.Context, string, string, time.Duration) (time.Time, bool, error) {
	return time.Now(), true, nil
}
func (s *countingFairUseStore) Release(context.Context, string, string) error { return nil }
func (s *countingFairUseStore) Ping(context.Context) error                    { return nil }
func (s *countingFairUseStore) Healthy() bool                                 { return s.healthy.Load() }
func (s *countingFairUseStore) Close() error {
	s.closeCalls.Add(1)
	return nil
}

type interruptibleFairUseStore struct {
	countingFairUseStore
	addStarted         chan struct{}
	addContextCanceled chan struct{}
	releaseAdd         chan struct{}
	startOnce          sync.Once
	cancelOnce         sync.Once
	batchMu            sync.Mutex
	batchIDs           map[string]struct{}
}

func newInterruptibleFairUseStore() *interruptibleFairUseStore {
	store := &interruptibleFairUseStore{
		addStarted:         make(chan struct{}),
		addContextCanceled: make(chan struct{}),
		releaseAdd:         make(chan struct{}),
		batchIDs:           make(map[string]struct{}),
	}
	store.healthy.Store(true)
	return store
}

func (s *interruptibleFairUseStore) Add(ctx context.Context, _ string, batchID string, bytes int64) (int64, error) {
	call := s.addCalls.Add(1)
	s.batchMu.Lock()
	s.batchIDs[batchID] = struct{}{}
	s.batchMu.Unlock()
	if call > 1 {
		s.healthy.Store(true)
		return s.addedBytes.Add(bytes), nil
	}
	s.startOnce.Do(func() { close(s.addStarted) })
	select {
	case <-ctx.Done():
		s.cancelOnce.Do(func() { close(s.addContextCanceled) })
		return 0, ctx.Err()
	case <-s.releaseAdd:
		s.healthy.Store(false)
		return 0, errors.New("interrupted")
	}
}

func (s *interruptibleFairUseStore) uniqueBatchIDs() int {
	s.batchMu.Lock()
	defer s.batchMu.Unlock()
	return len(s.batchIDs)
}

// CORE-1407: both splice directions of a tunnel copy at once. Each must reserve
// its chunk before forwarding it, so together they cannot put more than the
// crash-loss bound on the wire while the shared store refuses every commit.
func TestFairUseConcurrentCopiesStayWithinCrashLossBound(t *testing.T) {
	store := &countingFairUseStore{failAdd: true}
	store.healthy.Store(true)
	limiter := newFairUseLimiter(FairUseConfig{Enabled: true}, nil)
	limiter.store = store
	defer limiter.close()
	usage := limiter.tunnel("opaque-server")

	const producers = 8
	var forwarded atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range producers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for usage.reserveCopy(fairUseCopyChunkMax) {
				// The chunk is on the wire but not yet recorded.
				forwarded.Add(fairUseCopyChunkMax)
				runtime.Gosched()
				if !usage.settleCopy(fairUseCopyChunkMax, fairUseCopyChunkMax) {
					return
				}
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := forwarded.Load(); got >= fairUseCrashLossMax {
		t.Fatalf("forwarded %d uncommitted bytes across %d copiers, must remain strictly below %d", got, producers, fairUseCrashLossMax)
	}
	usage.mu.Lock()
	inflight, held := usage.inflight, usage.pending+usage.retryBytes
	usage.mu.Unlock()
	if inflight != 0 {
		t.Fatalf("in-flight reservations = %d after every copier settled, want 0", inflight)
	}
	if held != forwarded.Load() {
		t.Fatalf("uncommitted bytes held = %d, want every forwarded byte %d", held, forwarded.Load())
	}
	if store.addCalls.Load() == 0 {
		t.Fatal("test did not exercise failed shared-store flush")
	}
}

// CORE-1383: a batch whose direct commit is in flight stays counted as
// uncommitted, stays retained when the commit fails, and is committed exactly
// once when the retry succeeds.
func TestFairUseDirectFlushCountsInFlightBatch(t *testing.T) {
	store := &gatedFairUseStore{entered: make(chan fairUseAddCall), results: make(chan error)}
	store.healthy.Store(true)
	limiter := newFairUseLimiter(FairUseConfig{Enabled: true}, nil)
	limiter.store = store
	defer limiter.close()
	usage := limiter.tunnel("opaque-server")

	if !usage.add(fairUseBatchBytes) {
		t.Fatal("first batch refused")
	}
	assertHeld := func(stage string) {
		t.Helper()
		usage.mu.Lock()
		pending, retry := usage.pending, usage.retryBytes
		usage.mu.Unlock()
		if pending != 0 || retry != fairUseBatchBytes {
			t.Fatalf("%s: pending=%d retry=%d, want the batch held in the retry slot", stage, pending, retry)
		}
		if got, _ := limiter.sharedPressure(); got != fairUseBatchBytes {
			t.Fatalf("%s: shared pressure = %d, want %d", stage, got, fairUseBatchBytes)
		}
	}

	first := store.awaitAdd(t)
	assertHeld("first commit in flight")
	store.results <- errors.New("backend unavailable")
	retry := store.awaitAdd(t)
	if retry != first {
		t.Fatalf("retry committed %+v, want the retained batch %+v", retry, first)
	}
	assertHeld("retry in flight")
	store.results <- nil
	waitFairUseCondition(t, 5*time.Second, "successful retry never cleared the batch", func() bool {
		usage.mu.Lock()
		defer usage.mu.Unlock()
		return usage.retryBytes == 0 && usage.retryBatchID == "" && usage.pending == 0
	})
	limiter.close()
	if got := store.addedBytes.Load(); got != fairUseBatchBytes {
		t.Fatalf("committed bytes = %d, want exactly one batch %d", got, fairUseBatchBytes)
	}
	if got := store.addCalls.Load(); got != 2 {
		t.Fatalf("store commits = %d, want 2 (one failure, one success)", got)
	}
}

type fairUseAddCall struct {
	batchID string
	bytes   int64
}

// gatedFairUseStore holds each commit until the test answers it.
type gatedFairUseStore struct {
	countingFairUseStore
	entered chan fairUseAddCall
	results chan error
}

func (s *gatedFairUseStore) Add(ctx context.Context, _ string, batchID string, bytes int64) (int64, error) {
	s.addCalls.Add(1)
	select {
	case s.entered <- fairUseAddCall{batchID: batchID, bytes: bytes}:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	select {
	case err := <-s.results:
		if err != nil {
			return 0, err
		}
		s.addedBytes.Add(bytes)
		return bytes, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (s *gatedFairUseStore) awaitAdd(t *testing.T) fairUseAddCall {
	t.Helper()
	select {
	case call := <-s.entered:
		return call
	case <-time.After(5 * time.Second):
		t.Fatal("no shared-store commit arrived")
		return fairUseAddCall{}
	}
}

func TestPlaintextRemoteRedis(t *testing.T) {
	for url, want := range map[string]bool{
		"redis://127.0.0.1:6379":      false,
		"redis://localhost:6379":      false,
		"redis://[::1]:6379":          false,
		"redis://redis.internal:6379": true,
		"redis://10.0.0.5:6379":       true,
		"rediss://redis.example:6380": false,
		"unix:///var/run/redis.sock":  false,
	} {
		options, err := redis.ParseURL(url)
		if err != nil {
			t.Fatalf("ParseURL(%q): %v", url, err)
		}
		if got := plaintextRemoteRedis(options); got != want {
			t.Errorf("plaintextRemoteRedis(%q) = %v, want %v", url, got, want)
		}
	}
}

func TestFairUseRefusesPlaintextRemoteRedisWithoutOptIn(t *testing.T) {
	const remoteURL = "redis://user:canary-password@10.0.0.5:6379/0"
	t.Setenv(FairUseAllowInsecureRedisEnv, "")

	cfg := FairUseConfig{
		Enabled:  true,
		Store:    "redis",
		RedisURL: remoteURL,
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate accepted plaintext remote redis:// URL without opt-in")
	}
	if strings.Contains(err.Error(), "canary-password") {
		t.Fatalf("error leaked Redis credential: %q", err.Error())
	}
	if !strings.Contains(err.Error(), FairUseAllowInsecureRedisEnv) {
		t.Fatalf("error should mention %s, got %q", FairUseAllowInsecureRedisEnv, err.Error())
	}

	if _, err := newFairUseLimiterContext(context.Background(), cfg, nil); err == nil {
		t.Fatal("newFairUseLimiterContext accepted plaintext remote redis:// URL without opt-in")
	}
	if _, err := newRedisFairUseStore(context.Background(), remoteURL, 24); err == nil {
		t.Fatal("newRedisFairUseStore accepted plaintext remote redis:// URL without opt-in")
	}

	// Only exact "1" unlocks via environment variable.
	for _, v := range []string{"0", "true", "yes", " 1"} {
		t.Setenv(FairUseAllowInsecureRedisEnv, v)
		if err := cfg.Validate(); err == nil {
			t.Fatalf("Validate accepted %s=%q", FairUseAllowInsecureRedisEnv, v)
		}
	}

	// Explicit config opt-in passes URL validation.
	t.Setenv(FairUseAllowInsecureRedisEnv, "")
	optInCfg := cfg
	optInCfg.AllowInsecureRedis = true
	if err := optInCfg.Validate(); err != nil {
		t.Fatalf("Validate rejected AllowInsecureRedis=true: %v", err)
	}

	// Explicit env opt-in passes URL validation.
	t.Setenv(FairUseAllowInsecureRedisEnv, "1")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected %s=1: %v", FairUseAllowInsecureRedisEnv, err)
	}

	// Loopback, TLS, and unix URLs pass without opt-in.
	t.Setenv(FairUseAllowInsecureRedisEnv, "")
	for _, safeURL := range []string{
		"redis://127.0.0.1:6379",
		"redis://localhost:6379",
		"redis://[::1]:6379",
		"rediss://redis.example:6380",
		"unix:///var/run/redis.sock",
	} {
		safeCfg := FairUseConfig{Enabled: true, Store: "redis", RedisURL: safeURL}
		if err := safeCfg.Validate(); err != nil {
			t.Errorf("Validate rejected safe URL %q: %v", safeURL, err)
		}
	}
}

func TestFairUseRedactsRedisParseURLError(t *testing.T) {
	const badURL = "redis://user:canary-secret@127.0.0.1:notaport/0"
	cfg := FairUseConfig{Enabled: true, Store: "redis", RedisURL: badURL}
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate accepted malformed Redis URL")
	} else if strings.Contains(err.Error(), "canary-secret") || strings.Contains(err.Error(), "notaport") {
		t.Fatalf("Validate leaked malformed Redis URL details: %q", err.Error())
	} else if !strings.Contains(err.Error(), "fair-use redis URL could not be parsed") {
		t.Fatalf("Validate unexpected error: %q", err.Error())
	}

	if _, err := newRedisFairUseStore(context.Background(), badURL, 24); err == nil {
		t.Fatal("newRedisFairUseStore accepted malformed Redis URL")
	} else if strings.Contains(err.Error(), "canary-secret") || strings.Contains(err.Error(), "notaport") {
		t.Fatalf("newRedisFairUseStore leaked malformed Redis URL details: %q", err.Error())
	} else if err.Error() != "fair-use redis URL could not be parsed" {
		t.Fatalf("newRedisFairUseStore err = %q, want redacted message", err.Error())
	}
}

func TestRedisFairUseBatchesZSetPrunesExpiredWindow(t *testing.T) {
	backend := miniredis.RunT(t)
	base := time.Unix(1_800_000_000, 0).UTC().Truncate(time.Hour)
	backend.SetTime(base)
	store := newTestRedisFairUseStore(t, backend, 24)
	ctx := context.Background()

	const rawID = "prune-batches-tunnel"
	digest := fairUseTunnelDigest(rawID)
	_, _, _, batchesKey := store.keysDigest(digest)
	if !strings.HasSuffix(batchesKey, ":batches:v2") {
		t.Fatalf("batchesKey = %q, want :batches:v2 suffix", batchesKey)
	}
	// Pre-upgrade :batches HASH keys must coexist without WRONGTYPE errors.
	backend.HSet(store.prefix+digest+":batches", "legacy-batch", "1")

	if total, err := store.Add(ctx, rawID, "old-batch-1", 100); err != nil || total != 100 {
		t.Fatalf("Add old-batch-1 = %d, %v; want 100", total, err)
	}
	// Duplicate inside the active window stays idempotent.
	if total, err := store.Add(ctx, rawID, "old-batch-1", 100); err != nil || total != 100 {
		t.Fatalf("duplicate Add old-batch-1 = %d, %v; want 100", total, err)
	}
	if typ := backend.Type(batchesKey); typ != "zset" {
		t.Fatalf("batchesKey type = %q, want zset", typ)
	}

	// Advance past the 24-hour rolling window and add a new batch; old entry must be pruned.
	later := base.Add(25 * time.Hour)
	backend.SetTime(later)
	if total, err := store.Add(ctx, rawID, "new-batch-1", 250); err != nil || total != 250 {
		t.Fatalf("Add new-batch-1 = %d, %v; want 250", total, err)
	}
	members, err := backend.ZMembers(batchesKey)
	if err != nil {
		t.Fatalf("ZMembers(%s): %v", batchesKey, err)
	}
	if len(members) != 1 || members[0] != "new-batch-1" {
		t.Fatalf("batchesKey members after window rollover = %v, want [new-batch-1]", members)
	}
}

func TestRedisFairUseAddSkipsLegacyBatchesHashEntry(t *testing.T) {
	backend := miniredis.RunT(t)
	base := time.Unix(1_800_000_000, 0).UTC().Truncate(time.Hour)
	backend.SetTime(base)
	store := newTestRedisFairUseStore(t, backend, 24)
	ctx := context.Background()

	const rawID = "upgrade-legacy-batch-tunnel"
	digest := fairUseTunnelDigest(rawID)
	bytesKey, hoursKey, _, _ := store.keysDigest(digest)
	legacyKey := store.legacyBatchesKeyDigest(digest)
	hourStr := strconv.FormatInt(base.Unix()/3600, 10)
	backend.HSet(bytesKey, "total", "500", "b:"+hourStr, "500")
	if _, err := backend.ZAdd(hoursKey, float64(base.Unix()/3600), hourStr); err != nil {
		t.Fatal(err)
	}
	backend.HSet(legacyKey, "legacy-committed-batch", "1")

	total, err := store.Add(ctx, rawID, "legacy-committed-batch", 500)
	if err != nil {
		t.Fatalf("replay legacy batch: %v", err)
	}
	if total != 500 {
		t.Fatalf("replayed legacy batch total = %d, want 500 (must not double-count)", total)
	}
	// A brand-new batch ID still increments normally.
	total, err = store.Add(ctx, rawID, "new-batch-after-upgrade", 125)
	if err != nil {
		t.Fatalf("new batch after legacy replay: %v", err)
	}
	if total != 625 {
		t.Fatalf("new batch total = %d, want 625", total)
	}
}

func TestRedisFairUseAppliesPoolDefaultsAndPreloadsScripts(t *testing.T) {
	opts := &redis.Options{}
	applyFairUseRedisDefaults(opts)
	if opts.DialTimeout != fairUseRedisDialTimeout ||
		opts.ReadTimeout != fairUseRedisReadTimeout ||
		opts.WriteTimeout != fairUseRedisWriteTimeout ||
		opts.PoolTimeout != fairUseRedisPoolTimeout ||
		opts.MinIdleConns != fairUseRedisMinIdleConns ||
		opts.ConnMaxIdleTime != fairUseRedisConnMaxIdleTime ||
		opts.ConnMaxLifetime != fairUseRedisConnMaxLifetime ||
		opts.MaxRetries != fairUseRedisMaxRetries {
		t.Fatalf("applyFairUseRedisDefaults = %+v, unexpected defaults", opts)
	}

	explicit := &redis.Options{DialTimeout: 9 * time.Second, MaxRetries: 3}
	applyFairUseRedisDefaults(explicit)
	if explicit.DialTimeout != 9*time.Second || explicit.MaxRetries != 3 {
		t.Fatalf("applyFairUseRedisDefaults overwrote explicit values: %+v", explicit)
	}

	disabledRetries := &redis.Options{MaxRetries: -1}
	applyFairUseRedisDefaults(disabledRetries)
	if disabledRetries.MaxRetries != -1 {
		t.Fatalf("applyFairUseRedisDefaults overwrote MaxRetries=-1: %d", disabledRetries.MaxRetries)
	}

	backend := miniredis.RunT(t)
	store := newTestRedisFairUseStore(t, backend, 24)
	ctx := context.Background()
	exists, err := store.client.ScriptExists(ctx,
		redisAddScript.Hash(),
		redisReserveScript.Hash(),
		redisRefreshScript.Hash(),
	).Result()
	if err != nil {
		t.Fatalf("ScriptExists: %v", err)
	}
	for i, ok := range exists {
		if !ok {
			t.Fatalf("script %d was not preloaded on connect", i)
		}
	}
}

func TestFairUseRedisExpiredAddPersistsPrunedTotal(t *testing.T) {
	t.Run("retains live buckets and persists pruned total", func(t *testing.T) {
		backend := miniredis.RunT(t)
		base := time.Unix(1_800_000_000, 0).UTC().Truncate(time.Hour)
		backend.SetTime(base)
		store := newTestRedisFairUseStore(t, backend, 24)
		ctx := context.Background()

		const rawID = "expired-prune-server"
		digest := fairUseTunnelDigest(rawID)
		bytesKey, hoursKey, _, _ := store.keysDigest(digest)

		if total, err := store.Add(ctx, rawID, "batch-h0", 40); err != nil || total != 40 {
			t.Fatalf("initial add: total=%d err=%v, want 40", total, err)
		}

		backend.FastForward(20 * time.Hour)
		backend.SetTime(base.Add(20 * time.Hour))
		if total, err := store.Add(ctx, rawID, "batch-h20", 15); err != nil || total != 55 {
			t.Fatalf("second add: total=%d err=%v, want 55", total, err)
		}

		// Advance past h0's 24-hour window while h0+20 stays live, then replay a
		// batch whose record_hour is expired (h0 < cutoff).
		backend.FastForward(4 * time.Hour)
		backend.SetTime(base.Add(24 * time.Hour))
		total, err := store.AddDigestAt(ctx, digest, "batch-expired-replay", 999, base)
		if err != nil {
			t.Fatalf("expired AddDigestAt: %v", err)
		}
		if total != 15 {
			t.Fatalf("expired AddDigestAt returned total = %d, want 15", total)
		}

		if got := backend.HGet(bytesKey, "total"); got != "15" {
			t.Fatalf("persisted Redis total = %q, want %q", got, "15")
		}
		expiredField := "b:" + strconv.FormatInt(base.Unix()/3600, 10)
		if got := backend.HGet(bytesKey, expiredField); got != "" {
			t.Fatalf("expired bucket %s still present in Redis hash: %q", expiredField, got)
		}
		liveHour := strconv.FormatInt(base.Add(20*time.Hour).Unix()/3600, 10)
		if got := backend.HGet(bytesKey, "b:"+liveHour); got != "15" {
			t.Fatalf("live bucket b:%s = %q, want %q", liveHour, got, "15")
		}
		members, err := backend.ZMembers(hoursKey)
		if err != nil {
			t.Fatalf("ZMembers(%q): %v", hoursKey, err)
		}
		if len(members) != 1 || members[0] != liveHour {
			t.Fatalf("hours index = %v, want [%s]", members, liveHour)
		}
		if ttl := backend.TTL(bytesKey); ttl <= 0 || ttl > 25*time.Hour {
			t.Fatalf("bytes key TTL = %v, want bounded positive retention", ttl)
		}

		_, reservedTotal, _, err := store.Reserve(ctx, rawID, "lease-after-prune", 3, 50, 1, fairUseLeaseTTL)
		if err != nil {
			t.Fatalf("Reserve after prune: %v", err)
		}
		if reservedTotal != 15 {
			t.Fatalf("Reserve total after expired-record prune = %d, want 15", reservedTotal)
		}
		if nextTotal, err := store.Add(ctx, rawID, "batch-h24", 5); err != nil || nextTotal != 20 {
			t.Fatalf("Add after prune: total=%d err=%v, want 20", nextTotal, err)
		}
	})

	t.Run("all buckets expired persists zero total with bounded TTL", func(t *testing.T) {
		backend := miniredis.RunT(t)
		base := time.Unix(1_800_000_000, 0).UTC().Truncate(time.Hour)
		backend.SetTime(base)
		store := newTestRedisFairUseStore(t, backend, 24)
		ctx := context.Background()

		const rawID = "expired-prune-all-server"
		digest := fairUseTunnelDigest(rawID)
		bytesKey, _, _, _ := store.keysDigest(digest)

		if total, err := store.Add(ctx, rawID, "batch-only", 40); err != nil || total != 40 {
			t.Fatalf("initial add: total=%d err=%v, want 40", total, err)
		}

		backend.FastForward(24 * time.Hour)
		backend.SetTime(base.Add(24 * time.Hour))
		total, err := store.AddDigestAt(ctx, digest, "batch-expired-replay", 999, base)
		if err != nil {
			t.Fatalf("expired AddDigestAt: %v", err)
		}
		if total != 0 {
			t.Fatalf("expired AddDigestAt returned total = %d, want 0", total)
		}
		if got := backend.HGet(bytesKey, "total"); got != "0" {
			t.Fatalf("persisted Redis total = %q, want %q", got, "0")
		}
		if ttl := backend.TTL(bytesKey); ttl <= 0 || ttl > 25*time.Hour {
			t.Fatalf("bytes key TTL = %v, want bounded positive retention", ttl)
		}
		_, reservedTotal, _, err := store.Reserve(ctx, rawID, "lease-after-full-prune", 3, 50, 1, fairUseLeaseTTL)
		if err != nil {
			t.Fatalf("Reserve after full prune: %v", err)
		}
		if reservedTotal != 0 {
			t.Fatalf("Reserve total after full prune = %d, want 0", reservedTotal)
		}
	})
}

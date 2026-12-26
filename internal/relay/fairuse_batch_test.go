package relay

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

func TestFairUseReserveDoesNotFlushPendingBytes(t *testing.T) {
	store := newTestRedisFairUseStore(t, miniredis.RunT(t), 24)
	l := newFairUseLimiter(FairUseConfig{Enabled: true, HardLimitBytes: 100, ThrottledMaxConns: 1}, nil)
	l.store = store
	t.Cleanup(l.close)
	// No flush worker: this test owns the complete interval between ticks.
	u := &tunnelUsage{parent: l, id: "local-limit", pending: 75}
	if total, err := store.Add(t.Context(), u.id, "previous", 25); err != nil || total != 25 {
		t.Fatalf("prior accounting: total %d err %v", total, err)
	}
	first, err := u.reserve(3)
	if err != nil {
		t.Fatal(err)
	}
	defer first.release()
	if _, err := u.reserve(3); err == nil {
		t.Fatal("ignored pending bytes at hard limit")
	}
	if u.pending != 75 {
		t.Fatalf("admission flushed pending bytes, have %d", u.pending)
	}
	l.outbox = openTestFairUseOutbox(t, testFairUseOutboxPath(t))
	record, ok := u.persistBatch()
	if !ok || record.Bytes != 75 {
		t.Fatal("periodic persistence failed")
	}
	if _, err := u.reserve(3); err == nil {
		t.Fatal("ignored durable bytes waiting for Redis")
	}
	if !u.publish(t.Context(), record) || l.outbox.tunnelBytes(record.TunnelDigest) != 0 {
		t.Fatal("periodic publication did not clear durable balance")
	}
	if u.pending != 0 {
		t.Fatal("pending bytes not cleared after flush")
	}
}

// Queue the same operations as a publisher and two closing streams. Pin
// the collection window open without making correctness depend on timing.
func TestRedisFairUsePipelineFlushesOnAdmission(t *testing.T) {
	store := newTestRedisFairUseStore(t, miniredis.RunT(t), 24)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for _, lease := range []string{"a", "b", "c"} {
		if allowed, _, _, err := store.Reserve(ctx, "t", lease, 3, 100, 1, fairUseLeaseTTL); err != nil || !allowed {
			t.Fatalf("seed lease %s: %v, %v", lease, allowed, err)
		}
	}
	batch := &fairUsePipeline{pipe: store.client.Pipeline(), done: make(chan struct{})}
	store.pending = batch
	errs := make(chan error, 3)
	for _, lease := range []string{"a", "b"} {
		go func() { errs <- store.Release(ctx, "t", lease) }()
	}
	go func() {
		_, err := store.AddDigestAt(ctx, fairUseTunnelDigest("t"), "pending", 100, time.Now())
		errs <- err
	}()
	waitFairUseCondition(t, time.Second, "no pending mixed batch", func() bool {
		store.pipelineMu.Lock()
		defer store.pipelineMu.Unlock()
		return batch.pipe.Len() == 3
	})
	// With the queued Add committed, the remaining lease occupies the
	// throttled slot. Without the Add, both releases would permit another.
	allowed, total, _, err := store.Reserve(ctx, "t", "d", 3, 100, 1, fairUseLeaseTTL)
	if err != nil || allowed || total != 100 {
		t.Fatalf("reserve allowed=%v total=%d err=%v", allowed, total, err)
	}
	for range 3 {
		select {
		case err := <-errs:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("admission left callers waiting")
		}
	}
	if err := store.Release(ctx, "t", "c"); err != nil {
		t.Fatal(err)
	}
	if allowed, _, _, err = store.Reserve(ctx, "t", "e", 3, 100, 1, fairUseLeaseTTL); err != nil || !allowed {
		t.Fatalf("batched releases not visible: %v, %v", allowed, err)
	}
}

func TestRedisFairUsePipelineRecoversAfterScriptFlush(t *testing.T) {
	store := newTestRedisFairUseStore(t, miniredis.RunT(t), 24)
	ctx := t.Context()
	if err := store.client.ScriptFlush(ctx).Err(); err != nil {
		t.Fatal(err)
	}
	if n, err := store.Add(ctx, "t", "id", 5); err != nil || n != 5 {
		t.Fatalf("Add = %d,%v", n, err)
	}
	if ok, n, _, err := store.Reserve(ctx, "t", "l", 1, 0, 0, fairUseLeaseTTL); err != nil || !ok || n != 5 {
		t.Fatalf("Reserve = %v,%d,%v", ok, n, err)
	}
}

func TestFairUseTunnelHeartbeatFencesOnlyMissingLease(t *testing.T) {
	store := newTestRedisFairUseStore(t, miniredis.RunT(t), 24)
	l := newFairUseLimiter(FairUseConfig{Enabled: true}, nil)
	l.store = store
	l.heartbeatInterval = 20 * time.Millisecond
	t.Cleanup(l.close)
	u := l.tunnel("one-tunnel")
	one, err := u.reserve(3)
	if err != nil {
		t.Fatal(err)
	}
	two, err := u.reserve(3)
	if err != nil {
		t.Fatal(err)
	}
	missing, live := make(chan struct{}), make(chan struct{})
	one.start(func() { close(missing) })
	two.start(func() { close(live) })
	if one.workerDone != two.workerDone {
		t.Fatal("two workers for the same tunnel")
	}
	if err := store.Release(t.Context(), u.id, one.id); err != nil {
		t.Fatal(err)
	}
	waitTestSignal(t, missing, "missing lease was not fenced")
	if l.ready() {
		t.Fatal("unreleased missing lease left limiter ready")
	}
	one.release()
	if !l.ready() {
		t.Fatal("healthy lease did not reconfirm")
	}
	select {
	case <-live:
		t.Fatal("healthy stream fenced")
	case <-two.workerDone:
		t.Fatal("heartbeat stopped before last stream")
	default:
	}
	two.release()
	waitTestSignal(t, two.workerDone, "heartbeat did not exit after last release")
}

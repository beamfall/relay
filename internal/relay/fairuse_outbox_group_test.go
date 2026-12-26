package relay

import (
	"errors"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Hold the previous writer's slot until all callers join in a known order.
// This exercises the real collection timer without relying on scheduler timing.
func queueOutboxGroup(t *testing.T, o *fileFairUseOutbox, operations ...func() error) []<-chan error {
	t.Helper()
	o.commitMu.Lock()
	defer o.commitMu.Unlock()
	results := make([]<-chan error, len(operations))
	for i, operation := range operations {
		result := make(chan error, 1)
		results[i] = result
		go func() { result <- operation() }()
		waitFairUseCondition(t, time.Second, "operation did not join batch", func() bool {
			o.mu.Lock()
			defer o.mu.Unlock()
			return o.pending != nil && len(o.pending.ops) == i+1
		})
	}
	return results
}

func TestFairUseOutboxGroupCommit(t *testing.T) {
	path := testFairUseOutboxPath(t)
	o := openTestFairUseOutbox(t, path)
	o.maxRecords = 2
	a := testFairUseOutboxRecord("a", 10, 1)
	b := testFairUseOutboxRecord("b", 20, 2)
	c := testFairUseOutboxRecord("c", 30, 3)
	if err := o.enqueue(a); err != nil {
		t.Fatal(err)
	}
	syncing := make(chan struct{}, 1)
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	syncs := 0
	o.logSync = func(f *os.File) error {
		syncs++
		if syncs == 1 {
			syncing <- struct{}{}
			<-resume
		}
		return f.Sync()
	}
	results := queueOutboxGroup(t, o,
		func() error { return o.enqueue(b) },
		func() error { return o.enqueue(b) },
		func() error { return o.enqueue(c) },
		func() error { return o.remove(a.BatchID) },
		func() error { return o.enqueue(c) },
	)
	waitTestSignal(t, syncing, "group never synced")
	if !o.healthy() || o.count() != 1 || o.pendingBytes() != 10 {
		t.Fatal("uncommitted group was visible to readers")
	}
	for i, result := range results {
		select {
		case err := <-result:
			t.Fatalf("operation %d returned before sync: %v", i, err)
		default:
		}
	}
	release()
	for i, result := range results {
		var want error
		if i == 2 {
			want = errFairUseOutboxRecordLimit
		}
		select {
		case err := <-result:
			if !errors.Is(err, want) {
				t.Fatalf("operation %d returned %v, want %v", i, err, want)
			}
		case <-time.After(time.Second):
			t.Fatal("group waiter stalled")
		}
	}
	if syncs != 1 || o.healthy() || o.pendingBytes() != 50 {
		t.Fatalf("syncs=%d healthy=%v bytes=%d", syncs, o.healthy(), o.pendingBytes())
	}
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTestFairUseOutbox(t, path)
	if records, err := reopened.records(); err != nil || !slices.Equal(records, []fairUseOutboxRecord{b, c}) {
		t.Fatalf("reopened records %v err %v", records, err)
	}
}

func TestFairUseOutboxGroupSyncFailure(t *testing.T) {
	path := testFairUseOutboxPath(t)
	o := openTestFairUseOutbox(t, path)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	syncs := 0
	o.logSync = func(_ *os.File) error { syncs++; return syscall.EIO }
	results := queueOutboxGroup(t, o,
		func() error { return o.enqueue(testFairUseOutboxRecord("a", 10, 1)) },
		func() error { return o.enqueue(testFairUseOutboxRecord("b", 20, 2)) },
	)
	for _, result := range results {
		select {
		case err := <-result:
			if !errors.Is(err, syscall.EIO) {
				t.Fatalf("expected shared sync failure, got %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("failed group left caller waiting")
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !slices.Equal(before, after) || o.healthy() || syncs != 1 {
		t.Fatalf("rollback failed, err=%v healthy=%v syncs=%d", err, o.healthy(), syncs)
	}
}

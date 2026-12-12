//go:build windows

package protocol

import (
	"sync/atomic"
	"testing"
	"time"
)

// TestUnsentBytes checks the backlog is bytes written less bytes put on the
// wire, and that retransmitted bytes do not count as new data sent.
func TestUnsentBytes(t *testing.T) {
	for _, c := range []struct {
		name                string
		written, out, retra uint64
		want                int64
	}{
		{"nothing written", 0, 0, 0, 0},
		{"all sent", 1000, 1000, 0, 0},
		{"backlog", 50000, 20000, 0, 30000},
		{"retransmits are not progress", 50000, 20000, 5000, 35000},
		{"retransmits above total", 100, 50, 80, 100},
	} {
		if got := unsentBytes(c.written, c.out, uint32(c.retra)); got != c.want {
			t.Errorf("%s: unsentBytes(%d, %d, %d) = %d, want %d", c.name, c.written, c.out, c.retra, got, c.want)
		}
	}
}

// TestBoundUnsentBacklogHoldsWriter writes to a peer that never reads. Once the
// peer's window is full, a bounded writer is held with about CarrierUnsentLowat
// unsent; an unbounded one keeps going until the send buffer is full (CORE-2291).
func TestBoundUnsentBacklogHoldsWriter(t *testing.T) {
	_, dialled := boundedPair(t)
	bound, ok := dialled.(*unsentBoundConn)
	if !ok {
		t.Fatalf("dialled connection is %T", dialled)
	}
	if _, ok := bound.unsent(); !ok {
		t.Skip("SIO_TCP_INFO is not available on this Windows")
	}
	const chunk = 4 << 10
	var written atomic.Int64
	go func() {
		buf := make([]byte, chunk)
		for {
			n, err := bound.Write(buf)
			written.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()

	// Well inside unsentMaxWait, after which one more write is let through.
	time.Sleep(unsentMaxWait / 4)
	before := written.Load()
	time.Sleep(unsentMaxWait / 4)
	if after := written.Load(); after != before {
		t.Fatalf("writer was not held: %d more bytes accepted", after-before)
	}
	unsent, ok := bound.unsent()
	if !ok {
		t.Fatal("no connection info")
	}
	if limit := int64(CarrierUnsentLowat + chunk); unsent > limit {
		t.Fatalf("%d bytes unsent, want at most %d", unsent, limit)
	}
	if unsent <= 0 {
		t.Fatalf("%d bytes unsent: the peer's window never filled", unsent)
	}
}

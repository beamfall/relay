package cache

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/protocol"
)

func TestPushGovernorBucketEvictionTTLAndCap(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	g := NewPushGovernor(1024, 1024, 0)
	g.maxBuckets = 2
	g.bucketTTL = 10 * time.Second
	g.now = func() time.Time { return now }

	b1 := g.bucket("t1")
	now = now.Add(time.Second)
	_ = g.bucket("t2")
	now = now.Add(time.Second)
	// Touch t1 so t2 becomes LRU, then insert t3 -> t2 evicted.
	if got := g.bucket("t1"); got != b1 {
		t.Fatal("t1 bucket unexpectedly evicted")
	}
	now = now.Add(time.Second)
	_ = g.bucket("t3")
	g.mu.Lock()
	_, hasT1 := g.buckets["t1"]
	_, hasT2 := g.buckets["t2"]
	_, hasT3 := g.buckets["t3"]
	n := len(g.buckets)
	g.mu.Unlock()
	if n != 2 || !hasT1 || !hasT3 || hasT2 {
		t.Fatalf("unexpected LRU eviction state: n=%d t1=%v t2=%v t3=%v", n, hasT1, hasT2, hasT3)
	}

	// Advance past bucketTTL; inserting t4 expires t1 and t3.
	now = now.Add(20 * time.Second)
	_ = g.bucket("t4")
	g.mu.Lock()
	nAfterTTL := len(g.buckets)
	_, hasT4 := g.buckets["t4"]
	g.mu.Unlock()
	if nAfterTTL != 1 || !hasT4 {
		t.Fatalf("TTL eviction failed: n=%d t4=%v", nAfterTTL, hasT4)
	}
}

type fakePullSession struct {
	acceptCh chan net.Conn
	openConn net.Conn
	closed   chan struct{}
}

func (s *fakePullSession) Open() (net.Conn, error) { return s.openConn, nil }
func (s *fakePullSession) Accept() (net.Conn, error) {
	select {
	case c := <-s.acceptCh:
		return c, nil
	case <-s.closed:
		return nil, net.ErrClosed
	}
}
func (s *fakePullSession) Close() error               { close(s.closed); return nil }
func (s *fakePullSession) IsClosed() bool             { return false }
func (s *fakePullSession) CloseChan() <-chan struct{} { return s.closed }

func TestCarrierHandlerBoundsConcurrentStreamsAndFrameReadTimeout(t *testing.T) {
	store, err := NewStore(t.TempDir(), testKey, 64*1024)
	if err != nil {
		t.Fatal(err)
	}
	sess := &fakePullSession{acceptCh: make(chan net.Conn), closed: make(chan struct{})}
	defer sess.Close() //nolint:errcheck // unblock Accept on shutdown.
	h := CarrierHandler{
		Store:            store,
		MaxStreams:       1,
		FrameReadTimeout: 80 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = h.Serve(ctx, sess) }()

	// First silent connection occupies the single stream slot until FrameReadTimeout reaps it.
	c1, s1 := net.Pipe()
	defer c1.Close() //nolint:errcheck // test cleanup.
	sess.acceptCh <- s1

	// Second connection cannot be accepted until first times out.
	c2, s2 := net.Pipe()
	defer c2.Close() //nolint:errcheck // test cleanup.
	select {
	case sess.acceptCh <- s2:
		t.Fatal("accepted a second stream while the first held the only slot")
	case <-time.After(20 * time.Millisecond):
	}
	select {
	case sess.acceptCh <- s2:
	case <-time.After(time.Second):
		t.Fatal("second stream not accepted after FrameReadTimeout reaped stalled first stream")
	}
}

func TestCarrierHandlerBoundsStalledRejectionWrite(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close() //nolint:errcheck // test cleanup.
	done := make(chan struct{})
	go func() {
		(CarrierHandler{StreamIOTimeout: 50 * time.Millisecond}).handle(t.Context(), server)
		close(done)
	}()
	if err := protocol.WriteFrame(client, protocol.Frame{Type: protocol.FrameCachePush, CachePush: &protocol.CachePush{}}); err != nil {
		t.Fatal(err)
	}
	// No store: the handler writes a rejection to a peer that never reads it.
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stalled rejection retained a handler slot")
	}
}

func TestCarrierClientPullCancelsStalledBodyRead(t *testing.T) {
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close() //nolint:errcheck // test cleanup.
	defer serverSide.Close() //nolint:errcheck // test cleanup.

	go func() {
		_, _ = protocol.ReadFrame(serverSide)
		_ = protocol.WriteFrame(serverSide, protocol.Frame{
			Type: protocol.FrameCachePullResponse,
			CachePullResponse: &protocol.CachePullResponse{
				Status:      "found",
				ContentType: "video/mp4",
				ExpiresAt:   time.Now().Add(time.Minute),
				Bytes:       1024,
			},
		})
		// Stall body indefinitely until client cancels.
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	client := CarrierClient{Session: &fakePullSession{openConn: clientSide, closed: make(chan struct{})}}
	_, _, err := client.Pull(ctx, PullRequest{SegmentSetID: "seg", Segment: "0001.m4s"})
	if err == nil {
		t.Fatal("Pull succeeded on stalled body after context deadline")
	}
}

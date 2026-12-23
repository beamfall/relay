package cache

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/protocol"
	"github.com/quic-go/quic-go"
)

func TestPushGovernorQueuedHandlerExpiresBehindSleepingTenant(t *testing.T) {
	g := NewPushGovernor(1, 1, 0)
	sleeping := make(chan struct{})
	g.sleep = func(ctx context.Context, _ time.Duration) error {
		close(sleeping)
		<-ctx.Done()
		return ctx.Err()
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := make(chan error, 1)
	go func() { first <- g.Wait(ctx, "tenant", 2) }()
	<-sleeping

	store, err := NewStore(t.TempDir(), testKey, 4096)
	if err != nil {
		t.Fatal(err)
	}
	h := CarrierHandler{Store: store, Governor: g, StreamIOTimeout: 50 * time.Millisecond}
	client, server := net.Pipe()
	defer client.Close() //nolint:errcheck // test cleanup.
	session, endSession := context.WithCancel(t.Context())
	defer endSession()
	done := make(chan struct{})
	go func() {
		h.handle(session, server)
		close(done)
	}()
	if err := protocol.WriteFrame(client, protocol.Frame{Type: protocol.FrameCachePush,
		CachePush: &protocol.CachePush{SegmentSetID: "tenant", Segment: "item", Bytes: 1}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		t.Fatal("stream budget cut a queued rate-limit wait")
	case <-time.After(150 * time.Millisecond):
	}
	endSession()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("queued handler outlived its session")
	}
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("sleeping wait: %v", err)
	}
	// The canceled request never consumed its reservation.
	if err := g.Wait(t.Context(), "tenant", 1); err != nil {
		t.Fatal(err)
	}
}

func TestCarrierQUICCancellationResetsReceive(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cfg := &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}, MinVersion: tls.VersionTLS13, NextProtos: []string{"cache-test"}}
	listener, err := quic.ListenAddr("127.0.0.1:0", cfg, protocol.QUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() //nolint:errcheck // test cleanup.
	conn, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // isolated loopback test certificate.
		MinVersion:         tls.VersionTLS13, NextProtos: cfg.NextProtos,
	}, protocol.QUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "") //nolint:errcheck // test cleanup.
	peer, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	client := CarrierClient{Session: protocol.NewQUICSession(conn)}
	t.Run("handler frame timeout", func(t *testing.T) {
		stream, err := peer.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Write([]byte{0}); err != nil {
			t.Fatal(err)
		}
		incoming, err := client.Session.Accept()
		if err != nil {
			t.Fatal(err)
		}
		(&CarrierHandler{FrameReadTimeout: 50 * time.Millisecond}).handle(ctx, incoming)
		select {
		case <-stream.Context().Done():
		case <-time.After(time.Second):
			t.Fatal("peer can still send after header timeout")
		}
	})
	for _, op := range []string{"pull", "push", "inventory"} {
		t.Run(op, func(t *testing.T) {
			request, stop := context.WithCancel(ctx)
			defer stop()
			result := make(chan error, 1)
			go func() {
				var err error
				switch op {
				case "pull":
					_, _, err = client.Pull(request, PullRequest{})
				case "push":
					_, err = client.Push(request, PushRequest{})
				case "inventory":
					_, err = client.Inventory(request, "set")
				}
				result <- err
			}()
			stream, err := peer.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := protocol.ReadFrame(stream); err != nil {
				t.Fatal(err)
			}
			if op == "pull" {
				if err := writeCachePullResponse(stream, protocol.CachePullResponse{Status: "found", Bytes: 1}); err != nil {
					t.Fatal(err)
				}
			}
			stop()
			select {
			case err := <-result:
				if err == nil {
					t.Fatal("canceled operation succeeded")
				}
			case <-time.After(time.Second):
				t.Fatal("caller stuck after cancellation")
			}
			// The peer's write context ends on STOP_SENDING, not on FIN.
			select {
			case <-stream.Context().Done():
			case <-time.After(time.Second):
				t.Fatal("peer can still send after canceled request")
			}
		})
	}
}

func TestCarrierQUICSuccessStopsReceivingWithoutPeerFIN(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cfg := &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}, MinVersion: tls.VersionTLS13, NextProtos: []string{"cache-test"}}
	listener, err := quic.ListenAddr("127.0.0.1:0", cfg, protocol.QUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close() //nolint:errcheck // test cleanup.
	conn, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // isolated loopback test certificate.
		MinVersion:         tls.VersionTLS13, NextProtos: cfg.NextProtos,
	}, protocol.QUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "") //nolint:errcheck // test cleanup.
	peer, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	session := protocol.NewQUICSession(conn)
	stopped := func(t *testing.T, stream *quic.Stream) {
		t.Helper()
		select {
		case <-stream.Context().Done():
		case <-time.After(time.Second):
			t.Fatal("peer can still send after a completed exchange")
		}
	}

	t.Run("handler", func(t *testing.T) {
		stream, err := peer.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := protocol.WriteFrame(stream, protocol.Frame{Type: protocol.FrameCachePush, CachePush: &protocol.CachePush{}}); err != nil {
			t.Fatal(err)
		}
		incoming, err := session.Accept()
		if err != nil {
			t.Fatal(err)
		}
		(&CarrierHandler{}).handle(ctx, incoming)
		if reply, err := io.ReadAll(stream); err != nil || len(reply) == 0 {
			t.Fatalf("queued reply lost: %d bytes, %v", len(reply), err)
		}
		stopped(t, stream)
	})

	t.Run("client", func(t *testing.T) {
		result := make(chan error, 1)
		go func() {
			_, _, err := (CarrierClient{Session: session}).Pull(ctx, PullRequest{})
			result <- err
		}()
		stream, err := peer.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := protocol.ReadFrame(stream); err != nil {
			t.Fatal(err)
		}
		if err := writeCachePullResponse(stream, protocol.CachePullResponse{Status: "found", Bytes: 1, ContentType: "video/mp4", ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		stopped(t, stream)
	})
}

func TestCarrierHandlerSharesSlotsAcrossSessions(t *testing.T) {
	store, err := NewStore(t.TempDir(), testKey, 4096)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	h := &CarrierHandler{Store: store, MaxStreams: 1, Pull: func(context.Context, PullRequest) (Entry, bool, error) {
		close(entered)
		<-release // a callback that is slow to honor cancellation
		return Entry{}, false, nil
	}}
	first := &fakePullSession{acceptCh: make(chan net.Conn), closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- h.Serve(ctx, first) }()
	c1, s1 := net.Pipe()
	defer c1.Close() //nolint:errcheck // test cleanup.
	first.acceptCh <- s1
	if err := protocol.WriteFrame(c1, protocol.Frame{Type: protocol.FrameCachePullRequest, CachePullRequest: &protocol.CachePullRequest{}}); err != nil {
		t.Fatal(err)
	}
	<-entered
	_ = first.Close()
	select {
	case <-served: //nolint:errcheck // only shutdown is under test.
	case <-time.After(time.Second):
		t.Fatal("Serve outlived its closed session")
	}

	second := &fakePullSession{acceptCh: make(chan net.Conn), closed: make(chan struct{})}
	defer second.Close() //nolint:errcheck // unblock Accept on shutdown.
	go func() { _ = h.Serve(ctx, second) }()
	c2, s2 := net.Pipe()
	defer c2.Close() //nolint:errcheck // test cleanup.
	select {
	case second.acceptCh <- s2:
		t.Fatal("reconnect granted a second budget while a callback was still running")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case second.acceptCh <- s2:
	case <-time.After(time.Second):
		t.Fatal("slot not returned after the old callback finished")
	}
}

func TestPushGovernorKeepsBucketsInUseOrRefilling(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	g := NewPushGovernor(1, 10, 0)
	g.maxBuckets = 1
	g.bucketTTL = time.Second
	g.now = func() time.Time { return now }

	held := g.pinBucket("held")
	now = now.Add(time.Hour)
	if g.pinBucket("other") != nil {
		t.Fatal("evicted a bucket with an active reservation")
	}
	held.tokens, held.last = 0, now
	g.unpinBucket(held)
	now = now.Add(2 * time.Second)
	if g.pinBucket("other") != nil {
		t.Fatal("evicted a partly refilled bucket")
	}
	now = now.Add(10 * time.Second)
	if g.pinBucket("other") == nil {
		t.Fatal("full idle bucket was not evicted")
	}
}

func TestPushGovernorBucketEvictionTTLAndCap(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	g := NewPushGovernor(1024, 1024, 0)
	g.maxBuckets = 2
	g.bucketTTL = 10 * time.Second
	g.now = func() time.Time { return now }

	touch := func(tenant string) *pushBucket {
		b := g.pinBucket(tenant)
		if b == nil {
			t.Fatal("idle bucket could not be evicted")
		}
		g.unpinBucket(b)
		return b
	}
	b1 := touch("t1")
	now = now.Add(time.Second)
	touch("t2")
	now = now.Add(time.Second)
	// Touch t1 so t2 becomes LRU, then insert t3 -> t2 evicted.
	if got := touch("t1"); got != b1 {
		t.Fatal("t1 bucket unexpectedly evicted")
	}
	now = now.Add(time.Second)
	touch("t3")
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
	touch("t4")
	g.mu.Lock()
	nAfterTTL := len(g.buckets)
	_, hasT4 := g.buckets["t4"]
	g.mu.Unlock()
	if nAfterTTL != 1 || !hasT4 {
		t.Fatalf("TTL eviction failed: n=%d t4=%v", nAfterTTL, hasT4)
	}
}

type fakePullSession struct {
	closeOnce sync.Once
	acceptCh  chan net.Conn
	openConn  net.Conn
	closed    chan struct{}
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
func (s *fakePullSession) Close() error               { s.closeOnce.Do(func() { close(s.closed) }); return nil }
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
		(&CarrierHandler{StreamIOTimeout: 50 * time.Millisecond}).handle(t.Context(), server)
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

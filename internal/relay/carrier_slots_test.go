package relay

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/protocol"
	"github.com/hashicorp/yamux"
)

// Observe the actual incoming stream before the passthrough guard closes
// the session. The home can see that close before Open reports its write.
type observedCarrierSession struct {
	*yamux.Session
	accepted chan struct{}
}

func (s *observedCarrierSession) Accept() (net.Conn, error) {
	conn, err := s.Session.Accept()
	if err == nil && conn != nil {
		close(s.accepted)
	}
	return conn, err
}

func TestPassthroughRejectsCarrierInitiatedStream(t *testing.T) {
	const host = "a.example"
	s := slotTestServer(1)
	s.streamCap = 1
	relayConn, homeConn := net.Pipe()
	session, err := yamux.Server(relayConn, nil)
	if err != nil {
		t.Fatal(err)
	}
	server := &observedCarrierSession{Session: session, accepted: make(chan struct{})}
	defer server.Close() //nolint:errcheck // test session cleanup.
	home, err := yamux.Client(homeConn, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close() //nolint:errcheck // test session cleanup.

	client, peer := net.Pipe()
	defer client.Close() //nolint:errcheck // test pipe cleanup.
	defer peer.Close()   //nolint:errcheck // test pipe cleanup.
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serveCarrierSession(t.Context(), peer, server, VerifiedCarrier{
			ID: "srv", Hostnames: []string{host}, Surface: protocol.SurfacePassthrough,
		})
	}()
	if frame := readFrameWithin(t, client); frame.Type != protocol.FrameAck {
		t.Fatalf("want Ack, got %#v", frame)
	}
	cur := waitActiveCarrier(t, s, host, server)
	// The normal direction must still work before testing the reverse.
	outbound, release, err := cur.open(newBlockingConn())
	if err != nil {
		t.Fatal(err)
	}
	inbound, err := home.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = outbound.Close()
	_ = inbound.Close()
	release()

	if _, err := home.Open(); err != nil && !errors.Is(err, yamux.ErrSessionShutdown) {
		t.Fatalf("fixture failed to initiate a reverse stream: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("passthrough carrier stayed registered after opening a stream")
	}
	select {
	case <-server.accepted:
	default:
		t.Fatal("session ended without receiving a carrier-initiated stream")
	}
	if !server.IsClosed() || s.registry.lookup(host) != nil || len(s.carrierIDSlots["srv"]) != 0 {
		t.Fatal("carrier teardown left the session, route or slot active")
	}
}

func slotTestServer(cap int) *Server {
	s := &Server{
		registry:         newRegistry(),
		logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		maxCarriersPerID: cap,
		carrierIDSlots:   make(map[string][]*carrier),
	}
	s.metrics.initSLIs()
	return s
}

func wantRefusalCounted(t *testing.T, s *Server, reason string) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.metrics.metricsHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if want := `beamfall_relay_carrier_refusals_total{reason="` + reason + `"} 1`; !strings.Contains(rec.Body.String(), want) {
		t.Fatalf("metrics lack %s", want)
	}
}

func TestCarrierSlotCapPerID(t *testing.T) {
	s := slotTestServer(2)
	first := &carrier{id: "a"}
	for i, c := range []*carrier{first, {id: "a"}} {
		if !s.acquireCarrierSlot(c) {
			t.Fatalf("slot %d for id a refused", i+1)
		}
	}
	if s.acquireCarrierSlot(&carrier{id: "a"}) {
		t.Fatal("third slot for id a admitted past cap 2")
	}
	if !s.acquireCarrierSlot(&carrier{id: "b"}) {
		t.Fatal("cap for id a leaked into id b")
	}
	s.releaseCarrierSlot(first)
	if !s.acquireCarrierSlot(&carrier{id: "a"}) {
		t.Fatal("released slot not reusable")
	}
	var zero Server
	for i := range DefaultMaxCarriersPerID {
		if !zero.acquireCarrierSlot(&carrier{id: "x"}) {
			t.Fatalf("default cap refused slot %d", i)
		}
	}
	if zero.acquireCarrierSlot(&carrier{id: "x"}) {
		t.Fatalf("default cap %d not enforced", DefaultMaxCarriersPerID)
	}
}

// Every generation keeps a stream open, so none of the superseded ones leaves
// on its own. Renewal must still be admitted and the oldest one retired.
func TestDrainingCarriersDoNotBlockRenewal(t *testing.T) {
	const limit = 2
	s := slotTestServer(limit)
	ctx, cancel := context.WithCancel(context.Background())
	var served sync.WaitGroup
	var sessions []*closeTrackingSession
	defer func() {
		cancel()
		for _, session := range sessions {
			_ = session.Close()
		}
		served.Wait()
	}()
	for i := range 3 * limit {
		client, peer := net.Pipe()
		defer client.Close() //nolint:errcheck // test pipe cleanup.
		defer peer.Close()   //nolint:errcheck // test pipe cleanup.
		session := newCloseTrackingSession()
		sessions = append(sessions, session)
		served.Go(func() {
			s.serveCarrierSession(ctx, peer, session, VerifiedCarrier{ID: "srv", Hostnames: []string{"a.example"}})
		})
		if f := readFrameWithin(t, client); f.Type != protocol.FrameAck {
			t.Fatalf("generation %d: frame = %#v, want ack", i+1, f)
		}
		cur := waitActiveCarrier(t, s, "a.example", session)
		if err := cur.activate(); err != nil {
			t.Fatal(err)
		}
		// The newest carrier and at most limit superseded ones stay open.
		for j, g := range sessions {
			if want := j < len(sessions)-1-limit; g.IsClosed() != want {
				t.Fatalf("after generation %d, carrier %d closed = %v, want %v", i+1, j+1, !want, want)
			}
		}
	}
}

func TestIdleSupersededCarriersDoNotRetireStreamHolders(t *testing.T) {
	s := slotTestServer(2)
	add := func(streams bool) *carrier {
		c := &carrier{id: "srv", session: newCloseTrackingSession(), drained: make(chan struct{})}
		if !s.acquireCarrierSlot(c) {
			t.Fatal("carrier refused")
		}
		s.registry.register(c, []string{"a.example"})
		if streams {
			if err := c.activate(); err != nil {
				t.Fatal(err)
			}
		}
		s.retireDrainingCarriers("srv")
		return c
	}
	holder := add(true)
	add(true)
	add(false)
	add(false)
	if holder.session.IsClosed() {
		t.Fatal("idle superseded carrier counted against the draining bound")
	}
}

func readFrameWithin(t *testing.T, c net.Conn) protocol.Frame {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	f, err := protocol.ReadFrame(c)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	return f
}

func TestServeCarrierSessionRefusesOverSlotCap(t *testing.T) {
	s := slotTestServer(1)
	if !s.acquireCarrierSlot(&carrier{id: "carrier-1"}) {
		t.Fatal("pre-acquire failed")
	}
	client, peer := net.Pipe()
	defer client.Close() //nolint:errcheck // test pipe cleanup.
	defer peer.Close()   //nolint:errcheck // test pipe cleanup.
	session := newCloseTrackingSession()
	done := make(chan struct{})
	go func() {
		s.serveCarrierSession(context.Background(), peer, session, VerifiedCarrier{ID: "carrier-1", Hostnames: []string{"a.example"}})
		close(done)
	}()
	if f := readFrameWithin(t, client); f.Type != protocol.FrameError {
		t.Fatalf("frame = %#v, want error", f)
	}
	<-done
	if !session.IsClosed() {
		t.Fatal("over-cap carrier session not closed")
	}
	wantRefusalCounted(t, s, refusalOverCapacity)
}

func TestServeCarrierSessionRefusesZeroAcceptedHostnames(t *testing.T) {
	s := slotTestServer(4)
	holder := &carrier{id: "other", session: newCloseTrackingSession(), drained: make(chan struct{})}
	if acc, _ := s.registry.register(holder, []string{"taken.example"}); len(acc) != 1 {
		t.Fatal("setup registration failed")
	}
	client, peer := net.Pipe()
	defer client.Close() //nolint:errcheck // test pipe cleanup.
	defer peer.Close()   //nolint:errcheck // test pipe cleanup.
	session := newCloseTrackingSession()
	done := make(chan struct{})
	go func() {
		s.serveCarrierSession(context.Background(), peer, session, VerifiedCarrier{ID: "carrier-2", Hostnames: []string{"taken.example"}})
		close(done)
	}()
	if f := readFrameWithin(t, client); f.Type != protocol.FrameError {
		t.Fatalf("frame = %#v, want error", f)
	}
	<-done
	if !session.IsClosed() {
		t.Fatal("zero-hostname carrier session left open")
	}
	wantRefusalCounted(t, s, refusalConflict)
	if n := len(s.carrierIDSlots["carrier-2"]); n != 0 {
		t.Fatalf("slot leaked: %d", n)
	}
}

func waitActiveCarrier(t *testing.T, s *Server, host string, session protocol.Session) *carrier {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cur := s.registry.lookup(host); cur != nil {
			if gated, ok := cur.session.(*ackGatedSession); ok && gated.Session == session {
				select {
				case <-gated.acked:
					return cur
				case <-time.After(time.Until(deadline)):
				}
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("carrier for %s did not finish post-Ack commit", host)
	return nil
}

type failWriteFrameRW struct{}

func (failWriteFrameRW) Read([]byte) (int, error)         { return 0, io.EOF }
func (failWriteFrameRW) Write([]byte) (int, error)        { return 0, errors.New("ack write failed") }
func (failWriteFrameRW) SetReadDeadline(time.Time) error  { return nil }
func (failWriteFrameRW) SetWriteDeadline(time.Time) error { return nil }

func TestReplacementCarrierAckFailureLeavesIncumbentServing(t *testing.T) {
	s := slotTestServer(4)
	ctx, cancel := context.WithCancel(context.Background())
	var served sync.WaitGroup

	client1, peer1 := net.Pipe()
	defer client1.Close() //nolint:errcheck // test pipe cleanup.
	defer peer1.Close()   //nolint:errcheck // test pipe cleanup.
	session1 := newCloseTrackingSession()
	defer func() {
		cancel()
		_ = session1.Close()
		served.Wait()
	}()

	served.Go(func() {
		s.serveCarrierSession(ctx, peer1, session1, VerifiedCarrier{ID: "srv", Hostnames: []string{"a.example"}})
	})
	if f := readFrameWithin(t, client1); f.Type != protocol.FrameAck {
		t.Fatalf("incumbent frame = %#v, want ack", f)
	}
	incumbent := waitActiveCarrier(t, s, "a.example", session1)

	// Replacement carrier of the same identity fails during writeAckFrame,
	// claiming both the incumbent's host and an additional unclaimed host.
	session2 := newCloseTrackingSession()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		s.serveCarrierSession(ctx, failWriteFrameRW{}, session2, VerifiedCarrier{
			ID:        "srv",
			Hostnames: []string{"a.example", "b.example"},
		})
	}()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("failed replacement carrier did not exit")
	}

	if !session2.IsClosed() {
		t.Fatal("failed replacement carrier session was not closed")
	}
	if got := s.registry.lookup("a.example"); got != incumbent {
		t.Fatalf("lookup(a.example) = %p, want incumbent %p", got, incumbent)
	}
	if got := s.registry.lookup("b.example"); got != nil {
		t.Fatalf("lookup(b.example) = %p, want nil after failed Ack", got)
	}
	if incumbent.isDraining() {
		t.Fatal("incumbent carrier was marked draining despite failed replacement Ack")
	}
	if session1.IsClosed() {
		t.Fatal("incumbent carrier session was closed despite failed replacement Ack")
	}
	if err := incumbent.activate(); err != nil {
		t.Fatalf("incumbent carrier refused new stream after failed replacement Ack: %v", err)
	}
	incumbent.release()

	// A subsequent replacement whose Ack succeeds must still take over and drain C1.
	client3, peer3 := net.Pipe()
	defer client3.Close() //nolint:errcheck // test pipe cleanup.
	defer peer3.Close()   //nolint:errcheck // test pipe cleanup.
	session3 := newCloseTrackingSession()
	defer func() { _ = session3.Close() }()
	served.Go(func() {
		s.serveCarrierSession(ctx, peer3, session3, VerifiedCarrier{ID: "srv", Hostnames: []string{"a.example"}})
	})
	if f := readFrameWithin(t, client3); f.Type != protocol.FrameAck {
		t.Fatalf("replacement frame = %#v, want ack", f)
	}
	replacement := waitActiveCarrier(t, s, "a.example", session3)
	if replacement == incumbent {
		t.Fatal("successful replacement did not take over a.example")
	}
	if !incumbent.isDraining() {
		t.Fatal("incumbent carrier was not drained after successful replacement Ack")
	}
	waitClosed(t, session1, 2*time.Second, "idle incumbent carrier did not close after successful replacement Ack")
}

func TestCommitPendingRejectsOverlappingDrainedAndReplacedClaims(t *testing.T) {
	t.Run("full overlap drains earlier carrier", func(t *testing.T) {
		r := newRegistry()
		c0 := &carrier{id: "srv", session: newCloseTrackingSession()}
		c1 := &carrier{id: "srv", session: newCloseTrackingSession()}
		c2 := &carrier{id: "srv", session: newCloseTrackingSession()}

		r.registerPending(c0, []string{"a.example"})
		if !r.commitPending(c0) {
			t.Fatal("c0 commit failed")
		}
		// C1 reserves a.example (pending) and claims b.example immediately,
		// but its commit is delayed.
		r.registerPending(c1, []string{"a.example", "b.example"})
		// C2 reserves both a.example and b.example and commits first,
		// draining C0 (via a) and C1 (via b).
		r.registerPending(c2, []string{"a.example", "b.example"})
		if !r.commitPending(c2) {
			t.Fatal("c2 commit failed")
		}
		if !c0.isDraining() || !c1.isDraining() {
			t.Fatalf("expected c0 and c1 draining, got c0=%v c1=%v", c0.isDraining(), c1.isDraining())
		}

		// C1's delayed commit must be rejected without stealing a.example or draining C2.
		if r.commitPending(c1) {
			t.Fatal("delayed draining c1 commit succeeded")
		}
		if got := r.lookup("a.example"); got != c2 {
			t.Fatalf("lookup(a.example) = %p, want c2 %p", got, c2)
		}
		if got := r.lookup("b.example"); got != c2 {
			t.Fatalf("lookup(b.example) = %p, want c2 %p", got, c2)
		}
		if c2.isDraining() {
			t.Fatal("c2 was drained by delayed c1 commit")
		}
		if err := c2.activate(); err != nil {
			t.Fatalf("c2 refused stream after delayed c1 commit: %v", err)
		}
		c2.release()
	})

	t.Run("partial overlap skips stolen pending host", func(t *testing.T) {
		r := newRegistry()
		c0 := &carrier{id: "srv", session: newCloseTrackingSession()}
		c1 := &carrier{id: "srv", session: newCloseTrackingSession()}
		c2 := &carrier{id: "srv", session: newCloseTrackingSession()}

		r.registerPending(c0, []string{"a.example"})
		if !r.commitPending(c0) {
			t.Fatal("c0 commit failed")
		}
		// C1 reserves a.example (pending) and claims b.example immediately.
		r.registerPending(c1, []string{"a.example", "b.example"})
		// C2 claims only a.example and commits before C1.
		r.registerPending(c2, []string{"a.example"})
		if !r.commitPending(c2) {
			t.Fatal("c2 commit failed")
		}

		// C1 still owns b.example, so its commit succeeds for b.example only,
		// leaving a.example on C2 and C2 undrained.
		if !r.commitPending(c1) {
			t.Fatal("c1 commit failed despite keeping b.example")
		}
		if got := r.lookup("a.example"); got != c2 {
			t.Fatalf("lookup(a.example) = %p, want c2 %p", got, c2)
		}
		if got := r.lookup("b.example"); got != c1 {
			t.Fatalf("lookup(b.example) = %p, want c1 %p", got, c1)
		}
		if c2.isDraining() {
			t.Fatal("c2 was drained by delayed c1 commit for a.example")
		}
		if c1.isDraining() {
			t.Fatal("c1 was drained despite keeping b.example")
		}
	})

	t.Run("active assignment after incumbent disconnect clears older pending claim", func(t *testing.T) {
		r := newRegistry()
		c0Session := newCloseTrackingSession()
		c0 := &carrier{id: "srv", session: c0Session}
		c1 := &carrier{id: "srv", session: newCloseTrackingSession()}
		c2 := &carrier{id: "srv", session: newCloseTrackingSession()}

		r.registerPending(c0, []string{"a.example"})
		if !r.commitPending(c0) {
			t.Fatal("c0 commit failed")
		}
		// C1 reserves a.example while C0 is still live.
		r.registerPending(c1, []string{"a.example"})
		// C0 disconnects, so a.example becomes free for active assignment.
		_ = c0Session.Close()
		// C2 claims the free host actively and commits before C1 finishes.
		r.registerPending(c2, []string{"a.example"})
		if !r.commitPending(c2) {
			t.Fatal("c2 commit failed")
		}

		// C1's delayed commit must not steal a.example back or drain C2.
		if r.commitPending(c1) {
			t.Fatal("stale pending c1 commit succeeded after c2 took active route")
		}
		if got := r.lookup("a.example"); got != c2 {
			t.Fatalf("lookup(a.example) = %p, want c2 %p", got, c2)
		}
		if c2.isDraining() {
			t.Fatal("c2 was drained by stale pending c1 commit")
		}
		if err := c2.activate(); err != nil {
			t.Fatalf("c2 refused stream after stale pending c1 commit: %v", err)
		}
		c2.release()
	})
}

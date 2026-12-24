package relay

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/protocol"
)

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
		if err := s.registry.lookup("a.example").activate(); err != nil {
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

package relay

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/protocol"
)

func slotTestServer(cap int) *Server {
	return &Server{
		registry:         newRegistry(),
		logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		maxCarriersPerID: cap,
		carrierIDSlots:   make(map[string]int),
	}
}

func TestCarrierSlotCapPerID(t *testing.T) {
	s := slotTestServer(2)
	if !s.acquireCarrierSlot("a") || !s.acquireCarrierSlot("a") {
		t.Fatal("first two slots for id a refused")
	}
	if s.acquireCarrierSlot("a") {
		t.Fatal("third slot for id a admitted past cap 2")
	}
	if !s.acquireCarrierSlot("b") {
		t.Fatal("cap for id a leaked into id b")
	}
	s.releaseCarrierSlot("a")
	if !s.acquireCarrierSlot("a") {
		t.Fatal("released slot not reusable")
	}
	var zero Server
	for i := 0; i < DefaultMaxCarriersPerID; i++ {
		if !zero.acquireCarrierSlot("x") {
			t.Fatalf("default cap refused slot %d", i)
		}
	}
	if zero.acquireCarrierSlot("x") {
		t.Fatalf("default cap %d not enforced", DefaultMaxCarriersPerID)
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
	if !s.acquireCarrierSlot("carrier-1") {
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
	if n := s.carrierIDSlots["carrier-2"]; n != 0 {
		t.Fatalf("slot leaked: %d", n)
	}
}

package relay

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"
)

func TestStreamMemoryPerSourceLimitStrictlyBelowStreamLimit(t *testing.T) {
	if got := StreamMemoryPerSourceLimit(1); got != 1 {
		t.Fatalf("StreamMemoryPerSourceLimit(1) = %d, want 1", got)
	}
	for _, limit := range []int{2, 3, 4, 8, 40, 128} {
		got := StreamMemoryPerSourceLimit(limit)
		if got < 1 || got >= limit {
			t.Fatalf("StreamMemoryPerSourceLimit(%d) = %d, want in [1, %d)", limit, got, limit)
		}
	}
	if got := StreamMemoryPerSourceLimit(40); got != 10 {
		t.Fatalf("StreamMemoryPerSourceLimit(40) = %d, want 10", got)
	}
}

type remoteAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *remoteAddrConn) RemoteAddr() net.Addr { return c.remote }

type streamTrackingSession struct {
	*closeTrackingSession
	opened chan struct{}
	mu     sync.Mutex
	conns  []*blockingConn
}

func newStreamTrackingSession() *streamTrackingSession {
	return &streamTrackingSession{
		closeTrackingSession: newCloseTrackingSession(),
		opened:               make(chan struct{}, 16),
	}
}

func (s *streamTrackingSession) Open() (net.Conn, error) {
	conn := newBlockingConn()
	s.mu.Lock()
	s.conns = append(s.conns, conn)
	s.mu.Unlock()
	s.opened <- struct{}{}
	return conn, nil
}

func (s *streamTrackingSession) closeAll() {
	s.mu.Lock()
	conns := append([]*blockingConn(nil), s.conns...)
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// startPublicStream runs handlePublicConn against server with a synthetic
// remote address and SNI host, returning the client end and a done channel.
func startPublicStream(t *testing.T, s *Server, remoteIP, host string) (net.Conn, <-chan struct{}) {
	t.Helper()
	client, serverSide := net.Pipe()
	wrapped := &remoteAddrConn{
		Conn:   serverSide,
		remote: &net.TCPAddr{IP: net.ParseIP(remoteIP), Port: 40000},
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.handlePublicConn(context.Background(), wrapped)
	}()
	// Write a minimal TLS ClientHello carrying host so sni.PeekClientHello routes it.
	go func() {
		tlsConn := tls.Client(client, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13})
		_ = tlsConn.Handshake()
	}()
	return client, done
}

func waitDone(t *testing.T, done <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not complete promptly", label)
	}
}

func waitOpened(t *testing.T, opened <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-opened:
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not open a carrier stream", label)
	}
}

// M8: a single source targeting multiple carriers must be capped strictly below
// the relay-wide streamLimit so it cannot starve an unrelated source/carrier.
func TestGlobalPerSourceStreamCapPreventsMultiCarrierStarvation(t *testing.T) {
	const streamLimit = 8
	perSourceLimit := StreamMemoryPerSourceLimit(streamLimit)
	if perSourceLimit != 2 {
		t.Fatalf("expected perSourceLimit = 2 for streamLimit=8, got %d", perSourceLimit)
	}

	s := &Server{
		registry:          newRegistry(),
		logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		redactConnLogs:    true,
		publicPeekT:       2 * time.Second,
		clientWriteStallT: 5 * time.Second,
		publicRejectLog:   newPublicRejectSampler(publicRejectLogSampleInterval, time.Now),
		streamSlots:       make(chan struct{}, streamLimit),
		streamPerIP:       newPerIPLimiter(perSourceLimit),
		publicPerCarrier:  newSourceCarrierLimiter(streamLimit),
		identityStreams:   newPerIPLimiter(streamLimit),
	}

	hosts := []string{"a.relay.test", "b.relay.test", "c.relay.test", "d.relay.test"}
	sessions := make([]*streamTrackingSession, len(hosts))
	for i, host := range hosts {
		sess := newStreamTrackingSession()
		sessions[i] = sess
		s.registry.register(&carrier{id: host, streamCap: streamLimit, session: sess}, []string{host})
	}
	t.Cleanup(func() {
		for _, sess := range sessions {
			sess.closeAll()
		}
	})

	// Attacker IPv4 /32 fills its global cap using two different carriers.
	attackerC0, attackerD0 := startPublicStream(t, s, "203.0.113.10", hosts[0])
	waitOpened(t, sessions[0].opened, "attacker carrier 0")
	attackerC1, attackerD1 := startPublicStream(t, s, "203.0.113.10", hosts[1])
	waitOpened(t, sessions[1].opened, "attacker carrier 1")

	// Attacker targeting a THIRD carrier must be refused despite free carrier
	// and relay-wide streamSlots capacity.
	refusedClient, refusedDone := startPublicStream(t, s, "203.0.113.10", hosts[2])
	waitDone(t, refusedDone, "attacker third-carrier stream should be refused")
	_ = refusedClient.Close()
	if got := s.metrics.streamMemoryBudgetRefusals.Load(); got != 1 {
		t.Fatalf("streamMemoryBudgetRefusals = %d, want 1", got)
	}
	if len(s.streamSlots) != perSourceLimit {
		t.Fatalf("streamSlots used = %d, want %d", len(s.streamSlots), perSourceLimit)
	}

	// An unrelated source targeting a fourth carrier succeeds cleanly.
	victimClient, victimDone := startPublicStream(t, s, "198.51.100.20", hosts[3])
	waitOpened(t, sessions[3].opened, "unrelated tenant carrier 3")

	// IPv6 /64 rotating interface IDs share the same global per-source cap.
	v6C0, v6D0 := startPublicStream(t, s, "2001:db8:1:2::1", hosts[0])
	waitOpened(t, sessions[0].opened, "ipv6 first carrier 0")
	v6C1, v6D1 := startPublicStream(t, s, "2001:db8:1:2::2", hosts[1])
	waitOpened(t, sessions[1].opened, "ipv6 rotated-iid carrier 1")
	v6Refused, v6RefusedDone := startPublicStream(t, s, "2001:db8:1:2::ffff", hosts[2])
	waitDone(t, v6RefusedDone, "ipv6 same-/64 third-carrier stream should be refused")
	_ = v6Refused.Close()

	// Closing the attacker's first stream releases its global per-source slot.
	_ = attackerC0.Close()
	_ = sessions[0].conns[0].Close()
	waitDone(t, attackerD0, "attacker carrier 0 teardown")
	// On abrupt disconnect, releaseSlot runs in a background DiscardAbortedStream
	// goroutine; wait for the source count to drop before reconnecting.
	attackerKey := sourcePrefix(&net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 12345})
	releaseDeadline := time.Now().Add(2 * time.Second)
	for {
		s.streamPerIP.mu.Lock()
		got := s.streamPerIP.counts[attackerKey]
		s.streamPerIP.mu.Unlock()
		if got == perSourceLimit-1 {
			break
		}
		if time.Now().After(releaseDeadline) {
			t.Fatalf("attacker source count = %d after teardown, want %d", got, perSourceLimit-1)
		}
		time.Sleep(10 * time.Millisecond)
	}

	reopenedClient, reopenedDone := startPublicStream(t, s, "203.0.113.10", hosts[2])
	waitOpened(t, sessions[2].opened, "attacker reopened after release")

	// Clean up remaining streams.
	for _, c := range []net.Conn{attackerC1, victimClient, v6C0, v6C1, reopenedClient} {
		_ = c.Close()
	}
	for _, sess := range sessions {
		sess.closeAll()
	}
	for _, d := range []<-chan struct{}{attackerD1, victimDone, v6D0, v6D1, reopenedDone} {
		waitDone(t, d, "stream teardown")
	}
	// On abrupt disconnect, releaseSlot runs in a background DiscardAbortedStream
	// goroutine; poll briefly for full release instead of racing that goroutine.
	deadline := time.Now().Add(2 * time.Second)
	for {
		slotsLeft := len(s.streamSlots)
		s.streamPerIP.mu.Lock()
		remaining := len(s.streamPerIP.counts)
		s.streamPerIP.mu.Unlock()
		if slotsLeft == 0 && remaining == 0 {
			break
		}
		if time.Now().After(deadline) {
			if slotsLeft != 0 {
				t.Fatalf("streamSlots leaked = %d, want 0", slotsLeft)
			}
			t.Fatalf("streamPerIP retained %d entries after full release, want 0", remaining)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

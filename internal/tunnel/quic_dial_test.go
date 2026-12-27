package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/testutils/simnet"

	"github.com/beamfall/relay/internal/protocol"
)

type stubPacketConn struct {
	local      net.Addr
	closeCount atomic.Int32
}

func (c *stubPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
func (c *stubPacketConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, net.ErrClosed }
func (c *stubPacketConn) Close() error                           { c.closeCount.Add(1); return nil }
func (c *stubPacketConn) LocalAddr() net.Addr                    { return c.local }
func (c *stubPacketConn) SetDeadline(time.Time) error            { return nil }
func (c *stubPacketConn) SetReadDeadline(time.Time) error        { return nil }
func (c *stubPacketConn) SetWriteDeadline(time.Time) error       { return nil }

func startIPv4QUICListener(t *testing.T) (*quic.Listener, int, *tls.Config) {
	t.Helper()
	cert := selfSignedCert(t)
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"beamfall-relay-carrier/1"},
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", serverTLS, protocol.QUICConfig())
	if err != nil {
		t.Fatalf("listen IPv4 QUIC: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	clientTLS := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // self-signed test cert.
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"beamfall-relay-carrier/1"},
		ServerName:         "localhost",
	}
	return ln, ln.Addr().(*net.UDPAddr).Port, clientTLS
}

func TestOrderQUICCandidatesInterleavesAndDeduplicates(t *testing.T) {
	addrs := []net.IPAddr{
		{IP: net.ParseIP("2001:db8::1")},
		{IP: net.ParseIP("2001:db8::2")},
		{IP: net.ParseIP("192.0.2.1")},
		{IP: net.ParseIP("192.0.2.1")},
		{IP: net.ParseIP("2001:db8::1")},
	}
	got := orderQUICCandidates(addrs, 443)
	want := []string{"[2001:db8::1]:443", "192.0.2.1:443", "[2001:db8::2]:443"}
	if len(got) != len(want) {
		t.Fatalf("len(ordered) = %d (%v), want %d (%v)", len(got), got, len(want), want)
	}
	for i, w := range want {
		if got[i].remote.String() != w {
			t.Fatalf("ordered[%d] = %s, want %s", i, got[i].remote.String(), w)
		}
	}
}

func TestQUICDialFallbackToSubsequentAddress(t *testing.T) {
	t.Run("dual-stack silent IPv6 falls back to IPv4 listener", func(t *testing.T) {
		ln, port, clientTLS := startIPv4QUICListener(t)
		accepted := make(chan *quic.Conn, 1)
		go func() {
			if conn, err := ln.Accept(t.Context()); err == nil {
				accepted <- conn
			}
		}()

		dialer := quicSocketDialer{
			lookupPort: func(context.Context, string, string) (int, error) { return port, nil },
			lookupIPAddr: func(context.Context, string) ([]net.IPAddr, error) {
				return []net.IPAddr{
					{IP: net.ParseIP("::1")},
					{IP: net.ParseIP("127.0.0.1")},
				}, nil
			},
			fallbackDelay: 50 * time.Millisecond,
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()

		carrier, err := dialer.dial(ctx, "localhost:443")
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer carrier.Close() //nolint:errcheck // test cleanup.

		if err := carrier.Handshake(ctx, clientTLS); err != nil {
			t.Fatalf("Handshake did not fall back to IPv4: %v", err)
		}
		select {
		case srvConn := <-accepted:
			_ = srvConn.CloseWithError(0, "")
		case <-time.After(2 * time.Second):
			t.Fatal("IPv4 listener never received QUIC connection")
		}
	})

	t.Run("bind failure skips unavailable family", func(t *testing.T) {
		ln, port, clientTLS := startIPv4QUICListener(t)
		accepted := make(chan *quic.Conn, 1)
		go func() {
			if conn, err := ln.Accept(t.Context()); err == nil {
				accepted <- conn
			}
		}()

		var attempted []string
		dialer := quicSocketDialer{
			lookupPort: func(context.Context, string, string) (int, error) { return port, nil },
			lookupIPAddr: func(context.Context, string) ([]net.IPAddr, error) {
				return []net.IPAddr{
					{IP: net.ParseIP("2001:db8::1")},
					{IP: net.ParseIP("127.0.0.1")},
				}, nil
			},
			listenPacket: func(ctx context.Context, network, addr string) (net.PacketConn, error) {
				attempted = append(attempted, network)
				if network == "udp6" {
					return nil, errors.New("address family not supported")
				}
				return (&net.ListenConfig{}).ListenPacket(ctx, network, addr)
			},
		}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()

		carrier, err := dialer.dial(ctx, "dualstack.example:443")
		if err != nil {
			t.Fatalf("dial failed instead of falling back to udp4: %v", err)
		}
		defer carrier.Close() //nolint:errcheck // test cleanup.

		if err := carrier.Handshake(ctx, clientTLS); err != nil {
			t.Fatalf("Handshake over fallback udp4: %v", err)
		}
		if len(attempted) != 2 || attempted[0] != "udp6" || attempted[1] != "udp4" {
			t.Fatalf("attempted networks = %v, want [udp6 udp4]", attempted)
		}
		select {
		case srvConn := <-accepted:
			_ = srvConn.CloseWithError(0, "")
		case <-time.After(2 * time.Second):
			t.Fatal("IPv4 listener never received QUIC connection")
		}
	})

	t.Run("fast dial error tries next address without waiting fallback delay", func(t *testing.T) {
		var (
			mu      sync.Mutex
			packets []*stubPacketConn
			dialed  []string
		)
		dialer := quicSocketDialer{
			lookupPort: func(context.Context, string, string) (int, error) { return 443, nil },
			lookupIPAddr: func(context.Context, string) ([]net.IPAddr, error) {
				return []net.IPAddr{
					{IP: net.ParseIP("2001:db8::1")},
					{IP: net.ParseIP("192.0.2.1")},
				}, nil
			},
			listenPacket: func(_ context.Context, network, _ string) (net.PacketConn, error) {
				pkt := &stubPacketConn{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}}
				mu.Lock()
				packets = append(packets, pkt)
				mu.Unlock()
				return pkt, nil
			},
			dialQUIC: func(_ context.Context, _ net.PacketConn, addr net.Addr, _ *tls.Config, _ *quic.Config) (*quic.Conn, error) {
				mu.Lock()
				dialed = append(dialed, addr.String())
				mu.Unlock()
				if addr.String() == "[2001:db8::1]:443" {
					return nil, errors.New("network is unreachable")
				}
				return nil, nil
			},
			fallbackDelay: 5 * time.Second,
		}

		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		carrier, err := dialer.dial(ctx, "relay.example:443")
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		start := time.Now()
		if err := carrier.Handshake(ctx, &tls.Config{MinVersion: tls.VersionTLS13}); err != nil {
			t.Fatalf("Handshake: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("fallback waited %v after fast error, want immediate retry", elapsed)
		}
		if err := carrier.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(dialed) != 2 || dialed[0] != "[2001:db8::1]:443" || dialed[1] != "192.0.2.1:443" {
			t.Fatalf("dialed = %v, want [[2001:db8::1]:443 192.0.2.1:443]", dialed)
		}
		for i, pkt := range packets {
			if got := pkt.closeCount.Load(); got != 1 {
				t.Fatalf("packet %d close count = %d, want 1", i, got)
			}
		}
	})

	t.Run("respects context deadline and closes all sockets", func(t *testing.T) {
		var (
			mu      sync.Mutex
			packets []*stubPacketConn
			dialed  []string
		)
		dialer := quicSocketDialer{
			lookupPort: func(context.Context, string, string) (int, error) { return 443, nil },
			lookupIPAddr: func(context.Context, string) ([]net.IPAddr, error) {
				return []net.IPAddr{
					{IP: net.ParseIP("2001:db8::1")},
					{IP: net.ParseIP("192.0.2.1")},
				}, nil
			},
			listenPacket: func(_ context.Context, _ string, _ string) (net.PacketConn, error) {
				pkt := &stubPacketConn{local: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}}
				mu.Lock()
				packets = append(packets, pkt)
				mu.Unlock()
				return pkt, nil
			},
			dialQUIC: func(ctx context.Context, _ net.PacketConn, addr net.Addr, _ *tls.Config, _ *quic.Config) (*quic.Conn, error) {
				mu.Lock()
				dialed = append(dialed, addr.String())
				mu.Unlock()
				<-ctx.Done()
				return nil, ctx.Err()
			},
			fallbackDelay: 20 * time.Millisecond,
		}

		ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
		defer cancel()
		carrier, err := dialer.dial(ctx, "relay.example:443")
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer carrier.Close() //nolint:errcheck // test cleanup.

		err = carrier.Handshake(ctx, &tls.Config{MinVersion: tls.VersionTLS13})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Handshake err = %v, want context.DeadlineExceeded", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(dialed) != 2 {
			t.Fatalf("dialed = %v, want both addresses attempted before deadline", dialed)
		}
		for i, pkt := range packets {
			if got := pkt.closeCount.Load(); got != 1 {
				t.Fatalf("packet %d close count = %d, want 1", i, got)
			}
		}
	})
}

func TestQUICCarrierIdleDetection(t *testing.T) {
	stop := errors.New("dial observed")
	carrier := &realQUICCarrier{
		candidates: []quicCandidate{{network: "udp4", remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}}},
		prebound:   &stubPacketConn{},
		dialQUIC: func(_ context.Context, _ net.PacketConn, _ net.Addr, _ *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			if cfg.MaxIdleTimeout != 8*time.Second || cfg.KeepAlivePeriod != 2*time.Second {
				t.Errorf("QUIC idle timeout and keepalive = %v, %v, want 8s, 2s", cfg.MaxIdleTimeout, cfg.KeepAlivePeriod)
			}
			return nil, stop
		},
	}
	if err := carrier.Handshake(t.Context(), &tls.Config{MinVersion: tls.VersionTLS13}); !errors.Is(err, stop) {
		t.Fatalf("Handshake = %v, want dial observation", err)
	}
}

// silencingRouter delivers packets until silent is set, then drops them all in
// both directions, like a relay that vanishes without closing its connections.
type silencingRouter struct {
	simnet.PerfectRouter
	silent atomic.Bool
}

func (r *silencingRouter) SendPacket(p simnet.Packet) error {
	if r.silent.Load() {
		return nil
	}
	return r.PerfectRouter.SendPacket(p)
}

func TestQUICCarrierSurvivesQuietAndDetectsSilentLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		router := &silencingRouter{}
		network := &simnet.Simnet{Router: router}
		link := simnet.NodeBiDiLinkSettings{Latency: 20 * time.Millisecond}
		relayAddr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
		relayConn := network.NewEndpoint(relayAddr, link)
		clientConn := network.NewEndpoint(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 5000}, link)
		defer network.Close() //nolint:errcheck // test cleanup.

		// Keep the relay's slower idle timeout and switch its keepalive off, so
		// only the tunnel's settings can hold the carrier or notice the loss.
		relayCfg := protocol.QUICConfig()
		relayCfg.KeepAlivePeriod = 0
		transport := &quic.Transport{Conn: relayConn}
		defer transport.Close() //nolint:errcheck // test cleanup.
		ln, err := transport.Listen(&tls.Config{
			Certificates: []tls.Certificate{selfSignedCert(t)},
			MinVersion:   tls.VersionTLS13,
			NextProtos:   []string{"beamfall-relay-carrier/1"},
		}, relayCfg)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		go func() {
			conn, err := ln.Accept(t.Context())
			if err != nil {
				return
			}
			for {
				stream, err := conn.AcceptStream(t.Context())
				if err != nil {
					return
				}
				_, _ = io.Copy(stream, stream)
				_ = stream.Close()
			}
		}()

		carrier := &realQUICCarrier{
			candidates: []quicCandidate{{network: "udp4", remote: relayAddr}},
			prebound:   clientConn,
		}
		defer carrier.Close() //nolint:errcheck // test cleanup.
		if err := carrier.Handshake(t.Context(), &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // self-signed test cert.
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{"beamfall-relay-carrier/1"},
			ServerName:         "localhost",
		}); err != nil {
			t.Fatalf("Handshake: %v", err)
		}

		// Several idle timeouts pass without application data.
		time.Sleep(time.Minute)
		if err := carrier.conn.Context().Err(); err != nil {
			t.Fatalf("quiet carrier closed: %v", context.Cause(carrier.conn.Context()))
		}
		stream, err := carrier.conn.OpenStreamSync(t.Context())
		if err != nil {
			t.Fatalf("open stream after quiet period: %v", err)
		}
		if _, err := stream.Write([]byte("ping")); err != nil {
			t.Fatalf("write after quiet period: %v", err)
		}
		_ = stream.Close()
		if got, err := io.ReadAll(stream); err != nil || string(got) != "ping" {
			t.Fatalf("echo after quiet period = %q, %v", got, err)
		}

		router.silent.Store(true)
		lost := time.Now()
		<-carrier.conn.Context().Done()
		// The idle timer can restart once, at the first unanswered keepalive.
		if took := time.Since(lost); took > 11*time.Second {
			t.Errorf("silent loss detected after %v, want at most 11s", took)
		}
		var idle *quic.IdleTimeoutError
		if cause := context.Cause(carrier.conn.Context()); !errors.As(cause, &idle) {
			t.Errorf("carrier closed with %v, want an idle timeout", cause)
		}
	})
}

package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/protocol"
)

const testReachNonce = "00112233445566778899aabbccddeeff"

// reachTargetListener stands in for a home server's mapped port: it records
// the ALPN and SNI of each ClientHello and aborts the handshake, as the
// server's ProbeResponder does.
type reachTargetListener struct {
	ln   net.Listener
	mu   sync.Mutex
	alpn [][]string
	sni  []string
}

func startReachTarget(t *testing.T) *reachTargetListener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	r := &reachTargetListener{ln: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				_ = tls.Server(conn, &tls.Config{
					MinVersion: tls.VersionTLS12,
					GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
						r.mu.Lock()
						r.alpn = append(r.alpn, append([]string(nil), hello.SupportedProtos...))
						r.sni = append(r.sni, hello.ServerName)
						r.mu.Unlock()
						return nil, errors.New("reach probe seen")
					},
				}).Handshake()
			}()
		}
	}()
	return r
}

func (r *reachTargetListener) port() uint16 {
	return uint16(r.ln.Addr().(*net.TCPAddr).Port) //nolint:gosec // a TCP port fits in uint16.
}

func (r *reachTargetListener) seen() ([][]string, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]string(nil), r.alpn...), append([]string(nil), r.sni...)
}

// startReachProbeRelay starts a relay whose dial-back may target loopback,
// the only address a test can listen on.
func startReachProbeRelay(t *testing.T, cfg Config) *Server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s, _ := startPreAuthTestRelay(t, ctx, cfg)
	if s.reachProbes != nil {
		s.reachProbes.allowPrivate = true
	}
	return s
}

func requestReachProbe(t *testing.T, s *Server, token string, probe *protocol.ReachProbe) protocol.Frame {
	t.Helper()
	conn, err := tls.Dial("tcp", s.CarrierAddr(), &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // test relay uses a throwaway self-signed cert.
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := protocol.WriteFrame(conn, protocol.Frame{Type: protocol.FrameHello, Hello: &protocol.Hello{
		Version:    protocol.Version,
		Token:      []byte(token),
		Hostnames:  []string{"home.relay.test"},
		Surface:    protocol.SurfaceReachProbe,
		ReachProbe: probe,
	}}); err != nil {
		t.Fatalf("write probe hello: %v", err)
	}
	frame, err := protocol.ReadFrame(conn)
	if err != nil {
		t.Fatalf("read probe reply: %v", err)
	}
	return frame
}

func reachStatus(frame protocol.Frame) string {
	if frame.Type != protocol.FrameReachProbeResult || frame.ReachProbeResult == nil {
		return "frame:" + frame.Type + ":" + frame.Error
	}
	return frame.ReachProbeResult.Status
}

// TestReachProbeDialsBackWithNonceOnlyClientHello (CORE-2030): the relay
// dials the requester's own address and port and sends one ClientHello that
// carries only the nonce ALPN and no SNI, then reports the connection opened.
func TestReachProbeDialsBackWithNonceOnlyClientHello(t *testing.T) {
	target := startReachTarget(t)
	s := startReachProbeRelay(t, Config{})
	frame := requestReachProbe(t, s, "the-real-token", &protocol.ReachProbe{
		Address: "127.0.0.1", Port: target.port(), Nonce: testReachNonce,
	})
	if got := reachStatus(frame); got != protocol.ReachProbeConnected {
		t.Fatalf("status = %q, want %q", got, protocol.ReachProbeConnected)
	}
	waitFor(t, func() bool { alpn, _ := target.seen(); return len(alpn) == 1 }, "target saw the ClientHello")
	alpn, sni := target.seen()
	if len(alpn[0]) != 1 || alpn[0][0] != protocol.ReachProbeALPNPrefix+testReachNonce {
		t.Fatalf("ALPN = %q, want only the nonce protocol", alpn[0])
	}
	if sni[0] != "" {
		t.Fatalf("SNI = %q, want none", sni[0])
	}
}

func TestReachProbeReportsRefusedPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	s := startReachProbeRelay(t, Config{})
	frame := requestReachProbe(t, s, "the-real-token", &protocol.ReachProbe{
		Address: "127.0.0.1", Port: uint16(port), Nonce: testReachNonce, //nolint:gosec // a TCP port fits in uint16.
	})
	if got := reachStatus(frame); got != protocol.ReachProbeRefused {
		t.Fatalf("status = %q, want %q", got, protocol.ReachProbeRefused)
	}
}

// TestReachProbeRefusesOtherTargets: the relay never dials an address other
// than the requester's own source, so it cannot be used to scan third parties.
func TestReachProbeRefusesOtherTargets(t *testing.T) {
	s := startReachProbeRelay(t, Config{})
	var dials atomic.Int64
	s.reachProbes.dial = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("unexpected dial")
	}
	for _, probe := range []*protocol.ReachProbe{
		{Address: "203.0.113.9", Port: 32400, Nonce: testReachNonce},
		{Address: "127.0.0.1", Port: 0, Nonce: testReachNonce},
		{Address: "127.0.0.1", Port: 32400, Nonce: "short"},
		{Address: "127.0.0.1", Port: 32400, Nonce: "ZZ112233445566778899aabbccddeeff"},
		{Address: "home.relay.test", Port: 32400, Nonce: testReachNonce},
	} {
		if got := reachStatus(requestReachProbe(t, s, "the-real-token", probe)); got != protocol.ReachProbeTargetRefused {
			t.Fatalf("probe %+v status = %q, want %q", *probe, got, protocol.ReachProbeTargetRefused)
		}
	}
	if n := dials.Load(); n != 0 {
		t.Fatalf("relay dialed %d refused targets", n)
	}
}

func TestReachProbeIsRateLimited(t *testing.T) {
	target := startReachTarget(t)
	s := startReachProbeRelay(t, Config{})
	probe := &protocol.ReachProbe{Address: "127.0.0.1", Port: target.port(), Nonce: testReachNonce}
	if got := reachStatus(requestReachProbe(t, s, "the-real-token", probe)); got != protocol.ReachProbeConnected {
		t.Fatalf("first status = %q, want %q", got, protocol.ReachProbeConnected)
	}
	if got := reachStatus(requestReachProbe(t, s, "the-real-token", probe)); got != protocol.ReachProbeRateLimited {
		t.Fatalf("second status = %q, want %q", got, protocol.ReachProbeRateLimited)
	}
}

func TestReachProbeRequiresCarrierToken(t *testing.T) {
	target := startReachTarget(t)
	s := startReachProbeRelay(t, Config{})
	frame := requestReachProbe(t, s, "not-the-token", &protocol.ReachProbe{
		Address: "127.0.0.1", Port: target.port(), Nonce: testReachNonce,
	})
	if frame.Type != protocol.FrameError || frame.Error != "unauthorized" {
		t.Fatalf("reply = %+v, want unauthorized", frame)
	}
	if alpn, _ := target.seen(); len(alpn) != 0 {
		t.Fatalf("relay dialed for an unauthorized request")
	}
}

func TestReachProbeDisabledAnswersUnavailable(t *testing.T) {
	s := startReachProbeRelay(t, Config{DisableReachProbe: true})
	frame := requestReachProbe(t, s, "the-real-token", &protocol.ReachProbe{
		Address: "127.0.0.1", Port: 32400, Nonce: testReachNonce,
	})
	if got := reachStatus(frame); got != protocol.ReachProbeUnavailable {
		t.Fatalf("status = %q, want %q", got, protocol.ReachProbeUnavailable)
	}
}

// TestReachProbeTargetOnlyPublicSource: with the loopback seam off, the target
// must equal the source and be a public address.
func TestReachProbeTargetOnlyPublicSource(t *testing.T) {
	probe := func(addr string) *protocol.ReachProbe {
		return &protocol.ReachProbe{Address: addr, Port: 443, Nonce: testReachNonce}
	}
	cases := []struct {
		remote string
		target string
		ok     bool
	}{
		{"1.1.1.7:5000", "1.1.1.7", true},
		{"[::ffff:1.1.1.7]:5000", "1.1.1.7", true},
		{"[2606:4700:4700::1]:5000", "2606:4700:4700::1", true},
		{"198.51.100.7:5000", "198.51.100.7", false},
		{"[2001:db8::1]:5000", "2001:db8::1", false},
		{"1.1.1.7:5000", "1.1.1.8", false},
		{"10.0.0.2:5000", "10.0.0.2", false},
		{"127.0.0.1:5000", "127.0.0.1", false},
		{"100.64.1.2:5000", "100.64.1.2", false},
		{"169.254.1.2:5000", "169.254.1.2", false},
		{"[fd00::1]:5000", "fd00::1", false},
	}
	for _, tc := range cases {
		remote, err := net.ResolveTCPAddr("tcp", tc.remote)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := reachProbeTarget(remote, probe(tc.target), false); ok != tc.ok {
			t.Errorf("remote %s target %s ok = %v, want %v", tc.remote, tc.target, ok, tc.ok)
		}
	}
}

func TestReachProbeLimiterKeysByIdentityAndSource(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newReachProbeLimiter(10*time.Second, func() time.Time { return now })
	if !l.allow("carrier-1", "198.51.100.7/32") {
		t.Fatal("first probe refused")
	}
	if l.allow("carrier-1", "198.51.100.8/32") {
		t.Fatal("same identity from a new source admitted")
	}
	if l.allow("carrier-2", "198.51.100.7/32") {
		t.Fatal("same source with a new identity admitted")
	}
	now = now.Add(10 * time.Second)
	if !l.allow("carrier-1", "198.51.100.7/32") {
		t.Fatal("probe after the interval refused")
	}
}

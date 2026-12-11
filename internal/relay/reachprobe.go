package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/beamfall/relay/internal/protocol"
)

// Reachability dial-back (CORE-2030). A home server that mapped a port on its
// gateway cannot test that port from outside: dialing its own public address
// only proves the gateway loops the connection back (NAT hairpin). It asks the
// relay instead, over a one-shot SurfaceReachProbe hello authenticated by its
// ordinary carrier token. The relay dials the requested address and port and
// sends one TLS ClientHello whose only ALPN entry is the server's nonce; the
// server's listener recognises the nonce and aborts the handshake, so no
// certificate, request or library data is exchanged. The relay reports only
// whether the connection opened, never what it saw, and the server decides
// reachability by its own nonce.
//
// The relay is not a port scanner: it dials only the requesting connection's
// own source address, never a private, loopback or other non-public address
// (which would reach the relay's own network when it sits behind a NAT or
// proxy), and admits one probe per carrier identity and per source prefix in
// each reachProbeInterval, with at most reachProbeMaxInFlight in flight.

const (
	reachProbeTimeout     = 5 * time.Second
	reachProbeInterval    = 10 * time.Second
	reachProbeMaxInFlight = 16
	// reachProbeMaxTracked bounds each rate-limit map. Past it, a probe is
	// refused as rate limited until entries expire.
	reachProbeMaxTracked = 4096
	reachProbeNonceMin   = 16
	reachProbeNonceMax   = 64
)

type reachProbeDialFunc func(ctx context.Context, network, address string) (net.Conn, error)

type reachProber struct {
	dial         reachProbeDialFunc
	timeout      time.Duration
	allowPrivate bool // test seam: loopback targets in tests
	inFlight     chan struct{}
	limiter      *reachProbeLimiter
}

func newReachProber() *reachProber {
	var d net.Dialer
	return &reachProber{
		dial:     d.DialContext,
		timeout:  reachProbeTimeout,
		inFlight: make(chan struct{}, reachProbeMaxInFlight),
		limiter:  newReachProbeLimiter(reachProbeInterval, time.Now),
	}
}

// probe runs one dial-back for the carrier identity id on behalf of the
// connection from remote, and returns a protocol.ReachProbe* status.
func (p *reachProber) probe(ctx context.Context, remote net.Addr, id string, req *protocol.ReachProbe) string {
	target, ok := reachProbeTarget(remote, req, p.allowPrivate)
	if !ok {
		return protocol.ReachProbeTargetRefused
	}
	if !p.limiter.allow(id, sourcePrefix(remote)) {
		return protocol.ReachProbeRateLimited
	}
	select {
	case p.inFlight <- struct{}{}:
		defer func() { <-p.inFlight }()
	default:
		return protocol.ReachProbeUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	conn, err := p.dial(ctx, "tcp", target.String())
	if err != nil {
		return reachProbeDialStatus(err)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	// ServerName is the target IP: Go sends no SNI for an IP literal, and the
	// handshake never completes against a Beamfall listener, which aborts it.
	client := tls.Client(conn, &tls.Config{
		ServerName: target.Addr().String(),
		NextProtos: []string{protocol.ReachProbeALPNPrefix + req.Nonce},
		MinVersion: tls.VersionTLS12,
	})
	_ = client.HandshakeContext(ctx)
	return protocol.ReachProbeConnected
}

// reachProbeTarget validates req against the requesting connection's source
// address: the target must be that same address, public, with a non-zero
// port and a hex nonce of bounded length.
func reachProbeTarget(remote net.Addr, req *protocol.ReachProbe, allowPrivate bool) (netip.AddrPort, bool) {
	if req == nil || req.Port == 0 || !validReachNonce(req.Nonce) || remote == nil {
		return netip.AddrPort{}, false
	}
	want, err := netip.ParseAddr(req.Address)
	if err != nil || want.Zone() != "" {
		return netip.AddrPort{}, false
	}
	source, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	got := source.Addr().Unmap().WithZone("")
	want = want.Unmap()
	if got != want {
		return netip.AddrPort{}, false
	}
	if !allowPrivate && !publicReachTarget(want) {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(want, req.Port), true
}

var reachProbeSharedPrefix = netip.MustParsePrefix("100.64.0.0/10")

// publicReachTarget is false for any address that is not global unicast or
// that is private or carrier-grade NAT shared space.
func publicReachTarget(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	return !reachProbeSharedPrefix.Contains(a)
}

func validReachNonce(nonce string) bool {
	if len(nonce) < reachProbeNonceMin || len(nonce) > reachProbeNonceMax {
		return false
	}
	for i := 0; i < len(nonce); i++ {
		c := nonce[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func reachProbeDialStatus(err error) string {
	var netErr net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return protocol.ReachProbeRefused
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return protocol.ReachProbeTimeout
	default:
		return protocol.ReachProbeDialError
	}
}

// reachProbeLimiter admits one probe per key in each interval, keyed both by
// carrier identity and by source prefix.
type reachProbeLimiter struct {
	interval time.Duration
	now      func() time.Time

	mu       sync.Mutex
	byID     map[string]time.Time
	bySource map[string]time.Time
}

func newReachProbeLimiter(interval time.Duration, now func() time.Time) *reachProbeLimiter {
	return &reachProbeLimiter{
		interval: interval,
		now:      now,
		byID:     map[string]time.Time{},
		bySource: map[string]time.Time{},
	}
}

func (l *reachProbeLimiter) allow(id, source string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if !reachProbeAdmissible(l.byID, id, now) || !reachProbeAdmissible(l.bySource, source, now) {
		return false
	}
	next := now.Add(l.interval)
	l.byID[id] = next
	l.bySource[source] = next
	return true
}

// reachProbeAdmissible reports whether key may probe at now, pruning expired
// entries when the map is full.
func reachProbeAdmissible(m map[string]time.Time, key string, now time.Time) bool {
	if next, ok := m[key]; ok {
		return !now.Before(next)
	}
	if len(m) < reachProbeMaxTracked {
		return true
	}
	for k, next := range m {
		if !now.Before(next) {
			delete(m, k)
		}
	}
	return len(m) < reachProbeMaxTracked
}

// serveReachProbe answers an authenticated SurfaceReachProbe hello with one
// result frame. The caller closes the connection.
func (s *Server) serveReachProbe(ctx context.Context, rw protocol.FrameReadWriter, remote net.Addr, verified VerifiedCarrier) {
	status := s.reachProbes.probe(ctx, remote, verified.ID, verified.ReachProbe)
	if d, ok := rw.(interface{ SetDeadline(time.Time) error }); ok {
		_ = d.SetDeadline(time.Now().Add(s.carrierHandshakeT))
	}
	_ = protocol.WriteFrame(rw, protocol.Frame{
		Type:             protocol.FrameReachProbeResult,
		ReachProbeResult: &protocol.ReachProbeResult{Status: status},
	})
	if s.redactConnLogs {
		s.logger.Info("reach probe", "status", status)
	} else {
		s.logger.Info("reach probe", "id", verified.ID, "remote", remote, "status", status)
	}
}

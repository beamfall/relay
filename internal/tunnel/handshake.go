package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/quic-go/quic-go"

	"github.com/beamfall/relay/internal/protocol"
)

const (
	defaultCarrierDialTimeout         = 10 * time.Second
	defaultCarrierTLSHandshakeTimeout = 10 * time.Second
	defaultCarrierHelloTimeout        = 5 * time.Second
	defaultCarrierAckTimeout          = 5 * time.Second
	maxCarrierPhaseTimeout            = 30 * time.Second
	maxCarrierTotalTimeout            = 60 * time.Second
)

var errTunnelClientClosed = errors.New("tunnel client closed")

type carrierDialFunc func(context.Context, string, string) (net.Conn, error)
type carrierTLSHandshakeFunc func(context.Context, net.Conn, *tls.Config) (net.Conn, error)
type carrierQUICDialFunc func(context.Context, string) (quicCarrier, error)
type carrierQUICHandshakeFunc func(context.Context, quicCarrier, *tls.Config) error
type carrierHelloFunc func(context.Context, protocol.FrameReadWriter, []byte, helloOptions) error
type carrierAckFunc func(context.Context, protocol.FrameReadWriter) error

type quicCarrier interface {
	io.Closer
	Handshake(context.Context, *tls.Config) error
	OpenHandshakeStream(context.Context) (protocol.FrameReadWriter, error)
	Session() protocol.Session
}

type carrierAttempt struct {
	cancel    context.CancelFunc
	conn      io.Closer
	stopClose func() bool
}

type onceConn struct {
	net.Conn
	once sync.Once
	err  error
}

func (c *onceConn) Close() error {
	c.once.Do(func() { c.err = c.Conn.Close() })
	return c.err
}

func normalizeCarrierTimeouts(cfg *Config) error {
	values := []struct {
		name         string
		value        *time.Duration
		defaultValue time.Duration
	}{
		{"carrier dial timeout", &cfg.CarrierDialTimeout, defaultCarrierDialTimeout},
		{"carrier TLS handshake timeout", &cfg.CarrierTLSHandshakeTimeout, defaultCarrierTLSHandshakeTimeout},
		{"carrier Hello timeout", &cfg.CarrierHelloTimeout, defaultCarrierHelloTimeout},
		{"carrier Ack timeout", &cfg.CarrierAckTimeout, defaultCarrierAckTimeout},
	}
	total := time.Duration(0)
	for _, item := range values {
		if *item.value < 0 {
			return fmt.Errorf("%s must not be negative", item.name)
		}
		if *item.value == 0 {
			*item.value = item.defaultValue
		}
		if *item.value > maxCarrierPhaseTimeout {
			return fmt.Errorf("%s %s exceeds hard maximum %s", item.name, *item.value, maxCarrierPhaseTimeout)
		}
		if total > maxCarrierTotalTimeout-*item.value {
			return fmt.Errorf("carrier establishment timeout total exceeds hard maximum %s", maxCarrierTotalTimeout)
		}
		total += *item.value
	}
	return nil
}

func (c *Client) carrierTotalTimeout() time.Duration {
	return c.cfg.CarrierDialTimeout +
		c.cfg.CarrierTLSHandshakeTimeout +
		c.cfg.CarrierHelloTimeout +
		c.cfg.CarrierAckTimeout
}

func (c *Client) beginCarrierAttempt(parent context.Context, cacheCarrier bool) (*carrierAttempt, context.Context, error) {
	if err := normalizeCarrierTimeouts(&c.cfg); err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(parent, c.carrierTotalTimeout())
	attempt := &carrierAttempt{cancel: cancel}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.isClosed() {
		cancel()
		return nil, nil, errTunnelClientClosed
	}
	slot := &c.attempt
	if cacheCarrier {
		slot = &c.cacheAttempt
	}
	if *slot != nil {
		cancel()
		return nil, nil, errors.New("carrier establishment already in progress")
	}
	*slot = attempt
	return attempt, ctx, nil
}

func (c *Client) ownCarrierConn(ctx context.Context, attempt *carrierAttempt, conn io.Closer, cacheCarrier bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	slot, connSlot := &c.attempt, &c.conn
	if cacheCarrier {
		slot, connSlot = &c.cacheAttempt, &c.cacheConn
	}
	if *slot != attempt || c.isClosed() || ctx.Err() != nil {
		return contextError(ctx)
	}
	attempt.conn = conn
	attempt.stopClose = context.AfterFunc(ctx, func() { _ = conn.Close() })
	*connSlot = conn
	return nil
}

func (c *Client) activateCarrier(ctx context.Context, attempt *carrierAttempt, conn io.Closer, session protocol.Session, transport string, cacheCarrier bool) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if attempt.stopClose != nil && !attempt.stopClose() {
		return contextError(ctx)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	slot, connSlot, sessionSlot := &c.attempt, &c.conn, &c.session
	if cacheCarrier {
		slot, connSlot, sessionSlot = &c.cacheAttempt, &c.cacheConn, &c.cacheSession
	}
	if *slot != attempt || c.isClosed() || ctx.Err() != nil {
		return contextError(ctx)
	}
	*slot = nil
	*connSlot = conn
	*sessionSlot = session
	attempt.cancel()
	if !cacheCarrier {
		c.transport = transport
		c.broadcastLocked()
	}
	return nil
}

func (c *Client) abortCarrierAttempt(attempt *carrierAttempt, cacheCarrier bool) {
	attempt.cancel()
	if attempt.stopClose != nil {
		attempt.stopClose()
	}
	c.mu.Lock()
	slot, connSlot := &c.attempt, &c.conn
	if cacheCarrier {
		slot, connSlot = &c.cacheAttempt, &c.cacheConn
	}
	if *slot == attempt {
		*slot = nil
		if *connSlot == attempt.conn {
			*connSlot = nil
		}
	}
	c.broadcastLocked()
	c.mu.Unlock()
	if attempt.conn != nil {
		_ = attempt.conn.Close()
	}
}

func contextError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errTunnelClientClosed
}

// errCarrierRejected marks an answer from the relay that refuses the carrier.
// The automatic transport does not fall back on it: the relay was reached, and
// the TLS/TCP carrier would be refused for the same reason.
var errCarrierRejected = errors.New("relay rejected carrier")

// errQUICProbeTimeout is the cancellation cause of an automatic QUIC attempt
// that ran out of its budget.
var errQUICProbeTimeout = errors.New("quic carrier attempt timed out")

// tokenRefreshFunc obtains a new carrier token. nil means the token is static.
type tokenRefreshFunc func(context.Context) ([]byte, error)

// establishCarrier dials and registers the carrier and reports the transport
// it ended up on. With TransportAuto it tries QUIC first for a short budget and
// falls back to TLS/TCP (CORE-2283); refresh then supplies the token for the
// second registration, because the relay refuses a nonce it has seen.
func (c *Client) establishCarrier(ctx context.Context, attempt *carrierAttempt, token []byte, refresh tokenRefreshFunc, hello helloOptions, cacheCarrier bool) (io.Closer, protocol.Session, string, error) {
	if c.cfg.Transport == TransportQUIC {
		conn, session, err := c.dialQUIC(ctx, attempt, token, hello, cacheCarrier)
		return conn, session, TransportQUIC, err
	}
	// Start turns an unset transport into TransportAuto, so anything else here
	// is TransportTCP.
	fellBack := false
	if c.cfg.Transport == TransportAuto && !c.quicHeldOff() {
		conn, session, err := c.probeQUIC(ctx, attempt, token, hello, cacheCarrier)
		if err == nil {
			return conn, session, TransportQUIC, nil
		}
		if ctx.Err() != nil || relayAnsweredOverQUIC(err) {
			return nil, nil, "", err
		}
		c.logger.Warn("quic carrier unavailable, trying TLS/TCP", "relay", c.cfg.RelayAddr, "err", carrierLogError(err))
		fellBack = true
		if refresh != nil {
			if token, err = refresh(ctx); err != nil {
				return nil, nil, "", fmt.Errorf("load tunnel token: %w", err)
			}
		}
	}
	conn, session, err := c.dialTCP(ctx, attempt, token, hello, cacheCarrier)
	if err == nil && fellBack {
		// Only a relay that answers over TLS/TCP shows the QUIC path is what
		// failed. When neither answers the relay is down, and the next attempt
		// tries QUIC again.
		c.logger.Info("carrier connected over TLS/TCP after quic failed", "relay", c.cfg.RelayAddr, "retry_quic_after", c.holdOffQUIC())
	}
	return conn, session, TransportTCP, err
}

// relayAnsweredOverQUIC reports whether a failed QUIC attempt got an answer
// from the relay: a refusal frame, or the relay closing the connection. The
// relay closes right after it writes a refusal, and the close can overtake the
// frame, so both mean the same. TLS/TCP would be refused too.
func relayAnsweredOverQUIC(err error) bool {
	if errors.Is(err, errCarrierRejected) {
		return true
	}
	var closed *quic.ApplicationError
	return errors.As(err, &closed) && closed.Remote
}

// A peer can set the QUIC close reason. Preserve its numeric code for
// diagnostics without logging arbitrary text.
func carrierLogError(err error) error {
	var application *quic.ApplicationError
	if errors.As(err, &application) && application.Remote {
		return &quic.ApplicationError{Remote: true, ErrorCode: application.ErrorCode}
	}
	var transport *quic.TransportError
	if errors.As(err, &transport) && transport.Remote {
		return &quic.TransportError{Remote: true, ErrorCode: transport.ErrorCode, FrameType: transport.FrameType}
	}
	return err
}

// probeQUIC is one QUIC attempt bounded by the automatic transport's budget.
// On failure it leaves the attempt as it was before, ready for the TLS/TCP dial.
func (c *Client) probeQUIC(ctx context.Context, attempt *carrierAttempt, token []byte, hello helloOptions, cacheCarrier bool) (io.Closer, protocol.Session, error) {
	budget := c.quicProbeBudget
	if budget <= 0 {
		budget = autoQUICBudget
	}
	// Leave the TLS/TCP fallback at least half of what the attempt has left.
	if deadline, ok := ctx.Deadline(); ok {
		if half := time.Until(deadline) / 2; half < budget {
			budget = half
		}
	}
	// The probe context stays alive after a success: the carrier connection is
	// closed when it is cancelled, until activateCarrier takes that over. It
	// ends with the attempt's context.
	probeCtx, cancel := context.WithCancelCause(ctx)
	timer := time.AfterFunc(budget, func() { cancel(errQUICProbeTimeout) })
	conn, session, err := c.dialQUIC(probeCtx, attempt, token, hello, cacheCarrier)
	if err == nil && timer.Stop() {
		return conn, session, nil
	}
	timer.Stop()
	timedOut := context.Cause(probeCtx) == errQUICProbeTimeout
	cancel(nil)
	c.releaseAttemptConn(attempt, cacheCarrier)
	if timedOut && !relayAnsweredOverQUIC(err) {
		err = fmt.Errorf("no answer from the relay over quic within %s", budget)
	}
	return nil, nil, err
}

// releaseAttemptConn closes the connection a failed transport left on the
// attempt and clears it, so the attempt can own another one.
func (c *Client) releaseAttemptConn(attempt *carrierAttempt, cacheCarrier bool) {
	if attempt.stopClose != nil {
		attempt.stopClose()
		attempt.stopClose = nil
	}
	c.mu.Lock()
	connSlot := &c.conn
	if cacheCarrier {
		connSlot = &c.cacheConn
	}
	conn := attempt.conn
	attempt.conn = nil
	if conn != nil && *connSlot == conn {
		*connSlot = nil
	}
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (c *Client) quicHeldOff() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Before(c.quicHeldUntil)
}

// holdOffQUIC records a failed automatic QUIC attempt and returns how long
// QUIC is skipped for.
func (c *Client) holdOffQUIC() time.Duration {
	holdOff := c.quicHoldOff
	if holdOff <= 0 {
		holdOff = autoQUICHoldOff
	}
	c.mu.Lock()
	c.quicHeldUntil = time.Now().Add(holdOff)
	c.mu.Unlock()
	return holdOff
}

func (c *Client) dialTCP(ctx context.Context, attempt *carrierAttempt, token []byte, hello helloOptions, cacheCarrier bool) (io.Closer, protocol.Session, error) {
	dialCtx, cancel := context.WithTimeout(ctx, c.cfg.CarrierDialTimeout)
	dial := c.dialCarrier
	if dial == nil {
		dialer := net.Dialer{}
		dial = dialer.DialContext
	}
	raw, err := dial(dialCtx, "tcp", c.cfg.RelayAddr)
	dialContextErr := dialCtx.Err()
	cancel()
	if err != nil {
		return nil, nil, fmt.Errorf("connect relay carrier: %w", err)
	}
	conn := &onceConn{Conn: protocol.BoundUnsentBacklog(raw)}
	if dialContextErr != nil || ctx.Err() != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("connect relay carrier: %w", firstContextError(dialContextErr, ctx.Err()))
	}
	if err := c.ownCarrierConn(ctx, attempt, conn, cacheCarrier); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	tlsConf, err := relayTLSConfig(c.cfg.TLSConfig, c.cfg.RelayAddr)
	if err != nil {
		return nil, nil, err
	}

	tlsCtx, cancel := context.WithTimeout(ctx, c.cfg.CarrierTLSHandshakeTimeout)
	tlsHandshake := c.handshakeTLSCarrier
	if tlsHandshake == nil {
		tlsHandshake = handshakeTLS
	}
	secure, err := tlsHandshake(tlsCtx, conn, tlsConf)
	tlsContextErr := tlsCtx.Err()
	cancel()
	if err != nil {
		return nil, nil, fmt.Errorf("TLS handshake with relay carrier: %w", err)
	}
	if tlsContextErr != nil || ctx.Err() != nil {
		return nil, nil, fmt.Errorf("TLS handshake with relay carrier: %w", firstContextError(tlsContextErr, ctx.Err()))
	}
	if err := c.handshake(ctx, secure, token, hello); err != nil {
		return nil, nil, err
	}
	session, err := yamux.Client(secure, protocol.YamuxConfig(c.cfg.YamuxStreamWindowBytes))
	if err != nil {
		return nil, nil, fmt.Errorf("start yamux client: %w", err)
	}
	return conn, session, nil
}

func handshakeTLS(ctx context.Context, conn net.Conn, cfg *tls.Config) (net.Conn, error) {
	secure := tls.Client(conn, cfg)
	if err := secure.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return secure, nil
}

func relayTLSConfig(cfg *tls.Config, relayAddr string) (*tls.Config, error) {
	tlsConf := cfg.Clone()
	if tlsConf.ServerName == "" {
		host, _, err := net.SplitHostPort(relayAddr)
		if err != nil {
			return nil, fmt.Errorf("derive relay TLS server name: %w", err)
		}
		tlsConf.ServerName = host
	}
	return tlsConf, nil
}

func (c *Client) dialQUIC(ctx context.Context, attempt *carrierAttempt, token []byte, hello helloOptions, cacheCarrier bool) (io.Closer, protocol.Session, error) {
	tlsConf, err := relayTLSConfig(c.cfg.TLSConfig, c.cfg.RelayAddr)
	if err != nil {
		return nil, nil, err
	}
	if len(tlsConf.NextProtos) == 0 {
		tlsConf.NextProtos = []string{"beamfall-relay-carrier/1"}
	}

	dialCtx, cancel := context.WithTimeout(ctx, c.cfg.CarrierDialTimeout)
	dial := c.dialQUICCarrier
	if dial == nil {
		dial = dialQUICSocket
	}
	conn, err := dial(dialCtx, c.cfg.RelayAddr)
	dialContextErr := dialCtx.Err()
	cancel()
	if err != nil {
		return nil, nil, fmt.Errorf("connect relay quic carrier: %w", err)
	}
	if dialContextErr != nil || ctx.Err() != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("connect relay quic carrier: %w", firstContextError(dialContextErr, ctx.Err()))
	}
	if err := c.ownCarrierConn(ctx, attempt, conn, cacheCarrier); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	tlsCtx, cancel := context.WithTimeout(ctx, c.cfg.CarrierTLSHandshakeTimeout)
	handshake := c.handshakeQUICCarrier
	if handshake == nil {
		handshake = func(ctx context.Context, conn quicCarrier, cfg *tls.Config) error {
			return conn.Handshake(ctx, cfg)
		}
	}
	err = handshake(tlsCtx, conn, tlsConf)
	tlsContextErr := tlsCtx.Err()
	cancel()
	if err != nil {
		return nil, nil, fmt.Errorf("TLS handshake with relay quic carrier: %w", err)
	}
	if tlsContextErr != nil || ctx.Err() != nil {
		return nil, nil, fmt.Errorf("TLS handshake with relay quic carrier: %w", firstContextError(tlsContextErr, ctx.Err()))
	}

	helloCtx, cancel := context.WithTimeout(ctx, c.cfg.CarrierHelloTimeout)
	hsStream, err := conn.OpenHandshakeStream(helloCtx)
	if err != nil {
		cancel()
		return nil, nil, fmt.Errorf("open quic carrier handshake stream: %w", err)
	}
	if helloCtx.Err() != nil || ctx.Err() != nil {
		contextErr := firstContextError(helloCtx.Err(), ctx.Err())
		cancel()
		return nil, nil, fmt.Errorf("open quic carrier handshake stream: %w", contextErr)
	}
	err = c.writeCarrierHello(helloCtx, hsStream, token, hello)
	helloContextErr := helloCtx.Err()
	cancel()
	if err != nil {
		return nil, nil, err
	}
	if helloContextErr != nil || ctx.Err() != nil {
		return nil, nil, fmt.Errorf("write carrier hello: %w", firstContextError(helloContextErr, ctx.Err()))
	}
	ackCtx, cancel := context.WithTimeout(ctx, c.cfg.CarrierAckTimeout)
	err = c.readCarrierAck(ackCtx, hsStream, hello)
	ackContextErr := ackCtx.Err()
	cancel()
	if err != nil {
		return nil, nil, err
	}
	if ackContextErr != nil || ctx.Err() != nil {
		return nil, nil, fmt.Errorf("read carrier ack: %w", firstContextError(ackContextErr, ctx.Err()))
	}
	if closer, ok := hsStream.(io.Closer); ok {
		_ = closer.Close()
	}
	if canceler, ok := hsStream.(interface{ CancelRead(quic.StreamErrorCode) }); ok {
		canceler.CancelRead(0)
	}
	return conn, conn.Session(), nil
}

const defaultQUICFallbackDelay = 300 * time.Millisecond

type quicCandidate struct {
	network string
	remote  *net.UDPAddr
}

type quicSocketDialer struct {
	lookupPort    func(ctx context.Context, network, service string) (int, error)
	lookupIPAddr  func(ctx context.Context, host string) ([]net.IPAddr, error)
	listenPacket  func(ctx context.Context, network, address string) (net.PacketConn, error)
	dialQUIC      func(ctx context.Context, c net.PacketConn, addr net.Addr, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error)
	fallbackDelay time.Duration
}

var defaultQUICSocketDialer = quicSocketDialer{}

func (d quicSocketDialer) resolvePort(ctx context.Context, service string) (int, error) {
	if d.lookupPort != nil {
		return d.lookupPort(ctx, "udp", service)
	}
	return net.DefaultResolver.LookupPort(ctx, "udp", service)
}

func (d quicSocketDialer) resolveIPAddrs(ctx context.Context, host string) ([]net.IPAddr, error) {
	if d.lookupIPAddr != nil {
		return d.lookupIPAddr(ctx, host)
	}
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

func (d quicSocketDialer) openPacket(ctx context.Context, network string) (net.PacketConn, error) {
	if d.listenPacket != nil {
		return d.listenPacket(ctx, network, ":0")
	}
	return (&net.ListenConfig{}).ListenPacket(ctx, network, ":0")
}

// orderQUICCandidates deduplicates resolved IPs and interleaves address
// families (RFC 8305) so a dual-stack hostname tries the alternate family on
// its first fallback rather than exhausting every record of a broken family.
func orderQUICCandidates(addrs []net.IPAddr, port int) []quicCandidate {
	var primary, secondary []quicCandidate
	var primaryNetwork string
	seen := make([]quicCandidate, 0, len(addrs))
	for _, addr := range addrs {
		network := "udp6"
		ip := addr.IP
		zone := addr.Zone
		if ip4 := addr.IP.To4(); ip4 != nil {
			network = "udp4"
			ip = ip4
			zone = ""
		}
		dup := false
		for _, prev := range seen {
			if prev.network == network && prev.remote.Zone == zone && prev.remote.IP.Equal(ip) {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		cand := quicCandidate{
			network: network,
			remote:  &net.UDPAddr{IP: ip, Port: port, Zone: zone},
		}
		seen = append(seen, cand)
		if primaryNetwork == "" {
			primaryNetwork = network
		}
		if network == primaryNetwork {
			primary = append(primary, cand)
		} else {
			secondary = append(secondary, cand)
		}
	}
	ordered := make([]quicCandidate, 0, len(seen))
	for i := 0; i < len(primary) || i < len(secondary); i++ {
		if i < len(primary) {
			ordered = append(ordered, primary[i])
		}
		if i < len(secondary) {
			ordered = append(ordered, secondary[i])
		}
	}
	return ordered
}

type realQUICCarrier struct {
	candidates    []quicCandidate
	listenPacket  func(ctx context.Context, network, address string) (net.PacketConn, error)
	dialQUIC      func(ctx context.Context, c net.PacketConn, addr net.Addr, tlsConf *tls.Config, conf *quic.Config) (*quic.Conn, error)
	fallbackDelay time.Duration

	mu              sync.Mutex
	prebound        net.PacketConn
	packet          net.PacketConn
	conn            *quic.Conn
	closeConn       func() error
	cancelHandshake context.CancelFunc
	closed          bool
	once            sync.Once
	err             error
}

func dialQUICSocket(ctx context.Context, address string) (quicCarrier, error) {
	return defaultQUICSocketDialer.dial(ctx, address)
}

func (d quicSocketDialer) dial(ctx context.Context, address string) (quicCarrier, error) {
	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := d.resolvePort(ctx, service)
	if err != nil {
		return nil, err
	}
	addrs, err := d.resolveIPAddrs(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errors.New("relay address resolved to no IPs")
	}
	candidates := orderQUICCandidates(addrs, port)
	var (
		prebound      net.PacketConn
		preboundIdx   = -1
		failedNetwork = make(map[string]error)
		firstBindErr  error
	)
	for i, cand := range candidates {
		if _, failed := failedNetwork[cand.network]; failed {
			continue
		}
		packet, err := d.openPacket(ctx, cand.network)
		if err != nil {
			if ctx.Err() != nil {
				return nil, err
			}
			failedNetwork[cand.network] = err
			if firstBindErr == nil {
				firstBindErr = err
			}
			continue
		}
		prebound = packet
		preboundIdx = i
		break
	}
	if prebound == nil {
		return nil, firstBindErr
	}
	bindable := make([]quicCandidate, 0, len(candidates)-preboundIdx)
	for _, cand := range candidates[preboundIdx:] {
		if _, failed := failedNetwork[cand.network]; failed {
			continue
		}
		bindable = append(bindable, cand)
	}
	return &realQUICCarrier{
		candidates:    bindable,
		listenPacket:  d.listenPacket,
		dialQUIC:      d.dialQUIC,
		fallbackDelay: d.fallbackDelay,
		prebound:      prebound,
	}, nil
}

func (q *realQUICCarrier) openPacket(ctx context.Context, network string) (net.PacketConn, error) {
	if q.listenPacket != nil {
		return q.listenPacket(ctx, network, ":0")
	}
	return (&net.ListenConfig{}).ListenPacket(ctx, network, ":0")
}

func (q *realQUICCarrier) dial(ctx context.Context, packet net.PacketConn, remote net.Addr, cfg *tls.Config) (*quic.Conn, error) {
	// Negotiate faster loss detection on outbound carriers only. A quiet
	// backend stays connected through transport keepalives.
	quicCfg := protocol.QUICConfig()
	quicCfg.MaxIdleTimeout = 8 * time.Second
	quicCfg.KeepAlivePeriod = 2 * time.Second
	if q.dialQUIC != nil {
		return q.dialQUIC(ctx, packet, remote, cfg, quicCfg)
	}
	return quic.Dial(ctx, packet, remote, cfg, quicCfg)
}

func (q *realQUICCarrier) stepDelay(ctx context.Context, remainingCandidates int) time.Duration {
	delay := q.fallbackDelay
	if delay <= 0 {
		delay = defaultQUICFallbackDelay
	}
	if deadline, ok := ctx.Deadline(); ok && remainingCandidates > 0 {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0
		}
		if share := remaining / time.Duration(remainingCandidates); share < delay {
			delay = share
		}
	}
	return delay
}

func (q *realQUICCarrier) installConn(ctx context.Context, conn *quic.Conn, packet net.PacketConn) error {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		if conn != nil {
			_ = conn.CloseWithError(0, "")
		}
		if packet != nil {
			_ = packet.Close()
		}
		return contextError(ctx)
	}
	q.conn = conn
	q.packet = packet
	if conn != nil {
		q.closeConn = func() error { return conn.CloseWithError(0, "") }
	}
	q.mu.Unlock()
	return nil
}

type quicDialResult struct {
	conn   *quic.Conn
	packet net.PacketConn
	err    error
}

func (q *realQUICCarrier) Handshake(ctx context.Context, cfg *tls.Config) error {
	if len(q.candidates) == 0 {
		return errors.New("no QUIC carrier addresses to dial")
	}
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return contextError(ctx)
	}
	prebound := q.prebound
	q.prebound = nil
	dialCtx, cancel := context.WithCancel(ctx)
	q.cancelHandshake = cancel
	q.mu.Unlock()

	defer func() {
		cancel()
		q.mu.Lock()
		q.cancelHandshake = nil
		q.mu.Unlock()
	}()

	if len(q.candidates) == 1 {
		packet := prebound
		if packet == nil {
			var err error
			packet, err = q.openPacket(dialCtx, q.candidates[0].network)
			if err != nil {
				return err
			}
		}
		conn, err := q.dial(dialCtx, packet, q.candidates[0].remote, cfg)
		if err != nil {
			_ = packet.Close()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		return q.installConn(ctx, conn, packet)
	}

	return q.handshakeMulti(ctx, dialCtx, cancel, cfg, prebound)
}

func (q *realQUICCarrier) handshakeMulti(ctx, dialCtx context.Context, cancel context.CancelFunc, cfg *tls.Config, prebound net.PacketConn) error {
	if dialCtx.Err() != nil {
		if prebound != nil {
			_ = prebound.Close()
		}
		return contextError(ctx)
	}
	results := make(chan quicDialResult, len(q.candidates))
	inFlight := 0
	nextIdx := 0
	var firstErr error

	startNext := func() {
		idx := nextIdx
		nextIdx++
		cand := q.candidates[idx]
		var pkt net.PacketConn
		if idx == 0 {
			pkt = prebound
			prebound = nil
		}
		inFlight++
		attemptTLS := cfg.Clone()
		go func() {
			if pkt == nil {
				var err error
				pkt, err = q.openPacket(dialCtx, cand.network)
				if err != nil {
					results <- quicDialResult{err: err}
					return
				}
			}
			conn, err := q.dial(dialCtx, pkt, cand.remote, attemptTLS)
			if err != nil {
				_ = pkt.Close()
				results <- quicDialResult{err: err}
				return
			}
			results <- quicDialResult{conn: conn, packet: pkt}
		}()
	}

	drainRemaining := func() {
		cancel()
		for inFlight > 0 {
			res := <-results
			inFlight--
			if res.conn != nil {
				_ = res.conn.CloseWithError(0, "")
			}
			if res.packet != nil {
				_ = res.packet.Close()
			}
		}
	}

	startNext()
	for inFlight > 0 || nextIdx < len(q.candidates) {
		var timer *time.Timer
		var timerC <-chan time.Time
		if nextIdx < len(q.candidates) {
			delay := q.stepDelay(dialCtx, len(q.candidates)-nextIdx+1)
			timer = time.NewTimer(delay)
			timerC = timer.C
		}
		select {
		case res := <-results:
			if timer != nil {
				timer.Stop()
			}
			inFlight--
			if res.err == nil {
				drainRemaining()
				return q.installConn(ctx, res.conn, res.packet)
			}
			if firstErr == nil {
				firstErr = res.err
			}
			if nextIdx < len(q.candidates) && dialCtx.Err() == nil {
				startNext()
			}
		case <-timerC:
			if nextIdx < len(q.candidates) && dialCtx.Err() == nil {
				startNext()
			}
		case <-dialCtx.Done():
			if timer != nil {
				timer.Stop()
			}
			drainRemaining()
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return contextError(ctx)
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if firstErr != nil {
		return firstErr
	}
	return contextError(ctx)
}

func (q *realQUICCarrier) OpenHandshakeStream(ctx context.Context) (protocol.FrameReadWriter, error) {
	q.mu.Lock()
	conn := q.conn
	q.mu.Unlock()
	if conn == nil {
		return nil, errors.New("QUIC handshake is incomplete")
	}
	return conn.OpenStreamSync(ctx)
}

func (q *realQUICCarrier) Session() protocol.Session {
	q.mu.Lock()
	defer q.mu.Unlock()
	return &ownedQUICSession{
		Session: protocol.NewQUICSession(q.conn),
		close:   q.Close,
	}
}

func (q *realQUICCarrier) Close() error {
	q.once.Do(func() {
		q.mu.Lock()
		q.closed = true
		closeQUIC := q.closeConn
		packet := q.packet
		prebound := q.prebound
		q.prebound = nil
		cancelHandshake := q.cancelHandshake
		q.mu.Unlock()
		if cancelHandshake != nil {
			cancelHandshake()
		}
		var closeQUICErr, packetErr, preboundErr error
		if closeQUIC != nil {
			closeQUICErr = closeQUIC()
		}
		if packet != nil {
			packetErr = packet.Close()
		}
		if prebound != nil {
			preboundErr = prebound.Close()
		}
		q.err = errors.Join(closeQUICErr, packetErr, preboundErr)
	})
	return q.err
}

type ownedQUICSession struct {
	protocol.Session
	close func() error
}

func (s *ownedQUICSession) Close() error {
	return s.close()
}

type helloOptions struct {
	surface              string
	cacheProtocolVersion int
	cacheVerificationKey []byte
}

func (c *Client) handshake(ctx context.Context, rw protocol.FrameReadWriter, token []byte, opts helloOptions) error {
	helloCtx, cancel := context.WithTimeout(ctx, c.cfg.CarrierHelloTimeout)
	err := c.writeCarrierHello(helloCtx, rw, token, opts)
	helloContextErr := helloCtx.Err()
	cancel()
	if err != nil {
		return err
	}
	if helloContextErr != nil || ctx.Err() != nil {
		return fmt.Errorf("write carrier hello: %w", firstContextError(helloContextErr, ctx.Err()))
	}
	ackCtx, cancel := context.WithTimeout(ctx, c.cfg.CarrierAckTimeout)
	err = c.readCarrierAck(ackCtx, rw, opts)
	ackContextErr := ackCtx.Err()
	cancel()
	if err != nil {
		return err
	}
	if ackContextErr != nil || ctx.Err() != nil {
		return fmt.Errorf("read carrier ack: %w", firstContextError(ackContextErr, ctx.Err()))
	}
	return nil
}

func (c *Client) writeCarrierHello(ctx context.Context, rw protocol.FrameReadWriter, token []byte, opts helloOptions) error {
	if c.writeHelloCarrier != nil {
		return c.writeHelloCarrier(ctx, rw, token, opts)
	}
	return c.writeHello(ctx, rw, token, opts)
}

func (c *Client) readCarrierAck(ctx context.Context, rw protocol.FrameReadWriter, opts helloOptions) error {
	if c.readAckCarrier != nil {
		return c.readAckCarrier(ctx, rw)
	}
	return c.readAck(ctx, rw, opts)
}

func (c *Client) writeHello(ctx context.Context, rw protocol.FrameReadWriter, token []byte, opts helloOptions) error {
	hello := &protocol.Hello{Version: protocol.Version, Token: token, Hostnames: c.cfg.Hostnames}
	if opts.surface == protocol.SurfaceCache {
		hello.Surface = protocol.SurfaceCache
		hello.CacheProtocolVersion = opts.cacheProtocolVersion
		hello.CacheVerificationKey = opts.cacheVerificationKey
	}
	if err := writeFrameWithDeadline(ctx, rw, c.cfg.CarrierHelloTimeout, protocol.Frame{Type: protocol.FrameHello, Hello: hello}); err != nil {
		return fmt.Errorf("write carrier hello: %w", err)
	}
	return nil
}

func (c *Client) readAck(ctx context.Context, rw protocol.FrameReadWriter, opts helloOptions) error {
	frame, err := readFrameWithDeadline(ctx, rw, c.cfg.CarrierAckTimeout)
	if err != nil {
		return fmt.Errorf("read carrier ack: %w", err)
	}
	if frame.Type != protocol.FrameAck || frame.Ack == nil {
		if frame.Type == protocol.FrameError {
			switch frame.Error {
			case "unauthorized", "invalid hello", "over capacity":
				return fmt.Errorf("%w: %s", errCarrierRejected, frame.Error)
			default:
				return errCarrierRejected
			}
		}
		return fmt.Errorf("%w: malformed Ack", errCarrierRejected)
	}
	// Ack.Version is informational. Cache registration separately confirms the
	// dedicated surface and the cache protocol version offered in the Hello.
	ack := frame.Ack
	if opts.surface == protocol.SurfaceCache {
		if ack.Surface != protocol.SurfaceCache || ack.CacheProtocolVersion != opts.cacheProtocolVersion {
			return fmt.Errorf("%w: Ack did not confirm the requested cache protocol", errCarrierRejected)
		}
	} else if (ack.Surface != "" && ack.Surface != protocol.SurfacePassthrough) || ack.CacheProtocolVersion != 0 {
		return fmt.Errorf("%w: Ack did not confirm the passthrough surface", errCarrierRejected)
	}
	if len(ack.Hostnames) == 0 {
		return fmt.Errorf("%w: no requested hostname was accepted", errCarrierRejected)
	}
	requested := make(map[string]struct{}, len(c.cfg.Hostnames))
	for _, host := range c.cfg.Hostnames {
		if normalized := normalizeAckHostname(host); normalized != "" {
			requested[normalized] = struct{}{}
		}
	}
	for _, host := range ack.Hostnames {
		if _, ok := requested[normalizeAckHostname(host)]; !ok {
			return fmt.Errorf("%w: Ack named an unrequested hostname", errCarrierRejected)
		}
	}
	return nil
}

// Hostname normalization matches Relay registration and token verification.
func normalizeAckHostname(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

type deadlineReadWriter interface {
	protocol.FrameReadWriter
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

func writeFrameWithDeadline(ctx context.Context, rw protocol.FrameReadWriter, timeout time.Duration, frame protocol.Frame) error {
	deadlined, ok := rw.(deadlineReadWriter)
	if !ok {
		return errors.New("carrier stream does not support deadlines")
	}
	deadline := phaseDeadline(ctx, timeout)
	if err := deadlined.SetWriteDeadline(deadline); err != nil {
		return err
	}
	err := protocol.WriteFrame(deadlined, frame)
	_ = deadlined.SetWriteDeadline(time.Time{})
	if err != nil {
		return err
	}
	return contextErrorIfDone(ctx)
}

func readFrameWithDeadline(ctx context.Context, rw protocol.FrameReadWriter, timeout time.Duration) (protocol.Frame, error) {
	deadlined, ok := rw.(deadlineReadWriter)
	if !ok {
		return protocol.Frame{}, errors.New("carrier stream does not support deadlines")
	}
	deadline := phaseDeadline(ctx, timeout)
	if err := deadlined.SetReadDeadline(deadline); err != nil {
		return protocol.Frame{}, err
	}
	frame, err := protocol.ReadFrame(deadlined)
	_ = deadlined.SetReadDeadline(time.Time{})
	if err != nil {
		return protocol.Frame{}, err
	}
	return frame, contextErrorIfDone(ctx)
}

func phaseDeadline(ctx context.Context, timeout time.Duration) time.Time {
	deadline := time.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		return contextDeadline
	}
	return deadline
}

func contextErrorIfDone(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}

func firstContextError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return errTunnelClientClosed
}

func passthroughHello() helloOptions {
	return helloOptions{surface: protocol.SurfacePassthrough}
}

func (c *Client) cacheHello(key []byte) helloOptions {
	return helloOptions{
		surface:              protocol.SurfaceCache,
		cacheProtocolVersion: protocol.CacheProtocolVersion,
		cacheVerificationKey: key,
	}
}

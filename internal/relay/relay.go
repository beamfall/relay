package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/beamfall/relay/internal/cache"
	"github.com/beamfall/relay/internal/config"
	"github.com/beamfall/relay/internal/protocol"
	"github.com/beamfall/relay/internal/sni"
)

type quicListener interface {
	Accept(context.Context) (*quic.Conn, error)
	Addr() net.Addr
	Close() error
}

const (
	acceptRetryInitialDelay = 5 * time.Millisecond
	acceptRetryMaxDelay     = time.Second
	// publicRejectLogSampleInterval bounds how often the relay logs a repeated
	// "public rejected" or refused-carrier Warn for the same reason, mirroring
	// FairUseConfig's default LogSampleInterval (fairuse.go) so a scan/flood
	// hitting one rejection reason cannot spam the log at one line per
	// connection.
	publicRejectLogSampleInterval = time.Minute

	// DefaultMaxCarrierConns is the default authenticated-carrier cap: about
	// 128 home servers, each briefly holding two carriers during rotation.
	DefaultMaxCarrierConns = 256
	// DefaultMaxPendingCarrierConns is the default cap on carrier connections
	// that have not yet authenticated.
	DefaultMaxPendingCarrierConns = 64
	// DefaultMaxPendingCarrierConnsPerSource is the default cap on
	// unauthenticated carrier connections from one IPv4 /32 or IPv6 /64.
	DefaultMaxPendingCarrierConnsPerSource = 8
	// DefaultCarrierHandshakeTimeout is how long an unauthenticated carrier
	// connection may take to send its hello. A carrier sends it as soon as it
	// connects, so a few seconds covers a slow link.
	DefaultCarrierHandshakeTimeout = 5 * time.Second
)

// DefaultMaxCarriersPerID is the default per-verified-ID live carrier cap.
const DefaultMaxCarriersPerID = 4

func (s *Server) carrierCap() int {
	if s.maxCarriersPerID <= 0 {
		return DefaultMaxCarriersPerID
	}
	return s.maxCarriersPerID
}

// acquireCarrierSlot admits c unless its identity already has the cap of
// carriers that are not superseded. Superseded carriers are bounded by
// retireDrainingCarriers instead, so they cannot refuse a renewal.
func (s *Server) acquireCarrierSlot(c *carrier) bool {
	s.carrierIDSlotsMu.Lock()
	defer s.carrierIDSlotsMu.Unlock()
	live := 0
	for _, held := range s.carrierIDSlots[c.id] {
		if !held.isDraining() {
			live++
		}
	}
	if live >= s.carrierCap() {
		return false
	}
	if s.carrierIDSlots == nil {
		s.carrierIDSlots = make(map[string][]*carrier)
	}
	s.carrierIDSlots[c.id] = append(s.carrierIDSlots[c.id], c)
	return true
}

func (s *Server) releaseCarrierSlot(c *carrier) {
	s.carrierIDSlotsMu.Lock()
	defer s.carrierIDSlotsMu.Unlock()
	held := slices.DeleteFunc(s.carrierIDSlots[c.id], func(other *carrier) bool { return other == c })
	if len(held) == 0 {
		delete(s.carrierIDSlots, c.id)
		return
	}
	s.carrierIDSlots[c.id] = held
}

// retireDrainingCarriers closes id's oldest superseded carriers while more than
// the cap of them still hold streams. One with no stream left closes by itself.
func (s *Server) retireDrainingCarriers(id string) {
	s.carrierIDSlotsMu.Lock()
	var holding []*carrier
	for _, c := range s.carrierIDSlots[id] {
		if c.holdsDrainingStreams() {
			holding = append(holding, c)
		}
	}
	retire := holding[:max(0, len(holding)-s.carrierCap())]
	s.carrierIDSlotsMu.Unlock()
	for _, c := range retire {
		s.logger.Warn("superseded carrier retired", "reason", "draining_carrier_cap")
		_ = c.session.Close()
	}
}

type Config struct {
	PublicAddr  string
	CarrierAddr string
	// QUICAddr is the UDP address for the ADR-0018 §1 v2 QUIC carrier listener.
	// Empty disables it: the relay serves only the v1 TLS/TCP+yamux carrier.
	// Both listeners can run at once so carriers migrate independently.
	QUICAddr  string
	AdminAddr string
	// AdminAllowPublic opts in to binding AdminAddr to a non-loopback,
	// non-private address (SECREV-RELAY-5). Without it, Start refuses to run
	// when AdminAddr classifies as public.
	AdminAllowPublic bool
	// AdminMetricsToken is the operator-set bearer credential that guards
	// /metrics when AdminAddr binds a non-loopback interface (ADR-0146 §5). A
	// loopback bind serves /metrics unauthenticated (unchanged posture); a
	// non-loopback bind with an empty token is refused at Start (fail-closed) —
	// the richer observability surface is never exposed off-host without a
	// credential. The token is compared in constant time. /healthz and /readyz
	// remain unauthenticated liveness/readiness probes regardless.
	AdminMetricsToken string
	// TracerProvider supplies the OpenTelemetry tracer for the metadata-only
	// mint→relay span (ADR-0146 §7). Nil selects a no-op provider: default-off,
	// local-first (Invariant #5, ADR-0146 §3) — no exporter runs, nothing is
	// written off-process. The operator wires a real provider to opt in.
	TracerProvider   trace.TracerProvider
	CarrierTLSConfig *tls.Config
	TokenVerifier    TokenVerifier
	StreamCap        int
	RateBytesPerSec  int64
	RateBurstBytes   int64
	FairUse          FairUseConfig
	Logger           *slog.Logger
	// RedactConnectionLogs omits public remote address, SNI hostname, and
	// carrier id from connection logs. Nil defaults to true.
	RedactConnectionLogs *bool
	// MaxPublicConns bounds the number of concurrently-handled public
	// connections across all carriers. Over the cap, accepts are immediately
	// closed so a connection flood cannot exhaust goroutines/FDs. <=0 uses a
	// default.
	MaxPublicConns int
	// MaxPublicConnsPerIP bounds the number of concurrently-handled public
	// connections from one IPv4 /32 or IPv6 /64 (defense-in-depth,
	// SECREV-RELAY-9).
	// A partial-record flood — TCP-connect then dribble ClientHello bytes — can
	// otherwise hold a public slot for the whole PublicPeekTimeout window; without
	// a per-IP cap one source could occupy the entire MaxPublicConns pool and
	// starve legitimate clients. Over the per-IP cap the accept is closed
	// immediately. <=0 uses a default; set very high to effectively disable.
	MaxPublicConnsPerIP int
	// MaxStreamsPerIPPerCarrier bounds concurrent relayed streams from one
	// source prefix to one carrier. This prevents one source from consuming a
	// carrier's full StreamCap while leaving other carriers unaffected. <=0 uses
	// one quarter of StreamCap, with a minimum of one.
	MaxStreamsPerIPPerCarrier int
	// MaxStreamsPerIP bounds concurrent stream memory slots held by one source
	// prefix (IPv4 /32 or IPv6 /64) across all carriers. This prevents a single
	// source targeting multiple carriers from exhausting the relay-wide stream
	// memory budget. <=0 uses StreamMemoryPerSourceLimit(streamLimit) (one
	// quarter of streamLimit, minimum one); set very high to effectively disable.
	MaxStreamsPerIP int
	// MaxCarriersPerID bounds the carriers one verified carrier ID may hold
	// that are not superseded, and separately the superseded ones that still
	// hold streams (the oldest is closed beyond that). <=0 uses
	// DefaultMaxCarriersPerID.
	MaxCarriersPerID int
	// PublicPeekTimeout bounds how long the public listener waits to read a
	// client's TLS ClientHello (for SNI-blind routing) before reaping the
	// connection. A shorter deadline shrinks the window a partial-record flood
	// can pin a public slot. <=0 uses a default.
	PublicPeekTimeout time.Duration
	// MaxCarrierConns bounds authenticated carrier sessions. A connection takes
	// one of these slots only after its token verifies, so unauthenticated
	// connections can never refuse a valid carrier; over the cap an
	// authenticated carrier is refused with an "over capacity" error frame.
	// Core opens a replacement carrier every two minutes and the superseded one
	// stays until its streams drain, so each home server usually holds two
	// slots: size this for at least twice the number of home servers. Long
	// streams can keep up to 2*MaxCarriersPerID slots per home server. <=0 uses a default
	// (256, about 128 home servers).
	MaxCarrierConns int
	// MaxPendingCarrierConns bounds carrier connections that have not yet
	// authenticated: those waiting out a handshake backoff and those in the
	// handshake itself. Over it accepts are closed immediately so a flood on
	// the carrier port cannot exhaust goroutines/FDs. <=0 uses a default (64).
	MaxPendingCarrierConns int
	// MaxPendingCarrierConnsPerSource bounds pending carrier connections from
	// one source (IPv4 /32, IPv6 /64), so one source cannot hold the whole
	// pending budget. Over it accepts are closed immediately. <=0 uses a
	// default (8).
	MaxPendingCarrierConnsPerSource int
	// CarrierCertificateNotAfter reports the expiry of the carrier certificate
	// in use, for metrics. Optional.
	CarrierCertificateNotAfter func() time.Time
	// CarrierHandshakeTimeout bounds how long the server waits for the first
	// carrier frame and its token verification. <=0 uses a default.
	CarrierHandshakeTimeout time.Duration
	// listenCarrier replaces net.Listen for the TCP carrier listener. It is an
	// in-package test seam (nil in production) that lets tests present distinct
	// source addresses over loopback.
	listenCarrier func(network, address string) (net.Listener, error)
	// quicRefusalLinger replaces the quicRefusalLinger constant. It is a test
	// seam (zero in production) that lets a test hold a refused carrier open
	// until it has read the refusal, however slow the machine is.
	quicRefusalLinger time.Duration
	// ShutdownGrace bounds how long shutdown waits for in-flight relayed
	// streams to finish before force-closing carrier sessions. On shutdown the
	// public listener is closed first (no new connections accepted), then active
	// streams are given up to this window to drain. Zero means immediate
	// force-close (the pre-drain behaviour). Negative is treated as zero.
	ShutdownGrace time.Duration
	// ExpiredSessionDrain is the additional time a superseded carrier may stay
	// open after its token expires so streams already assigned to it can finish.
	// New streams route to the replacement immediately. Unsuperseded carriers
	// still close at token expiry. Negative values are treated as zero.
	ExpiredSessionDrain time.Duration
	// SupersededStreamMaxAge is how long past its own token expiry a superseded
	// carrier may keep its existing streams while a live carrier of the same
	// identity still holds one of its hostnames. Core rotates carriers well
	// inside the token TTL, so this lets a long relayed connection outlive the
	// token that admitted its carrier. When no live same-identity carrier
	// remains, ExpiredSessionDrain applies from that moment. Zero (the default)
	// disables the extension; negative values are treated as zero.
	SupersededStreamMaxAge time.Duration
	// YamuxStreamWindowBytes overrides the v1 (TLS/TCP+yamux) carrier's
	// per-stream flow-control window. <=0 uses
	// protocol.DefaultYamuxStreamWindowBytes (4 MiB). The tunnel client MUST be
	// configured with the same value, since yamux requires both ends of a
	// session to agree on window size.
	YamuxStreamWindowBytes int
	// ClientWriteStallTimeout closes a relayed stream whose public client
	// accepts no bytes for this long while the relay holds data for it. Any
	// progress restarts it, and a stream with nothing to send is not affected.
	// <=0 uses DefaultClientWriteStallTimeout.
	ClientWriteStallTimeout time.Duration
	// StreamMemoryBudgetBytes bounds the memory relayed streams can buffer in
	// total. A client that reads slowly or not at all lets the home fill one
	// carrier stream window in the relay, so the relay carries at most this
	// budget divided by one stream's worst-case cost (StreamMemoryStreamLimit)
	// streams at once. Startup requires room for one stream. Size the process memory limit to
	// at least this plus StreamMemoryHeadroomBytes. <=0 uses
	// DefaultStreamMemoryBudgetBytes.
	StreamMemoryBudgetBytes int64
	// CacheCarrierEnabled opts in to accepting carriers registering
	// protocol.SurfaceCache. Disabled by default so relayd refuses the
	// unshipped Media Cache carrier surface until it is wired and served.
	CacheCarrierEnabled bool
	// DisableReachProbe refuses protocol.SurfaceReachProbe hellos: the
	// reachability dial-back to a carrier's own mapped port (CORE-2030).
	// Enabled by default; it dials only the requester's own public source
	// address, rate limited per carrier identity and per source.
	DisableReachProbe bool
}

type Server struct {
	publicListener         net.Listener
	carrierListener        net.Listener
	quicListener           quicListener // nil when QUICAddr is unset
	adminListener          net.Listener
	adminServer            *http.Server
	registry               *registry
	cacheKeys              *cacheKeyRegistry
	cacheCarriers          *cacheCarrierRegistry
	verifier               TokenVerifier
	streamCap              int
	maxCarriersPerID       int
	carrierIDSlotsMu       sync.Mutex
	carrierIDSlots         map[string][]*carrier
	rateBytes              int64
	rateBurst              int64
	fairUse                *fairUseLimiter
	handshakeThrottle      *handshakeThrottle
	logger                 *slog.Logger
	redactConnLogs         bool
	metrics                metrics
	acceptRetries          atomic.Int64
	readiness              *relayReadinessState
	publicSlots            chan struct{} // semaphore bounding concurrent public conns
	carrierAdmissions      chan struct{} // semaphore bounding unauthenticated (pending) carrier conns
	quicHandshakes         chan struct{} // bounds unfinished QUIC handshakes in total
	quicHandshakesPerIP    *perIPLimiter // bounds unfinished QUIC handshakes per IPv4 /32 or IPv6 /64
	carrierPendingPerIP    *perIPLimiter // bounds pending carrier conns per IPv4 /32 or IPv6 /64
	pendingMu              sync.Mutex    // guards pendingCarriers and pendingSeq
	pendingCarriers        map[*pendingCarrier]struct{}
	pendingSeq             uint64
	carrierSlots           chan struct{}         // semaphore bounding authenticated carrier sessions
	publicPerIP            *perIPLimiter         // bounds public conns per IPv4 /32 or IPv6 /64
	publicPerCarrier       *sourceCarrierLimiter // bounds streams per source prefix and carrier
	identityStreams        *perIPLimiter         // bounds streams per carrier identity, across its live and superseded carriers
	streamPerIP            *perIPLimiter         // bounds streamSlots per IPv4 /32 or IPv6 /64 across all carriers
	streamSlots            chan struct{}         // semaphore bounding relayed streams to the stream memory budget
	clientWriteStallT      time.Duration         // closes a stream whose public client accepts no bytes this long
	publicPeekT            time.Duration         // TLS ClientHello peek deadline (SNI-blind routing)
	carrierHandshakeT      time.Duration
	quicRefusalLinger      time.Duration // test seam; zero uses the constant
	streamMu               sync.Mutex
	streamDraining         bool
	streamWG               sync.WaitGroup // tracks in-flight relayed public streams (for drain)
	shutdownGrace          time.Duration
	expiredSessionDrain    time.Duration
	supersededMaxAge       time.Duration
	supersededPoll         time.Duration      // how often an expired superseded carrier rechecks for a live successor
	cancelInternal         context.CancelFunc // cancels internalCtx; unblocks accept-loop backoff sleeps on Close
	closeOnce              sync.Once
	wg                     sync.WaitGroup
	yamuxStreamWindowBytes int
	cacheCarrierEnabled    bool
	reachProbes            *reachProber // nil when DisableReachProbe is set
	tracer                 trace.Tracer // metadata-only mint→relay span (ADR-0146 §7); no-op unless operator opts in
	publicRejectLog        *publicRejectSampler
	carrierRejectLog       *publicRejectSampler
}

// publicRejectSampler rate-limits repeated "public rejected" Warn logs per
// rejection reason, the same sample-and-reset approach tunnelUsage.
// shouldLogRefusal (fairuse.go) uses for fair-use refusals. handlePublicConn's
// other rejection paths have no per-tunnel usage tracker to sample against, so
// this samples per reason instead; the reason is always one of a small fixed
// set of call-site labels, so the tracked map stays bounded under any flood
// volume.
type publicRejectSampler struct {
	interval time.Duration
	now      func() time.Time

	mu   sync.Mutex
	last map[string]time.Time
}

func newPublicRejectSampler(interval time.Duration, now func() time.Time) *publicRejectSampler {
	return &publicRejectSampler{interval: interval, now: now, last: make(map[string]time.Time)}
}

// shouldLog reports whether a rejection with the given reason should be
// logged now. A nil receiver always logs, so a Server built without going
// through Start (a common pattern in this package's white-box tests) fails
// open to today's unsampled behaviour instead of panicking.
func (p *publicRejectSampler) shouldLog(reason string) bool {
	if p == nil {
		return true
	}
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if last, ok := p.last[reason]; ok && now.Sub(last) < p.interval {
		return false
	}
	p.last[reason] = now
	return true
}

// ApplyStreamCapDefault returns cfg with the relay-owned stream cap default applied.
func ApplyStreamCapDefault(cfg Config) Config {
	if cfg.StreamCap <= 0 {
		cfg.StreamCap = 64
	}
	return cfg
}

func Start(ctx context.Context, cfg Config) (*Server, error) {
	if cfg.PublicAddr == "" {
		cfg.PublicAddr = "127.0.0.1:8443"
	}
	if cfg.CarrierAddr == "" {
		cfg.CarrierAddr = "127.0.0.1:9443"
	}
	if cfg.CarrierTLSConfig == nil {
		return nil, errors.New("carrier TLS config is required")
	}
	if cfg.TokenVerifier == nil {
		return nil, errors.New("token verifier is required")
	}
	if v, ok := cfg.TokenVerifier.(interface{ Validate() error }); ok {
		if err := v.Validate(); err != nil {
			return nil, fmt.Errorf("token verifier: %w", err)
		}
	}
	cfg = ApplyStreamCapDefault(cfg)
	if cfg.MaxPublicConns <= 0 {
		cfg.MaxPublicConns = 1024
	}
	if cfg.MaxPublicConnsPerIP <= 0 {
		cfg.MaxPublicConnsPerIP = 64
	}
	if cfg.MaxStreamsPerIPPerCarrier <= 0 {
		cfg.MaxStreamsPerIPPerCarrier = max(1, cfg.StreamCap/4)
	}
	if cfg.MaxCarriersPerID <= 0 {
		cfg.MaxCarriersPerID = DefaultMaxCarriersPerID
	}
	if cfg.PublicPeekTimeout <= 0 {
		cfg.PublicPeekTimeout = 3 * time.Second
	}
	if cfg.ClientWriteStallTimeout <= 0 {
		cfg.ClientWriteStallTimeout = DefaultClientWriteStallTimeout
	}
	if cfg.StreamMemoryBudgetBytes <= 0 {
		cfg.StreamMemoryBudgetBytes = DefaultStreamMemoryBudgetBytes
	}
	streamLimit := StreamMemoryStreamLimit(cfg.StreamMemoryBudgetBytes, cfg.YamuxStreamWindowBytes, cfg.QUICAddr != "")
	if streamLimit < 1 {
		if err := protocol.ValidateYamuxStreamWindowBytes(int64(cfg.YamuxStreamWindowBytes)); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("stream memory budget %d bytes cannot fit one stream (minimum %d bytes)", cfg.StreamMemoryBudgetBytes, streamMemoryCostBytes(cfg.YamuxStreamWindowBytes, cfg.QUICAddr != ""))
	}
	maxStreamsPerIP := cfg.MaxStreamsPerIP
	if maxStreamsPerIP <= 0 {
		maxStreamsPerIP = StreamMemoryPerSourceLimit(streamLimit)
	}
	if cfg.MaxCarrierConns <= 0 {
		cfg.MaxCarrierConns = DefaultMaxCarrierConns
	}
	if cfg.MaxPendingCarrierConns <= 0 {
		cfg.MaxPendingCarrierConns = DefaultMaxPendingCarrierConns
	}
	if cfg.MaxPendingCarrierConnsPerSource <= 0 {
		cfg.MaxPendingCarrierConnsPerSource = DefaultMaxPendingCarrierConnsPerSource
	}
	if cfg.CarrierHandshakeTimeout <= 0 {
		cfg.CarrierHandshakeTimeout = DefaultCarrierHandshakeTimeout
	}
	if cfg.ShutdownGrace < 0 {
		cfg.ShutdownGrace = 0
	}
	if cfg.ExpiredSessionDrain < 0 {
		cfg.ExpiredSessionDrain = 0
	}
	if cfg.SupersededStreamMaxAge < 0 {
		cfg.SupersededStreamMaxAge = 0
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	fairUse, err := newFairUseLimiterContext(ctx, cfg.FairUse, cfg.Logger)
	if err != nil {
		return nil, fmt.Errorf("initialize fair-use store: %w", err)
	}

	publicListener, err := net.Listen("tcp", cfg.PublicAddr)
	if err != nil {
		fairUse.close()
		return nil, fmt.Errorf("listen public: %w", err)
	}
	listenCarrier := net.Listen
	if cfg.listenCarrier != nil {
		listenCarrier = cfg.listenCarrier
	}
	carrierTCP, err := listenCarrier("tcp", cfg.CarrierAddr)
	if err != nil {
		publicListener.Close() //nolint:errcheck // best-effort cleanup after carrier listen failure.
		fairUse.close()
		return nil, fmt.Errorf("listen carrier: %w", err)
	}

	readiness := &relayReadinessState{quicRequired: cfg.QUICAddr != ""}
	s := &Server{
		publicListener:         publicListener,
		carrierListener:        tls.NewListener(protocol.UnsentBacklogListener(carrierTCP), cfg.CarrierTLSConfig),
		registry:               newRegistry(),
		cacheKeys:              newCacheKeyRegistry(),
		cacheCarriers:          newCacheCarrierRegistry(),
		verifier:               cfg.TokenVerifier,
		streamCap:              cfg.StreamCap,
		maxCarriersPerID:       cfg.MaxCarriersPerID,
		carrierIDSlots:         make(map[string][]*carrier),
		rateBytes:              cfg.RateBytesPerSec,
		rateBurst:              cfg.RateBurstBytes,
		fairUse:                fairUse,
		logger:                 cfg.Logger,
		redactConnLogs:         cfg.RedactConnectionLogs == nil || *cfg.RedactConnectionLogs,
		readiness:              readiness,
		publicSlots:            make(chan struct{}, cfg.MaxPublicConns),
		carrierAdmissions:      make(chan struct{}, cfg.MaxPendingCarrierConns),
		carrierPendingPerIP:    newPerIPLimiter(cfg.MaxPendingCarrierConnsPerSource),
		quicHandshakes:         make(chan struct{}, quicHandshakeBudgetFactor*cfg.MaxPendingCarrierConns),
		quicHandshakesPerIP:    newPerIPLimiter(cfg.MaxPendingCarrierConnsPerSource),
		carrierSlots:           make(chan struct{}, cfg.MaxCarrierConns),
		publicPerIP:            newPerIPLimiter(cfg.MaxPublicConnsPerIP),
		publicPerCarrier:       newSourceCarrierLimiter(cfg.MaxStreamsPerIPPerCarrier),
		identityStreams:        newPerIPLimiter(cfg.StreamCap),
		streamPerIP:            newPerIPLimiter(maxStreamsPerIP),
		streamSlots:            make(chan struct{}, streamLimit),
		clientWriteStallT:      cfg.ClientWriteStallTimeout,
		publicPeekT:            cfg.PublicPeekTimeout,
		carrierHandshakeT:      cfg.CarrierHandshakeTimeout,
		quicRefusalLinger:      cfg.quicRefusalLinger,
		shutdownGrace:          cfg.ShutdownGrace,
		expiredSessionDrain:    cfg.ExpiredSessionDrain,
		supersededMaxAge:       cfg.SupersededStreamMaxAge,
		supersededPoll:         supersededSuccessorPoll,
		yamuxStreamWindowBytes: cfg.YamuxStreamWindowBytes,
		cacheCarrierEnabled:    cfg.CacheCarrierEnabled,
		publicRejectLog:        newPublicRejectSampler(publicRejectLogSampleInterval, time.Now),
		carrierRejectLog:       newPublicRejectSampler(publicRejectLogSampleInterval, time.Now),
	}
	if cfg.QUICAddr != "" {
		quicTLSConfig := cfg.CarrierTLSConfig.Clone()
		if len(quicTLSConfig.NextProtos) == 0 {
			quicTLSConfig.NextProtos = []string{"beamfall-relay-carrier/1"}
		}
		s.quicListener, err = listenQUICCarrier(cfg.QUICAddr, quicTLSConfig, quicListenerConfig(cfg, streamLimit), s.admitQUICHandshake)
		if err != nil {
			publicListener.Close() //nolint:errcheck // best-effort cleanup after QUIC listen failure.
			carrierTCP.Close()     //nolint:errcheck // best-effort cleanup after QUIC listen failure.
			fairUse.close()
			return nil, fmt.Errorf("listen quic carrier: %w", err)
		}
	}
	s.metrics.carrierReadiness = readiness
	s.metrics.certificateNotAfter = cfg.CarrierCertificateNotAfter
	tp := cfg.TracerProvider
	if tp == nil {
		// Default-off, local-first (Invariant #5, ADR-0146 §3): a no-op provider
		// runs no exporter and writes nothing off-process until the operator opts
		// in by supplying a real TracerProvider.
		tp = noop.NewTracerProvider()
	}
	s.tracer = tp.Tracer("github.com/beamfall/relay")
	s.logger.Info("connection log redaction", "mode", connectionLogMode(s.redactConnLogs))
	s.logger.Info("stream memory budget", "bytes", cfg.StreamMemoryBudgetBytes, "max_streams", streamLimit, "client_write_stall_timeout", cfg.ClientWriteStallTimeout)
	s.metrics.fairUse = s.fairUse
	// Wire the nonce-cache pressure gauges only when the configured verifier
	// exposes a snapshot (MEMHID-RELAY-NONCE-GAUGE); other verifiers simply
	// omit the series.
	if snap, ok := cfg.TokenVerifier.(nonceCacheSnapshotter); ok {
		s.metrics.nonceCache = snap
	}
	if reporter, ok := cfg.TokenVerifier.(nonceStoreFillReporter); ok {
		s.metrics.nonceStore = reporter
	}
	s.handshakeThrottle = newHandshakeThrottle()
	if !cfg.DisableReachProbe {
		s.reachProbes = newReachProber()
	}

	if cfg.AdminAddr != "" {
		warning, err := config.AdminExposureCheck(cfg.AdminAddr, cfg.AdminAllowPublic)
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("admin listener: %w", err)
		}
		if warning != "" {
			s.logger.Warn("admin listener exposure", "warning", warning)
		}
		// ADR-0146 §5: /metrics binds loopback unauthenticated; any non-loopback
		// bind requires an operator-set bearer credential. Fail closed — refuse to
		// start a non-loopback admin listener with no token rather than expose the
		// richer surface unauthenticated.
		loopbackOnly := config.AdminAddrIsLoopback(cfg.AdminAddr)
		if !loopbackOnly && cfg.AdminMetricsToken == "" {
			s.Close()
			return nil, fmt.Errorf("admin listener %q is not loopback-only; /metrics requires an operator credential (set --admin-metrics-token / RELAYD_ADMIN_METRICS_TOKEN)", cfg.AdminAddr)
		}
		metricsHandler := s.metricsHandler()
		if !loopbackOnly {
			metricsHandler = requireBearerToken(cfg.AdminMetricsToken, metricsHandler)
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", s.metrics.healthz)
		mux.HandleFunc("/readyz", s.metrics.readyz)
		mux.Handle("/metrics", metricsHandler)
		admin := &http.Server{
			Addr:              cfg.AdminAddr,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		adminListener, err := net.Listen("tcp", cfg.AdminAddr)
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("listen admin: %w", err)
		}
		s.adminServer = admin
		s.adminListener = adminListener
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			if err := admin.Serve(adminListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("admin server stopped", "err", err)
			}
		}()
	}

	// Parent cancellation starts graceful shutdown. Keep carrier sessions and
	// their streams live until forceClose ends the drain and cancels this context.
	internalCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s.cancelInternal = cancel

	// Configuration is complete before the loops are launched, but readiness
	// remains false until each mandatory accept goroutine marks itself live.
	// listenerStarted is stopping-aware, so a concurrent shutdown cannot let a
	// late-scheduled goroutine re-enable readiness.
	s.readiness.configure()
	s.wg.Add(2)
	go s.acceptPublic(internalCtx)
	go s.acceptCarriers(internalCtx)
	if s.quicListener != nil {
		s.wg.Add(1)
		go s.acceptQUICCarriers(internalCtx)
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		select {
		case <-ctx.Done():
			s.Shutdown(s.shutdownGrace)
		case <-internalCtx.Done():
		}
	}()
	return s, nil
}

func (s *Server) metricsHandler() http.Handler {
	reg := s.metrics.newMetricsRegistry()
	reg.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{
		Name: "beamfall_relay_accept_retries_total",
		Help: "Listener accept failures retried without stopping the relay.",
	}, func() float64 { return float64(s.acceptRetries.Load()) }))
	return promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
}

func (s *Server) PublicAddr() string  { return s.publicListener.Addr().String() }
func (s *Server) CarrierAddr() string { return s.carrierListener.Addr().String() }
func (s *Server) QUICAddr() string {
	if s.quicListener == nil {
		return ""
	}
	return s.quicListener.Addr().String()
}
func (s *Server) AdminAddr() string {
	if s.adminListener == nil {
		return ""
	}
	return s.adminListener.Addr().String()
}

// Shutdown stops accepting new public connections, waits up to grace for
// in-flight relayed streams to drain, then force-closes carrier sessions and the
// remaining listeners. A grace of zero (or negative) force-closes immediately,
// preserving the pre-drain behaviour. Idempotent and safe to call concurrently
// with Close; the first call wins.
func (s *Server) Shutdown(grace time.Duration) {
	s.closeOnce.Do(func() {
		// Fail readiness before stopping public accepts so load balancers stop
		// sending new work while existing streams drain.
		if s.readiness != nil {
			s.readiness.stop()
		}
		s.streamMu.Lock()
		s.streamDraining = true
		s.streamMu.Unlock()
		// Stop accepting new public connections first. The accept loop returns
		// on the listener error; in-flight handlers keep running.
		_ = s.publicListener.Close()

		if grace > 0 {
			drained := make(chan struct{})
			go func() {
				s.streamWG.Wait()
				close(drained)
			}()
			timer := time.NewTimer(grace)
			select {
			case <-drained:
				timer.Stop()
				s.logger.Info("shutdown: in-flight streams drained within grace")
			case <-timer.C:
				s.logger.Info("shutdown: grace window elapsed, force-closing remaining streams")
			}
		}

		s.forceClose()
	})
}

// Close force-closes the server immediately, cutting any in-flight relayed
// streams. It is the zero-grace shutdown path. Idempotent.
func (s *Server) Close() {
	s.Shutdown(0)
}

// forceClose tears down remaining listeners, carrier sessions, and the admin server.
// It is only ever invoked through closeOnce after the public listener is closed.
func (s *Server) forceClose() {
	if s.cancelInternal != nil {
		s.cancelInternal()
	}
	_ = s.carrierListener.Close()
	if s.quicListener != nil {
		_ = s.quicListener.Close()
	}
	if s.adminServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = s.adminServer.Shutdown(ctx)
	}
	if s.adminListener != nil {
		_ = s.adminListener.Close()
	}
	s.registry.close()
	if s.fairUse != nil {
		s.fairUse.close()
	}
}

func (s *Server) Wait() {
	s.wg.Wait()
}

func (s *Server) acceptPublic(ctx context.Context) {
	defer s.wg.Done()
	if s.readiness != nil {
		if !s.readiness.listenerStarted(readinessPublicServing) {
			return
		}
		defer s.readiness.listenerStopped(readinessPublicServing)
	}
	var retryDelay time.Duration
	for {
		conn, err := s.publicListener.Accept()
		if err != nil {
			var retry bool
			retryDelay, retry = s.waitAcceptRetry(ctx, "public", err, retryDelay)
			if !retry {
				return
			}
			continue
		}
		retryDelay = 0
		capPublicSendBuffer(conn)
		// Bound concurrently-handled public connections. Over the cap, close
		// immediately so a flood cannot exhaust goroutines/FDs; the accept loop
		// stays responsive and reclaims the slot as soon as a handler finishes.
		select {
		case s.publicSlots <- struct{}{}:
		default:
			s.metrics.publicOverCap.Add(1)
			_ = conn.Close()
			continue
		}
		// Defense-in-depth (SECREV-RELAY-9): a partial-record flood can hold a
		// public slot for the whole PublicPeekTimeout window. Cap concurrent
		// public conns per source IP so no single source can monopolise the slot
		// pool regardless of peek duration. Over the per-IP cap, release the
		// global slot and close immediately.
		ip := sourcePrefix(conn.RemoteAddr())
		if !s.publicPerIP.acquire(ip) {
			s.metrics.publicPerIPOverCap.Add(1)
			<-s.publicSlots
			_ = conn.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.publicSlots }()
			defer s.publicPerIP.release(ip)
			defer s.recoverConnPanic("public", func() { _ = conn.Close() })
			s.handlePublicConn(ctx, conn)
		}()
	}
}

func (s *Server) acceptCarriers(ctx context.Context) {
	defer s.wg.Done()
	if s.readiness != nil {
		if !s.readiness.listenerStarted(readinessCarrierServing) {
			return
		}
		defer s.readiness.listenerStopped(readinessCarrierServing)
	}
	var retryDelay time.Duration
	for {
		conn, err := s.carrierListener.Accept()
		if err != nil {
			var retry bool
			retryDelay, retry = s.waitAcceptRetry(ctx, "carrier", err, retryDelay)
			if !retry {
				return
			}
			continue
		}
		retryDelay = 0
		// Bound unauthenticated connections before spawning their goroutine, in
		// total and per source, so neither a flood nor one source can pile up
		// goroutines and file descriptors or hold every pending admission
		// (CORE-1385).
		pendingCtx, stopPending := context.WithCancel(ctx)
		endPending, ok := s.admitPendingCarrier(conn.RemoteAddr(), func() {
			stopPending()
			_ = conn.Close()
		})
		if !ok {
			stopPending()
			_ = conn.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer stopPending()
			defer endPending()
			defer s.recoverConnPanic("carrier", func() { _ = conn.Close() })
			// Back off a repeat-offender source before its handshake. The sleep
			// holds only a pending admission, never a carrier slot
			// (SECREV-RELAY-8), and ends early if the admission is evicted.
			s.handshakeThrottle.backoffBefore(pendingCtx, conn.RemoteAddr())
			if pendingCtx.Err() != nil {
				_ = conn.Close()
				return
			}
			s.handleCarrierConn(ctx, pendingCtx, conn, endPending)
		}()
	}
}

// admitPendingCarrier reserves a pending (unauthenticated) admission for a new
// carrier connection from remote, capped in total and per source. It returns
// an idempotent release, run once the handshake is decided.
//
// A source at its own cap is refused. When the total is full the new
// connection is admitted and an older pending one is evicted: the oldest
// connection of the source that holds the most (CORE-2253). A valid carrier
// handshakes in milliseconds and holds one admission, so idle connections
// spread over several sources cannot keep it out. evict closes the connection
// if it is later chosen for eviction.
func (s *Server) admitPendingCarrier(remote net.Addr, evict func()) (func(), bool) {
	source := sourcePrefix(remote)
	if !s.carrierPendingPerIP.acquire(source) {
		s.metrics.carrierPendingPerSourceOverCap.Add(1)
		return nil, false
	}
	select {
	case s.carrierAdmissions <- struct{}{}:
	default:
		// The evicted connection's admission passes to this one, so the
		// number admitted never dips below or rises above the cap.
		if !s.evictPendingCarrier() {
			s.carrierPendingPerIP.release(source)
			s.metrics.carrierOverCap.Add(1)
			return nil, false
		}
	}
	entry := &pendingCarrier{source: source, evict: evict}
	entry.release = func() {
		s.pendingMu.Lock()
		if entry.done {
			s.pendingMu.Unlock()
			return
		}
		entry.done = true
		delete(s.pendingCarriers, entry)
		s.pendingMu.Unlock()
		<-s.carrierAdmissions
		s.carrierPendingPerIP.release(source)
	}
	s.pendingMu.Lock()
	s.pendingSeq++
	entry.seq = s.pendingSeq
	if s.pendingCarriers == nil {
		s.pendingCarriers = make(map[*pendingCarrier]struct{})
	}
	s.pendingCarriers[entry] = struct{}{}
	s.pendingMu.Unlock()
	return entry.release, true
}

// pendingCarrier is one unauthenticated carrier connection holding a pending
// admission. done, guarded by Server.pendingMu, is set by whichever of the
// handler's release and an eviction comes first; the other then does nothing,
// so a connection that finished its handshake is never closed by an eviction.
type pendingCarrier struct {
	source  string
	seq     uint64
	done    bool
	evict   func()
	release func()
}

// evictPendingCarrier closes the oldest pending connection of the source that
// holds the most and reports whether it did. The victim's admission is not
// returned to the budget: the caller owns it from then on.
func (s *Server) evictPendingCarrier() bool {
	s.pendingMu.Lock()
	perSource := make(map[string]int, len(s.pendingCarriers))
	for entry := range s.pendingCarriers {
		perSource[entry.source]++
	}
	var victim *pendingCarrier
	for entry := range s.pendingCarriers {
		if victim == nil ||
			perSource[entry.source] > perSource[victim.source] ||
			(perSource[entry.source] == perSource[victim.source] && entry.seq < victim.seq) {
			victim = entry
		}
	}
	if victim != nil {
		victim.done = true
		delete(s.pendingCarriers, victim)
	}
	s.pendingMu.Unlock()
	if victim == nil {
		return false
	}
	s.metrics.carrierPendingEvicted.Add(1)
	s.carrierPendingPerIP.release(victim.source)
	if victim.evict != nil {
		victim.evict()
	}
	return true
}

// recoverConnPanic stops a panic in one connection's goroutine from taking
// relayd, and every home it serves, down with it (CORE-2254). It counts the
// panic and logs its value and stack, which carry code locations and no
// connection payload, then runs closeConn, because a panic before the handler
// took the connection leaves it open. Call it deferred.
func (s *Server) recoverConnPanic(listener string, closeConn func()) {
	r := recover()
	if r == nil {
		return
	}
	defer closeConn()
	s.reportConnPanic(listener, r)
}

func (s *Server) reportConnPanic(listener string, r any) {
	s.metrics.connPanics.Add(1)
	// An extension can panic with input or credential data. Keep the type and
	// call stack for diagnostics without recording the recovered value.
	s.logger.Error("connection handler panicked; connection closed", "listener", listener, "panic_type", fmt.Sprintf("%T", r), "stack", string(debug.Stack()))
}

// reserveCarrierSlot takes an authenticated-carrier slot, held for the
// carrier's lifetime. It runs after the token verifies and before the Ack, so
// only authenticated carriers compete for slots. Over MaxCarrierConns it
// writes an "over capacity" error frame, which clients treat as retryable.
func (s *Server) reserveCarrierSlot(rw protocol.FrameReadWriter) (func(), bool) {
	select {
	case s.carrierSlots <- struct{}{}:
		return func() { <-s.carrierSlots }, true
	default:
		s.metrics.carrierOverCap.Add(1)
		s.metrics.recordRefusal(refusalOverCapacity)
		if s.carrierRejectLog.shouldLog(refusalOverCapacity) {
			s.logger.Warn("carrier refused", "reason", refusalOverCapacity, "max_carrier_conns", cap(s.carrierSlots))
		}
		_ = protocol.WriteFrame(rw, protocol.Frame{Type: protocol.FrameError, Error: "over capacity"})
		return nil, false
	}
}

func (s *Server) handleCarrierConn(ctx, pendingCtx context.Context, conn net.Conn, endPending func()) {
	defer conn.Close() //nolint:errcheck // carrier connection cleanup.
	raw := conn
	if secured, ok := conn.(*tls.Conn); ok {
		// Force-close must also unblock a write that could stall TLS close_notify.
		raw = secured.NetConn()
	}
	stopClosing := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopClosing()
	// The socket deadline bounds frame I/O. The context also bounds replay
	// verification, including when this pending admission is evicted.
	hsCtx, cancelHandshake := context.WithTimeout(pendingCtx, s.carrierHandshakeT)
	defer cancelHandshake()
	deadline, _ := hsCtx.Deadline()
	_ = conn.SetDeadline(deadline)
	verified, ok := s.carrierHandshake(hsCtx, conn, conn.RemoteAddr())
	cancelHandshake()
	if !ok {
		endPending()
		return
	}
	if verified.Surface == protocol.SurfaceReachProbe {
		endPending()
		s.serveReachProbe(ctx, conn, conn.RemoteAddr(), verified)
		return
	}
	releaseSlot, ok := s.reserveCarrierSlot(conn)
	endPending()
	if !ok {
		return
	}
	defer releaseSlot()
	// Handshake and slot reservation complete; clear both read and write
	// deadlines before starting yamux so yamux's background send goroutine
	// cannot race with or trip over the handshake write deadline.
	_ = conn.SetDeadline(time.Time{})
	session, err := yamux.Server(conn, protocol.YamuxConfig(s.yamuxStreamWindowBytes))
	if err != nil {
		s.metrics.handshakeFailures.Add(1)
		return
	}
	s.serveCarrierSession(ctx, conn, session, verified)
}

// acceptQUICCarriers mirrors acceptCarriers for the ADR-0018 §1 v2 QUIC
// carrier listener: each accepted QUIC connection becomes one carrier session
// once its handshake stream completes the Hello/Ack exchange.
func (s *Server) acceptQUICCarriers(ctx context.Context) {
	defer s.wg.Done()
	if s.readiness != nil {
		if !s.readiness.listenerStarted(readinessQUICServing) {
			return
		}
		defer s.readiness.listenerStopped(readinessQUICServing)
	}
	failing := false
	var retryDelay time.Duration
	for {
		conn, err := s.quicListener.Accept(ctx)
		if err != nil {
			var retry bool
			retryDelay, retry = s.waitAcceptRetry(ctx, "quic_carrier", err, retryDelay)
			if !retry {
				if ctx.Err() == nil {
					s.logger.Error("quic carrier listener stopped; homes can use the TLS/TCP carrier until the relay restarts")
				}
				return
			}
			if retryDelay >= acceptRetryMaxDelay && !failing && s.readiness != nil {
				// A dead UDP socket makes Accept return the same error forever.
				failing = true
				s.readiness.listenerStopped(readinessQUICServing)
				s.logger.Error("quic carrier listener keeps failing; relay is not ready")
			}
			continue
		}
		retryDelay = 0
		finishQUICHandshake(conn)
		if failing {
			failing = false
			s.readiness.listenerStarted(readinessQUICServing)
		}
		// Share the TCP pending budgets so neither transport can build an
		// unbounded queue of unauthenticated goroutines or connections.
		pendingCtx, stopPending := context.WithCancel(ctx)
		endPending, ok := s.admitPendingCarrier(conn.RemoteAddr(), func() {
			stopPending()
			_ = conn.CloseWithError(0, "carrier admission evicted")
		})
		if !ok {
			stopPending()
			_ = conn.CloseWithError(0, "carrier admission over cap")
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer stopPending()
			defer endPending()
			defer s.recoverConnPanic("quic_carrier", func() { _ = conn.CloseWithError(0, "") })
			// Back off a repeat-offender source before its handshake, holding no
			// carrier slot (SECREV-RELAY-8). Mirrors acceptCarriers.
			s.handshakeThrottle.backoffBefore(pendingCtx, conn.RemoteAddr())
			if pendingCtx.Err() != nil {
				_ = conn.CloseWithError(0, "")
				return
			}
			s.handleQUICCarrierConn(ctx, pendingCtx, conn, endPending)
		}()
	}
}

func (s *Server) waitAcceptRetry(ctx context.Context, listener string, err error, delay time.Duration) (time.Duration, bool) {
	if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
		return 0, false
	}

	temporary := false
	if netErr, ok := err.(net.Error); ok {
		// The listener contract explicitly distinguishes temporary accept errors,
		// despite Temporary being deprecated for new general-purpose error APIs.
		temporary = netErr.Temporary() //nolint:staticcheck // Required compatibility with net.Listener accept errors.
	}
	delay = nextAcceptRetryDelay(delay)
	s.acceptRetries.Add(1)
	s.logger.Warn("listener accept failed; retrying", "listener", listener, "temporary", temporary, "retry_in", delay, "err", err)

	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return delay, true
	case <-ctx.Done():
		return 0, false
	}
}

func nextAcceptRetryDelay(delay time.Duration) time.Duration {
	if delay == 0 {
		return acceptRetryInitialDelay
	}
	delay *= 2
	if delay > acceptRetryMaxDelay {
		return acceptRetryMaxDelay
	}
	return delay
}

// quicRefusalLinger is how long a refused QUIC carrier stays open so the
// client can read the refusal before the connection close reaches it.
const quicRefusalLinger = 250 * time.Millisecond

// lingerQUICRefusal finishes the handshake stream after a refusal frame and
// waits for the client to close. A connection close discards stream data the
// client has not read yet, and a client that never sees the refusal treats the
// relay as unreachable over QUIC and falls back to TLS/TCP (CORE-2283).
func (s *Server) lingerQUICRefusal(closed <-chan struct{}, hsStream *quic.Stream) {
	_ = hsStream.Close()
	linger := quicRefusalLinger
	if s.quicRefusalLinger > 0 {
		linger = s.quicRefusalLinger
	}
	timer := time.NewTimer(linger)
	defer timer.Stop()
	select {
	case <-closed:
	case <-timer.C:
	}
}

// quicCarrierListener is the QUIC carrier listener with the transport and UDP
// socket it owns.
type quicCarrierListener struct {
	*quic.Listener
	transport *quic.Transport
	socket    net.PacketConn
}

func (l *quicCarrierListener) Close() error {
	err := l.Listener.Close()
	_ = l.transport.Close()
	_ = l.socket.Close()
	return err
}

// quicListenerConfig advertises the relay's receive limits to existing clients.
// The other direction still uses the client's own transport parameters.
func quicListenerConfig(cfg Config, streamLimit int) *quic.Config {
	q := protocol.QUICConfig()
	q.InitialStreamReceiveWindow = protocol.QUICRelayStreamReceiveWindowBytes
	q.MaxStreamReceiveWindow = protocol.QUICRelayStreamReceiveWindowBytes
	// Only Hello/Ack is peer-initiated, including for cache carriers. Cache
	// requests and public passthrough streams are opened by this relay. Keep
	// the same bound when cache is enabled because both surfaces share the
	// listener and a peer can otherwise queue streams that are never accepted.
	q.MaxIncomingStreams = 1
	// quic-go batches MAX_DATA updates after a quarter window is consumed.
	// Leave a second window of slack so even a full set of paused responses
	// cannot consume the active stream's share between updates. Connection
	// credit doesn't allocate buffers or change per-stream admission.
	const perSlot = 2 * protocol.QUICRelayStreamReceiveWindowBytes
	slots := uint64(max(1, min(cfg.StreamCap, streamLimit)))
	credit := min(slots, quicvarint.Max/perSlot) * perSlot
	q.InitialConnectionReceiveWindow = credit
	q.MaxConnectionReceiveWindow = credit
	return q
}

// listenQUICCarrier listens for QUIC carriers on addr. Every new connection is
// sent a Retry first, so the relay does no TLS work for a source address that
// cannot receive packets: a spoofed flood costs one small stateless reply per
// packet, as a SYN does on the TLS/TCP carrier. It adds one round trip to
// carrier setup.
func listenQUICCarrier(addr string, tlsConfig *tls.Config, transportConfig *quic.Config, admit func(context.Context, *quic.ClientInfo) (context.Context, error)) (quicListener, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	socket, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	transport := &quic.Transport{
		Conn:                socket,
		VerifySourceAddress: func(net.Addr) bool { return true },
		ConnContext:         admit,
	}
	listener, err := transport.Listen(tlsConfig, transportConfig)
	if err != nil {
		_ = transport.Close()
		_ = socket.Close()
		return nil, err
	}
	return &quicCarrierListener{Listener: listener, transport: transport, socket: socket}, nil
}

func (s *Server) handleQUICCarrierConn(ctx, pendingCtx context.Context, conn *quic.Conn, endPending func()) {
	defer conn.CloseWithError(0, "") //nolint:errcheck // carrier connection cleanup.
	// The handshake Hello/Ack exchange happens on the first stream the client
	// opens (a QUIC connection has no connection-level byte stream of its own).
	hsCtx, cancelHandshake := context.WithTimeout(pendingCtx, s.carrierHandshakeT)
	defer cancelHandshake()
	hsStream, err := conn.AcceptStream(hsCtx)
	if err != nil {
		s.metrics.handshakeFailures.Add(1)
		s.handshakeThrottle.recordFailure(conn.RemoteAddr())
		s.logCarrierReadFailure("quic carrier handshake stream failed", conn.RemoteAddr(), err)
		return
	}
	// Bound the Hello/Ack frame exchange (both reads and writes): AcceptStream
	// only bounds how long we wait for the stream to open, so a peer that opens
	// the stream and then sends a partial frame or stalls on Ack could otherwise
	// hold the carrier slot indefinitely.
	deadline, _ := hsCtx.Deadline()
	_ = hsStream.SetDeadline(deadline)
	verified, ok := s.carrierHandshake(hsCtx, hsStream, conn.RemoteAddr())
	cancelHandshake()
	if !ok {
		// Still counted as pending (the caller ends it), so refused sources
		// cannot pile up lingering connections.
		s.lingerQUICRefusal(conn.Context().Done(), hsStream)
		return
	}
	if verified.Surface == protocol.SurfaceReachProbe {
		endPending()
		s.serveReachProbe(ctx, hsStream, conn.RemoteAddr(), verified)
		s.lingerQUICRefusal(conn.Context().Done(), hsStream)
		return
	}
	releaseSlot, ok := s.reserveCarrierSlot(hsStream)
	if !ok {
		// Still counted as pending, as above.
		s.lingerQUICRefusal(conn.Context().Done(), hsStream)
		return
	}
	endPending()
	defer releaseSlot()
	session := protocol.NewQUICSession(conn)
	s.serveCarrierSession(ctx, hsStream, session, verified)
}

// carrierHandshake reads and validates the Hello frame and verifies its
// token, writing an Error frame and returning ok=false on any failure. It is
// shared by the TCP/yamux and QUIC carrier paths, which differ only in how
// the handshake's byte stream (rw) and the eventual session are constructed.
func (s *Server) carrierHandshake(ctx context.Context, rw protocol.FrameReadWriter, remote net.Addr) (VerifiedCarrier, bool) {
	// Metadata-only span on the mint→relay hop (ADR-0146 §7, ADR-0018 §11): the
	// only attribute is a bounded error class; the outcome is recorded via
	// setHandshakeOutcome on every return path. No Stream Tokens, carrier/account
	// identifiers, hostnames, payload, or client IPs ever touch this span
	// (Invariant #7, ADR-0146 §9 denylist). Span timing supplies the duration.
	start := time.Now()
	ctx, span := s.tracer.Start(ctx, "relay.carrier_handshake")
	defer span.End()

	frame, err := protocol.ReadFrame(rw)
	if err != nil {
		// A handshake timeout or truncated frame counts against the source like
		// a bad token, so idling through the timeout is not free (CORE-1385).
		s.handshakeThrottle.recordFailure(remote)
		setHandshakeOutcome(span, dialOutcomeError)
		s.metrics.recordDial(dialOutcomeError)
		s.metrics.handshakeFailures.Add(1)
		s.logCarrierReadFailure("carrier handshake failed", remote, err)
		return VerifiedCarrier{}, false
	}
	if frame.Type != protocol.FrameHello || frame.Hello == nil || frame.Hello.Version != protocol.Version {
		s.handshakeThrottle.recordFailure(remote)
		setHandshakeOutcome(span, dialOutcomeInvalid)
		s.metrics.recordDial(dialOutcomeInvalid)
		s.metrics.handshakeFailures.Add(1)
		_ = protocol.WriteFrame(rw, protocol.Frame{Type: protocol.FrameError, Error: "invalid hello"})
		return VerifiedCarrier{}, false
	}
	surface, err := protocol.HelloSurface(frame.Hello)
	if err != nil {
		s.handshakeThrottle.recordFailure(remote)
		setHandshakeOutcome(span, dialOutcomeInvalid)
		s.metrics.recordDial(dialOutcomeInvalid)
		s.metrics.handshakeFailures.Add(1)
		_ = protocol.WriteFrame(rw, protocol.Frame{Type: protocol.FrameError, Error: "invalid hello"})
		return VerifiedCarrier{}, false
	}
	if surface == protocol.SurfaceCache {
		if !s.cacheCarrierEnabled {
			s.handshakeThrottle.recordFailure(remote)
			setHandshakeOutcome(span, dialOutcomeInvalid)
			s.metrics.recordDial(dialOutcomeInvalid)
			s.metrics.handshakeFailures.Add(1)
			switch {
			case !s.carrierRejectLog.shouldLog("cache disabled"):
				// The handshake failure counter still counts it.
			case s.redactConnLogs:
				s.logger.Warn("cache carrier surface refused", "reason", "disabled")
			default:
				s.logger.Warn("cache carrier surface refused", "remote", remote, "reason", "disabled")
			}
			_ = protocol.WriteFrame(rw, protocol.Frame{Type: protocol.FrameError, Error: "invalid hello"})
			return VerifiedCarrier{}, false
		}
		if err := cache.ValidateTokenKey(frame.Hello.CacheVerificationKey); err != nil {
			s.handshakeThrottle.recordFailure(remote)
			setHandshakeOutcome(span, dialOutcomeInvalid)
			s.metrics.recordDial(dialOutcomeInvalid)
			s.metrics.handshakeFailures.Add(1)
			_ = protocol.WriteFrame(rw, protocol.Frame{Type: protocol.FrameError, Error: "invalid hello"})
			return VerifiedCarrier{}, false
		}
	}
	if surface == protocol.SurfaceReachProbe && s.reachProbes == nil {
		// Not abuse: a server asking a relay that does not offer dial-back.
		setHandshakeOutcome(span, dialOutcomeInvalid)
		_ = protocol.WriteFrame(rw, protocol.Frame{
			Type:             protocol.FrameReachProbeResult,
			ReachProbeResult: &protocol.ReachProbeResult{Status: protocol.ReachProbeUnavailable},
		})
		return VerifiedCarrier{}, false
	}
	// The per-source backoff for repeated failed handshakes runs before the
	// handshake (in acceptCarriers/acceptQUICCarriers) and never occupies a
	// carrier slot (SECREV-RELAY-8). Here we only record the outcome of this
	// attempt to feed that throttle.
	verified, err := s.verifyCarrierToken(ctx, frame.Hello.Token, frame.Hello.Hostnames, surface, frame.Hello.CacheVerificationKey)
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && !verified.ExpiresAt.IsZero() && !time.Now().Before(verified.ExpiresAt) {
		// Durable nonce admission may have completed after token expiry.
		err = refuse(refusalExpired, "token expired during admission")
	}
	if err != nil {
		outcome := carrierDialOutcome(err)
		setHandshakeOutcome(span, outcome)
		s.metrics.recordDial(outcome)
		if errors.Is(err, ErrUnauthorized) {
			s.handshakeThrottle.recordFailure(remote)
		}
		s.metrics.handshakeFailures.Add(1)
		_ = protocol.WriteFrame(rw, protocol.Frame{Type: protocol.FrameError, Error: "unauthorized"})
		code, reason := carrierAuthorizationFailureCode(err), carrierRefusalReason(err)
		s.metrics.recordRefusal(reason)
		switch {
		case !s.carrierRejectLog.shouldLog(reason):
			// The refusals counter still counts it.
		case s.redactConnLogs:
			s.logger.Warn("carrier unauthorized", "code", code, "reason", reason)
		default:
			s.logger.Warn("carrier unauthorized", "remote", remote, "code", code, "reason", reason)
		}
		return VerifiedCarrier{}, false
	}
	setHandshakeOutcome(span, dialOutcomeSuccess)
	s.metrics.recordDial(dialOutcomeSuccess)
	s.metrics.observeSetupLatency(time.Since(start))
	s.handshakeThrottle.recordSuccess(remote)
	verified.Surface = surface
	if surface == protocol.SurfaceCache {
		verified.CacheVerificationKey = append([]byte(nil), frame.Hello.CacheVerificationKey...)
	}
	if surface == protocol.SurfaceReachProbe {
		probe := *frame.Hello.ReachProbe
		verified.ReachProbe = &probe
	}
	return verified, true
}

// logCarrierReadFailure logs one failure of each kind per sample interval, so an
// internet-wide scan of the carrier port cannot flood the log.
func (s *Server) logCarrierReadFailure(message string, remote net.Addr, err error) {
	if s.carrierRejectLog.shouldLog(message + " " + handshakeFailureCode(err)) {
		s.logHandshakeReadFailure(message, remote, err)
	}
}

func (s *Server) logHandshakeReadFailure(message string, remote net.Addr, err error) {
	code := handshakeFailureCode(err)
	if s.redactConnLogs {
		s.logger.Warn(message, "code", code)
	} else {
		s.logger.Warn(message, "remote", remote, "code", code)
	}
}

// A transport error can contain the peer's endpoint or text supplied by the
// peer. Log only a bounded category, even in metadata mode.
func handshakeFailureCode(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "context_canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "deadline_exceeded"
	case errors.Is(err, protocol.ErrFrameTooLarge):
		return "frame_too_large"
	case errors.Is(err, sni.ErrTooLarge), errors.Is(err, sni.ErrTooManyRecords):
		return "client_hello_over_limit"
	case errors.Is(err, sni.ErrNoSNI):
		return "sni_missing"
	case errors.Is(err, sni.ErrNotTLS), errors.Is(err, sni.ErrUnsupportedTLS), errors.Is(err, sni.ErrShortHello):
		return "malformed_client_hello"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "incomplete_frame"
	default:
		return "read_error"
	}
}

func (s *Server) verifyCarrierToken(ctx context.Context, token []byte, hostnames []string, surface string, cacheVerificationKey []byte) (VerifiedCarrier, error) {
	if surface == protocol.SurfaceReachProbe {
		// A dial-back request rides the carrier's own passthrough credential:
		// only the server that may carry these hostnames can ask.
		surface = protocol.SurfacePassthrough
	}
	if surface == protocol.SurfaceCache {
		if v, ok := s.verifier.(CacheCarrierTokenVerifier); ok {
			return v.VerifyCacheCarrierToken(ctx, token, hostnames, cacheVerificationKey)
		}
	}
	if v, ok := s.verifier.(SurfaceTokenVerifier); ok {
		return v.VerifyCarrierToken(ctx, token, hostnames, surface)
	}
	if surface != protocol.SurfacePassthrough {
		return VerifiedCarrier{}, ErrUnauthorized
	}
	return s.verifier.VerifyTunnelToken(ctx, token, hostnames)
}

// carrierAuthorizationFailureCode converts verifier errors into a bounded
// operator signal. Verifier error text is never safe to log: even errors that
// wrap ErrUnauthorized may include attacker-controlled requested hostnames or
// provider claim details.
func carrierAuthorizationFailureCode(err error) string {
	switch {
	case errors.Is(err, ErrUnauthorized):
		return "unauthorized"
	case errors.Is(err, ErrNonceStoreFull):
		return dialOutcomeNonceStoreFull
	case errors.Is(err, context.Canceled):
		return "context_canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded"
	default:
		return "verifier_error"
	}
}

func (s *Server) VerifyCacheAccessToken(ctx context.Context, carrierID, token string) (cache.VerifiedAccess, error) {
	keys := s.cacheKeys.keys(carrierID)
	if keys == nil {
		return cache.VerifiedAccess{}, cache.ErrUnauthorized
	}
	access, err := cache.HMACTokenVerifier{Keys: keys}.VerifyCacheAccessToken(ctx, token)
	if err != nil {
		return cache.VerifiedAccess{}, err
	}
	access.CarrierID = carrierID
	return access, nil
}

func (s *Server) PullCacheSegment(ctx context.Context, req cache.PullRequest) (cache.Entry, bool, error) {
	session := s.cacheCarriers.get(req.CarrierID)
	if session == nil {
		return cache.Entry{}, false, nil
	}
	return (cache.CarrierClient{Session: session}).Pull(ctx, req)
}

// setHandshakeOutcome records the bounded error-class outcome on the mint→relay
// span and marks the span's status. outcome is one of the dialOutcome*
// constants — never an identifier, token, hostname, or IP (ADR-0146 §9).
func setHandshakeOutcome(span trace.Span, outcome string) {
	span.SetAttributes(attribute.String("relay.handshake.outcome", outcome))
	if outcome == dialOutcomeSuccess {
		span.SetStatus(codes.Ok, "")
		return
	}
	span.SetStatus(codes.Error, outcome)
}

// serveCarrierSession registers session as a live carrier, sends the Ack
// frame over the handshake stream rw, and blocks until the session ends. It is
// shared by the TCP/yamux and QUIC carrier paths once each has produced a
// protocol.Session.
func (s *Server) serveCarrierSession(ctx context.Context, rw protocol.FrameReadWriter, ungated protocol.Session, verified VerifiedCarrier) {
	session := newAckGatedSession(ungated)
	defer session.release()
	if verified.Surface == protocol.SurfaceCache {
		if !s.cacheCarrierEnabled {
			_ = s.writeAckFrame(rw, protocol.Frame{Type: protocol.FrameError, Error: "invalid hello"})
			_ = session.Close()
			return
		}
		s.serveCacheCarrierSession(ctx, rw, session, verified)
		return
	}
	carrier := &carrier{
		id:            verified.ID,
		session:       session,
		streamCap:     s.streamCap,
		limiter:       newByteLimiter(s.rateBytes, s.rateBurst),
		fairUse:       s.fairUse,
		tunnelsActive: &s.metrics.tunnelsActive,
		drained:       make(chan struct{}),
		expiresAt:     verified.ExpiresAt,
		revoked:       verified.Revoked,
	}
	if !s.acquireCarrierSlot(carrier) {
		s.metrics.recordRefusal(refusalOverCapacity)
		s.logger.Warn("carrier refused", "reason", "carrier_slot_cap")
		s.refuseCarrierSession(rw, session, "carrier slot cap reached")
		return
	}
	defer s.releaseCarrierSlot(carrier)
	if s.fairUse != nil {
		// Resolve the per-carrier usage entry once at connect time. The byte hot path
		// (recordBytes, per 32 KiB) then accounts directly against this cached pointer
		// instead of scanning the limiter map on each chunk. Keep the entry attached
		// even if this carrier stays idle for an entire accounting window.
		carrier.usage = s.fairUse.attachCarrier(verified.ID)
		defer carrier.usage.detachCarrier()
	}
	accepted, refused := s.registry.registerPending(carrier, verified.Hostnames)
	if len(accepted) == 0 && isRevoked(verified.Revoked) {
		s.registry.unregister(carrier)
		s.refuseRevokedCarrier(rw, session, verified)
		return
	}
	if len(refused) > 0 {
		if s.redactConnLogs {
			s.logger.Warn("carrier host conflict", "reason", "already_claimed_by_live_carrier")
		} else {
			s.logger.Warn("carrier host conflict", "id", verified.ID, "refused_hosts", refused, "reason", "already_claimed_by_live_carrier")
		}
	}
	if len(accepted) == 0 {
		s.registry.unregister(carrier)
		s.metrics.recordRefusal(refusalConflict)
		s.logger.Warn("carrier refused", "reason", "no_accepted_hostnames")
		s.refuseCarrierSession(rw, session, "no hostnames accepted")
		return
	}
	if err := s.writeAckFrame(rw, protocol.Frame{Type: protocol.FrameAck, Ack: &protocol.Ack{
		Version:   protocol.Version,
		CarrierID: verified.ID,
		Hostnames: accepted,
	}}); err != nil {
		s.registry.unregister(carrier)
		_ = session.Close()
		return
	}
	if !s.registry.commitPending(carrier) {
		_ = session.Close()
		return
	}
	s.retireDrainingCarriers(verified.ID)
	finishHandshakeStream(rw)
	session.release()
	// The carrier is public-route ready only after registration produced at
	// least one route and the Ack completed. A connected carrier whose every
	// requested hostname conflicted cannot satisfy readiness.
	routeReady := len(accepted) > 0
	if routeReady {
		s.metrics.carriersConnected.Add(1)
	} else {
		s.metrics.nonServingCarriersConnected.Add(1)
	}
	// PROTOCOL.md: only the relay opens passthrough streams. The QUIC
	// handshake stream was consumed before registration. Accept returns on
	// the first unexpected stream or transport shutdown; either ends the
	// session, including any streams queued behind the first one.
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		_, _ = session.Accept()
		_ = session.Close()
	}()
	defer func() {
		s.registry.unregister(carrier)
		if routeReady {
			s.metrics.carriersConnected.Add(-1)
		} else {
			s.metrics.nonServingCarriersConnected.Add(-1)
		}
		_ = session.Close()
		<-acceptDone
	}()
	if s.redactConnLogs {
		s.logger.Info("carrier connected")
	} else {
		s.logger.Info("carrier connected", "id", verified.ID, "hosts", accepted)
	}
	s.awaitCarrierEnd(ctx, session, verified, carrier)
}

func (s *Server) serveCacheCarrierSession(ctx context.Context, rw protocol.FrameReadWriter, session *ackGatedSession, verified VerifiedCarrier) {
	if s.cacheCarriers != nil && !s.cacheCarriers.register(verified.ID, session, verified.Revoked) {
		s.refuseRevokedCarrier(rw, session, verified)
		return
	}
	if err := s.writeAckFrame(rw, protocol.Frame{Type: protocol.FrameAck, Ack: &protocol.Ack{
		Version:              protocol.Version,
		CarrierID:            verified.ID,
		Hostnames:            verified.Hostnames,
		Surface:              protocol.SurfaceCache,
		CacheProtocolVersion: protocol.CacheProtocolVersion,
	}}); err != nil {
		if s.cacheCarriers != nil {
			s.cacheCarriers.unregister(verified.ID, session)
		}
		_ = session.Close()
		return
	}
	finishHandshakeStream(rw)
	session.release()
	s.metrics.nonServingCarriersConnected.Add(1)
	defer func() {
		s.metrics.nonServingCarriersConnected.Add(-1)
		if s.cacheCarriers != nil {
			s.cacheCarriers.unregister(verified.ID, session)
		}
		_ = session.Close()
	}()
	if s.cacheKeys != nil {
		s.cacheKeys.acquire(verified.ID, verified.CacheVerificationKey)
		defer s.cacheKeys.release(verified.ID)
	}
	if s.redactConnLogs {
		s.logger.Info("cache carrier connected")
	} else {
		s.logger.Info("cache carrier connected", "id", verified.ID, "hosts", verified.Hostnames)
	}
	s.awaitCarrierEnd(ctx, session, verified, nil)
}

const cacheKeyRetentionTTL = cache.MaxTokenTTL

type cacheKeyEntry struct {
	keys      *cache.VerificationKeys
	active    int
	expiresAt time.Time
}

type cacheKeyRegistry struct {
	now   func() time.Time
	mu    sync.Mutex
	rings map[string]*cacheKeyEntry
}

func newCacheKeyRegistry() *cacheKeyRegistry {
	return &cacheKeyRegistry{
		now:   time.Now,
		rings: make(map[string]*cacheKeyEntry),
	}
}

func (r *cacheKeyRegistry) currentTime() time.Time {
	if r != nil && r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *cacheKeyRegistry) pruneLocked(now time.Time) {
	for id, entry := range r.rings {
		if entry.active == 0 && !entry.expiresAt.IsZero() && !now.Before(entry.expiresAt) {
			delete(r.rings, id)
		}
	}
}

func (r *cacheKeyRegistry) acquire(carrierID string, key []byte) {
	if r == nil || carrierID == "" {
		return
	}
	now := r.currentTime()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)
	if entry := r.rings[carrierID]; entry != nil {
		current := entry.keys.Snapshot()[0]
		if !bytes.Equal(current, key) {
			_ = entry.keys.Rotate(key)
		}
		entry.active++
		entry.expiresAt = time.Time{}
		return
	}
	keys, err := cache.NewVerificationKeys(key)
	if err != nil {
		return
	}
	r.rings[carrierID] = &cacheKeyEntry{keys: keys, active: 1}
}

func (r *cacheKeyRegistry) release(carrierID string) {
	if r == nil || carrierID == "" {
		return
	}
	now := r.currentTime()
	r.mu.Lock()
	defer r.mu.Unlock()
	if entry := r.rings[carrierID]; entry != nil && entry.active > 0 {
		entry.active--
		if entry.active == 0 {
			entry.expiresAt = now.Add(cacheKeyRetentionTTL)
		}
	}
	r.pruneLocked(now)
}

func (r *cacheKeyRegistry) keys(carrierID string) *cache.VerificationKeys {
	if r == nil {
		return nil
	}
	now := r.currentTime()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(now)
	if entry := r.rings[carrierID]; entry != nil {
		return entry.keys
	}
	return nil
}

type cacheCarrierRegistry struct {
	mu       sync.Mutex
	sessions map[string]protocol.Session
}

func newCacheCarrierRegistry() *cacheCarrierRegistry {
	return &cacheCarrierRegistry{sessions: make(map[string]protocol.Session)}
}

// register makes session the carrier's cache session and closes the previous one.
// It returns false, leaving the current carrier in place, for a credential that
// is already revoked.
func (r *cacheCarrierRegistry) register(carrierID string, session protocol.Session, revoked <-chan struct{}) bool {
	if r == nil || carrierID == "" || session == nil {
		return true
	}
	r.mu.Lock()
	if isRevoked(revoked) {
		r.mu.Unlock()
		return false
	}
	prev := r.sessions[carrierID]
	r.sessions[carrierID] = session
	r.mu.Unlock()
	if prev != nil && prev != session {
		_ = prev.Close()
	}
	return true
}

func (r *cacheCarrierRegistry) unregister(carrierID string, session protocol.Session) {
	if r == nil || carrierID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sessions[carrierID] == session {
		delete(r.sessions, carrierID)
	}
}

func (r *cacheCarrierRegistry) get(carrierID string) protocol.Session {
	if r == nil || carrierID == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessions[carrierID]
}

// awaitCarrierEnd blocks until the carrier session ends, the server context is
// cancelled, or — when the verifying token carried an expires-at claim — that
// token expires. On expiry it closes the session so a still-open carrier is torn
// down at its token deadline, not merely refused on the next dial
// (RELAY-REVOKE-1). The verifier's deferred Close() then unregisters the carrier.
//
// verified.ExpiresAt is the token's own self-contained, already-verified expiry
// claim (ADR-0018 §5 short-TTL tunnel token). A zero ExpiresAt (e.g. the
// StaticTokenVerifier's shared-secret carriers) leaves the token timer disabled.
// Either kind of carrier can still close after a replacement drains it.
func (s *Server) awaitCarrierEnd(ctx context.Context, session protocol.Session, verified VerifiedCarrier, carrier *carrier) {
	if verified.Revoked != nil {
		// Every wait below ends when the session closes, including the hold for
		// superseded streams, so revocation only has to close it.
		go s.closeWhenRevoked(session, verified)
	}
	var expiry <-chan time.Time
	if !verified.ExpiresAt.IsZero() {
		timer := time.NewTimer(time.Until(verified.ExpiresAt))
		defer timer.Stop()
		expiry = timer.C
	}
	var drained <-chan struct{}
	if carrier != nil {
		drained = carrier.drained
	}
	select {
	case <-session.CloseChan():
	case <-ctx.Done():
	case <-drained:
		_ = session.Close()
		<-session.CloseChan()
	case <-expiry:
		if carrier != nil && carrier.isDraining() && s.holdSupersededCarrier(ctx, session, carrier, verified.ExpiresAt) {
			return
		}
		if s.redactConnLogs {
			s.logger.Info("carrier token expired, tearing down session")
		} else {
			s.logger.Info("carrier token expired, tearing down session", "id", verified.ID)
		}
		_ = session.Close()
		<-session.CloseChan()
	}
}

func (s *Server) closeWhenRevoked(session protocol.Session, verified VerifiedCarrier) {
	select {
	case <-session.CloseChan():
	case <-verified.Revoked:
		s.logRevoked(verified)
		_ = session.Close()
	}
}

// refuseRevokedCarrier ends a carrier whose credential was replaced between its
// verification and its registration.
func (s *Server) refuseRevokedCarrier(rw protocol.FrameReadWriter, session protocol.Session, verified VerifiedCarrier) {
	s.logRevoked(verified)
	s.refuseCarrierSession(rw, session, "unauthorized")
}

// refuseCarrierSession tells the home why its verified carrier is refused, then
// closes the session.
func (s *Server) refuseCarrierSession(rw protocol.FrameReadWriter, session protocol.Session, reason string) {
	_ = s.writeAckFrame(rw, protocol.Frame{Type: protocol.FrameError, Error: reason})
	if hsStream, ok := rw.(*quic.Stream); ok {
		s.lingerQUICRefusal(session.CloseChan(), hsStream)
	}
	_ = session.Close()
}

func (s *Server) logRevoked(verified VerifiedCarrier) {
	if s.redactConnLogs {
		s.logger.Info("carrier credential revoked, tearing down session")
	} else {
		s.logger.Info("carrier credential revoked, tearing down session", "id", verified.ID)
	}
}

// isRevoked reports whether a credential was replaced or removed; a nil channel
// belongs to a credential that cannot be.
func isRevoked(revoked <-chan struct{}) bool {
	select {
	case <-revoked:
		return true
	default:
		return false
	}
}

// supersededSuccessorPoll is how often an expired superseded carrier rechecks
// whether a live same-identity carrier still holds its routes.
const supersededSuccessorPoll = time.Second

// holdSupersededCarrier keeps an expired, superseded carrier open for the
// streams already on it. While a live successor (hasLiveSuccessor) holds one of
// its hostnames it waits until expiresAt+supersededMaxAge. That successor holds
// an unexpired token, so the identity's authority stays bounded by a valid
// token. Once no live successor remains it waits at most expiredSessionDrain.
// When supersededMaxAge is set, it never waits past that deadline, even if
// the successor was already gone at expiry. It returns true when the session
// ended or the server context was cancelled, and false when the caller should
// close the session: its last stream finished or a bound elapsed.
func (s *Server) holdSupersededCarrier(ctx context.Context, session protocol.Session, carrier *carrier, expiresAt time.Time) bool {
	drainFor := s.expiredSessionDrain
	if s.supersededMaxAge > 0 {
		deadline := expiresAt.Add(s.supersededMaxAge)
		if s.registry.hasLiveSuccessor(carrier) && !s.awaitSuccessorLoss(ctx, session, carrier, deadline) {
			return session.IsClosed() || ctx.Err() != nil
		}
		drainFor = min(drainFor, time.Until(deadline))
	}
	if drainFor <= 0 {
		return false
	}
	drain := time.NewTimer(drainFor)
	defer drain.Stop()
	select {
	case <-session.CloseChan():
		return true
	case <-ctx.Done():
		return true
	case <-carrier.drained:
		return false
	case <-drain.C:
		return false
	}
}

// awaitSuccessorLoss waits while a live successor holds one of carrier's
// hostnames. It returns true once no live successor remains, and false when
// the session ended, ctx was cancelled, the last stream finished or the
// deadline passed.
func (s *Server) awaitSuccessorLoss(ctx context.Context, session protocol.Session, carrier *carrier, deadline time.Time) bool {
	maxAge := time.NewTimer(time.Until(deadline))
	defer maxAge.Stop()
	interval := s.supersededPoll
	if interval <= 0 {
		interval = supersededSuccessorPoll
	}
	poll := time.NewTicker(interval)
	defer poll.Stop()
	for s.registry.hasLiveSuccessor(carrier) {
		select {
		case <-session.CloseChan():
			return false
		case <-ctx.Done():
			return false
		case <-carrier.drained:
			return false
		case <-maxAge.C:
			return false
		case <-poll.C:
		}
	}
	return true
}

func (s *Server) handlePublicConn(ctx context.Context, conn net.Conn) {
	defer conn.Close() //nolint:errcheck // public connection cleanup.
	stopClosing := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClosing()
	result, err := sni.PeekClientHello(conn, 64*1024, s.publicPeekT)
	if err != nil {
		if s.publicRejectLog.shouldLog("peek_failed") {
			s.logHandshakeReadFailure("public rejected", conn.RemoteAddr(), err)
		}
		return
	}
	carrier := s.registry.lookup(result.ServerName)
	if carrier == nil {
		if s.publicRejectLog.shouldLog("no_carrier") {
			if s.redactConnLogs {
				s.logger.Warn("public rejected", "reason", "no_carrier")
			} else {
				s.logger.Warn("public rejected", "remote", conn.RemoteAddr(), "host", result.ServerName, "reason", "no_carrier")
			}
		}
		return
	}
	source := sourcePrefix(conn.RemoteAddr())
	// Every relayed stream can pin a carrier stream window in the relay, so
	// the relay-wide stream count is held to the stream memory budget. Acquire
	// the global per-source cap first so one source targeting multiple carriers
	// cannot exhaust streamSlots for unrelated tenants.
	if !s.streamPerIP.acquire(source) {
		s.metrics.streamMemoryBudgetRefusals.Add(1)
		if s.publicRejectLog.shouldLog("source_stream_memory_budget_reached") {
			if s.redactConnLogs {
				s.logger.Warn("public rejected", "reason", "source_stream_memory_budget_reached")
			} else {
				s.logger.Warn("public rejected", "remote", conn.RemoteAddr(), "host", result.ServerName, "carrier", carrier.id, "reason", "source_stream_memory_budget_reached")
			}
		}
		return
	}
	releaseSlot := func() {
		<-s.streamSlots
		s.streamPerIP.release(source)
	}
	select {
	case s.streamSlots <- struct{}{}:
		// The slot is held until the carrier stream is gone, which after an
		// abrupt end can be later than this handler: see the splice call.
		defer func() { releaseSlot() }()
	default:
		s.streamPerIP.release(source)
		s.metrics.streamMemoryBudgetRefusals.Add(1)
		if s.publicRejectLog.shouldLog("stream_memory_budget_reached") {
			if s.redactConnLogs {
				s.logger.Warn("public rejected", "reason", "stream_memory_budget_reached")
			} else {
				s.logger.Warn("public rejected", "remote", conn.RemoteAddr(), "host", result.ServerName, "carrier", carrier.id, "reason", "stream_memory_budget_reached")
			}
		}
		return
	}
	s.streamMu.Lock()
	if s.streamDraining {
		s.streamMu.Unlock()
		return
	}
	// Admission and shutdown share this lock so Wait never races a new Add.
	s.streamWG.Add(1)
	s.streamMu.Unlock()
	defer s.streamWG.Done()
	carrier, stream, release, err := s.openCarrierStream(result.ServerName, source, carrier, conn)
	for capErr, reason := range map[error]string{
		errSourceCarrierCapReached:  "source_carrier_stream_cap_reached",
		errIdentityStreamCapReached: "identity_stream_cap_reached",
	} {
		if !errors.Is(err, capErr) {
			continue
		}
		if s.publicRejectLog.shouldLog(reason) {
			if s.redactConnLogs {
				s.logger.Warn("public rejected", "reason", reason)
			} else {
				s.logger.Warn("public rejected", "remote", conn.RemoteAddr(), "host", result.ServerName, "carrier", carrier.id, "reason", reason)
			}
		}
		return
	}
	if err != nil {
		if isFairUseThrottled(err) {
			s.metrics.fairUseRefusals.Add(1)
			if carrier.usage != nil && carrier.usage.shouldLogRefusal() {
				if s.redactConnLogs {
					s.logger.Warn("public rejected", "reason", "fair_use_throttled", "err", err)
				} else {
					s.logger.Warn("public rejected", "remote", conn.RemoteAddr(), "host", result.ServerName, "carrier", carrier.id, "reason", "fair_use_throttled", "err", err)
				}
			}
			return
		}
		if s.publicRejectLog.shouldLog("open_carrier_stream_failed") {
			if s.redactConnLogs {
				s.logger.Warn("public rejected", "reason", "open_carrier_stream_failed")
			} else {
				s.logger.Warn("public rejected", "remote", conn.RemoteAddr(), "host", result.ServerName, "carrier", carrier.id, "reason", "open_carrier_stream_failed")
			}
		}
		return
	}
	defer release()
	defer stream.Close() //nolint:errcheck // stream teardown during relay splice cleanup.
	s.metrics.streamsActive.Add(1)
	defer s.metrics.streamsActive.Add(-1)
	if s.redactConnLogs {
		s.logger.Debug("stream opened")
	} else {
		s.logger.Debug("stream opened", "host", result.ServerName, "carrier", carrier.id, "remote", conn.RemoteAddr())
	}

	clientReader := io.MultiReader(bytesReader(result.Prefix), conn)
	if s.splice(ctx, carrier, stream, conn, clientReader) {
		return
	}
	// The stream ended abruptly. Its carrier stream can keep a full receive
	// buffer until the home closes it, so the memory slot stays taken until
	// then, off this handler so the client connection is released now.
	freeSlot := releaseSlot
	releaseSlot = func() {}
	go func() {
		defer freeSlot()
		protocol.DiscardAbortedStream(stream)
	}()
}

// openCarrierStream opens a stream for source on carrier, retrying once on a
// fresh carrier when the selected one entered drain between lookup and open.
// The per-source/per-carrier budget is acquired against the carrier the stream
// is actually opened on, and the returned release frees both the stream slot
// and that budget.
func (s *Server) openCarrierStream(host, source string, selected *carrier, client net.Conn) (*carrier, net.Conn, func(), error) {
	openBudgeted := func(c *carrier) (*carrier, net.Conn, func(), error) {
		if !s.publicPerCarrier.acquire(source, c.id) {
			return c, nil, nil, errSourceCarrierCapReached
		}
		// c.open counts streams per carrier object. A rotation leaves the old
		// carrier's streams running beside the new carrier's, so the identity
		// is also held to one stream cap across all of its carriers.
		if !s.identityStreams.acquire(c.id) {
			s.publicPerCarrier.release(source, c.id)
			return c, nil, nil, errIdentityStreamCapReached
		}
		stream, release, err := c.open(client)
		if err != nil {
			s.identityStreams.release(c.id)
			s.publicPerCarrier.release(source, c.id)
			return c, stream, release, err
		}
		return c, stream, func() {
			if release != nil {
				release()
			}
			s.identityStreams.release(c.id)
			s.publicPerCarrier.release(source, c.id)
		}, nil
	}
	used, stream, release, err := openBudgeted(selected)
	if !errors.Is(err, errCarrierDraining) {
		return used, stream, release, err
	}
	fresh := s.registry.lookup(host)
	if fresh == nil || fresh == selected {
		return used, stream, release, err
	}
	return openBudgeted(fresh)
}

func connectionLogMode(redact bool) string {
	if redact {
		return "redacted"
	}
	return "metadata"
}

// spliceResult reports how one direction of a spliced copy ended: clean is true
// for a graceful EOF (the peer half-closed its write side) and false when the
// copy ended on an error (an abrupt disconnect of either end).
type spliceResult struct {
	clean bool
}

const abruptSpliceDeadline = 250 * time.Millisecond

// splice runs the byte-blind bidirectional pipe between the public client and the
// carrier upstream (yamux stream). It must satisfy two opposing requirements:
//
//   - A graceful half-close on one direction (clean EOF) must NOT tear down the
//     other: a client that half-closes its write side mid-request still expects
//     the in-flight download to finish, and vice versa. So we wait for BOTH
//     directions and only CloseWrite() the destination on a clean EOF.
//   - An abrupt disconnect of either peer (read/write error, not EOF) must tear
//     down BOTH halves. Otherwise the surviving copy can park forever reading
//     from a quiet-but-open peer that will never see the dead side, leaking the
//     goroutine, fd, stream-cap slot, and public-conn semaphore slot.
//
// We distinguish the two via copyWithLimit's error return: on the first direction
// to finish with an error we force-close both conns, which unblocks the parked
// read in the other direction so it returns promptly and the handler can clean up.
//
// Residual (accepted, 2026-06-13): a client that closes GRACEFULLY (FIN/clean EOF)
// while the upstream stays open-but-silent leaves the upstream->client copy parked
// until the upstream finally closes. At the byte level this is indistinguishable
// from a legitimate write-half-close + long download (the half-close-download case
// above), so we deliberately do NOT add an idle/inactivity deadline: a byte-blind
// timeout would also cut genuinely idle long-lived connections (websockets, SSE,
// long-poll). A well-behaved home backend closes on the propagated half-close, so
// this only bites a hung upstream -- MaxPublicConns + StreamCap bound the total
// exposure instead.
//
// The opposite stall is bounded (CORE-2252): a client that accepts no bytes
// while the upstream has data for it pins up to a carrier stream window in the
// relay. That is not an idle connection, so writes to the client go through a
// stallWriter, which ends the stream abruptly once the client has accepted
// nothing for clientWriteStallT. A stream with nothing to send never trips it.
// splice reports whether both directions ended cleanly.
func (s *Server) splice(ctx context.Context, carrier *carrier, upstream net.Conn, client net.Conn, clientReader io.Reader) bool {
	done := make(chan spliceResult, 2)
	copyBytes := func(dst io.Writer, src io.Reader, direction string) {
		// A panic here is outside the connection handler's recover. Report it
		// as an abrupt end so splice tears both halves down (CORE-2254).
		defer func() {
			if r := recover(); r != nil {
				s.reportConnPanic("splice", r)
				done <- spliceResult{}
			}
		}()
		timer := s.metrics.newForwardTimer(src, direction)
		_, err := copyWithLimit(ctx, dst, timer, carrier.limiter, carrier.reserveBytes, func(reserved, written int64) {
			// A failed or cut-short write forwarded nothing to time.
			if written == reserved {
				timer.observe()
			}
			if written > 0 {
				s.metrics.bytesRelayed.Add(written)
			}
			if !carrier.settleBytes(reserved, written) {
				protocol.AbortStream(upstream)
				_ = client.Close()
			}
		})
		if err == nil {
			// Clean EOF: propagate the half-close so the peer sees it, but leave
			// the live opposite direction running.
			if w, ok := dst.(*stallWriter); ok {
				dst = w.conn
			}
			protocol.HalfCloseWrite(dst)
		}
		done <- spliceResult{clean: err == nil}
	}
	go copyBytes(upstream, clientReader, directionToCarrier)
	go copyBytes(&stallWriter{conn: client, timeout: s.clientWriteStallT, stalled: func() {
		s.metrics.streamsStalledClosed.Add(1)
	}}, upstream, directionToClient)

	// The internal context ends only after graceful drain. At that point
	// even a silent peer left after a clean half-close must be interrupted.
	for remaining := 2; remaining > 0; {
		select {
		case result := <-done:
			remaining--
			if result.clean {
				continue
			}
		case <-ctx.Done():
		}
		deadline := time.Now().Add(abruptSpliceDeadline)
		_ = upstream.SetDeadline(deadline)
		_ = client.SetDeadline(deadline)
		protocol.AbortStream(upstream)
		protocol.AbortStream(client)
		for range remaining {
			<-done
		}
		return false
	}
	return true
}

type byteSliceReader []byte

func bytesReader(b []byte) *byteSliceReader {
	r := byteSliceReader(b)
	return &r
}

func (r *byteSliceReader) Read(p []byte) (int, error) {
	if len(*r) == 0 {
		return 0, io.EOF
	}
	n := copy(p, *r)
	*r = (*r)[n:]
	return n, nil
}

// writeAckFrame writes FrameAck under a fresh handshake write deadline so a
// carrier advertising a zero receive window cannot block FrameAck indefinitely,
// without carrying an almost-expired Hello deadline into yamux startup.
func (s *Server) writeAckFrame(rw protocol.FrameReadWriter, frame protocol.Frame) error {
	if s.carrierHandshakeT > 0 {
		if d, ok := rw.(interface{ SetWriteDeadline(time.Time) error }); ok {
			_ = d.SetWriteDeadline(time.Now().Add(s.carrierHandshakeT))
		}
	}
	return protocol.WriteFrame(rw, frame)
}

// finishHandshakeStream clears the handshake write deadline on rw after
// FrameAck is written. On QUIC carriers, rw is the dedicated Hello/Ack stream
// rather than the multiplexed connection, so it is also closed and read-canceled
// immediately so a peer cannot pin unread data outside streamSlots.
func finishHandshakeStream(rw protocol.FrameReadWriter) {
	if d, ok := rw.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(time.Time{})
	}
	if hs, ok := rw.(*quic.Stream); ok {
		_ = hs.Close()
		hs.CancelRead(0)
	}
}

// errFairUseBound reports a chunk refused because forwarding it would exceed
// the tunnel's fair-use crash-loss bound.
var errFairUseBound = errors.New("relay: fair-use crash-loss bound reached")

var spliceBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, fairUseCopyChunkMax)
		return &buf
	},
}

// copyWithLimit forwards src to dst in chunks of at most fairUseCopyChunkMax.
// reserve, when set, admits each chunk before it is written; record, when set,
// then receives the reserved and written byte counts, even for a failed write.
func copyWithLimit(ctx context.Context, dst io.Writer, src io.Reader, limiter *byteLimiter, reserve func(int64) bool, record func(reserved, written int64)) (int64, error) {
	bufPtr := spliceBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer spliceBufPool.Put(bufPtr)
	var written int64
	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			limiter.Wait(ctx, nr)
			// Wait returns promptly when shutdown cancels the splice. Do not
			// forward the chunk it was waiting to admit after authority has
			// ended; that would also reserve and account bytes after teardown.
			if err := ctx.Err(); err != nil {
				return written, err
			}
			if reserve != nil && !reserve(int64(nr)) {
				return written, errFairUseBound
			}
			nw, ew := dst.Write(buf[:nr])
			if nw > 0 {
				written += int64(nw)
			}
			if record != nil {
				record(int64(nr), int64(max(nw, 0)))
			}
			if ew != nil {
				return written, ew
			}
			if nw != nr {
				return written, io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				return written, nil
			}
			return written, er
		}
	}
}

type carrier struct {
	id            string
	session       protocol.Session
	streamCap     int
	active        int
	mu            sync.Mutex
	limiter       *byteLimiter
	fairUse       *fairUseLimiter
	usage         *tunnelUsage // cached fair-use accounting for c.id; nil if fairUse disabled
	tunnelsActive *atomic.Int64
	bytesRelayed  atomic.Int64
	draining      bool
	drained       chan struct{}
	drainOnce     sync.Once
	// expiresAt is the verified token expiry; zero means no token deadline.
	expiresAt time.Time
	// revoked closes when the credential is replaced; nil means it cannot be.
	revoked <-chan struct{}
}

var errCarrierDraining = errors.New("carrier draining")

func (c *carrier) beginDrain() {
	c.mu.Lock()
	c.draining = true
	if c.drained == nil {
		c.drained = make(chan struct{})
	}
	if c.active == 0 {
		c.drainOnce.Do(func() { close(c.drained) })
	}
	c.mu.Unlock()
}

func (c *carrier) isDraining() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.draining
}

func (c *carrier) holdsDrainingStreams() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.draining && c.active > 0 && !c.session.IsClosed()
}

func (c *carrier) activate() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.draining {
		return errCarrierDraining
	}
	c.active++
	if c.active == 1 && c.tunnelsActive != nil {
		c.tunnelsActive.Add(1)
	}
	return nil
}

func (c *carrier) release() {
	c.mu.Lock()
	c.active--
	if c.active == 0 && c.tunnelsActive != nil {
		c.tunnelsActive.Add(-1)
	}
	if c.active == 0 && c.draining {
		c.drainOnce.Do(func() { close(c.drained) })
	}
	c.mu.Unlock()
}

func (c *carrier) open(client net.Conn) (net.Conn, func(), error) {
	if c.usage != nil && c.fairUse.store != nil {
		reservation, err := c.usage.reserve(c.streamCap)
		if err != nil {
			return nil, func() {}, err
		}
		if err := c.activate(); err != nil {
			reservation.release()
			return nil, func() {}, err
		}
		stream, err := c.session.Open()
		if err != nil {
			c.release()
			reservation.release()
			return nil, func() {}, err
		}
		reservation.start(func() {
			// A yamux Close only stops local writes and can wait for a
			// session FIN. Cut off the public socket in both directions
			// and wake blocked carrier I/O before attempting that FIN.
			_ = client.Close()
			_ = stream.SetDeadline(time.Now())
			protocol.AbortStream(stream)
		})
		return stream, func() {
			reservation.release()
			c.release()
		}, nil
	}
	limit := c.streamCap
	throttled := false
	if c.usage != nil && c.usage.hardLimited() {
		throttled = true
		limit = min(limit, c.usage.parent.throttledMaxConns)
	}
	c.mu.Lock()
	if c.draining {
		c.mu.Unlock()
		return nil, func() {}, errCarrierDraining
	}
	if c.active >= limit {
		c.mu.Unlock()
		if throttled {
			return nil, func() {}, errFairUseThrottled(limit)
		}
		return nil, func() {}, errors.New("stream cap reached")
	}
	c.active++
	// A carrier becomes an "active tunnel" the moment it starts relaying its first
	// in-flight stream (0->1), and stops being one when its last stream releases
	// (1->0). This is a distinct signal from carriers_connected, which counts every
	// handshaked carrier including idle ones.
	if c.active == 1 && c.tunnelsActive != nil {
		c.tunnelsActive.Add(1)
	}
	c.mu.Unlock()
	release := func() {
		c.release()
	}
	stream, err := c.session.Open()
	if err != nil {
		release()
		return nil, func() {}, err
	}
	return stream, release, nil
}

// reserveBytes admits a chunk against the tunnel's fair-use bound before the
// copy path forwards it.
func (c *carrier) reserveBytes(n int64) bool {
	if c.usage == nil {
		return true
	}
	return c.usage.reserveCopy(n)
}

// settleBytes records a forwarded chunk against its reservation.
func (c *carrier) settleBytes(reserved, written int64) bool {
	if c.usage == nil {
		return c.recordBytes(written)
	}
	if written > 0 {
		c.bytesRelayed.Add(written)
	}
	return c.usage.settleCopy(reserved, written)
}

func (c *carrier) recordBytes(n int64) bool {
	if n <= 0 {
		return true
	}
	c.bytesRelayed.Add(n)
	if c.usage != nil {
		// Direct per-tunnel accounting via the cached pointer: no global limiter lock,
		// no full-map scan per chunk. usage.add does its own per-tunnel locking.
		return c.usage.add(n)
	}
	return true
}

type registry struct {
	mu           sync.RWMutex
	byHost       map[string]*carrier
	hostsFor     map[*carrier][]string
	pending      map[string]*carrier
	pendingHosts map[*carrier][]string
}

func newRegistry() *registry {
	return &registry{
		byHost:       make(map[string]*carrier),
		hostsFor:     make(map[*carrier][]string),
		pending:      make(map[string]*carrier),
		pendingHosts: make(map[*carrier][]string),
	}
}

// register claims hostnames for carrier c on a first-writer-wins basis. A host
// already mapped to a still-live carrier of a DIFFERENT identity is NOT overwritten:
// silently stealing a live host would let a second carrier presenting the same allowed
// host hijack another's traffic (a takeover vector). Such hosts are returned in refused
// so the caller can log them. Two cases are still allowed to take over a host:
//   - a same-identity reconnect (existing.id == c.id): the carrier re-registering its
//     own host, e.g. after a network blip, before yamux has detected the stale session
//     as closed. Refusing this would break legitimate reconnection.
//   - a host owned by a closed carrier (e.g. one whose unregister has not yet run after
//     a crash), regardless of identity.
func (r *registry) register(c *carrier, hostnames []string) (accepted, refused []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.registerLocked(c, hostnames, true)
}

// registerPending reserves hostnames for carrier c before its FrameAck is
// written. Hostnames without a live same-identity incumbent are installed in
// byHost immediately (behind ackGatedSession) so the route is ready as soon as
// the peer reads Ack. Hostnames currently served by a live same-identity
// carrier stay routed to that incumbent until commitPending runs after FrameAck
// succeeds, so a failed Ack write neither drains the incumbent nor drops its
// route.
func (r *registry) registerPending(c *carrier, hostnames []string) (accepted, refused []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.registerLocked(c, hostnames, false)
}

func (r *registry) registerLocked(c *carrier, hostnames []string, immediate bool) (accepted, refused []string) {
	// Checked under the lock that assigns routes, so a revoked credential cannot
	// take the route back from the carrier that replaced it.
	if isRevoked(c.revoked) {
		return nil, nil
	}
	if r.pending == nil {
		r.pending = make(map[string]*carrier)
	}
	if r.pendingHosts == nil {
		r.pendingHosts = make(map[*carrier][]string)
	}
	accepted = make([]string, 0, len(hostnames))
	var activeHosts []string
	var pendingHosts []string
	for _, host := range hostnames {
		host = normalizeHost(host)
		existing := r.byHost[host]
		if existing != nil && existing.id != c.id && !existing.session.IsClosed() {
			refused = append(refused, host)
			continue
		}
		if pending := r.pending[host]; pending != nil && pending.id != c.id && !pending.session.IsClosed() {
			refused = append(refused, host)
			continue
		}
		if !immediate && existing != nil && existing != c && existing.id == c.id && !existing.session.IsClosed() {
			r.pending[host] = c
			pendingHosts = append(pendingHosts, host)
			accepted = append(accepted, host)
			continue
		}
		if existing != nil && existing != c && existing.id == c.id {
			existing.beginDrain()
		}
		if p := r.pending[host]; p != nil && p != c {
			delete(r.pending, host)
		}
		r.byHost[host] = c
		activeHosts = append(activeHosts, host)
		accepted = append(accepted, host)
	}
	if len(activeHosts) > 0 {
		r.hostsFor[c] = activeHosts
	}
	if len(pendingHosts) > 0 {
		r.pendingHosts[c] = pendingHosts
	}
	return accepted, refused
}

// commitPending promotes any same-identity hostnames still reserved by c in
// pending into byHost and begins draining the superseded incumbents. It returns
// false (and cleans up c's remaining reservations) if c was revoked or began
// draining before commit, or no longer holds any route.
func (r *registry) commitPending(c *carrier) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if isRevoked(c.revoked) || c.isDraining() {
		r.unregisterLocked(c)
		return false
	}
	if pending := r.pendingHosts[c]; len(pending) > 0 {
		hosts := r.hostsFor[c]
		for _, host := range pending {
			if r.pending[host] != c {
				continue
			}
			delete(r.pending, host)
			existing := r.byHost[host]
			if existing != nil && existing.id != c.id && !existing.session.IsClosed() {
				continue
			}
			if existing != nil && existing != c && existing.id == c.id {
				existing.beginDrain()
			}
			r.byHost[host] = c
			hosts = append(hosts, host)
		}
		delete(r.pendingHosts, c)
		if len(hosts) > 0 {
			r.hostsFor[c] = hosts
		}
	}
	if len(r.hostsFor[c]) == 0 {
		r.unregisterLocked(c)
		return false
	}
	return true
}

func (r *registry) unregister(c *carrier) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unregisterLocked(c)
}

func (r *registry) unregisterLocked(c *carrier) {
	for _, host := range r.hostsFor[c] {
		if r.byHost[host] == c {
			// r.mu orders register/unregister. Pointer equality is the TOCTOU
			// guard: a stale carrier cannot delete a newer reconnect's host claim.
			delete(r.byHost, host)
		}
	}
	delete(r.hostsFor, c)
	for _, host := range r.pendingHosts[c] {
		if r.pending[host] == c {
			delete(r.pending, host)
		}
	}
	delete(r.pendingHosts, c)
}

// hasLiveSuccessor reports whether a different carrier of c's identity that
// still has authority holds any hostname c registered: open, not itself
// superseded, and with an unexpired token. A superseded carrier can stay in
// byHost for hostnames its replacement did not claim, so it must not count, or
// expired carriers could extend each other along a partial-hostname chain.
func (r *registry) hasLiveSuccessor(c *carrier) bool {
	now := time.Now()
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, host := range r.hostsFor[c] {
		cur := r.byHost[host]
		if cur == nil || cur == c || cur.id != c.id || cur.session.IsClosed() || cur.isDraining() {
			continue
		}
		if cur.expiresAt.IsZero() || now.Before(cur.expiresAt) {
			return true
		}
	}
	return false
}

func (r *registry) lookup(host string) *carrier {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.byHost[normalizeHost(host)]
}

func (r *registry) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for c := range r.hostsFor {
		_ = c.session.Close()
	}
	for c := range r.pendingHosts {
		_ = c.session.Close()
	}
}

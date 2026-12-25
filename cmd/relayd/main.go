package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/beamfall/relay/internal/cache"
	"github.com/beamfall/relay/internal/config"
	"github.com/beamfall/relay/internal/protocol"
	"github.com/beamfall/relay/internal/relay"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "cache-serve":
			runCacheServe(os.Args[2:])
			return
		case "cache-supervise":
			os.Exit(runCacheSupervisor(os.Args[2:]))
		}
	}
	var problems startupProblems
	fairUseEnabledDefault := fromEnv(&problems, "RELAYD_FAIR_USE_ENABLED", config.BoolEnvOrDefault, false)
	fairUseWindowDaysDefault := fromEnv(&problems, "RELAYD_FAIR_USE_WINDOW_DAYS", config.IntEnvOrDefault, 30)
	fairUseSoftLimitDefault := fromEnv(&problems, "RELAYD_FAIR_USE_SOFT_LIMIT_BYTES", config.Int64EnvOrDefault, 0)
	fairUseHardLimitDefault := fromEnv(&problems, "RELAYD_FAIR_USE_HARD_LIMIT_BYTES", config.Int64EnvOrDefault, 0)
	fairUseThrottledMaxConnsDefault := fromEnv(&problems, "RELAYD_FAIR_USE_THROTTLED_MAX_CONNS", config.IntEnvOrDefault, 4)
	fairUseLeaseTTLDefault := fromEnv(&problems, "RELAYD_FAIR_USE_LEASE_TTL", config.DurationEnvOrDefault, relay.DefaultFairUseLeaseTTL)
	fairUseFenceMarginDefault := fromEnv(&problems, "RELAYD_FAIR_USE_FENCE_MARGIN", config.DurationEnvOrDefault, relay.DefaultFairUseFenceMargin)
	maxPublicConnsDefault := fromEnv(&problems, "RELAYD_MAX_PUBLIC_CONNS", config.IntEnvOrDefault, 1024)
	maxPublicConnsPerIPDefault := fromEnv(&problems, "RELAYD_MAX_PUBLIC_CONNS_PER_IP", config.IntEnvOrDefault, 64)
	maxStreamsPerCarrierIPDefault := fromEnv(&problems, "RELAYD_MAX_STREAMS_PER_IP_PER_CARRIER", config.IntEnvOrDefault, 0)
	maxStreamsPerIPDefault := fromEnv(&problems, "RELAYD_MAX_STREAMS_PER_IP", config.IntEnvOrDefault, 0)
	hmacNonceSnapshotSyncDefault := fromEnv(&problems, "RELAYD_HMAC_NONCE_SNAPSHOT_SYNC", config.BoolEnvOrDefault, false)
	clientWriteStallTimeoutDefault := fromEnv(&problems, "RELAYD_CLIENT_WRITE_STALL_TIMEOUT", config.DurationEnvOrDefault, relay.DefaultClientWriteStallTimeout)
	streamMemoryBudgetDefault := fromEnv(&problems, "RELAYD_STREAM_MEMORY_BUDGET_BYTES", config.Int64EnvOrDefault, relay.DefaultStreamMemoryBudgetBytes)
	streamCap, err := registerStreamCapFlag(flag.CommandLine, os.Getenv("RELAYD_STREAM_CAP"))
	if err != nil {
		problems.addEnv("RELAYD_STREAM_CAP", "must be a whole number")
		streamCap, _ = registerStreamCapFlag(flag.CommandLine, "")
	}
	hmacNonceStoreCapacity, err := registerHMACNonceStoreCapacityFlag(flag.CommandLine, os.Getenv("RELAYD_HMAC_NONCE_STORE_CAPACITY"))
	if err != nil {
		problems.addEnv("RELAYD_HMAC_NONCE_STORE_CAPACITY", "must be a whole number")
		hmacNonceStoreCapacity, _ = registerHMACNonceStoreCapacityFlag(flag.CommandLine, "")
	}
	redactConnectionLogsDefault := fromEnv(&problems, "RELAYD_REDACT_CONNECTION_LOGS", config.BoolEnvOrDefault, true)
	adminAllowPublicDefault := fromEnv(&problems, "RELAYD_ADMIN_ALLOW_PUBLIC", config.BoolEnvOrDefault, false)
	publicPeekTimeoutDefault := fromEnv(&problems, "RELAYD_PUBLIC_PEEK_TIMEOUT", config.DurationEnvOrDefault, 3*time.Second)
	maxCarrierConnsDefault := fromEnv(&problems, "RELAYD_MAX_CARRIER_CONNS", config.IntEnvOrDefault, relay.DefaultMaxCarrierConns)
	maxPendingCarrierConnsDefault := fromEnv(&problems, "RELAYD_MAX_PENDING_CARRIER_CONNS", config.IntEnvOrDefault, relay.DefaultMaxPendingCarrierConns)
	maxPendingCarrierConnsPerIPDefault := fromEnv(&problems, "RELAYD_MAX_PENDING_CARRIER_CONNS_PER_IP", config.IntEnvOrDefault, relay.DefaultMaxPendingCarrierConnsPerSource)
	rateBytesPerSecDefault := fromEnv(&problems, "RELAYD_RATE_BYTES_PER_SEC", config.Int64EnvOrDefault, int64(0))
	rateBurstBytesDefault := fromEnv(&problems, "RELAYD_RATE_BURST_BYTES", config.Int64EnvOrDefault, int64(0))
	shutdownGraceDefault := fromEnv(&problems, "RELAYD_SHUTDOWN_GRACE", config.DurationEnvOrDefault, 30*time.Second)
	expiredSessionDrainDefault := fromEnv(&problems, "RELAYD_EXPIRED_SESSION_DRAIN", config.DurationEnvOrDefault, 30*time.Second)
	supersededStreamMaxAgeDefault := fromEnv(&problems, "RELAYD_SUPERSEDED_STREAM_MAX_AGE", config.DurationEnvOrDefault, 4*time.Hour)
	yamuxStreamWindowBytesDefault := fromEnv(&problems, "RELAYD_YAMUX_STREAM_WINDOW_BYTES", config.IntEnvOrDefault, 0)
	disableReachProbeDefault := fromEnv(&problems, "RELAYD_DISABLE_REACH_PROBE", config.BoolEnvOrDefault, false)

	var (
		publicAddr               = flag.String("public-addr", config.EnvOrDefault(os.Getenv("RELAYD_PUBLIC_ADDR"), ":8443"), "public TLS passthrough listener address")
		carrierAddr              = flag.String("carrier-addr", config.EnvOrDefault(os.Getenv("RELAYD_CARRIER_ADDR"), ":9443"), "carrier TLS listener address")
		quicAddr                 = flag.String("quic-addr", os.Getenv("RELAYD_QUIC_ADDR"), "ADR-0018 v2 QUIC carrier listener address (UDP); empty uses --carrier-addr (the same port number), \"off\" disables it")
		adminAddr                = flag.String("admin-addr", config.EnvOrDefault(os.Getenv("RELAYD_ADMIN_ADDR"), "127.0.0.1:9080"), "localhost admin listener address")
		adminAllowPublic         = flag.Bool("admin-allow-public", adminAllowPublicDefault, "explicitly allow --admin-addr to bind a non-loopback, non-private address; without this a public admin bind refuses to start")
		adminMetricsTokenFile    = flag.String("admin-metrics-token-file", os.Getenv("RELAYD_ADMIN_METRICS_TOKEN_FILE"), "file holding the bearer credential that guards /metrics when --admin-addr is non-loopback (ADR-0146 §5); also read from RELAYD_ADMIN_METRICS_TOKEN. A non-loopback admin bind refuses to start without it")
		certFile                 = flag.String("carrier-cert", os.Getenv("RELAYD_CARRIER_CERT"), "carrier TLS certificate file")
		keyFile                  = flag.String("carrier-key", os.Getenv("RELAYD_CARRIER_KEY"), "carrier TLS key file")
		tokenFile                = flag.String("token-file", os.Getenv("RELAYD_TOKEN_FILE"), "carrier token/secret file for self-hosted/test deployments (see --token-mode)")
		tokenMode                = flag.String("token-mode", config.EnvOrDefault(os.Getenv("RELAYD_TOKEN_MODE"), defaultTokenMode), "carrier token verification mode: 'hmac' (production default; the token file/env value is a shared SECRET and carriers present expiring, replay-resistant v2 tunnel tokens), 'hosted' (Ed25519 tokens minted by beamfall-cloud; requires --hosted-pubkeys-file), or 'static' (insecure development only; requires BEAMFALL_RELAY_DEV=1)")
		hostedPubkeysFile        = flag.String("hosted-pubkeys-file", os.Getenv("RELAYD_HOSTED_PUBKEYS_FILE"), "hosted token mode only: JSON map of key_id to base64 Ed25519 public key (reloaded on SIGHUP and keyset poll)")
		hmacNonceStorePath       = flag.String("hmac-nonce-store", config.EnvOrDefault(os.Getenv("RELAYD_HMAC_NONCE_STORE"), defaultHMACNonceStorePath), "hmac token mode: persistent replay-state file. All relay instances must use the same path on storage with POSIX lock/atomic-rename semantics; hosted mode requires RELAYD_HOSTED_REDIS_URL instead")
		hmacNonceSnapshotSync    = flag.Bool("hmac-nonce-snapshot-sync", hmacNonceSnapshotSyncDefault, "hmac token mode: compact every admission into the JSON snapshot instead of WAL-only appends (enable during rolling upgrades while older replicas that do not read .wal share the path)")
		disableReachProbe        = flag.Bool("disable-reach-probe", disableReachProbeDefault, "disable the SurfaceReachProbe dial-back capability")
		hostnames                = flag.String("hostnames", os.Getenv("RELAYD_HOSTNAMES"), "comma-separated hostnames this relay accepts with the shared token; use --servers-file instead when homes should not be able to act for each other")
		serversFile              = flag.String("servers-file", os.Getenv("RELAYD_SERVERS_FILE"), "file listing each home server's hostname with its own secret, as written by beamfall-relay add-server; changes apply without a restart. Replaces the shared token and --hostnames")
		maxPublicConns           = flag.Int("max-public-conns", maxPublicConnsDefault, "max concurrently-handled public connections; over the cap accepts are closed; 0 uses the default")
		maxPublicConnsPerIP      = flag.Int("max-public-conns-per-ip", maxPublicConnsPerIPDefault, "max concurrently-handled public connections from one IPv4 /32 or IPv6 /64 (defense-in-depth against partial-record floods); over the cap accepts are closed; 0 uses the default")
		maxStreamsPerCarrierIP   = flag.Int("max-streams-per-ip-per-carrier", maxStreamsPerCarrierIPDefault, "max concurrent streams from one IPv4 /32 or IPv6 /64 to one carrier; 0 uses one quarter of --stream-cap (minimum 1)")
		maxStreamsPerIP          = flag.Int("max-streams-per-ip", maxStreamsPerIPDefault, "max concurrent streams from one IPv4 /32 or IPv6 /64 across all carriers; 0 uses one quarter of the stream memory budget's stream limit (minimum 1)")
		publicPeekTimeout        = flag.Duration("public-peek-timeout", publicPeekTimeoutDefault, "how long the public listener waits to read a client's TLS ClientHello for SNI-blind routing before closing the connection; shorter shrinks the partial-record flood window; 0 uses the default")
		maxCarrierConns          = flag.Int("max-carrier-conns", maxCarrierConnsDefault, "max authenticated carrier sessions; size for twice the number of home servers (carrier rotation briefly holds two each); over the cap an authenticated carrier is refused with \"over capacity\"; 0 uses the default")
		maxPendingCarrierConns   = flag.Int("max-pending-carrier-conns", maxPendingCarrierConnsDefault, "max carrier connections that have not yet authenticated (in backoff or handshake); when full a new connection replaces the oldest pending one of the source holding the most; 0 uses the default")
		maxPendingCarrierPerIP   = flag.Int("max-pending-carrier-conns-per-ip", maxPendingCarrierConnsPerIPDefault, "max unauthenticated carrier connections from one IPv4 /32 or IPv6 /64; over the cap accepts are closed; 0 uses the default")
		rateBytes                = flag.Int64("rate-bytes-per-sec", rateBytesPerSecDefault, "per-carrier byte rate limit; 0 disables")
		rateBurst                = flag.Int64("rate-burst-bytes", rateBurstBytesDefault, "per-carrier byte rate burst; defaults to rate")
		fairUseEnabled           = flag.Bool("fair-use-enabled", fairUseEnabledDefault, "enable rolling-window fair-use accounting and hard-limit throttling")
		fairUseWindowDays        = flag.Int("fair-use-window-days", fairUseWindowDaysDefault, "fair-use rolling window in days")
		fairUseSoftLimitBytes    = flag.Int64("fair-use-soft-limit-bytes", fairUseSoftLimitDefault, "fair-use soft limit in bytes; 0 disables soft crossings")
		fairUseHardLimitBytes    = flag.Int64("fair-use-hard-limit-bytes", fairUseHardLimitDefault, "fair-use hard limit in bytes; 0 disables throttling")
		fairUseThrottledMaxConns = flag.Int("fair-use-throttled-max-conns", fairUseThrottledMaxConnsDefault, "new-connection ceiling for tunnels over the hard fair-use limit")
		fairUseStore             = flag.String("fair-use-store", config.EnvOrDefault(os.Getenv("RELAYD_FAIR_USE_STORE"), "memory"), "fair-use backend: memory (single instance) or redis (shared hosted instances)")
		fairUseRedisURL          = flag.String("fair-use-redis-url", os.Getenv("RELAYD_FAIR_USE_REDIS_URL"), "Redis URL for shared fair-use accounting; prefer RELAYD_FAIR_USE_REDIS_URL so credentials are not exposed in process arguments")
		fairUseOutboxPath        = flag.String("fair-use-outbox", config.EnvOrDefault(os.Getenv("RELAYD_FAIR_USE_OUTBOX"), defaultFairUseOutboxPath), "redis fair-use mode only: private durable final-delta outbox; startup fails closed unless existing records replay before listeners bind")
		fairUseLeaseTTL          = flag.Duration("fair-use-lease-ttl", fairUseLeaseTTLDefault, "redis fair-use mode only: stream lease TTL; live streams survive a Redis outage shorter than lease TTL minus fence margin minus 10s (70s at the defaults)")
		fairUseFenceMargin       = flag.Duration("fair-use-fence-margin", fairUseFenceMarginDefault, "redis fair-use mode only: the relay closes a stream this long before its unconfirmed lease can expire in Redis")
		shutdownGrace            = flag.Duration("shutdown-grace", shutdownGraceDefault, "on shutdown, stop accepting new public connections then wait this long for in-flight streams to drain before force-close; 0 = immediate")
		expiredSessionDrain      = flag.Duration("expired-session-drain", expiredSessionDrainDefault, "additional grace after token expiry for streams on a superseded carrier to drain; unsuperseded carriers still close at expiry")
		supersededStreamMaxAge   = flag.Duration("superseded-stream-max-age", supersededStreamMaxAgeDefault, "how long past its token expiry a superseded carrier may keep existing streams while a live same-identity carrier holds its hostnames; 0 restores the expired-session-drain cut")
		redactConnectionLogs     = flag.Bool("redact-connection-logs", redactConnectionLogsDefault, "omit public remote address, SNI hostname, and carrier id from connection logs")
		yamuxStreamWindowBytes   = flag.Int("yamux-stream-window-bytes", yamuxStreamWindowBytesDefault, "v1 (TLS/TCP) carrier per-stream flow-control window in bytes; 0 uses the 4 MiB default. The tunnel client's --yamux-stream-window-bytes MUST match.")
		clientWriteStallTimeout  = flag.Duration("client-write-stall-timeout", clientWriteStallTimeoutDefault, "close a stream whose public client accepts no bytes for this long while the relay holds data for it; a client that takes any bytes inside the period keeps its stream; 0 uses the 5m default")
		streamMemoryBudgetBytes  = flag.Int64("stream-memory-budget-bytes", streamMemoryBudgetDefault, "memory relayed streams may buffer in total; the relay carries at most this divided by one stream's worst-case buffer (twice the yamux stream window, or the 8 MiB QUIC stream window if larger) and refuses streams beyond it; keep the host memory limit at least 128 MiB above it; 0 uses the 320 MiB default")
	)
	flag.Parse()

	if err := protocol.ValidateYamuxStreamWindowBytes(int64(*yamuxStreamWindowBytes)); err != nil {
		problems.addEnv("RELAYD_YAMUX_STREAM_WINDOW_BYTES", err.Error())
	}
	logger := slog.Default()
	certReloader := loadCarrierCertificate(&problems, *certFile, *keyFile, logger)
	// Resolve the /metrics bearer credential from env or file (same secret
	// handling as the carrier token — never argv/ps). Unset is fine for a
	// loopback admin bind — the default deployment — so the load is optional;
	// relay.Start fails closed on a non-loopback bind with no credential.
	adminMetricsToken, err := config.OptionalSecretFromEnvOrFile(os.Getenv("RELAYD_ADMIN_METRICS_TOKEN"), *adminMetricsTokenFile)
	if err != nil {
		problems.addEnv("RELAYD_ADMIN_METRICS_TOKEN_FILE", err.Error())
	}
	credentials := loadCredentials(&problems, credentialSettings{
		tokenMode:          *tokenMode,
		devMode:            os.Getenv(config.DevModeEnv),
		token:              os.Getenv("RELAYD_TOKEN"),
		tokenFile:          *tokenFile,
		hostedPubkeysFile:  *hostedPubkeysFile,
		hostedRedisURL:     os.Getenv("RELAYD_HOSTED_REDIS_URL"),
		hostnames:          config.SplitCSV(*hostnames),
		serversFile:        *serversFile,
		nonceStorePath:     *hmacNonceStorePath,
		nonceStoreCapacity: *hmacNonceStoreCapacity,
		nonceSnapshotSync:  *hmacNonceSnapshotSync,
		logger:             logger,
	})
	if credentials.hostedStore != nil {
		defer credentials.hostedStore.Close() //nolint:errcheck // shutdown
	}
	checkListeners(&problems, *publicAddr, *carrierAddr, resolveQUICAddr(*quicAddr, *carrierAddr), *adminAddr,
		*adminAllowPublic, len(adminMetricsToken) != 0 || *adminMetricsTokenFile != "")
	if err := (relay.FairUseConfig{
		Enabled: *fairUseEnabled, Store: *fairUseStore, RedisURL: *fairUseRedisURL, WindowDays: *fairUseWindowDays,
		LeaseTTL: *fairUseLeaseTTL, FenceMargin: *fairUseFenceMargin,
	}).Validate(); err != nil {
		problems.add("--fair-use-* (RELAYD_FAIR_USE_*)", err.Error())
	}
	if err := problems.err(); err != nil {
		log.Fatal(err)
	}
	if limit, set := applyMemoryLimit(*streamMemoryBudgetBytes, os.Getenv("GOMEMLIMIT")); set {
		logger.Info("go memory limit set from the stream memory budget", "bytes", limit)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	reloadSignals := make(chan os.Signal, 1)
	signal.Notify(reloadSignals, syscall.SIGHUP)
	defer signal.Stop(reloadSignals)
	go certReloader.Watch(ctx, time.Minute, reloadSignals)
	if credentials.servers != nil {
		serversSignals := make(chan os.Signal, 1)
		signal.Notify(serversSignals, syscall.SIGHUP)
		defer signal.Stop(serversSignals)
		go credentials.servers.watch(ctx, serversPollInterval, serversSignals, logger)
	}
	if credentials.hostedReloader != nil {
		hostedSignals := make(chan os.Signal, 1)
		signal.Notify(hostedSignals, syscall.SIGHUP)
		defer signal.Stop(hostedSignals)
		go credentials.hostedReloader.Watch(ctx, time.Minute, hostedSignals)
	}
	server, err := relay.Start(ctx, buildRelayConfig(relaydFlags{
		publicAddr:               *publicAddr,
		tokenMode:                *tokenMode,
		tokenVerifier:            credentials.verifier,
		carrierAddr:              *carrierAddr,
		quicAddr:                 resolveQUICAddr(*quicAddr, *carrierAddr),
		adminAddr:                *adminAddr,
		adminAllowPublic:         *adminAllowPublic,
		adminMetricsToken:        string(adminMetricsToken),
		getCertificate:           certReloader.GetCertificate,
		certificateNotAfter:      certReloader.NotAfter,
		streamCap:                *streamCap,
		maxPublicConns:           *maxPublicConns,
		maxPublicConnsPerIP:      *maxPublicConnsPerIP,
		maxStreamsPerCarrierIP:   *maxStreamsPerCarrierIP,
		maxStreamsPerIP:          *maxStreamsPerIP,
		publicPeekTimeout:        *publicPeekTimeout,
		maxCarrierConns:          *maxCarrierConns,
		maxPendingCarrierConns:   *maxPendingCarrierConns,
		maxPendingCarrierPerIP:   *maxPendingCarrierPerIP,
		rateBytes:                *rateBytes,
		rateBurst:                *rateBurst,
		shutdownGrace:            *shutdownGrace,
		expiredSessionDrain:      *expiredSessionDrain,
		supersededStreamMaxAge:   *supersededStreamMaxAge,
		fairUseEnabled:           *fairUseEnabled,
		fairUseWindowDays:        *fairUseWindowDays,
		fairUseSoftLimitBytes:    *fairUseSoftLimitBytes,
		fairUseHardLimitBytes:    *fairUseHardLimitBytes,
		fairUseThrottledMaxConns: *fairUseThrottledMaxConns,
		fairUseStore:             *fairUseStore,
		fairUseRedisURL:          *fairUseRedisURL,
		fairUseOutboxPath:        *fairUseOutboxPath,
		fairUseLeaseTTL:          *fairUseLeaseTTL,
		fairUseFenceMargin:       *fairUseFenceMargin,
		redactConnectionLogs:     redactConnectionLogs,
		yamuxStreamWindowBytes:   *yamuxStreamWindowBytes,
		clientWriteStallTimeout:  *clientWriteStallTimeout,
		streamMemoryBudgetBytes:  *streamMemoryBudgetBytes,
		disableReachProbe:        *disableReachProbe,
		logger:                   logger,
	}))
	if err != nil {
		log.Fatalf("start relayd: %v", err)
	}
	// Hosted/multi-tenant deployments must run both abuse controls: a per-carrier
	// byte rate limit AND fair-use accounting. With neither active a single
	// tunnel can saturate a shared relay. Emit a startup notice so an operator
	// who exposes this relay to untrusted tenants cannot miss the gap. Purely
	// self-hosted single-tenant operators can ignore it (see
	// docs/operator-self-hosted-relay.md, "Hosted / multi-tenant deployments").
	if *rateBytes <= 0 && !*fairUseEnabled {
		logger.Warn("no abuse controls enabled: both --rate-bytes-per-sec and --fair-use-enabled are off; a single tunnel can saturate the relay. Enable both for any hosted/multi-tenant deployment (docs/operator-self-hosted-relay.md).")
	}
	logger.Info("relayd listening", "public", server.PublicAddr(), "carrier", server.CarrierAddr(), "quic", server.QUICAddr(), "admin", server.AdminAddr())
	<-ctx.Done()
	server.Shutdown(*shutdownGrace)
	server.Wait()
}

func registerStreamCapFlag(fs *flag.FlagSet, envValue string) (*int, error) {
	defaultValue, err := config.IntEnvOrDefault(envValue, 64)
	if err != nil {
		return nil, err
	}
	return fs.Int("stream-cap", defaultValue, "per-carrier concurrent stream cap; --stream-cap uses 64 when RELAYD_STREAM_CAP is unset"), nil
}

// registerHMACNonceStoreCapacityFlag registers --hmac-nonce-store-capacity,
// defaulting to RELAYD_HMAC_NONCE_STORE_CAPACITY or relay.DefaultNonceStoreCapacity.
func registerHMACNonceStoreCapacityFlag(fs *flag.FlagSet, envValue string) (*int, error) {
	defaultValue, err := config.IntEnvOrDefault(envValue, relay.DefaultNonceStoreCapacity)
	if err != nil {
		return nil, err
	}
	usage := fmt.Sprintf("hmac token mode only: live replay nonces the store holds before new carrier dials are refused (fail closed, log code and dial outcome nonce_store_full); the default %d uses a historical 24h sizing window x %d tokens/s x 150%% headroom; every instance sharing --hmac-nonce-store should use the same value", relay.DefaultNonceStoreCapacity, relay.NonceStoreSizingPeakMintRate)
	return fs.Int("hmac-nonce-store-capacity", defaultValue, usage), nil
}

func runCacheServe(args []string) {
	tenantCapDefault, err := config.Int64EnvOrDefault(os.Getenv("RELAYD_CACHE_TENANT_CAP_BYTES"), 0)
	if err != nil {
		log.Fatalf("load cache tenant cap default: %v", err)
	}
	adminAllowPublicDefault, err := config.BoolEnvOrDefault(os.Getenv("RELAYD_CACHE_ADMIN_ALLOW_PUBLIC"), false)
	if err != nil {
		log.Fatalf("load cache admin-allow-public default: %v", err)
	}
	maxConnsDefault, err := config.IntEnvOrDefault(os.Getenv("RELAYD_CACHE_MAX_CONNS"), cache.DefaultMaxConns)
	if err != nil {
		log.Fatalf("load cache max conns default: %v", err)
	}
	fs := flag.NewFlagSet("cache-serve", flag.ExitOnError)
	addr := fs.String("cache-addr", config.EnvOrDefault(os.Getenv("RELAYD_CACHE_ADDR"), ":9444"), "HTTPS Media Cache segment listener address")
	adminAddr := fs.String("cache-admin-addr", config.EnvOrDefault(os.Getenv("RELAYD_CACHE_ADMIN_ADDR"), "127.0.0.1:9081"), "cache health/metrics listener address")
	adminAllowPublic := fs.Bool("cache-admin-allow-public", adminAllowPublicDefault, "explicitly allow --cache-admin-addr to bind a non-loopback, non-private address")
	adminMetricsTokenFile := fs.String("cache-admin-metrics-token-file", os.Getenv("RELAYD_CACHE_ADMIN_METRICS_TOKEN_FILE"), "file holding the bearer credential that guards cache /metrics when --cache-admin-addr is non-loopback")
	certFile := fs.String("cache-cert", os.Getenv("RELAYD_CACHE_CERT"), "cache HTTPS certificate file")
	keyFile := fs.String("cache-key", os.Getenv("RELAYD_CACHE_KEY"), "cache HTTPS key file")
	tokenKeyFile := fs.String("cache-token-key-file", os.Getenv("RELAYD_CACHE_TOKEN_KEY_FILE"), "CacheAccessToken HMAC verification key file")
	storeKeyFile := fs.String("cache-store-key-file", os.Getenv("RELAYD_CACHE_STORE_KEY_FILE"), "cache store metadata signing key file")
	storeDir := fs.String("cache-store-dir", config.EnvOrDefault(os.Getenv("RELAYD_CACHE_STORE_DIR"), "/var/lib/beamfall-relay/cache"), "cache segment store directory")
	tenantCapBytes := fs.Int64("cache-tenant-cap-bytes", tenantCapDefault, "per-tenant cache hard cap in bytes; 0 = min(25 GiB, 10% free disk)")
	maxConns := fs.Int("cache-max-conns", maxConnsDefault, "max concurrent HTTPS connections on the cache-serve listener; 0 uses the default")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("parse cache flags: %v", err)
	}
	tokenKey, err := config.SecretFromEnvOrFile(os.Getenv("RELAYD_CACHE_TOKEN_KEY"), *tokenKeyFile)
	if err != nil {
		log.Fatalf("load cache token key: %v", err)
	}
	storeKey, err := config.SecretFromEnvOrFile(os.Getenv("RELAYD_CACHE_STORE_KEY"), *storeKeyFile)
	if err != nil {
		log.Fatalf("load cache store key: %v", err)
	}
	adminMetricsToken, err := config.OptionalSecretFromEnvOrFile(os.Getenv("RELAYD_CACHE_ADMIN_METRICS_TOKEN"), *adminMetricsTokenFile)
	if err != nil {
		log.Fatalf("load cache admin metrics token: %v", err)
	}
	certReloader, err := config.NewCertificateReloader(*certFile, *keyFile, slog.Default())
	if err != nil {
		log.Fatalf("load cache TLS certificate: %v", err)
	}
	store, err := cache.NewStore(*storeDir, storeKey, *tenantCapBytes)
	if err != nil {
		log.Fatalf("open cache store: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	reloadSignals := make(chan os.Signal, 1)
	signal.Notify(reloadSignals, syscall.SIGHUP)
	defer signal.Stop(reloadSignals)
	go certReloader.Watch(ctx, time.Minute, reloadSignals)
	server, err := cache.Start(ctx, cache.Config{
		Addr:              *addr,
		AdminAddr:         *adminAddr,
		AdminAllowPublic:  *adminAllowPublic,
		AdminMetricsToken: string(adminMetricsToken),
		TLSConfig: &tls.Config{
			GetCertificate: certReloader.GetCertificate,
			MinVersion:     tls.VersionTLS13,
		},
		TokenVerifier: cache.HMACTokenVerifier{Key: tokenKey},
		Store:         store,
		MaxConns:      *maxConns,
		Logger:        slog.Default(),
	})
	if err != nil {
		log.Fatalf("start cache server: %v", err)
	}
	slog.Info("relayd cache-serve listening", "cache", server.Addr(), "admin", server.AdminAddr())
	<-ctx.Done()
	if err := server.Close(); err != nil {
		slog.Error("cache server shutdown", "err", err)
	}
}

func runCacheSupervisor(args []string) int {
	cacheUIDDefault, err := config.IntEnvOrDefault(os.Getenv("RELAYD_CACHE_UID"), -1)
	if err != nil {
		log.Fatalf("load cache uid default: %v", err)
	}
	cacheGIDDefault, err := config.IntEnvOrDefault(os.Getenv("RELAYD_CACHE_GID"), -1)
	if err != nil {
		log.Fatalf("load cache gid default: %v", err)
	}
	fs := flag.NewFlagSet("cache-supervise", flag.ExitOnError)
	restartBudget := fs.Int("restart-budget", 5, "cache-serve restart budget before operator alert and supervisor exit")
	restartWindow := fs.Duration("restart-window", 10*time.Minute, "window for the cache-serve restart budget")
	initialBackoff := fs.Duration("restart-backoff", time.Second, "initial cache-serve crash-loop backoff")
	maxBackoff := fs.Duration("restart-max-backoff", 30*time.Second, "max cache-serve crash-loop backoff")
	cacheUID := fs.Int("cache-uid", cacheUIDDefault, "numeric OS uid for the cache-serve child; -1 leaves the current uid")
	cacheGID := fs.Int("cache-gid", cacheGIDDefault, "numeric OS gid for the cache-serve child; -1 leaves the current gid")
	cacheLogFile := fs.String("cache-log-file", os.Getenv("RELAYD_CACHE_LOG_FILE"), "append-only log file for cache-serve stdout/stderr; empty inherits supervisor logs")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("parse cache-supervise flags: %v", err)
	}
	childArgs := fs.Args()
	if len(childArgs) > 0 && childArgs[0] == "--" {
		childArgs = childArgs[1:]
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	code, err := superviseCacheServe(ctx, childArgs, supervisorConfig{
		restartBudget:  *restartBudget,
		restartWindow:  *restartWindow,
		initialBackoff: *initialBackoff,
		maxBackoff:     *maxBackoff,
		cacheUID:       *cacheUID,
		cacheGID:       *cacheGID,
		cacheLogFile:   *cacheLogFile,
		logger:         slog.Default(),
	})
	if err != nil {
		slog.Error("cache-serve supervisor alert", "err", err)
	}
	return code
}

type supervisorConfig struct {
	restartBudget  int
	restartWindow  time.Duration
	initialBackoff time.Duration
	maxBackoff     time.Duration
	cacheUID       int
	cacheGID       int
	cacheLogFile   string
	executable     string
	logger         *slog.Logger
}

func superviseCacheServe(ctx context.Context, args []string, cfg supervisorConfig) (int, error) {
	if cfg.restartBudget <= 0 {
		cfg.restartBudget = 1
	}
	if cfg.restartWindow <= 0 {
		cfg.restartWindow = 10 * time.Minute
	}
	if cfg.initialBackoff <= 0 {
		cfg.initialBackoff = time.Second
	}
	if cfg.maxBackoff < cfg.initialBackoff {
		cfg.maxBackoff = cfg.initialBackoff
	}
	if cfg.logger == nil {
		cfg.logger = slog.Default()
	}
	if err := validateCacheChildIdentity(cfg.cacheUID, cfg.cacheGID); err != nil {
		return 1, err
	}
	exe := cfg.executable
	if exe == "" {
		var err error
		exe, err = os.Executable()
		if err != nil {
			return 1, fmt.Errorf("locate relayd executable: %w", err)
		}
	}
	restarts := []time.Time{}
	backoff := cfg.initialBackoff
	for {
		cmd, logFile, cmdErr := cacheServeCommand(ctx, exe, args, cfg)
		if cmdErr != nil {
			return 1, cmdErr
		}
		err := cmd.Run()
		if logFile != nil {
			if closeErr := logFile.Close(); closeErr != nil && err == nil {
				err = closeErr
			}
		}
		if ctx.Err() != nil {
			return 0, nil
		}
		if err == nil {
			return 0, nil
		}
		now := time.Now()
		cutoff := now.Add(-cfg.restartWindow)
		kept := restarts[:0]
		for _, at := range restarts {
			if at.After(cutoff) {
				kept = append(kept, at)
			}
		}
		restarts = append(kept, now)
		if len(restarts) > cfg.restartBudget {
			return 1, fmt.Errorf("cache-serve exceeded restart budget: %d crashes inside %s", len(restarts), cfg.restartWindow)
		}
		cfg.logger.Warn("cache-serve exited; restarting", "err", err, "backoff", backoff)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return 0, nil
		case <-timer.C:
		}
		backoff = minDuration(backoff*2, cfg.maxBackoff)
	}
}

func validateCacheChildIdentity(uid, gid int) error {
	if uid < -1 || gid < -1 {
		return fmt.Errorf("cache child uid/gid must be >= -1")
	}
	if (uid == -1) != (gid == -1) {
		return fmt.Errorf("cache child uid and gid must be configured together")
	}
	return nil
}

func cacheServeCommand(ctx context.Context, exe string, args []string, cfg supervisorConfig) (*exec.Cmd, *os.File, error) {
	cmd := exec.CommandContext(ctx, exe, append([]string{"cache-serve"}, args...)...)
	cmd.Stdin = os.Stdin
	if cfg.cacheUID >= 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: uint32(cfg.cacheUID), Gid: uint32(cfg.cacheGID)},
		}
	}
	if cfg.cacheLogFile == "" {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd, nil, nil
	}
	logFile, err := os.OpenFile(cfg.cacheLogFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, fmt.Errorf("open cache child log: %w", err)
	}
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	return cmd, logFile, nil
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// relaydFlags holds the resolved relayd flag/env values. It exists so the
// flag-to-relay.Config wiring (notably the operator-tunable connection caps)
// is testable without standing up a listener.
type relaydFlags struct {
	publicAddr               string
	tokenMode                string
	tokenVerifier            relay.TokenVerifier
	carrierAddr              string
	quicAddr                 string
	adminAddr                string
	adminAllowPublic         bool
	adminMetricsToken        string
	getCertificate           func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	certificateNotAfter      func() time.Time
	streamCap                int
	maxPublicConns           int
	maxPublicConnsPerIP      int
	maxStreamsPerCarrierIP   int
	maxStreamsPerIP          int
	publicPeekTimeout        time.Duration
	maxCarrierConns          int
	maxPendingCarrierConns   int
	maxPendingCarrierPerIP   int
	rateBytes                int64
	rateBurst                int64
	shutdownGrace            time.Duration
	expiredSessionDrain      time.Duration
	supersededStreamMaxAge   time.Duration
	redactConnectionLogs     *bool
	yamuxStreamWindowBytes   int
	clientWriteStallTimeout  time.Duration
	streamMemoryBudgetBytes  int64
	disableReachProbe        bool
	fairUseEnabled           bool
	fairUseWindowDays        int
	fairUseSoftLimitBytes    int64
	fairUseHardLimitBytes    int64
	fairUseThrottledMaxConns int
	fairUseStore             string
	fairUseRedisURL          string
	fairUseOutboxPath        string
	fairUseLeaseTTL          time.Duration
	fairUseFenceMargin       time.Duration
	logger                   *slog.Logger
}

// Carrier token verification modes (--token-mode). Static presents/compares the
// token bytes directly (replayable if captured); hmac treats the token bytes as a
// shared secret from which carriers mint expiring, replay-resistant v2 tunnel
// tokens (docs/operator-self-hosted-relay.md, "Expiring, Replay-Resistant Tunnel
// Tokens (v2)").
const (
	tokenModeStatic           = "static"
	tokenModeHMAC             = "hmac"
	tokenModeHosted           = "hosted"
	defaultTokenMode          = tokenModeHMAC
	defaultHMACNonceStorePath = "/var/lib/beamfall-relay/hmac-nonces.json"
	defaultFairUseOutboxPath  = "/var/lib/beamfall-relay/fairuse-outbox.json"
)

func validateTokenMode(mode, devMode string) error {
	if mode == tokenModeHMAC || mode == tokenModeHosted {
		return nil
	}
	if mode != tokenModeStatic {
		return fmt.Errorf("unknown --token-mode %q (want %q, %q, or %q)", mode, tokenModeStatic, tokenModeHMAC, tokenModeHosted)
	}
	if devMode != "1" {
		return fmt.Errorf("--token-mode %q is insecure-development-only and is refused in production because static bearer tokens never expire and are replayable if captured: set %s=1 to enable it", tokenModeStatic, config.DevModeEnv)
	}
	return nil
}

// buildTokenVerifier selects the TokenVerifier for the resolved --token-mode.
// The hmac verifier sets AcceptLegacyV1 false: the shipped binaries never minted
// legacy v1 tokens (static mode sends the raw token, not a v1 HMAC), so there is
// no v1 carrier population to upgrade in place — strict v2 from the start.
func buildTokenVerifier(mode string, token []byte, hosts []string, nonceStorePath string, nonceStoreCapacity int) (relay.TokenVerifier, error) {
	if mode == tokenModeHMAC {
		store, err := relay.NewFileHMACNonceStoreWithCapacity(nonceStorePath, nonceStoreCapacity)
		if err != nil {
			return nil, fmt.Errorf("initialize hmac nonce store %q: %w", nonceStorePath, err)
		}
		return &relay.HMACTokenVerifier{
			Secret:     token,
			Hostnames:  hosts,
			NonceStore: store,
		}, nil
	}
	if mode != tokenModeStatic {
		return nil, fmt.Errorf("unknown token mode %q", mode)
	}
	return relay.StaticTokenVerifier{
		Token:     token,
		CarrierID: "static",
		Hostnames: hosts,
	}, nil
}

// quicAddrOff is the --quic-addr value that disables the QUIC carrier listener.
const quicAddrOff = "off"

// resolveQUICAddr applies the --quic-addr default (CORE-2283): tunnel clients
// try QUIC first on the carrier address's port number, so the QUIC listener
// defaults to the carrier address and is disabled only by "off".
func resolveQUICAddr(quicAddr, carrierAddr string) string {
	switch quicAddr {
	case "":
		return carrierAddr
	case quicAddrOff:
		return ""
	default:
		return quicAddr
	}
}

// buildRelayConfig maps resolved relayd flags to relay.Config. Connection caps
// pass through verbatim; a 0/negative cap falls through to the library default.
func buildRelayConfig(f relaydFlags) relay.Config {
	cfg := relay.Config{
		PublicAddr:        f.publicAddr,
		CarrierAddr:       f.carrierAddr,
		QUICAddr:          f.quicAddr,
		AdminAddr:         f.adminAddr,
		AdminAllowPublic:  f.adminAllowPublic,
		AdminMetricsToken: f.adminMetricsToken,
		CarrierTLSConfig: &tls.Config{
			GetCertificate: f.getCertificate,
			MinVersion:     tls.VersionTLS13,
		},
		CarrierCertificateNotAfter:      f.certificateNotAfter,
		TokenVerifier:                   f.tokenVerifier,
		StreamCap:                       f.streamCap,
		MaxPublicConns:                  f.maxPublicConns,
		MaxPublicConnsPerIP:             f.maxPublicConnsPerIP,
		PublicPeekTimeout:               f.publicPeekTimeout,
		MaxCarrierConns:                 f.maxCarrierConns,
		MaxPendingCarrierConns:          f.maxPendingCarrierConns,
		MaxPendingCarrierConnsPerSource: f.maxPendingCarrierPerIP,
		RateBytesPerSec:                 f.rateBytes,
		RateBurstBytes:                  f.rateBurst,
		ShutdownGrace:                   f.shutdownGrace,
		ExpiredSessionDrain:             f.expiredSessionDrain,
		SupersededStreamMaxAge:          f.supersededStreamMaxAge,
		RedactConnectionLogs:            f.redactConnectionLogs,
		YamuxStreamWindowBytes:          f.yamuxStreamWindowBytes,
		ClientWriteStallTimeout:         f.clientWriteStallTimeout,
		StreamMemoryBudgetBytes:         f.streamMemoryBudgetBytes,
		DisableReachProbe:               f.disableReachProbe,
		FairUse: relay.FairUseConfig{
			Enabled:           f.fairUseEnabled,
			WindowDays:        f.fairUseWindowDays,
			SoftLimitBytes:    f.fairUseSoftLimitBytes,
			HardLimitBytes:    f.fairUseHardLimitBytes,
			ThrottledMaxConns: f.fairUseThrottledMaxConns,
			Store:             f.fairUseStore,
			RedisURL:          f.fairUseRedisURL,
			OutboxPath:        f.fairUseOutboxPath,
			LeaseTTL:          f.fairUseLeaseTTL,
			FenceMargin:       f.fairUseFenceMargin,
		},
		Logger: f.logger,
	}
	cfg.MaxStreamsPerIPPerCarrier = f.maxStreamsPerCarrierIP
	cfg.MaxStreamsPerIP = f.maxStreamsPerIP
	return cfg
}

// applyMemoryLimit gives the Go runtime a soft memory limit of the stream
// memory budget plus the relay's headroom, so the collector keeps garbage
// from stream buffers inside the sizing rule the packaging documents. An
// operator's GOMEMLIMIT wins. It reports the limit and whether it set one.
func applyMemoryLimit(streamMemoryBudgetBytes int64, gomemlimit string) (int64, bool) {
	if gomemlimit != "" {
		return 0, false
	}
	if streamMemoryBudgetBytes <= 0 {
		streamMemoryBudgetBytes = relay.DefaultStreamMemoryBudgetBytes
	}
	limit := streamMemoryBudgetBytes + relay.StreamMemoryHeadroomBytes
	debug.SetMemoryLimit(limit)
	return limit, true
}

package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math"
	"math/big"
	"net"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/beamfall/relay/internal/loadtest"
	"github.com/beamfall/relay/internal/relay"
	"github.com/beamfall/relay/internal/tunnel"
)

func main() {
	var (
		duration  = flag.Duration("duration", 30*time.Second, "soak duration")
		streams   = flag.Int("streams", 8, "concurrent tunneled streams")
		mbps      = flag.Float64("mbps", 32, "target aggregate throughput in megabits per second")
		host      = flag.String("host", "home.relay.test", "SNI hostname")
		fairUse   = flag.Bool("fair-use", false, "enable fair-use accounting with high test limits")
		transport = flag.String("transport", tunnel.TransportTCP, "carrier transport: tcp (v1 yamux) or quic (ADR-0018 v2)")
	)
	// Latency mode (CORE-2246) has its own flags; -streams, -mbps, -fair-use
	// and -transport apply to the throughput soak only.
	var (
		mode         = flag.String("mode", "throughput", "throughput (soak) or latency (control-stream latency under media load, both carriers)")
		lossPercent  = flag.Float64("loss-percent", 1, "latency mode: loss injected on the emulated carrier link for the lossy runs")
		linkMbps     = flag.Float64("link-mbps", 20, "latency mode: emulated carrier link rate in megabits per second")
		linkDelay    = flag.Duration("link-delay", 10*time.Millisecond, "latency mode: emulated one-way carrier link delay")
		mediaStreams = flag.Int("media-streams", 1, "latency mode: bulk streams saturating the carrier")
		listenHost   = flag.String("listen-host", "127.0.0.1", "latency mode: interface address for the carrier listeners and the fake home server; leave the loopback default unless the outside carrier runs on another machine")
		externalLink = flag.Bool("external-link", false, "latency mode: no emulated link; the carrier is shaped outside the process (script/netem-latency.sh)")
		carrierPort  = flag.Int("carrier-port", 0, "latency mode: fixed relay carrier port, TCP and UDP, for an outside shaper to match (0 picks free ports)")
		carrierDir   = flag.String("external-carrier-dir", "", "latency mode: wait for an outside tunnel client (core's) as the carrier instead of starting this repository's; the files it needs are written to this directory")
		latencyOnly  = flag.String("latency-transports", "", "latency mode: comma-separated carrier transports to run (tcp, quic, auto); empty runs tcp and quic, and with -external-link also auto, the tunnel client's default")
	)
	flag.Parse()
	if *mode == "latency" {
		link := loadtest.ReferenceLink()
		link.BitsPerSecond = *linkMbps * 1000 * 1000
		link.Delay = *linkDelay
		opts := loadtest.LatencyOptions{
			Link:         link,
			Duration:     *duration,
			Warmup:       2 * time.Second,
			MediaStreams: *mediaStreams,
			ExternalLink: *externalLink,
			CarrierPort:  *carrierPort,
			ListenHost:   *listenHost,

			ExternalCarrierDir: *carrierDir,
		}
		if err := runLatency(opts, *lossPercent, *latencyOnly); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *mode != "throughput" {
		log.Fatalf("mode must be \"throughput\" or \"latency\", got %q", *mode)
	}
	if *streams < 1 {
		log.Fatal("streams must be at least 1")
	}
	if *duration <= 0 {
		log.Fatal("duration must be positive")
	}
	if *mbps <= 0 {
		log.Fatal("mbps must be positive")
	}
	perStreamBps, err := throughputBytesPerSecond(*mbps, *streams)
	if err != nil {
		log.Fatalf("invalid throughput: %v", err)
	}
	if *transport != tunnel.TransportTCP && *transport != tunnel.TransportQUIC {
		log.Fatalf("transport must be %q or %q, got %q", tunnel.TransportTCP, tunnel.TransportQUIC, *transport)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	home, roots, err := startHome(*host)
	if err != nil {
		log.Fatalf("start fake home server: %v", err)
	}
	defer func() { _ = home.Close() }()

	relayCert, err := selfSignedCert("relay-carrier.local")
	if err != nil {
		log.Fatalf("generate relay carrier cert: %v", err)
	}
	node, err := relay.Start(ctx, relay.Config{
		PublicAddr:  "127.0.0.1:0",
		CarrierAddr: "127.0.0.1:0",
		QUICAddr:    "127.0.0.1:0",
		AdminAddr:   "127.0.0.1:0",
		CarrierTLSConfig: &tls.Config{
			Certificates: []tls.Certificate{relayCert},
			MinVersion:   tls.VersionTLS13,
		},
		TokenVerifier: relay.StaticTokenVerifier{
			Token:     []byte("loadgen-token"),
			CarrierID: "loadgen",
			Hostnames: []string{*host},
		},
		// Every generated stream uses the same loopback source and carrier.
		StreamCap:                 *streams + 8,
		MaxPublicConns:            *streams + 8,
		MaxPublicConnsPerIP:       *streams + 8,
		MaxStreamsPerIPPerCarrier: *streams + 8,
		MaxStreamsPerIP:           *streams + 8,
		FairUse: relay.FairUseConfig{
			Enabled:           *fairUse,
			WindowDays:        30,
			SoftLimitBytes:    1 << 60,
			HardLimitBytes:    1 << 61,
			ThrottledMaxConns: *streams + 8,
		},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		log.Fatalf("start relay: %v", err)
	}
	defer node.Close()

	carrierAddr := node.CarrierAddr()
	if *transport == tunnel.TransportQUIC {
		carrierAddr = node.QUICAddr()
	}
	client, err := tunnel.Start(ctx, tunnel.Config{
		RelayAddr:   carrierAddr,
		BackendAddr: home.Addr().String(),
		Token:       []byte("loadgen-token"),
		Hostnames:   []string{*host},
		Transport:   *transport,
		TLSConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
		},
	})
	if err != nil {
		log.Fatalf("start tunnel client: %v", err)
	}
	defer client.Close()

	readyCtx, cancelReady := context.WithTimeout(ctx, 5*time.Second)
	err = client.WaitReady(readyCtx)
	cancelReady()
	if err != nil {
		log.Fatalf("wait for tunnel carrier: %v", err)
	}

	var bytesRelayed atomic.Int64
	var streamsOpened atomic.Int64
	latencies := make([]time.Duration, *streams)
	perStreamBytes := make([]int64, *streams)
	start := time.Now()
	deadline := start.Add(*duration)
	runCtx, cancelRun := context.WithDeadline(ctx, deadline)
	defer cancelRun()
	var wg sync.WaitGroup
	for i := 0; i < *streams; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			latency, n, err := runStream(runCtx, node.PublicAddr(), *host, roots, perStreamBps)
			if err != nil && runCtx.Err() == nil && time.Now().Before(deadline) {
				log.Printf("stream %d failed: %v", i, err)
				return
			}
			latencies[i] = latency
			perStreamBytes[i] = n
			if latency > 0 {
				streamsOpened.Add(1)
			}
			bytesRelayed.Add(n)
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)
	if streamsOpened.Load() == 0 {
		log.Fatal("soak did not open any streams")
	}
	connectedLatencies := latencies[:0]
	for _, latency := range latencies {
		if latency > 0 {
			connectedLatencies = append(connectedLatencies, latency)
		}
	}
	latencies = connectedLatencies
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })

	fmt.Printf("transport=%s\n", *transport)
	fmt.Printf("duration_seconds=%.3f\n", elapsed.Seconds())
	fmt.Printf("streams_requested=%d\n", *streams)
	fmt.Printf("streams_opened=%d\n", streamsOpened.Load())
	fmt.Printf("streams_per_second=%.3f\n", float64(streamsOpened.Load())/elapsed.Seconds())
	fmt.Printf("bytes_relayed=%d\n", bytesRelayed.Load())
	fmt.Printf("throughput_mbps=%.3f\n", float64(bytesRelayed.Load()*8)/elapsed.Seconds()/1000/1000)
	fmt.Printf("setup_latency_p50_ms=%.3f\n", percentile(latencies, 0.50).Seconds()*1000)
	fmt.Printf("setup_latency_p99_ms=%.3f\n", percentile(latencies, 0.99).Seconds()*1000)
	// Per-stream throughput isolates head-of-line blocking: on the v1 yamux
	// carrier a single stalled/lossy stream drags its siblings down (shared
	// congestion window), so the spread across per_stream_mbps_* widens under
	// netem loss; QUIC's per-stream flow control keeps the spread tight. The
	// netem-soak.sh harness tabulates these against injected RTT/loss.
	elapsedSecs := elapsed.Seconds()
	perStreamMbps := make([]float64, 0, len(perStreamBytes))
	for _, n := range perStreamBytes {
		if n > 0 {
			perStreamMbps = append(perStreamMbps, float64(n*8)/elapsedSecs/1000/1000)
		}
	}
	sort.Float64s(perStreamMbps)
	fmt.Printf("per_stream_mbps_min=%.3f\n", floatPercentile(perStreamMbps, 0.0))
	fmt.Printf("per_stream_mbps_p50=%.3f\n", floatPercentile(perStreamMbps, 0.50))
	fmt.Printf("per_stream_mbps_max=%.3f\n", floatPercentile(perStreamMbps, 1.0))
	fmt.Printf("relayd_in_process_max_rss_bytes=%d\n", maxRSSBytes())
	fmt.Printf("relay_admin_addr=%s\n", node.AdminAddr())
}

// runLatency reports the control stream's round-trip latency while media
// saturates the same carrier, for each carrier with and without loss. The link
// is emulated in-process (loadtest.Link), so the loss is real packet loss for
// QUIC and a modelled retransmission stall for TCP. With an external link each
// carrier runs once and the loss is whatever the outside shaper applies; the
// automatic transport (the tunnel client's default) runs there too, because it
// needs both carriers at one address.
func runLatency(opts loadtest.LatencyOptions, lossPercent float64, only string) error {
	losses := []float64{0, lossPercent}
	transports := []string{tunnel.TransportTCP, tunnel.TransportQUIC}
	if opts.ExternalLink {
		losses = []float64{0}
		transports = append(transports, tunnel.TransportAuto)
	}
	if only != "" {
		transports = strings.Split(only, ",")
	}
	if opts.ExternalCarrierDir != "" {
		// One run: the outside client registers once. On an external link
		// with a fixed port it picks its own transport at the relay's one
		// carrier address; the emulated link carries TCP only.
		transports, losses = []string{tunnel.TransportTCP}, losses[:1]
		if opts.ExternalLink && opts.CarrierPort != 0 {
			transports[0] = tunnel.TransportAuto
		}
	}
	for _, transport := range transports {
		for _, loss := range losses {
			opts.Transport = transport
			opts.Link.Loss = loss / 100
			lossLabel := fmt.Sprintf("%g", loss)
			if opts.ExternalLink {
				lossLabel = "external"
			}
			result, err := loadtest.RunLatency(context.Background(), opts)
			if err != nil {
				return fmt.Errorf("%s carrier, %s%% loss: %w", transport, lossLabel, err)
			}
			ms := func(d time.Duration) float64 { return d.Seconds() * 1000 }
			carrier := result.CarrierTransport
			if carrier == "" {
				transport, carrier = "outside-client", "unknown"
			}
			fmt.Printf("control_latency transport=%s carrier=%s loss_percent=%s media_streams=%d samples=%d unanswered=%d p50_ms=%.1f p99_ms=%.1f p999_ms=%.1f max_ms=%.1f media_mbps=%.1f budget_p99_ms=%.0f within_budget=%t\n",
				transport, carrier, lossLabel, opts.MediaStreams, result.Samples, result.Unanswered,
				ms(result.P50), ms(result.P99), ms(result.P999), ms(result.Max), result.MediaMbps,
				ms(loadtest.ControlP99Budget), result.Unanswered == 0 && result.P99 <= loadtest.ControlP99Budget)
		}
	}
	return nil
}

// floatPercentile returns the p-quantile of a sorted slice (empty -> 0).
func floatPercentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	return sorted[idx]
}

func runStream(ctx context.Context, addr, host string, roots *x509.CertPool, bytesPerSecond float64) (time.Duration, int64, error) {
	start := time.Now()
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config: &tls.Config{
			ServerName: host,
			RootCAs:    roots,
			MinVersion: tls.VersionTLS13,
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = conn.Close() }()
	latency := time.Since(start)

	payload := make([]byte, 32*1024)
	for i := range payload {
		payload[i] = byte(i)
	}
	var written int64
	pacingStart := time.Now()
	for ctx.Err() == nil {
		if bytesPerSecond > 0 {
			// Keep cumulative pacing so ordinary write/scheduler overhead does not
			// permanently under-drive the requested load. A late wake may catch up,
			// but rebase when it falls more than one chunk behind: this caps an
			// artificial CBR catch-up burst at one 32 KiB write.
			deadline, rebasedStart, err := pacingPlan(pacingStart, written, bytesPerSecond, int64(len(payload)), time.Now())
			if err != nil {
				return latency, written, err
			}
			pacingStart = rebasedStart
			if wait := time.Until(deadline); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					timer.Stop()
				case <-timer.C:
				}
			}
		}
		writeDeadline := time.Now().Add(5 * time.Second)
		if deadline, ok := ctx.Deadline(); ok && deadline.Before(writeDeadline) {
			writeDeadline = deadline
		}
		if err := conn.SetWriteDeadline(writeDeadline); err != nil {
			return latency, written, err
		}
		n, err := conn.Write(payload)
		written += int64(n)
		if err != nil {
			return latency, written, err
		}
	}
	return latency, written, nil
}

func throughputBytesPerSecond(mbps float64, streams int) (float64, error) {
	if streams < 1 {
		return 0, errors.New("streams must be at least 1")
	}
	if math.IsNaN(mbps) || math.IsInf(mbps, 0) || mbps <= 0 {
		return 0, fmt.Errorf("mbps must be finite and positive, got %v", mbps)
	}
	bytesPerSecond := mbps * 1_000_000 / 8 / float64(streams)
	if math.IsNaN(bytesPerSecond) || math.IsInf(bytesPerSecond, 0) || bytesPerSecond <= 0 {
		return 0, fmt.Errorf("per-stream byte rate is not finite and positive: %v", bytesPerSecond)
	}
	if _, err := pacingDuration(32*1024, bytesPerSecond); err != nil {
		return 0, fmt.Errorf("per-stream byte rate %g cannot pace a 32 KiB chunk: %w", bytesPerSecond, err)
	}
	return bytesPerSecond, nil
}

func pacingDuration(bytes int64, bytesPerSecond float64) (time.Duration, error) {
	if bytes <= 0 {
		return 0, nil
	}
	if math.IsNaN(bytesPerSecond) || math.IsInf(bytesPerSecond, 0) || bytesPerSecond <= 0 {
		return 0, fmt.Errorf("byte rate must be finite and positive, got %v", bytesPerSecond)
	}
	nanos := float64(bytes) / bytesPerSecond * float64(time.Second)
	// float64(math.MaxInt64) rounds up to 2^63, which time.Duration cannot
	// represent, so equality at this precision is overflow too.
	if math.IsNaN(nanos) || math.IsInf(nanos, 0) || nanos >= float64(math.MaxInt64) {
		return 0, errors.New("pacing duration overflows time.Duration")
	}
	if nanos < 1 {
		return 0, errors.New("pacing duration is below one nanosecond")
	}
	return time.Duration(nanos), nil
}

func pacingDeadline(start time.Time, written int64, bytesPerSecond float64) (time.Time, error) {
	if bytesPerSecond <= 0 || written <= 0 {
		return start, nil
	}
	elapsed, err := pacingDuration(written, bytesPerSecond)
	if err != nil {
		return time.Time{}, err
	}
	return start.Add(elapsed), nil
}

func pacingPlan(start time.Time, written int64, bytesPerSecond float64, burstBytes int64, now time.Time) (time.Time, time.Time, error) {
	deadline, err := pacingDeadline(start, written, bytesPerSecond)
	if err != nil {
		return time.Time{}, start, err
	}
	burst, err := pacingDuration(burstBytes, bytesPerSecond)
	if err != nil {
		return time.Time{}, start, err
	}
	if now.Sub(deadline) <= burst {
		return deadline, start, nil
	}
	elapsed, err := pacingDuration(written, bytesPerSecond)
	if err != nil {
		return time.Time{}, start, err
	}
	// Make bytes already sent due now. The next chunk is then due one chunk
	// later, preventing an arbitrarily long delayed run from dumping a burst.
	start = now.Add(-elapsed)
	return now, start, nil
}

func startHome(host string) (net.Listener, *x509.CertPool, error) {
	cert, err := selfSignedCert(host)
	if err != nil {
		return nil, nil, err
	}
	roots := x509.NewCertPool()
	for _, der := range cert.Certificate {
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, err
		}
		roots.AddCert(parsed)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		return nil, nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(io.Discard, conn)
			}(conn)
		}
	}()
	return ln, roots, nil
}

func selfSignedCert(dnsName string) (tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, nil
}

func percentile(values []time.Duration, p float64) time.Duration {
	filtered := values[:0]
	for _, value := range values {
		if value > 0 {
			filtered = append(filtered, value)
		}
	}
	if len(filtered) == 0 {
		return 0
	}
	idx := int(float64(len(filtered)-1) * p)
	return filtered[idx]
}

func maxRSSBytes() int64 {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		return 0
	}
	if runtime.GOOS == "linux" {
		return usage.Maxrss * 1024
	}
	return usage.Maxrss
}

package relay_test

import (
	"context"
	"crypto/tls"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/protocol"
	"github.com/beamfall/relay/internal/relay"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

// A send Write doesn't imply one wire frame. Wait until the receiver reports
// each frame so quic-go can't coalesce adjacent small writes into large frames.
type frameProgress chan int64

func (p frameProgress) AddProducer() qlogwriter.Recorder { return p }
func (p frameProgress) Close() error                     { return nil }
func (p frameProgress) RecordEvent(e qlogwriter.Event) {
	packet, ok := e.(qlog.PacketReceived)
	if !ok {
		return
	}
	for _, f := range packet.Frames {
		if stream, ok := f.Frame.(*qlog.StreamFrame); ok && stream.Length > 0 {
			select {
			case p <- stream.Offset + stream.Length:
			default:
			}
		}
	}
}

func TestStalledQUICStreamMemoryBudget(t *testing.T) {
	// HeapAlloc is process-wide. Even after a GC, an earlier connection
	// can release its buffers during the next measurement. Give each
	// sample a fresh instance of this same instrumented test binary.
	const childKey = "BEAMFALL_QUIC_HEAP_CHILD"
	parent := t.Name()
	for _, tc := range []struct {
		name      string
		frameSize int
	}{{"smallest", 1}, {"pooled", 128}} {
		t.Run(tc.name, func(t *testing.T) {
			if child := os.Getenv(childKey); child != "" {
				if child != t.Name() {
					t.Fatalf("unexpected heap case %q, want %q", t.Name(), child)
				}
				measureStalledQUICHeap(t, tc.frameSize)
				return
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), exe, "-test.run=^"+parent+"$/^"+tc.name+"$", "-test.v", "-test.timeout=2m")
			cmd.Env = append(os.Environ(), childKey+"="+t.Name())
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("heap measurement: %v\n%s", err, output)
			}
			log := string(output)
			if !strings.Contains(log, "--- PASS: "+t.Name()+" (") || !strings.Contains(log, "retained=") {
				t.Fatalf("missing successful measurement of %s:\n%s", t.Name(), log)
			}
			t.Log(log)
		})
	}
}

func measureStalledQUICHeap(t *testing.T, frameSize int) {
	const window = protocol.QUICRelayStreamReceiveWindowBytes
	progress := make(frameProgress, 16)
	cfg := protocol.QUICConfig()
	cfg.MaxStreamReceiveWindow = window
	cfg.InitialStreamReceiveWindow = window
	cfg.InitialConnectionReceiveWindow = window
	cfg.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return progress }
	cert := mustSelfSignedCert(t, testHost)
	proto := []string{"relay-heap-test"}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert.TLSCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   proto,
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	home, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{
		RootCAs:    cert.Roots,
		ServerName: testHost,
		MinVersion: tls.VersionTLS13,
		NextProtos: proto,
	}, protocol.QUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = home.CloseWithError(0, "") }()
	node, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = node.CloseWithError(0, "") }()
	recv, err := node.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = recv.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	send, err := home.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	if err = send.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	heap := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	before := heap()
	chunk := make([]byte, frameSize)
	var acknowledged int64
	for sent := 0; sent < window; {
		n, err := send.Write(chunk)
		if err != nil {
			t.Fatal(err)
		}
		sent += n
		for acknowledged < int64(sent) {
			select {
			case end := <-progress:
				acknowledged = max(acknowledged, end)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
	}
	held := heap() - before
	// Confirm the entire payload was available after the measurement.
	if err := recv.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(io.Discard, recv, window); err != nil {
		t.Fatalf("drain stalled payload: %v", err)
	}
	t.Logf("retained=%d window=%d ratio=%.3f", held, window, float64(held)/window)
	if held < window {
		t.Fatalf("retained heap %d smaller than stalled payload %d", held, window)
	}
	const budget = relay.DefaultStreamMemoryBudgetBytes
	// A small yamux window ensures TCP cannot mask an underpriced QUIC slot.
	limit := relay.StreamMemoryStreamLimit(budget, 1<<20, true)
	if held*int64(limit) > budget {
		t.Fatalf("%d stalled streams at %d bytes each exceed %d byte budget", limit, held, budget)
	}
}

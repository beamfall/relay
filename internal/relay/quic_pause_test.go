package relay_test

import (
	"bytes"
	"crypto/tls"
	"io"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/relay"
	"github.com/beamfall/relay/internal/tunnel"
)

// The relay cannot see approval inside TLS. A reader that accepts nothing
// after its request exercises the same carrier path for either kind of viewer.
func TestQUICPausedReaders(t *testing.T) {
	const budget = 3 * (16 << 20)
	if limit := relay.StreamMemoryStreamLimit(budget, 0, true); limit != 3 {
		t.Fatalf("fixture requires three memory slots, got %d", limit)
	}
	page := bytes.Repeat([]byte("page"), 1024)
	body := bytes.Repeat([]byte("movie!"), 2<<20)
	home := startHomeTLSGappedStreamer(t, testHost, page, body, 0)
	defer home.Close()
	token := []byte("quic-pause-token")
	node := startRelay(t, t.Context(), relay.Config{
		TokenVerifier: relay.StaticTokenVerifier{Token: token, CarrierID: "home", Hostnames: []string{testHost}},
		StreamCap:     3, MaxStreamsPerIPPerCarrier: 4, MaxStreamsPerIP: 4,
		StreamMemoryBudgetBytes: budget, AdminAddr: "127.0.0.1:0",
	})
	client := startTunnelClientTransport(t, t.Context(), tunnel.TransportQUIC, node.QUICAddr(), home.Addr(), token, []string{testHost})
	defer client.Close()

	open := func() *tls.Conn {
		t.Helper()
		_, conn, err := dialPublicTLSNoRead(node.PublicAddr(), home.Roots)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if _, err := conn.Write([]byte("GET\n")); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	heap := func() int64 {
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return int64(stats.HeapAlloc)
	}
	before := heap()
	first, second := open(), open()
	waitForRelayedBytesToSettle(t, node)
	waitForRelayMetric(t, node.AdminAddr(), "beamfall_relay_streams_active 2", 5*time.Second)
	start := time.Now()
	third := open()
	waitForRelayMetric(t, node.AdminAddr(), "beamfall_relay_streams_active 3", 5*time.Second)
	buf := make([]byte, 64<<10)
	read := func(conn *tls.Conn, data []byte) {
		t.Helper()
		for len(data) > 0 {
			chunk := buf[:min(len(data), len(buf))]
			if _, err := io.ReadFull(conn, chunk); err != nil || !bytes.Equal(chunk, data[:len(chunk)]) {
				t.Fatalf("bad response with %d bytes remaining, read error %v", len(data), err)
			}
			data = data[len(chunk):]
		}
	}
	if err := third.SetReadDeadline(start.Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	read(third, page)
	read(third, body[:4<<20])
	t.Logf("new reader received page and 4 MiB in %s", time.Since(start))

	waitForRelayedBytesToSettle(t, node)
	waitForRelayMetric(t, node.AdminAddr(), "beamfall_relay_streams_active 3", 5*time.Second)
	if held := heap() - before; held > budget {
		t.Fatalf("three streams retained %d bytes, budget %d", held, budget)
	} else {
		t.Logf("three streams retained %d bytes", held)
	}

	// The slow lane covers a pause beyond the historical 30-second close interval.
	if os.Getenv("BEAMFALL_RELAY_CORE_E2E") == "1" {
		time.Sleep(time.Until(start.Add(31 * time.Second)))
	}
	for _, conn := range []*tls.Conn{first, second, third} {
		if err := conn.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if conn == third {
			read(conn, body[4<<20:])
		} else {
			read(conn, page)
			read(conn, body)
		}
		if n, err := conn.Read(buf[:1]); n != 0 || err != io.EOF {
			t.Fatalf("expected end of response, got %d bytes and %v", n, err)
		}
		_ = conn.Close()
	}
	waitForRelayMetric(t, node.AdminAddr(), "beamfall_relay_streams_active 0", 5*time.Second)
}

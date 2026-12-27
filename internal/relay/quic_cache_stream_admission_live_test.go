package relay

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/beamfall/relay/internal/protocol"
)

// This exercises the cache-enabled listener over real loopback QUIC. The
// authenticated peer offers data streams the cache surface never accepts.
// The negotiated MAX_STREAMS limit prevents a second unaccepted stream.
func TestQUICCacheCarrierPeerStreamAdmissionLive(t *testing.T) {
	verifier := StaticTokenVerifier{
		Token: []byte("cache-memory-test-token"), CarrierID: "carrier-memory",
		Hostnames: []string{"home.relay.test"}, Surface: protocol.SurfaceCache,
	}
	s, _ := startPreAuthTestRelayWithVerifier(t, t.Context(), Config{
		QUICAddr: "127.0.0.1:0", CacheCarrierEnabled: true, StreamCap: 1,
		StreamMemoryBudgetBytes: streamMemoryCostBytes(0, true),
	}, verifier)
	dialCtx, cancelDial := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelDial()
	conn, err := quic.DialAddr(dialCtx, s.QUICAddr(), carrierTestTLSConfig(), nil)
	if err != nil {
		t.Fatalf("dial loopback QUIC relay: %v", err)
	}
	defer func() { _ = conn.CloseWithError(0, "") }()
	hs, err := conn.OpenStreamSync(dialCtx)
	if err != nil {
		t.Fatalf("open handshake stream: %v", err)
	}
	if err := protocol.WriteFrame(hs, protocol.Frame{Type: protocol.FrameHello, Hello: &protocol.Hello{
		Version: protocol.Version, Token: verifier.Token, Hostnames: verifier.Hostnames,
		Surface: protocol.SurfaceCache, CacheProtocolVersion: protocol.CacheProtocolVersion,
		CacheVerificationKey: []byte("abcdefghijklmnopqrstuvwxyz0123456789"),
	}}); err != nil {
		t.Fatalf("write canonical cache hello: %v", err)
	}
	_ = hs.SetReadDeadline(time.Now().Add(2 * time.Second))
	ack, err := protocol.ReadFrame(hs)
	if err != nil || ack.Type != protocol.FrameAck || ack.Ack == nil || ack.Ack.Surface != protocol.SurfaceCache {
		t.Fatalf("cache handshake failed: frame=%+v err=%v", ack, err)
	}
	hs.CancelRead(0)
	_ = hs.Close()
	waitUntil(t, "cache carrier registration", func() bool {
		return s.metrics.nonServingCarriersConnected.Load() == 1
	})

	firstCtx, cancelFirst := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancelFirst()
	stream, err := conn.OpenStreamSync(firstCtx)
	if err != nil {
		t.Fatalf("first hostile stream was not admitted: %v", err)
	}
	defer stream.CancelWrite(0)
	_ = stream.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	n, writeErr := stream.Write(bytes.Repeat([]byte{0x5a}, 64<<10))
	if n == 0 {
		t.Fatalf("hostile stream sent no bytes: %v", writeErr)
	}
	secondCtx, cancelSecond := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancelSecond()
	extra, err := conn.OpenStreamSync(secondCtx)
	if extra != nil {
		extra.CancelWrite(0)
		t.Fatal("cache-enabled relay admitted a second unaccepted peer stream")
	}
	if !errors.Is(err, context.DeadlineExceeded) || conn.Context().Err() != nil {
		t.Fatalf("expected QUIC stream credit exhaustion on a live carrier, got %v", err)
	}
	t.Logf("hostile peer opened one unaccepted stream and wrote %d bytes; a second stream was refused", n)
}

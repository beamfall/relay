package cache

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/protocol"
	"github.com/quic-go/quic-go"
)

// cacheSessions returns connected client and relay sessions per transport.
var cacheSessions = map[string]func(*testing.T) (protocol.Session, protocol.Session){
	"yamux": func(t *testing.T) (protocol.Session, protocol.Session) {
		client, server := cacheCarrierPair(t)
		t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
		return client, server
	},
	"quic": func(t *testing.T) (protocol.Session, protocol.Session) {
		cfg := &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}, MinVersion: tls.VersionTLS13, NextProtos: []string{"cache-test"}}
		listener, err := quic.ListenAddr("127.0.0.1:0", cfg, protocol.QUICConfig())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		conn, err := quic.DialAddr(t.Context(), listener.Addr().String(), &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // isolated loopback test certificate.
			MinVersion:         tls.VersionTLS13, NextProtos: cfg.NextProtos,
		}, protocol.QUICConfig())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.CloseWithError(0, "") })
		peer, err := listener.Accept(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return protocol.NewQUICSession(conn), protocol.NewQUICSession(peer)
	},
}

func TestCarrierPushReadsRejectionOfUnreadBody(t *testing.T) {
	// Larger than either transport's initial window, so the write cannot finish
	// unless the relay receives it.
	body := make([]byte, 8<<20)
	for transport, sessions := range cacheSessions {
		for name, tc := range map[string]struct {
			capBytes  int64
			breakDisk bool
			noStore   bool
			want      string
		}{
			"oversized":     {capBytes: 1024, want: ErrQuotaExceeded.Error()},
			"missing store": {noStore: true, want: "cache_error"},
			"spool error":   {capBytes: MaxSegmentBytes, breakDisk: true, want: "cache_error"},
		} {
			t.Run(transport+"/"+name, func(t *testing.T) {
				h := &CarrierHandler{Pull: func(context.Context, PullRequest) (Entry, bool, error) { return Entry{}, false, nil }}
				if !tc.noStore {
					dir := t.TempDir()
					store, err := NewStore(dir, testKey, tc.capBytes)
					if err != nil {
						t.Fatal(err)
					}
					if tc.breakDisk {
						if err := os.RemoveAll(dir); err != nil {
							t.Fatal(err)
						}
						if err := os.WriteFile(dir, nil, 0o600); err != nil {
							t.Fatal(err)
						}
					}
					h.Store = store
				}
				client, server := sessions(t)
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				go func() { _ = h.Serve(ctx, server) }()
				ack, err := (CarrierClient{Session: client}).Push(ctx, PushRequest{
					SegmentSetID: "set", Segment: "item", ContentType: "video/mp4",
					ExpiresAt: time.Now().Add(time.Hour), Body: body,
				})
				if err != nil || ack.Status != "rejected" || ack.Error != tc.want {
					t.Fatalf("ack %+v, err %v", ack, err)
				}
			})
		}
	}
}

// A relay that stops receiving must not hide the rejection it already queued.
func TestCarrierPushReadsReplyAfterStopSending(t *testing.T) {
	client, server := cacheSessions["quic"](t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() {
		stream, err := server.Accept()
		if err != nil {
			return
		}
		if _, err := protocol.ReadFrame(stream); err != nil {
			return
		}
		_ = writeCacheAck(stream, PushAck{Status: "rejected", Error: "cache_error"})
		protocol.FinishStream(stream)
	}()
	ack, err := (CarrierClient{Session: client}).Push(ctx, PushRequest{Body: make([]byte, 8<<20)})
	if err != nil || ack.Error != "cache_error" {
		t.Fatalf("ack %+v, err %v", ack, err)
	}
}

func TestCarrierPushRateWaitOutlivesStreamBudget(t *testing.T) {
	store, err := NewStore(t.TempDir(), testKey, 4096)
	if err != nil {
		t.Fatal(err)
	}
	g := NewPushGovernor(1, 1, 0)
	g.sleep = func(ctx context.Context, _ time.Duration) error {
		return sleepContext(ctx, 200*time.Millisecond)
	}
	client, server := cacheSessions["yamux"](t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	go func() {
		_ = (&CarrierHandler{Store: store, Governor: g, StreamIOTimeout: 50 * time.Millisecond}).Serve(ctx, server)
	}()
	ack, err := (CarrierClient{Session: client}).Push(ctx, PushRequest{
		SegmentSetID: "set", Segment: "item", ContentType: "video/mp4",
		ExpiresAt: time.Now().Add(time.Hour), Body: []byte("segment"),
	})
	if err != nil || ack.Status != "stored" {
		t.Fatalf("ack %+v, err %v", ack, err)
	}
}

func TestCarrierYamuxCancellationUnblocksRead(t *testing.T) {
	t.Run("client", func(t *testing.T) {
		client, server := cacheSessions["yamux"](t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() {
			_, err := (CarrierClient{Session: client}).Inventory(ctx, "set")
			result <- err
		}()
		stream, err := server.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := protocol.ReadFrame(stream); err != nil {
			t.Fatal(err)
		}
		cancel()
		select {
		case err := <-result:
			if err == nil {
				t.Fatal("canceled operation succeeded")
			}
		case <-time.After(time.Second):
			t.Fatal("caller stuck after cancellation")
		}
	})
	t.Run("handler", func(t *testing.T) {
		client, server := cacheSessions["yamux"](t)
		stream, err := client.Open()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Write([]byte{0}); err != nil {
			t.Fatal(err)
		}
		incoming, err := server.Accept()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			(&CarrierHandler{FrameReadTimeout: time.Minute}).handle(ctx, incoming)
			close(done)
		}()
		time.Sleep(50 * time.Millisecond) // let the header read block
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("handler stuck after cancellation")
		}
		_, _ = io.Copy(io.Discard, stream)
	})
}

func TestPushRefusesAContextWithoutADeadline(t *testing.T) {
	if _, err := (CarrierClient{}).Push(context.Background(), PushRequest{}); !errors.Is(err, ErrPushDeadlineRequired) {
		t.Fatalf("Push without a deadline = %v, want ErrPushDeadlineRequired", err)
	}
}

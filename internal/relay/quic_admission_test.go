package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"

	"github.com/quic-go/quic-go"
)

func quicClient(ip string, port int) *quic.ClientInfo {
	return &quic.ClientInfo{RemoteAddr: &net.UDPAddr{IP: net.ParseIP(ip), Port: port}, AddrVerified: true}
}

func TestAdmitQUICHandshakeBoundsEachSourceAndTheTotal(t *testing.T) {
	s := newAcceptRetryTestServer()
	s.quicHandshakes = make(chan struct{}, 3)
	s.quicHandshakesPerIP = newPerIPLimiter(2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for port := 1; port <= 2; port++ {
		if _, err := s.admitQUICHandshake(ctx, quicClient("192.0.2.1", port)); err != nil {
			t.Fatalf("handshake %d: %v", port, err)
		}
	}
	if _, err := s.admitQUICHandshake(ctx, quicClient("192.0.2.1", 3)); !errors.Is(err, errQUICHandshakeOverCap) {
		t.Fatalf("over the source cap: err = %v", err)
	}
	other, err := s.admitQUICHandshake(ctx, quicClient("192.0.2.2", 1))
	if err != nil {
		t.Fatalf("a second source must still be admitted: %v", err)
	}
	if _, err := s.admitQUICHandshake(ctx, quicClient("192.0.2.3", 1)); !errors.Is(err, errQUICHandshakeOverCap) {
		t.Fatalf("over the total cap: err = %v", err)
	}
	if perSource, total := s.metrics.carrierPendingPerSourceOverCap.Load(), s.metrics.carrierOverCap.Load(); perSource != 1 || total != 1 {
		t.Fatalf("refusals counted per source = %d, total = %d, want 1 and 1", perSource, total)
	}

	// A finished handshake frees its slot once, and the connection ending later
	// must not free a second one.
	release := other.Value(quicHandshakeKey{}).(func())
	release()
	release()
	if got := len(s.quicHandshakes); got != 2 {
		t.Fatalf("slots in use after one handshake finished = %d, want 2", got)
	}
	cancel()
	waitForAtomicValue(t, channelLength(s.quicHandshakes), 0)
}

type channelLength chan struct{}

func (c channelLength) Load() int64 { return int64(len(c)) }

// quic-go must actually consult the admission hook, and give the slot back once
// the relay has accepted the connection.
func TestQUICListenerAppliesHandshakeAdmission(t *testing.T) {
	// A refused dial can leave UDP retransmissions in flight. Exercise
	// refusal and a successful dial after release on independent listeners.
	for _, blocked := range []bool{true, false} {
		name := "after release"
		if blocked {
			name = "over cap"
		}
		t.Run(name, func(t *testing.T) {
			s, _ := startPreAuthTestRelay(t, t.Context(), Config{
				QUICAddr: "127.0.0.1:0", MaxPendingCarrierConnsPerSource: 1, MaxPendingCarrierConns: 1,
			})
			slot, err := s.admitQUICHandshake(t.Context(), quicClient("127.0.0.1", 1))
			if err != nil {
				t.Fatal(err)
			}
			cfg := carrierTestTLSConfig()
			if !blocked {
				slot.Value(quicHandshakeKey{}).(func())()
				// The server cannot finish the TLS handshake until we return.
				cfg.VerifyConnection = func(tls.ConnectionState) error {
					if len(s.quicHandshakes) != 1 {
						return errors.New("relay did not reserve a QUIC handshake slot")
					}
					return nil
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*handshakeTestTimeout)
			defer cancel()
			conn, err := quic.DialAddr(ctx, s.QUICAddr(), cfg, nil)
			if conn != nil {
				defer func() { _ = conn.CloseWithError(0, "") }()
			}
			if blocked {
				var refusal *quic.TransportError
				if !errors.As(err, &refusal) || !refusal.Remote || refusal.ErrorCode != quic.ConnectionRefused ||
					s.metrics.carrierPendingPerSourceOverCap.Load() == 0 {
					t.Fatalf("expected relay to refuse the over-cap handshake, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("dial after the slot was freed: %v", err)
			}
			// Wait for Accept to release the slot while the connection is
			// still live, so teardown cannot make a leaked slot look free.
			waitUntil(t, "handshake slots released", func() bool {
				l := s.quicHandshakesPerIP
				l.mu.Lock()
				defer l.mu.Unlock()
				return len(s.quicHandshakes) == 0 && len(l.counts) == 0
			})
			if conn.Context().Err() != nil {
				t.Fatal("connection closed before handshake release was observed")
			}
		})
	}
}

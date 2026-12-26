package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/beamfall/relay/internal/protocol"
)

// carrierServerTLSConfig mirrors the CarrierTLSConfig cmd/relayd builds: TLS 1.3
// with no CurvePreferences, so crypto/tls picks its default key exchanges.
func carrierServerTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil },
		MinVersion:     tls.VersionTLS13,
	}
}

// carrierClientTLSConfig mirrors cmd/tunnel-client's buildCarrierTLSConfig, with
// a test root in place of the system pool.
func carrierClientTLSConfig(t *testing.T, cert tls.Certificate) *tls.Config {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse carrier cert: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots,
		ServerName: "relay-carrier.local",
	}
}

// TestCarrierTLSNegotiatesHybridPostQuantumKeyExchange proves both carriers
// agree on the hybrid X25519MLKEM768 key exchange, so carrier traffic recorded
// today cannot be decrypted later with a quantum computer. The QUIC case runs
// through the relay's own listener, so a quic-go upgrade that stops passing
// crypto/tls's default key exchanges through fails here.
func TestCarrierTLSNegotiatesHybridPostQuantumKeyExchange(t *testing.T) {
	cert := backoffTestCert(t)

	t.Run("tcp", func(t *testing.T) {
		tcp, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tcp: %v", err)
		}
		ln := tls.NewListener(tcp, carrierServerTLSConfig(cert))
		defer ln.Close() //nolint:errcheck // test listener cleanup.

		serverCurve := make(chan tls.CurveID, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				serverCurve <- 0
				return
			}
			defer conn.Close() //nolint:errcheck // test conn cleanup.
			tlsConn := conn.(*tls.Conn)
			_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
			if err := tlsConn.Handshake(); err != nil {
				serverCurve <- 0
				return
			}
			serverCurve <- tlsConn.ConnectionState().CurveID
		}()

		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", ln.Addr().String(), carrierClientTLSConfig(t, cert))
		if err != nil {
			t.Fatalf("dial tls carrier: %v", err)
		}
		defer conn.Close() //nolint:errcheck // test conn cleanup.
		assertHybridKEX(t, "client", conn.ConnectionState().CurveID)
		assertHybridKEX(t, "server", <-serverCurve)
	})

	t.Run("quic", func(t *testing.T) {
		// Server.Start sets this ALPN on the carrier config before listening.
		serverTLS := carrierServerTLSConfig(cert)
		serverTLS.NextProtos = []string{"beamfall-relay-carrier/1"}
		ln, err := listenQUICCarrier("127.0.0.1:0", serverTLS, quicListenerConfig(Config{StreamCap: 1}, 1), nil)
		if err != nil {
			t.Fatalf("listen quic carrier: %v", err)
		}
		defer ln.Close() //nolint:errcheck // test listener cleanup.

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		serverCurve := make(chan tls.CurveID, 1)
		go func() {
			conn, err := ln.Accept(ctx)
			if err != nil {
				serverCurve <- 0
				return
			}
			defer conn.CloseWithError(0, "") //nolint:errcheck // test conn cleanup.
			serverCurve <- conn.ConnectionState().TLS.CurveID
		}()

		clientTLS := carrierClientTLSConfig(t, cert)
		clientTLS.NextProtos = []string{"beamfall-relay-carrier/1"}
		conn, err := quic.DialAddr(ctx, ln.Addr().String(), clientTLS, protocol.QUICConfig())
		if err != nil {
			t.Fatalf("dial quic carrier: %v", err)
		}
		defer conn.CloseWithError(0, "") //nolint:errcheck // test conn cleanup.
		assertHybridKEX(t, "client", conn.ConnectionState().TLS.CurveID)
		assertHybridKEX(t, "server", <-serverCurve)
	})
}

func assertHybridKEX(t *testing.T, side string, got tls.CurveID) {
	t.Helper()
	if got != tls.X25519MLKEM768 {
		t.Fatalf("%s negotiated key exchange %v, want %v", side, got, tls.X25519MLKEM768)
	}
}

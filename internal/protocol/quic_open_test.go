package protocol

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// TestQuicSessionOpenBoundedWhenPeerWithholdsStreams proves Open returns
// instead of blocking forever when the peer grants no stream credit.
func TestQuicSessionOpenBoundedWhenPeerWithholdsStreams(t *testing.T) {
	old := openStreamTimeout
	openStreamTimeout = 200 * time.Millisecond
	defer func() { openStreamTimeout = old }()

	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{selfSignedTestCert(t, "open-timeout.local")},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"open-timeout-test"},
	}
	srvCfg := QUICConfig()
	srvCfg.MaxIncomingStreams = -1 // server grants no bidirectional streams
	ln, err := quic.ListenAddr("127.0.0.1:0", tlsConf, srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close() //nolint:errcheck // test cleanup.
	go func() {
		c, err := ln.Accept(t.Context())
		if err == nil {
			<-c.Context().Done()
		}
	}()
	conn, err := quic.DialAddr(t.Context(), ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: tlsConf.NextProtos}, QUICConfig()) //nolint:gosec // test.
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "") //nolint:errcheck // test cleanup.

	start := time.Now()
	if _, err := NewQUICSession(conn).Open(); err == nil {
		t.Fatal("Open succeeded with no stream credit")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("Open blocked %s, want bounded by timeout", d)
	}
}

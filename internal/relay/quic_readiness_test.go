package relay

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

const handshakeTestTimeout = 2 * time.Second

func carrierTestTLSConfig() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"beamfall-relay-carrier/1"}}
}

type failingQUICListener struct {
	quicListener
	err error
}

func (l *failingQUICListener) Accept(context.Context) (*quic.Conn, error) { return nil, l.err }

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func waitUntil(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestReadinessNeedsAConfiguredQUICListener(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"stopped":       {net.ErrClosed, "quic carrier listener stopped"},
		"keeps failing": {errors.New("udp socket is gone"), "quic carrier listener keeps failing"},
	} {
		t.Run(name, func(t *testing.T) {
			logs := &lockedBuffer{}
			s := newAcceptRetryTestServer()
			s.logger = slog.New(slog.NewTextHandler(logs, nil))
			s.readiness = &relayReadinessState{quicRequired: true}
			s.readiness.configure()
			s.readiness.listenerStarted(readinessMandatoryServing)
			if s.readiness.ready() {
				t.Fatal("ready before the QUIC listener serves")
			}
			s.readiness.listenerStarted(readinessQUICServing)
			if !s.readiness.ready() {
				t.Fatal("not ready with every listener serving")
			}
			s.quicListener = &failingQUICListener{err: tc.err}
			ctx, cancel := context.WithCancel(t.Context())
			s.wg.Add(1)
			go s.acceptQUICCarriers(ctx)
			t.Cleanup(func() { cancel(); s.Wait() })
			waitUntil(t, "error log", func() bool { return strings.Contains(logs.String(), tc.want) })
			waitUntil(t, "not ready", func() bool { return !s.readiness.ready() })
		})
	}
}

func TestReadinessIgnoresQUICWhenNotConfigured(t *testing.T) {
	state := &relayReadinessState{}
	state.configure()
	state.listenerStarted(readinessMandatoryServing)
	if !state.ready() {
		t.Fatal("a relay without QUIC must be ready")
	}
}

package relay

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/protocol"
)

var (
	homeASecret = []byte("home-a-secret-0123456789-abcdefghijkl")
	homeBSecret = []byte("home-b-secret-9876543210-zyxwvutsrqpo")
)

const (
	homeA = "a.relay.test"
	homeB = "b.relay.test"
)

func newTwoHomeVerifier(t *testing.T) *ServersTokenVerifier {
	t.Helper()
	store, err := NewFileHMACNonceStore(filepath.Join(t.TempDir(), "nonces.json"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewServersTokenVerifier(store, map[string][]byte{homeA: homeASecret, homeB: homeBSecret})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mintFor(t *testing.T, secret []byte, hostnames ...string) []byte {
	t.Helper()
	token, err := MintHMACTunnelToken(secret, hostnames, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestServersTokenVerifierKeepsHomesApart(t *testing.T) {
	v := newTwoHomeVerifier(t)
	for name, tc := range map[string]struct {
		token     []byte
		requested []string
		reason    string // empty: accepted
	}{
		"own hostname":                       {mintFor(t, homeASecret, homeA), []string{homeA}, ""},
		"another home's hostname":            {mintFor(t, homeASecret, homeB), []string{homeB}, refusalSecret},
		"both hostnames with one secret":     {mintFor(t, homeASecret, homeA, homeB), []string{homeA, homeB}, refusalHostname},
		"both hostnames, other home first":   {mintFor(t, homeASecret, homeB, homeA), []string{homeB, homeA}, refusalHostname},
		"token for one, request for another": {mintFor(t, homeASecret, homeA), []string{homeB}, refusalSecret},
		"unknown hostname":                   {mintFor(t, homeASecret, "c.relay.test"), []string{"c.relay.test"}, refusalHostname},
		"no hostname":                        {mintFor(t, homeASecret, homeA), nil, refusalNoHostname},
	} {
		t.Run(name, func(t *testing.T) {
			carrier, err := v.VerifyCarrierToken(context.Background(), tc.token, tc.requested, protocol.SurfacePassthrough)
			if tc.reason == "" {
				if err != nil || carrier.ID != homeA || !slices.Equal(carrier.Hostnames, []string{homeA}) {
					t.Fatalf("carrier = %+v, err = %v", carrier, err)
				}
				return
			}
			if !errors.Is(err, ErrUnauthorized) || carrierRefusalReason(err) != tc.reason {
				t.Fatalf("err = %v (reason %s), want reason %s", err, carrierRefusalReason(err), tc.reason)
			}
		})
	}
}

func TestServersTokenVerifierRefusesReplay(t *testing.T) {
	v := newTwoHomeVerifier(t)
	token := mintFor(t, homeASecret, homeA)
	if _, err := v.VerifyTunnelToken(t.Context(), token, []string{homeA}); err != nil {
		t.Fatal(err)
	}
	_, err := v.VerifyTunnelToken(t.Context(), token, []string{homeA})
	if got := carrierRefusalReason(err); got != refusalReplayed {
		t.Fatalf("reason = %s (%v), want %s", got, err, refusalReplayed)
	}
}

func TestServersTokenVerifierReplacesTheWholeSet(t *testing.T) {
	v := newTwoHomeVerifier(t)
	if err := v.SetSecrets(map[string][]byte{homeA: homeASecret, homeB: []byte("short")}); err == nil {
		t.Fatal("a weak secret was accepted")
	} else if strings.Contains(err.Error(), "short") && strings.Contains(err.Error(), homeB) {
		t.Fatalf("error quotes the file: %v", err)
	}
	if _, err := v.VerifyTunnelToken(t.Context(), mintFor(t, homeBSecret, homeB), []string{homeB}); err != nil {
		t.Fatalf("the last good set must stay in use: %v", err)
	}
	if err := v.SetSecrets(map[string][]byte{homeA: homeASecret}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyTunnelToken(t.Context(), mintFor(t, homeBSecret, homeB), []string{homeB}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("a removed home was accepted: %v", err)
	}
}

// The relay's own log and metrics say why; the peer learns only "unauthorized".
func TestCarrierRefusalReasonStaysOnTheRelay(t *testing.T) {
	for reason, tc := range map[string]struct{ token, host string }{
		refusalSecret:    {string(mintFor(t, homeBSecret, homeA)), homeA},
		refusalHostname:  {string(mintFor(t, homeASecret, "c.relay.test")), "c.relay.test"},
		refusalMalformed: {"v2.not-a-token", homeA},
	} {
		t.Run(reason, func(t *testing.T) {
			var logs, peer bytes.Buffer
			s, _ := newHandshakeServer(t, newTwoHomeVerifier(t))
			s.logger = slog.New(slog.NewTextHandler(&logs, nil))
			if _, ok := s.carrierHandshake(t.Context(), &rwPair{r: helloFrame(t, []byte(tc.token), []string{tc.host}), w: &peer}, nil); ok {
				t.Fatal("carrier was accepted")
			}
			frame, err := protocol.ReadFrame(&peer)
			if err != nil || frame.Error != "unauthorized" {
				t.Fatalf("peer frame = %+v, err = %v; want only unauthorized", frame, err)
			}
			if !strings.Contains(logs.String(), "reason="+reason) || strings.Contains(logs.String(), tc.host) {
				t.Fatalf("log needs the reason and no hostname:\n%s", logs.String())
			}
			rec := httptest.NewRecorder()
			s.metrics.metricsHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
			if want := `beamfall_relay_carrier_refusals_total{reason="` + reason + `"} 1`; !strings.Contains(rec.Body.String(), want) {
				t.Fatalf("metrics lack %s", want)
			}
		})
	}
}

// A replaced or removed secret ends the carrier that used it at once, even one
// held open for superseded streams. Other homes stay connected.
func TestReplacedSecretEndsOnlyThatHomesCarrier(t *testing.T) {
	newSecret := []byte("home-b-second-secret-1357924680-qwertyui")
	for name, secrets := range map[string]map[string][]byte{
		"replaced": {homeA: homeASecret, homeB: newSecret},
		"removed":  {homeA: homeASecret},
	} {
		t.Run(name, func(t *testing.T) {
			v := newTwoHomeVerifier(t)
			s := testServer()
			serve := func(secret []byte, hostname string) (*stubSession, <-chan struct{}) {
				verified, err := v.VerifyTunnelToken(t.Context(), mintFor(t, secret, hostname), []string{hostname})
				if err != nil {
					t.Fatal(err)
				}
				session, done := newStubSession(), make(chan struct{})
				go func() {
					defer close(done)
					s.awaitCarrierEnd(t.Context(), session, verified, nil)
				}()
				return session, done
			}
			sessionA, _ := serve(homeASecret, homeA)
			sessionB, doneB := serve(homeBSecret, homeB)
			if err := v.SetSecrets(secrets); err != nil {
				t.Fatal(err)
			}
			select {
			case <-doneB:
			case <-time.After(5 * time.Second):
				t.Fatal("the carrier outlived its secret")
			}
			if !sessionB.IsClosed() {
				t.Fatal("the session was left open")
			}
			if sessionA.IsClosed() {
				t.Fatal("another home lost its carrier")
			}
			// Repeating the same set must not cut anyone off, nor close twice.
			if err := v.SetSecrets(secrets); err != nil {
				t.Fatal(err)
			}
			if sessionA.IsClosed() {
				t.Fatal("an unchanged secret cut off its home")
			}
		})
	}
}

// A carrier that verified just before the secret changed is closed on arrival.
func TestSecretReplacedDuringTheHandshake(t *testing.T) {
	v := newTwoHomeVerifier(t)
	verified, err := v.VerifyTunnelToken(t.Context(), mintFor(t, homeBSecret, homeB), []string{homeB})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.SetSecrets(map[string][]byte{homeA: homeASecret}); err != nil {
		t.Fatal(err)
	}
	session := newStubSession()
	testServer().awaitCarrierEnd(t.Context(), session, verified, nil)
	if !session.IsClosed() {
		t.Fatal("the carrier outlived its secret")
	}
}

// A carrier that verified on the old secret but registers after the home's new
// carrier must not take the route from it.
func TestReplacedSecretCannotTakeTheRouteBack(t *testing.T) {
	newSecret := []byte("home-b-second-secret-1357924680-qwertyui")
	for _, surface := range []string{protocol.SurfacePassthrough, protocol.SurfaceCache} {
		t.Run(surface, func(t *testing.T) {
			v := newTwoHomeVerifier(t)
			s := testServer()
			s.registry = newRegistry()
			s.cacheCarrierEnabled = true
			s.cacheCarriers = newCacheCarrierRegistry()
			verify := func(secret []byte) VerifiedCarrier {
				verified, err := v.VerifyTunnelToken(t.Context(), mintFor(t, secret, homeB), []string{homeB})
				if err != nil {
					t.Fatal(err)
				}
				verified.Surface = surface
				return verified
			}
			serve := func(verified VerifiedCarrier) (*stubSession, protocol.Frame) {
				home, relayEnd := net.Pipe()
				t.Cleanup(func() { _ = home.Close(); _ = relayEnd.Close() })
				session := newStubSession()
				go s.serveCarrierSession(t.Context(), relayEnd, session, verified)
				_ = home.SetReadDeadline(time.Now().Add(5 * time.Second))
				frame, err := protocol.ReadFrame(home)
				if err != nil {
					t.Fatal(err)
				}
				return session, frame
			}
			late := verify(homeBSecret)
			if err := v.SetSecrets(map[string][]byte{homeB: newSecret}); err != nil {
				t.Fatal(err)
			}
			current, frame := serve(verify(newSecret))
			if frame.Type != protocol.FrameAck {
				t.Fatalf("the new secret was refused: %+v", frame)
			}
			stale, frame := serve(late)
			if frame.Type != protocol.FrameError || frame.Error != "unauthorized" {
				t.Fatalf("the replaced secret got %+v", frame)
			}
			select {
			case <-stale.CloseChan():
			case <-time.After(5 * time.Second):
				t.Fatal("the late carrier was left open")
			}
			if current.IsClosed() {
				t.Fatal("the late carrier closed the current one")
			}
			if surface == protocol.SurfaceCache {
				if s.cacheCarriers.get(homeB) == nil {
					t.Fatal("the late carrier removed the current one")
				}
				return
			}
			s.registry.mu.Lock()
			defer s.registry.mu.Unlock()
			route := s.registry.byHost[homeB]
			if route == nil || route.revoked == late.Revoked || route.draining {
				t.Fatalf("the current carrier lost its route: %+v", route)
			}
		})
	}
}

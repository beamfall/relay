package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/beamfall/relay/internal/relay"
	"github.com/beamfall/relay/relaytoken"
)

func TestHostedCredentialsRequireSharedRedis(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := credentialSettings{tokenMode: tokenModeHosted, hostedPubkeysFile: filepath.Join(t.TempDir(), "keys.json")}
	keys, err := json.Marshal(map[string][]byte{"kid": pub})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.hostedPubkeysFile, keys, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, s.hostedRedisURL = range []string{"", "redis://secret@%invalid"} {
		var p startupProblems
		if c := loadCredentials(&p, s); c.verifier != nil || p.err() == nil ||
			!strings.Contains(p.err().Error(), "RELAYD_HOSTED_REDIS_URL") || strings.Contains(p.err().Error(), "secret") {
			t.Fatalf("expected redacted Redis startup failure: %v", p.err())
		}
	}
	s.hostedRedisURL = "redis://" + miniredis.RunT(t).Addr()
	now := time.Now().UTC()
	hosts := []string{"home.relay.test"}
	token, err := relaytoken.SignWith(relaytoken.Claims{
		Type: relaytoken.TokenType, KeyID: "kid", Issuer: "beamfall-cloud", Audience: "beamfall-relay",
		ServerID: "srv", Hostnames: hosts, Purpose: "tunnel-connect", Nonce: "nonce",
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}, "kid", func(b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil })
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		var p startupProblems
		c := loadCredentials(&p, s)
		if p.err() != nil || c.hostedStore == nil || c.hostedReloader == nil {
			t.Fatalf("hosted startup: %v", p.err())
		}
		t.Cleanup(func() { _ = c.hostedStore.Close() })
		_, err := c.verifier.VerifyTunnelToken(t.Context(), []byte(token), hosts)
		if (i == 0 && err != nil) || (i == 1 && !errors.Is(err, relay.ErrUnauthorized)) {
			t.Fatalf("instance %d: %v", i, err)
		}
	}
}

func TestValidateTokenModeAcceptsHosted(t *testing.T) {
	if err := validateTokenMode(tokenModeHosted, ""); err != nil {
		t.Fatalf("validateTokenMode(hosted) = %v, want nil", err)
	}
}

func TestBuildRelayConfigDisableReachProbe(t *testing.T) {
	cfg := buildRelayConfig(relaydFlags{disableReachProbe: true})
	if !cfg.DisableReachProbe {
		t.Fatal("DisableReachProbe = false, want true")
	}
}

func TestHostedPubkeysReloaderReloadsAndPreservesOnBadFile(t *testing.T) {
	pub1, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "pubkeys.json")
	writeKeys := func(path string, m map[string]ed25519.PublicKey) {
		t.Helper()
		enc := make(map[string]string, len(m))
		for k, v := range m {
			enc[k] = base64.StdEncoding.EncodeToString(v)
		}
		b, err := json.Marshal(enc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeKeys(path, map[string]ed25519.PublicKey{"k1": pub1})
	initial, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	hv := &relay.HostedTokenVerifier{Issuer: hostedIssuer, Audience: hostedAudience, Purpose: hostedPurpose}
	reloader, err := newHostedPubkeysReloader(path, hv, nil)
	if err != nil {
		t.Fatalf("newHostedPubkeysReloader: %v", err)
	}
	if _, ok := hv.PublicKeys["k1"]; !ok {
		t.Fatal("initial key k1 missing")
	}

	// Corrupt file leaves k1 intact.
	if err := os.WriteFile(path, []byte("{bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reloader.Reload("SIGHUP"); err == nil {
		t.Fatal("expected error on corrupt pubkeys file")
	}
	if _, ok := hv.PublicKeys["k1"]; !ok {
		t.Fatal("corrupt reload wiped k1")
	}

	// Replace atomically with the same file size and modification time.
	next := path + ".next"
	writeKeys(next, map[string]ed25519.PublicKey{"k2": pub2})
	if err := os.Chtimes(next, initial.ModTime(), initial.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, path); err != nil {
		t.Fatal(err)
	}
	if err := reloader.ReloadIfChanged("keyset poll"); err != nil {
		t.Fatalf("ReloadIfChanged: %v", err)
	}
	if _, ok := hv.PublicKeys["k2"]; !ok {
		t.Fatal("reloaded key k2 missing")
	}
	// In-place rotation can preserve inode, key ID, size and mtime too.
	writeKeys(path, map[string]ed25519.PublicKey{"k2": pub1})
	if err := os.Chtimes(path, initial.ModTime(), initial.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := reloader.ReloadIfChanged("keyset poll"); err != nil || !hv.PublicKeys["k2"].Equal(pub1) {
		t.Fatalf("missed in-place rotation: %v", err)
	}
}

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/relay"
)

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
	writeKeys := func(m map[string]ed25519.PublicKey) {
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

	writeKeys(map[string]ed25519.PublicKey{"k1": pub1})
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

	// Valid update replaces k1 with k2 on mtime poll.
	time.Sleep(10 * time.Millisecond)
	writeKeys(map[string]ed25519.PublicKey{"k2": pub2})
	if err := reloader.ReloadIfChanged("mtime poll"); err != nil {
		t.Fatalf("ReloadIfChanged: %v", err)
	}
	if _, ok := hv.PublicKeys["k2"]; !ok {
		t.Fatal("reloaded key k2 missing")
	}
}

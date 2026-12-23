package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/beamfall/relay/internal/relay"
)

const (
	hostedIssuer   = "beamfall-cloud"
	hostedAudience = "beamfall-relay"
	hostedPurpose  = "tunnel-connect"
)

// loadHostedPubkeysFile reads a JSON object mapping key IDs to base64-encoded
// 32-byte Ed25519 public keys.
func loadHostedPubkeysFile(path string) (map[string]ed25519.PublicKey, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("--hosted-pubkeys-file is required in hosted token mode")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read hosted pubkeys %q: %w", path, err)
	}
	var encoded map[string]string
	if err := json.Unmarshal(raw, &encoded); err != nil {
		return nil, fmt.Errorf("parse hosted pubkeys %q: %w", path, err)
	}
	if len(encoded) == 0 {
		return nil, fmt.Errorf("hosted pubkeys %q contains no keys", path)
	}
	keys := make(map[string]ed25519.PublicKey, len(encoded))
	for kid, b64 := range encoded {
		if strings.TrimSpace(kid) == "" {
			return nil, fmt.Errorf("hosted pubkeys %q contains empty key id", path)
		}
		pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			return nil, fmt.Errorf("decode hosted pubkey %q: %w", kid, err)
		}
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("hosted pubkey %q has length %d, want %d", kid, len(pub), ed25519.PublicKeySize)
		}
		keys[kid] = ed25519.PublicKey(pub)
	}
	return keys, nil
}

type hostedPubkeysReloader struct {
	path     string
	verifier *relay.HostedTokenVerifier
	logger   *slog.Logger

	mu    sync.Mutex
	state os.FileInfo
}

func newHostedPubkeysReloader(path string, verifier *relay.HostedTokenVerifier, logger *slog.Logger) (*hostedPubkeysReloader, error) {
	if logger == nil {
		logger = slog.Default()
	}
	keys, err := loadHostedPubkeysFile(path)
	if err != nil {
		return nil, err
	}
	if err := verifier.SetPublicKeys(keys); err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	return &hostedPubkeysReloader{
		path:     path,
		verifier: verifier,
		logger:   logger,
		state:    info,
	}, nil
}

func (r *hostedPubkeysReloader) Reload(reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reloadLocked(reason, false)
}

func (r *hostedPubkeysReloader) ReloadIfChanged(reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reloadLocked(reason, true)
}

func (r *hostedPubkeysReloader) reloadLocked(reason string, onlyIfChanged bool) error {
	info, err := os.Stat(r.path)
	if err != nil {
		r.logger.Warn("hosted pubkeys reload failed", "reason", reason, "err", err)
		return err
	}
	if onlyIfChanged && r.state != nil && info.Size() == r.state.Size() && info.ModTime().Equal(r.state.ModTime()) {
		return nil
	}
	keys, err := loadHostedPubkeysFile(r.path)
	if err != nil {
		r.logger.Warn("hosted pubkeys reload failed", "reason", reason, "err", err)
		return err
	}
	if err := r.verifier.SetPublicKeys(keys); err != nil {
		r.logger.Warn("hosted pubkeys reload failed", "reason", reason, "err", err)
		return err
	}
	r.state = info
	r.logger.Info("hosted pubkeys reloaded", "reason", reason, "keys", len(keys))
	return nil
}

func (r *hostedPubkeysReloader) Watch(ctx context.Context, interval time.Duration, reloadSignals <-chan os.Signal) {
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case sig := <-reloadSignals:
			if sig != nil {
				_ = r.Reload(sig.String())
			}
		case <-ticker.C:
			_ = r.ReloadIfChanged("mtime poll")
		}
	}
}

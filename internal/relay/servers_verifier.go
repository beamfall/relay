package relay

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/beamfall/relay/internal/protocol"
)

// ServersTokenVerifier gives each home server its own secret. A token is checked
// only with the secret of the hostname it asks for, so a home can never register
// or displace another home's hostname. It accepts v2 tokens only.
type ServersTokenVerifier struct {
	nonces  HMACNonceStore
	replace sync.Mutex
	homes   atomic.Pointer[map[string]homeCredential]
}

// homeCredential is one home's secret. revoked closes when that secret is
// replaced or removed, which ends the carriers that authenticated with it.
type homeCredential struct {
	secret  []byte
	revoked chan struct{}
}

func NewServersTokenVerifier(nonces HMACNonceStore, secrets map[string][]byte) (*ServersTokenVerifier, error) {
	v := &ServersTokenVerifier{nonces: nonces}
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return v, v.SetSecrets(secrets)
}

// SetSecrets replaces the whole set, keyed by normalized hostname, or keeps the
// current one when a secret is too weak. A home whose secret changed or is gone
// loses its open carriers; a home whose secret is unchanged keeps them.
func (v *ServersTokenVerifier) SetSecrets(secrets map[string][]byte) error {
	next := make(map[string]homeCredential, len(secrets))
	for hostname, secret := range secrets {
		if err := ValidateTokenStrength(secret); err != nil {
			return fmt.Errorf("home server secret: %w", err)
		}
		next[normalizeHost(hostname)] = homeCredential{
			secret:  append([]byte(nil), secret...),
			revoked: make(chan struct{}),
		}
	}
	v.replace.Lock()
	defer v.replace.Unlock()
	var previous map[string]homeCredential
	if current := v.homes.Load(); current != nil {
		previous = *current
	}
	var revoked []chan struct{}
	for hostname, old := range previous {
		if home, kept := next[hostname]; kept && subtle.ConstantTimeCompare(home.secret, old.secret) == 1 {
			next[hostname] = old
			continue
		}
		revoked = append(revoked, old.revoked)
	}
	// Revoke first: a carrier on a new secret can then only register after the old
	// secret is revoked, and registration refuses a revoked credential.
	for _, home := range revoked {
		close(home)
	}
	v.homes.Store(&next)
	return nil
}

func (v *ServersTokenVerifier) Validate() error {
	if v.nonces == nil {
		return errors.New("servers token verifier nonce store is required")
	}
	return nil
}

func (v *ServersTokenVerifier) nonceStoreFill() (nonceStoreFill, bool) {
	return replayStoreFill(v.nonces, time.Now())
}

func (v *ServersTokenVerifier) VerifyTunnelToken(ctx context.Context, token []byte, requested []string) (VerifiedCarrier, error) {
	return v.VerifyCarrierToken(ctx, token, requested, protocol.SurfacePassthrough)
}

func (v *ServersTokenVerifier) VerifyCarrierToken(ctx context.Context, token []byte, requested []string, surface string) (VerifiedCarrier, error) {
	if len(requested) == 0 {
		return VerifiedCarrier{}, refuse(refusalNoHostname, "no hostnames requested")
	}
	hostname := normalizeHost(requested[0])
	credential, known := (*v.homes.Load())[hostname]
	if !known {
		return VerifiedCarrier{}, refuse(refusalHostname, fmt.Sprintf("hostname %q not allowed", hostname))
	}
	home := &HMACTokenVerifier{
		Secret:     credential.secret,
		CarrierID:  hostname,
		Hostnames:  []string{hostname},
		NonceStore: v.nonces,
	}
	verified, err := home.VerifyCarrierToken(ctx, token, requested, surface)
	if err != nil {
		return VerifiedCarrier{}, err
	}
	verified.Revoked = credential.revoked
	return verified, nil
}

package relay

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/beamfall/relay/internal/protocol"
)

// ServersTokenVerifier gives each home server its own secret. A token is checked
// only with the secret of the hostname it asks for, so a home can never register
// or displace another home's hostname. It accepts v2 tokens only.
type ServersTokenVerifier struct {
	nonces  HMACNonceStore
	secrets atomic.Pointer[map[string][]byte]
}

func NewServersTokenVerifier(nonces HMACNonceStore, secrets map[string][]byte) (*ServersTokenVerifier, error) {
	v := &ServersTokenVerifier{nonces: nonces}
	if err := v.Validate(); err != nil {
		return nil, err
	}
	return v, v.SetSecrets(secrets)
}

// SetSecrets replaces the whole set, keyed by normalized hostname, or keeps the
// current one when a secret is too weak. Carriers already connected keep their
// verified expiry.
func (v *ServersTokenVerifier) SetSecrets(secrets map[string][]byte) error {
	next := make(map[string][]byte, len(secrets))
	for hostname, secret := range secrets {
		if err := ValidateTokenStrength(secret); err != nil {
			return fmt.Errorf("home server secret: %w", err)
		}
		next[normalizeHost(hostname)] = append([]byte(nil), secret...)
	}
	v.secrets.Store(&next)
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
	secret, known := (*v.secrets.Load())[hostname]
	if !known {
		return VerifiedCarrier{}, refuse(refusalHostname, fmt.Sprintf("hostname %q not allowed", hostname))
	}
	home := &HMACTokenVerifier{
		Secret:     secret,
		CarrierID:  hostname,
		Hostnames:  []string{hostname},
		NonceStore: v.nonces,
	}
	return home.VerifyCarrierToken(ctx, token, requested, surface)
}

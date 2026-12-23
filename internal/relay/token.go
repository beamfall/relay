package relay

import (
	"context"
	"crypto/subtle"
	"errors"
	"strings"
	"time"

	"github.com/beamfall/relay/internal/config"
	"github.com/beamfall/relay/internal/protocol"
)

var ErrUnauthorized = errors.New("unauthorized tunnel token")

// MinTokenBytes is the minimum accepted carrier-token length.
const MinTokenBytes = config.MinTokenBytes

// ValidateTokenStrength enforces a minimum-entropy floor on a carrier token at
// load time. It returns a clear, actionable error on a weak token and NEVER
// includes the token bytes in the message (the relay must not log token bytes).
// relayd calls this at startup and fails fast so a weak shared secret can never
// reach the carrier-auth path.
func ValidateTokenStrength(token []byte) error { return config.ValidateTokenStrength(token) }

// TokenVerifier authenticates a pending carrier. Verification, including replay
// admission, must stop when ctx is canceled by the deadline or pending eviction.
type TokenVerifier interface {
	VerifyTunnelToken(ctx context.Context, token []byte, requestedHostnames []string) (VerifiedCarrier, error)
}

type SurfaceTokenVerifier interface {
	VerifyCarrierToken(ctx context.Context, token []byte, requestedHostnames []string, surface string) (VerifiedCarrier, error)
}

type CacheCarrierTokenVerifier interface {
	VerifyCacheCarrierToken(ctx context.Context, token []byte, requestedHostnames []string, cacheVerificationKey []byte) (VerifiedCarrier, error)
}

type VerifiedCarrier struct {
	ID                   string
	Hostnames            []string
	TraceCorrelationID   string
	Surface              string
	CacheVerificationKey []byte
	// ReachProbe is the dial-back target of a protocol.SurfaceReachProbe
	// hello (CORE-2030); nil for every other surface.
	ReachProbe *protocol.ReachProbe
	// ExpiresAt is the token's own expiry claim (ADR-0018 §5: hosted-relay tunnel
	// tokens carry a short-TTL expires-at). When non-zero, the relay tears down the
	// still-open carrier session at this deadline rather than only refusing the next
	// dial (RELAY-REVOKE-1). A zero value means "no token-driven expiry" — the
	// StaticTokenVerifier (tests/self-hosted demos) leaves it zero, preserving the
	// long-lived-session behavior for shared-secret carriers. This is the token's
	// self-contained signed claim, not a fetched revocation list or a playback-time
	// phone-home (distinct from ADR-0024/0031 Entitlement Tokens).
	ExpiresAt time.Time
	// Revoked closes when the credential behind this carrier is replaced or
	// removed. The relay then closes the carrier at once, along with every stream
	// on it. Nil means the verifier cannot revoke an accepted carrier.
	Revoked <-chan struct{}
}

// StaticTokenVerifier is for tests and self-hosted demos only. Production hosted relay
// deployments should replace it with a verifier backed by the reserved token mint.
type StaticTokenVerifier struct {
	Token     []byte
	CarrierID string
	Hostnames []string
	Surface   string
}

func (v StaticTokenVerifier) VerifyTunnelToken(ctx context.Context, token []byte, requestedHostnames []string) (VerifiedCarrier, error) {
	return v.VerifyCarrierToken(ctx, token, requestedHostnames, protocol.SurfacePassthrough)
}

func (v StaticTokenVerifier) VerifyCarrierToken(ctx context.Context, token []byte, requestedHostnames []string, surface string) (VerifiedCarrier, error) {
	select {
	case <-ctx.Done():
		return VerifiedCarrier{}, ctx.Err()
	default:
	}
	wantSurface := v.Surface
	if wantSurface == "" {
		wantSurface = protocol.SurfacePassthrough
	}
	if surface != wantSurface {
		return VerifiedCarrier{}, ErrUnauthorized
	}
	if len(v.Token) == 0 || subtle.ConstantTimeCompare(token, v.Token) != 1 {
		return VerifiedCarrier{}, ErrUnauthorized
	}
	hostnames, err := allowedHostnames(v.Hostnames, requestedHostnames)
	if err != nil {
		return VerifiedCarrier{}, err
	}
	id := v.CarrierID
	if id == "" {
		id = hostnames[0]
	}
	return VerifiedCarrier{ID: id, Hostnames: hostnames, Surface: surface}, nil
}

func (v StaticTokenVerifier) VerifyCacheCarrierToken(ctx context.Context, token []byte, requestedHostnames []string, cacheVerificationKey []byte) (VerifiedCarrier, error) {
	verified, err := v.VerifyCarrierToken(ctx, token, requestedHostnames, protocol.SurfaceCache)
	if err != nil {
		return VerifiedCarrier{}, err
	}
	verified.CacheVerificationKey = append([]byte(nil), cacheVerificationKey...)
	return verified, nil
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

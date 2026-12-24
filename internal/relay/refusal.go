package relay

import (
	"context"
	"errors"
)

// Carrier refusal reasons are a small fixed set shown only on the relay (its
// logs and metrics). The peer receives the same answer for all of them, so a
// refusal never tells a stranger which hostnames exist or how close a guess was.
const (
	refusalHostname      = "hostname_not_allowed"
	refusalNoHostname    = "no_hostname"
	refusalSecret        = "wrong_secret"
	refusalMalformed     = "malformed_token"
	refusalLegacy        = "legacy_token"
	refusalSurface       = "wrong_surface"
	refusalExpired       = "token_expired"
	refusalNotYetValid   = "token_not_yet_valid"
	refusalTTL           = "token_ttl_too_long"
	refusalReplayed      = "token_replayed"
	refusalUnspecified   = "unauthorized"
	refusalNonceStore    = dialOutcomeNonceStoreFull
	refusalVerifierError = "verifier_error"
	refusalCanceled      = "canceled"
	refusalOverCapacity  = "over_capacity"
	refusalConflict      = "hostname_conflict"
)

var refusalReasons = []string{
	refusalHostname, refusalNoHostname, refusalSecret, refusalMalformed, refusalLegacy,
	refusalSurface, refusalExpired, refusalNotYetValid, refusalTTL, refusalReplayed,
	refusalUnspecified, refusalNonceStore, refusalVerifierError, refusalCanceled, refusalOverCapacity,
	refusalConflict,
}

// refusal is an ErrUnauthorized that carries a bounded reason. detail may hold
// a requested hostname and is never logged.
type refusal struct {
	reason string
	detail string
}

func refuse(reason, detail string) error { return &refusal{reason: reason, detail: detail} }

func (r *refusal) Error() string {
	if r.detail == "" {
		return ErrUnauthorized.Error()
	}
	return ErrUnauthorized.Error() + ": " + r.detail
}

func (r *refusal) Unwrap() error { return ErrUnauthorized }

// carrierRefusalReason maps a verifier error to one of refusalReasons.
func carrierRefusalReason(err error) string {
	var refused *refusal
	switch {
	case errors.As(err, &refused):
		return refused.reason
	case errors.Is(err, ErrUnauthorized):
		return refusalUnspecified
	case errors.Is(err, ErrNonceStoreFull):
		return refusalNonceStore
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return refusalCanceled
	default:
		return refusalVerifierError
	}
}

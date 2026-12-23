package relay

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

const defaultRedisNoncePrefix = "beamfall:relay:nonce:"

// RedisHMACNonceStore records admitted carrier token nonces in Redis using an
// atomic SET NX EX so shared relay instances enforce single-use replay
// protection without a shared POSIX filesystem.
type RedisHMACNonceStore struct {
	client *redis.Client
	prefix string
}

// NewRedisHMACNonceStore connects to redisURL and verifies connectivity with
// PING before returning.
func NewRedisHMACNonceStore(ctx context.Context, redisURL string) (*RedisHMACNonceStore, error) {
	opts, err := redis.ParseURL(strings.TrimSpace(redisURL))
	if err != nil {
		return nil, fmt.Errorf("parse redis nonce store URL: %w", err)
	}
	opts.ContextTimeoutEnabled = true
	client := redis.NewClient(opts)
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("ping redis nonce store: %w", err)
	}
	return &RedisHMACNonceStore{
		client: client,
		prefix: defaultRedisNoncePrefix,
	}, nil
}

// Admit atomically records nonce through the latest replica expiry using SET NX EX.
func (s *RedisHMACNonceStore) Admit(ctx context.Context, nonce string, expiresAt, now time.Time) (bool, error) {
	if s == nil || s.client == nil {
		return false, errors.New("redis nonce store is not initialized")
	}
	if nonce == "" {
		return false, errors.New("nonce is required")
	}
	ttl := expiresAt.Sub(now)
	if ttl <= 0 {
		return false, nil
	}
	ttl += nonceRetentionSkew
	// Round up to whole seconds so SET EX never truncates early or sends <=0.
	if rem := ttl % time.Second; rem != 0 {
		ttl += time.Second - rem
	}
	return s.client.SetNX(ctx, s.prefix+nonce, "1", ttl).Result()
}

// Close closes the underlying Redis client.
func (s *RedisHMACNonceStore) Close() error {
	if s == nil || s.client == nil {
		return nil
	}
	return s.client.Close()
}

var _ HMACNonceStore = (*RedisHMACNonceStore)(nil)

package relay

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

func TestRedisHMACNonceStoreAdmitReplayAndExpiry(t *testing.T) {
	backend := miniredis.RunT(t)
	store, err := NewRedisHMACNonceStore(context.Background(), "redis://"+backend.Addr())
	if err != nil {
		t.Fatalf("new redis nonce store: %v", err)
	}
	defer store.Close() //nolint:errcheck // test cleanup.

	now := time.Unix(1_700_000_000, 0).UTC()
	exp := now.Add(2 * time.Second)

	admitted, err := store.Admit(context.Background(), "abc123", exp, now)
	if err != nil || !admitted {
		t.Fatalf("first Admit = (%v, %v), want (true, nil)", admitted, err)
	}
	admitted, err = store.Admit(context.Background(), "abc123", exp, now)
	if err != nil || admitted {
		t.Fatalf("replay Admit = (%v, %v), want (false, nil)", admitted, err)
	}

	// Already-expired tokens are not admitted.
	admitted, err = store.Admit(context.Background(), "expired-nonce", now, now)
	if err != nil || admitted {
		t.Fatalf("expired Admit = (%v, %v), want (false, nil)", admitted, err)
	}

	// The admitting clock leads another replica by the full supported spread.
	elapsed := exp.Sub(now) + 2*MaxIssuedAtSkew - time.Millisecond
	backend.FastForward(elapsed)
	slowNow := now.Add(elapsed - 2*MaxIssuedAtSkew)
	if ok, err := store.Admit(t.Context(), "abc123", exp, slowNow); err != nil || ok {
		t.Fatalf("slow replica replay = (%v, %v)", ok, err)
	}
	backend.FastForward(time.Millisecond)
	later := now.Add(elapsed + time.Millisecond)
	admitted, err = store.Admit(t.Context(), "abc123", later.Add(time.Minute), later)
	if err != nil || !admitted {
		t.Fatalf("post-expiry Admit = (%v, %v), want (true, nil)", admitted, err)
	}
}

func TestHMACV2CanonicalTimestampsAndLowercaseHexNonce(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	hosts := []string{"home.relay.test"}
	raw, err := MintHMACTunnelToken(secret, hosts, 2*time.Minute)
	if err != nil {
		t.Fatalf("MintHMACTunnelToken: %v", err)
	}
	valid := string(raw)
	parts := strings.Split(valid, ".")
	if len(parts) != 5 {
		t.Fatalf("unexpected token parts: %d", len(parts))
	}

	// Uppercase hex nonce must be rejected even if signed with the same MAC.
	upperNonce := strings.ToUpper(parts[3])
	if upperNonce == parts[3] {
		upperNonce = strings.Repeat("A", len(parts[3]))
	}
	if validHMACNonce(upperNonce) {
		t.Fatalf("validHMACNonce accepted uppercase hex %q", upperNonce)
	}

	// Non-canonical timestamps (leading zero, +sign) must be rejected.
	for _, bad := range []string{"0" + parts[1], "+" + parts[1], "-1", ""} {
		if _, _, err := parseV2Times(bad, parts[2]); err == nil {
			t.Fatalf("parseV2Times accepted non-canonical issuedAt %q", bad)
		}
		if _, _, err := parseV2Times(parts[1], bad); err == nil {
			t.Fatalf("parseV2Times accepted non-canonical expiresAt %q", bad)
		}
	}
}

func TestPublicReachTargetRejectsIANASpecialUse(t *testing.T) {
	denied := []string{
		"0.0.0.1",
		"10.0.0.1",
		"100.64.0.1",
		"127.0.0.1",
		"169.254.1.1",
		"172.16.0.1",
		"192.0.0.1",
		"192.0.2.1",
		"192.88.99.1",
		"192.168.1.1",
		"198.18.0.1",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"240.0.0.1",
		"::",
		"::1",
		"64:ff9b::1",
		"64:ff9b:1::1",
		"100::1",
		"2001::1",
		"2001:2::1",
		"2001:db8::1",
		"fc00::1",
		"fe80::1",
		"ff02::1",
	}
	for _, ip := range denied {
		addr := netip.MustParseAddr(ip)
		if publicReachTarget(addr) {
			t.Errorf("publicReachTarget(%s) = true, want false", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		addr := netip.MustParseAddr(ip)
		if !publicReachTarget(addr) {
			t.Errorf("publicReachTarget(%s) = false, want true", ip)
		}
	}
}

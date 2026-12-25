package relay

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"

	"github.com/beamfall/relay/internal/storageguard"
)

// ADR-0165 §5 (amending ADR-0103): rendezvous metadata falls under the
// session-log retention window and the relay stores no long-lived pairwise
// edge. A "Circle pair" is two parties' relationship (for example a Circle,
// peer, viewer/owner pair or account link). The relay has no such code today,
// so this is a storage-schema guard over the durable surfaces this package
// owns: the fair-use outbox file, the HMAC nonce store file and the Redis
// fair-use keyspace. Each stays on an explicit allowlist of single-tunnel,
// opaque, expiring fields, and nothing outlives its retention window. The
// segment cache's on-disk metadata and transaction journal are guarded in
// internal/cache (durable_schema_test.go); the vocabulary is shared through
// internal/storageguard.

func assertNoPairVocabulary(t *testing.T, surface string, names []string) {
	t.Helper()
	storageguard.AssertNoPairVocabulary(t, surface, names)
}

func TestPersistedSchemaHasNoCirclePairEdge(t *testing.T) {
	// Every durable record shape the relay owns, with the exact keys it may
	// carry. A new field fails here until it is reviewed against ADR-0165 §5.
	surfaces := []struct {
		name  string
		typ   reflect.Type
		allow []string
	}{
		{"fair-use outbox base state", reflect.TypeOf(fairUseOutboxState{}),
			[]string{"version", "records", "tunnel_digest", "bytes", "batch_id", "created_at", "expires_at"}},
		{"fair-use outbox log entry", reflect.TypeOf(fairUseOutboxLogEntry{}),
			[]string{"op", "record", "batch_id", "tunnel_digest", "bytes", "created_at", "expires_at"}},
		{"hmac nonce store state", reflect.TypeOf(fileHMACNonceState{}),
			[]string{"version", "nonces", "wal_token"}},
	}
	for _, s := range surfaces {
		t.Run(s.name, func(t *testing.T) {
			storageguard.AssertExactSchema(t, s.name, s.typ, s.allow)
		})
	}
}

// Every persisted record is keyed by exactly one one-way tunnel digest. Two
// tunnels never share a record, so no stored row can join two parties.
func TestPersistedFilesCarryOnlySingleTunnelRecordsAndExpire(t *testing.T) {
	path := testFairUseOutboxPath(t)
	outbox := openTestFairUseOutbox(t, path)
	for i, id := range []string{"tunnel-a", "tunnel-b"} {
		if err := outbox.enqueue(testFairUseOutboxRecord(id, 10, i+1)); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var doc map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &doc); err != nil {
			t.Fatalf("outbox line is not JSON: %v", err)
		}
		assertNoPairVocabulary(t, "fair-use outbox file", mapKeys(doc))
	}
	for _, rec := range mustOutboxRecords(t, outbox) {
		if !validLowerHex(rec.TunnelDigest, sha256HexLength) {
			t.Fatalf("outbox record digest %q is not a single opaque sha256", rec.TunnelDigest)
		}
		if rec.ExpiresAt <= rec.CreatedAt || time.Duration(rec.ExpiresAt-rec.CreatedAt)*time.Second > maxFairUseOutboxRetention {
			t.Fatalf("outbox record lifetime %ds is not bounded by the retention ceiling", rec.ExpiresAt-rec.CreatedAt)
		}
	}

	// The nonce store keeps only opaque nonce -> expiry, and sweeps every
	// entry once its expiry has passed on all supported replica clocks.
	noncePath := filepath.Join(t.TempDir(), "hmac-nonces.json")
	store, err := NewFileHMACNonceStore(noncePath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(2_000_000_000, 0)
	ctx := context.Background()
	for _, nonce := range []string{"00000000000000000000000000000001", "00000000000000000000000000000002"} {
		if ok, err := store.Admit(ctx, nonce, now.Add(time.Minute), now); err != nil || !ok {
			t.Fatalf("admit %s = %v, %v", nonce, ok, err)
		}
	}
	later := now.Add(time.Minute + nonceRetentionSkew)
	if ok, err := store.Admit(ctx, "00000000000000000000000000000003", later.Add(time.Minute), later); err != nil || !ok {
		t.Fatalf("admit after expiry = %v, %v", ok, err)
	}
	state, err := store.readState()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Nonces) != 1 {
		t.Fatalf("nonce store kept %d entries past their expiry, want only the live one", len(state.Nonces))
	}
}

func mapKeys(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

func mustOutboxRecords(t *testing.T, o *fileFairUseOutbox) []fairUseOutboxRecord {
	t.Helper()
	records, err := o.records()
	if err != nil {
		t.Fatal(err)
	}
	return records
}

// The Redis fair-use store is the only shared table. Its keyspace must be one
// fixed-suffix group per single tunnel digest (never a key spanning two
// identifiers), hold no identifier but the digest, and drain completely once
// the retention window passes.
func TestRedisKeyspaceHasNoPairEdgeAndDrainsAfterRetention(t *testing.T) {
	backend := miniredis.RunT(t)
	base := time.Unix(1_800_000_000, 0)
	backend.SetTime(base)
	const windowHours = 24
	store := newTestRedisFairUseStore(t, backend, windowHours)
	ctx := context.Background()
	ids := []string{"tunnel-one", "tunnel-two"}
	for i, id := range ids {
		if _, err := store.Add(ctx, id, string(rune('a'+i))+"-batch", 7); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := store.Reserve(ctx, id, newTestID(), 3, 100, 1, fairUseLeaseTTL); err != nil {
			t.Fatal(err)
		}
	}

	digests := map[string]bool{}
	for _, id := range ids {
		digests[fairUseTunnelDigest(id)] = true
	}
	suffixes := map[string]bool{"bytes": true, "hours": true, "leases": true, "batches:v2": true}
	keys := backend.Keys()
	if len(keys) == 0 {
		t.Fatal("expected fair-use keys")
	}
	for _, key := range keys {
		rest, ok := strings.CutPrefix(key, store.prefix)
		if !ok {
			t.Fatalf("key %q is outside the fair-use prefix", key)
		}
		digest, suffix, ok := strings.Cut(rest, ":")
		if !ok || !digests[digest] || !suffixes[suffix] {
			t.Fatalf("key %q is not <single tunnel digest>:<fixed suffix>", key)
		}
		assertNoPairVocabulary(t, "redis key suffix", []string{suffix})
	}
	// Every member of every structure is opaque: byte counters per hour,
	// numeric hours, random lease IDs and the caller's batch IDs. None may
	// carry a second identifier.
	batches := map[string]bool{"a-batch": true, "b-batch": true}
	for _, key := range keys {
		rest, _ := strings.CutPrefix(key, store.prefix)
		_, suffix, _ := strings.Cut(rest, ":")
		var members []string
		switch suffix {
		case "bytes":
			members, _ = backend.HKeys(key)
		case "hours", "leases", "batches:v2":
			members, _ = backend.ZMembers(key)
		}
		if len(members) == 0 {
			t.Fatalf("%s structure %q is empty or not the expected type", suffix, key)
		}
		for _, m := range members {
			var ok bool
			switch suffix {
			case "bytes":
				hour, isHour := strings.CutPrefix(m, "b:")
				ok = m == "total" || (isHour && isDecimal(hour))
			case "hours":
				ok = isDecimal(m)
			case "leases":
				ok = validLowerHex(m, 32)
			case "batches:v2":
				ok = batches[m]
			}
			if !ok {
				t.Fatalf("%s structure %q carries member %q outside its opaque shape", suffix, key, m)
			}
			assertNoPairVocabulary(t, "redis "+suffix+" member", []string{m})
		}
	}

	// Past the window (plus the lease TTL) nothing is queryable.
	backend.SetTime(base.Add((windowHours + 2) * time.Hour))
	backend.FastForward((windowHours + 2) * time.Hour)
	if left := backend.Keys(); len(left) != 0 {
		t.Fatalf("keys survived the retention window: %v", left)
	}
}

func isDecimal(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

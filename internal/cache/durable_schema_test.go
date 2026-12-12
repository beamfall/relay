//go:build !windows

package cache

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/storageguard"
)

// ADR-0165 §5 storage-schema guard for the segment cache, the relay's other
// durable surface (internal/relay guards the fair-use outbox, nonce store and
// Redis keyspace). The cache persists two JSON shapes, each tenant's segment
// metadata and the crash-recovery transaction journal, plus HMAC-named files.
// None may name a relationship between two parties.

var (
	storedMetaKeys = []string{"segment", "contentType", "expiresAt", "blobSha256"}
	cacheTxnKeys   = []string{
		"version", "id", "tenantHash", "segmentHash", "phase",
		"newBlobSha256", "newMetaSha256", "oldBlobSha256", "oldMetaSha256",
		"blobCreatedByTxn", "metaCreatedByTxn", "mac",
	}
)

func TestCachePersistedSchemaHasNoCirclePairEdge(t *testing.T) {
	storageguard.AssertExactSchema(t, "cache segment metadata", reflect.TypeFor[storedMeta](), storedMetaKeys)
	storageguard.AssertExactSchema(t, "cache transaction journal", reflect.TypeFor[cacheTxn](), cacheTxnKeys)
}

var (
	hmacHexName  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	segmentFile  = regexp.MustCompile(`^[0-9a-f]{64}\.(bin|json)$`)
	txnDirName   = regexp.MustCompile(`^\.txn-[0-9a-f]+$`)
	txnFileNames = []string{"transaction.json", "new.bin", "new.json", "old.bin", "old.json"}
)

// Walks a real cache tree, a committed segment plus a replacement left
// mid-transaction, and checks every path and every persisted JSON key: paths
// are HMACs or fixed names, and each JSON document stays within its shape.
func TestCacheFilesAreOpaqueAndCarryNoPairEdge(t *testing.T) {
	root := t.TempDir()
	store, err := NewStore(root, testKey, 4096)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour)
	for _, set := range []string{"segset-a", "segset-b"} {
		if err := store.Put(set, "0001.m4s", Entry{Bytes: []byte("old"), ContentType: "video/mp4", ExpiresAt: expires}); err != nil {
			t.Fatalf("seed %s: %v", set, err)
		}
	}
	crash := errors.New("simulated crash before cleanup")
	store.leaveFailedTransaction = true
	store.failStep = func(step string) error {
		if step == "before-cleanup" {
			return crash
		}
		return nil
	}
	if err := store.Put("segset-a", "0001.m4s", Entry{Bytes: []byte("new"), ContentType: "video/mp4", ExpiresAt: expires}); !errors.Is(err, crash) {
		t.Fatalf("put = %v, want the simulated crash", err)
	}

	journals := 0
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || path == root {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		parts := strings.Split(rel, string(filepath.Separator))
		name := parts[len(parts)-1]
		var ok bool
		switch len(parts) {
		case 1:
			ok = name == ".cache.lock" || (d.IsDir() && hmacHexName.MatchString(name))
		case 2:
			ok = (d.IsDir() && txnDirName.MatchString(name)) || (!d.IsDir() && segmentFile.MatchString(name))
		case 3:
			ok = !d.IsDir() && txnDirName.MatchString(parts[1]) && slices.Contains(txnFileNames, name)
		}
		if !ok {
			t.Fatalf("cache path %q is not an HMAC or fixed name", rel)
		}
		storageguard.AssertNoPairVocabulary(t, "cache path", []string{name})
		if d.IsDir() || !strings.HasSuffix(name, ".json") {
			return nil
		}
		allow := storedMetaKeys
		if name == "transaction.json" {
			allow, journals = cacheTxnKeys, journals+1
		}
		assertJSONKeysWithin(t, rel, path, allow)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if journals != 1 {
		t.Fatalf("walk saw %d transaction journals, want the one left by the crash", journals)
	}
}

func assertJSONKeysWithin(t *testing.T, rel, path string, allow []string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s is not a JSON object: %v", rel, err)
	}
	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
		if !slices.Contains(allow, k) {
			t.Errorf("%s persists key %q outside its reviewed shape %v", rel, k, allow)
		}
	}
	storageguard.AssertNoPairVocabulary(t, rel, keys)
}

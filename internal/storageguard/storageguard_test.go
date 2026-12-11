package storageguard

import (
	"reflect"
	"testing"
	"time"
)

func TestWordsSplitsSeparatorsAndCamelCase(t *testing.T) {
	cases := map[string][]string{
		"peer_id":          {"peer", "id"},
		"peer-id":          {"peer", "id"},
		"b:12":             {"b", "12"},
		"peerId":           {"peer", "id"},
		"PeerID":           {"peer", "id"},
		"ownerAccountId":   {"owner", "account", "id"},
		"IDValue":          {"id", "value"},
		"blobSha256":       {"blob", "sha256"},
		"newBlobSHA256":    {"new", "blob", "sha256"},
		"sha256Hash":       {"sha256", "hash"},
		"blobCreatedByTxn": {"blob", "created", "by", "txn"},
		"":                 nil,
	}
	for in, want := range cases {
		if got := Words(in); !reflect.DeepEqual(got, want) {
			t.Errorf("Words(%q) = %q, want %q", in, got, want)
		}
	}
}

// The original guard split only on _ : - . so a camelCase field such as
// peerId or fromUser slipped through. These must all be caught.
func TestPairWordsCatchesCamelCaseEdges(t *testing.T) {
	for name, want := range map[string][]string{
		"peerId":       {"peer"},
		"fromUser":     {"from", "user"},
		"OwnerAccount": {"owner", "account"},
		"circleID":     {"circle"},
		"viewer_link":  {"viewer", "link"},
	} {
		if got := PairWords(name); !reflect.DeepEqual(got, want) {
			t.Errorf("PairWords(%q) = %q, want %q", name, got, want)
		}
	}
}

// Negative case: words that merely contain a banned word as a substring are
// not pair edges, and neither are the cache's real field names.
func TestPairWordsIgnoresSubstringsAndOpaqueFields(t *testing.T) {
	for _, name := range []string{
		"tunnel_digest", "tenantHash", "segmentHash", "blobSha256", "batch_id",
		"total", "token", "storage", "username", "mac", "phase",
	} {
		// "username" and "storage" are single words, not "user" or "to".
		if got := PairWords(name); got != nil {
			t.Errorf("PairWords(%q) = %q, want none", name, got)
		}
	}
}

type embedded struct {
	Inner string `json:"inner"`
}

type sample struct {
	embedded
	When    time.Time         `json:"when"`
	Skipped string            `json:"-"`
	hidden  string            //nolint:unused // proves unexported fields are skipped
	Labels  map[string]string `json:"labels"`
	Nested  []struct {
		Leaf int `json:"leaf"`
	} `json:"nested"`
	Untagged int
}

func TestPersistedJSONKeysFollowsEncodingJSON(t *testing.T) {
	got := sortedUnique(PersistedJSONKeys(reflect.TypeFor[sample]()))
	want := []string{"Untagged", "inner", "labels", "leaf", "nested", "when"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("PersistedJSONKeys = %v, want %v", got, want)
	}
}

type recordingTB struct {
	testing.TB
	errors int
}

func (r *recordingTB) Helper()               {}
func (r *recordingTB) Errorf(string, ...any) { r.errors++ }

func TestAssertExactSchemaRejectsNewAndPairFields(t *testing.T) {
	type shape struct {
		Digest string `json:"digest"`
		PeerID string `json:"peerId"`
	}
	rec := &recordingTB{TB: t}
	AssertExactSchema(rec, "shape", reflect.TypeFor[shape](), []string{"digest"})
	// One error for the pair word, one for the key set mismatch.
	if rec.errors != 2 {
		t.Fatalf("AssertExactSchema reported %d errors, want 2", rec.errors)
	}
	clean := &recordingTB{TB: t}
	AssertExactSchema(clean, "shape", reflect.TypeFor[struct {
		Digest string `json:"digest"`
	}](), []string{"digest"})
	if clean.errors != 0 {
		t.Fatalf("clean schema reported %d errors", clean.errors)
	}
}

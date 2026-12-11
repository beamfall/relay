// Package storageguard holds the ADR-0165 §5 storage-schema checks that the
// relay's durable-surface tests share. ADR-0165 §5 (amending ADR-0103) keeps
// rendezvous metadata inside the session-log retention window and forbids a
// long-lived pairwise edge: no persisted field, key or file name may name a
// relationship between two parties.
package storageguard

import (
	"encoding"
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"
	"unicode"
)

// PairVocabulary lists words that name a relationship between two parties. A
// persisted name containing one as a word is a pair edge.
var PairVocabulary = []string{
	"circle", "pair", "peer", "friend", "member", "buddy", "viewer", "owner",
	"account", "user", "device", "edge", "link", "relation", "invite", "partner",
	"from", "to", "src", "dst", "source", "target",
}

// Words splits a persisted name into lower-case words. It splits at
// separators (anything not a letter or digit) and at camelCase boundaries, so
// peer_id, peer-id, peerId and PeerID all yield "peer", "id". Digits stay with
// the word before them (blobSha256 yields "blob", "sha256").
func Words(name string) []string {
	var words []string
	runes := []rune(name)
	start := -1
	flush := func(end int) {
		if start >= 0 && end > start {
			words = append(words, strings.ToLower(string(runes[start:end])))
		}
		start = -1
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush(i)
			continue
		}
		if start >= 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			// fooBar, sha256Hash, and the last capital of an acronym
			// followed by a lower-case letter (IDValue -> ID, Value).
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush(i)
			}
		}
		if start < 0 {
			start = i
		}
	}
	flush(len(runes))
	return words
}

// PairWords returns the PairVocabulary words that name contains.
func PairWords(name string) []string {
	var found []string
	for _, word := range Words(name) {
		for _, banned := range PairVocabulary {
			if word == banned {
				found = append(found, banned)
			}
		}
	}
	return found
}

// AssertNoPairVocabulary fails t for every name that contains a
// PairVocabulary word.
func AssertNoPairVocabulary(t testing.TB, surface string, names []string) {
	t.Helper()
	for _, name := range names {
		for _, banned := range PairWords(name) {
			t.Errorf("%s persists %q, which names a pairwise relationship (%q): ADR-0165 §5 forbids a durable Circle-pair edge", surface, name, banned)
		}
	}
}

var (
	jsonMarshalerType = reflect.TypeFor[json.Marshaler]()
	textMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
)

// PersistedJSONKeys returns the JSON key of every field encoding/json writes
// for t, following pointers, slices, nested and embedded structs. Unexported
// and `json:"-"` fields are skipped. A type with its own JSON or text encoding
// (time.Time) and a map contribute only the key of the field holding them:
// map keys are data, asserted separately.
func PersistedJSONKeys(t reflect.Type) []string {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || t.Implements(jsonMarshalerType) || t.Implements(textMarshalerType) ||
		reflect.PointerTo(t).Implements(jsonMarshalerType) || reflect.PointerTo(t).Implements(textMarshalerType) {
		return nil
	}
	var keys []string
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		tag := field.Tag.Get("json")
		name := strings.Split(tag, ",")[0]
		if tag == "-" || (!field.IsExported() && !field.Anonymous) {
			continue
		}
		if field.Anonymous && name == "" {
			keys = append(keys, PersistedJSONKeys(field.Type)...)
			continue
		}
		if name == "" {
			name = field.Name
		}
		keys = append(keys, name)
		keys = append(keys, PersistedJSONKeys(field.Type)...)
	}
	return keys
}

// AssertExactSchema fails t unless the persisted keys of typ carry no pair
// vocabulary and equal allow exactly. A new field fails here until it is
// reviewed against ADR-0165 §5 and added to allow.
func AssertExactSchema(t testing.TB, surface string, typ reflect.Type, allow []string) {
	t.Helper()
	got := PersistedJSONKeys(typ)
	AssertNoPairVocabulary(t, surface, got)
	if g, w := sortedUnique(got), sortedUnique(allow); !reflect.DeepEqual(g, w) {
		t.Errorf("%s persisted keys = %v, want exactly %v", surface, g, w)
	}
}

func sortedUnique(in []string) []string {
	sorted := append([]string(nil), in...)
	sort.Strings(sorted)
	var out []string
	for i, v := range sorted {
		if i == 0 || v != sorted[i-1] {
			out = append(out, v)
		}
	}
	return out
}

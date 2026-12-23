package servers

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newSecret(t *testing.T) string {
	t.Helper()
	secret, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

func TestListRoundTrip(t *testing.T) {
	list := List{Version: 1, Servers: []Server{{"b.relay.test", newSecret(t)}, {"a.relay.test", newSecret(t)}}}
	raw, err := list.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Servers[0].Hostname != "a.relay.test" || len(got.Secrets()) != 2 {
		t.Fatalf("list = %v", got)
	}
	if strings.Contains(fmt.Sprintf("%v %+v", got, got), list.Servers[0].Secret) {
		t.Fatal("printing a list shows a secret")
	}
}

func TestMarshalRefusesAListTooLargeToReadBack(t *testing.T) {
	list := List{Version: 1}
	secret := newSecret(t)
	for i := range 10_000 {
		list.Servers = append(list.Servers, Server{fmt.Sprintf("home-%d.relay.test", i), fmt.Sprintf("%s%d", secret, i)})
	}
	if _, err := list.Marshal(); err == nil || !strings.Contains(err.Error(), "do not fit") {
		t.Fatalf("marshal error = %v", err)
	}
	list.Servers = list.Servers[:5_000]
	raw, err := list.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "servers.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
}

func TestValidateRefusesUnsafeListsWithoutQuotingThem(t *testing.T) {
	one, two := newSecret(t), newSecret(t)
	for name, list := range map[string]List{
		"version":        {Version: 2},
		"same hostname":  {1, []Server{{"a.relay.test", one}, {"a.relay.test", two}}},
		"same secret":    {1, []Server{{"a.relay.test", one}, {"b.relay.test", one}}},
		"short secret":   {1, []Server{{"a.relay.test", "short-canary"}}},
		"trivial secret": {1, []Server{{"a.relay.test", strings.Repeat("a", 64)}}},
		"spaced secret":  {1, []Server{{"a.relay.test", one + " "}}},
		"uppercase":      {1, []Server{{"A.relay.test", one}}},
		"port":           {1, []Server{{"a.relay.test:443", one}}},
		"no hostname":    {1, []Server{{"", one}}},
	} {
		t.Run(name, func(t *testing.T) {
			err := list.Validate()
			if err == nil {
				t.Fatal("accepted")
			}
			for _, canary := range []string{one, two, "relay.test", "short-canary"} {
				if strings.Contains(err.Error(), canary) {
					t.Fatalf("error quotes the file: %v", err)
				}
			}
		})
	}
}

func TestParseErrorsDoNotQuoteTheFile(t *testing.T) {
	for _, raw := range []string{`{"version":1,"servers":[{"hostname":"canary.test","secret":canary}]}`, `{"version":1,"canary":true}`, `{"version":1} canary`} {
		if _, err := Parse([]byte(raw)); err == nil || strings.Contains(err.Error(), "canary") {
			t.Errorf("Parse(%s) = %v; want an error without the contents", raw, err)
		}
	}
}

func TestLoadRefusesAFileOthersCanRead(t *testing.T) {
	file := filepath.Join(t.TempDir(), "servers.json")
	if err := os.WriteFile(file, []byte(`{"version":1,"servers":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(file); err != nil {
		t.Fatalf("an empty list must load: %v", err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(file); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("err = %v, want the fix", err)
	}
}

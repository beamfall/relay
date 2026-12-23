package main

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/operator"
)

type session struct {
	*cli
	out, errOut bytes.Buffer
}

func newSession(input string) *session {
	s := &session{}
	s.cli = &cli{
		host: operator.Host{Chown: func(string, int, int) error { return nil }, Now: time.Now},
		in:   bufio.NewReader(strings.NewReader(input)), out: &s.out, errOut: &s.errOut,
	}
	return s
}

func (s *session) must(t *testing.T, args ...string) string {
	t.Helper()
	s.out.Reset()
	if err := s.run(context.Background(), args); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, s.errOut.String())
	}
	return s.out.String()
}

func TestCommandsManageAnInstallation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "relay")
	s := newSession("relay.example.com\n")
	s.interactive = true
	image := "ghcr.io/beamfall/relay@sha256:" + strings.Repeat("a", 64)
	if out := s.must(t, "setup", "--layout", "compose", "--dir", dir, "--image", image); !strings.Contains(out, "docker compose up -d") {
		t.Fatalf("setup printed %q", out)
	}
	if out := s.must(t, "add-server", "home.example.com", "--dir", dir); strings.Contains(out, "beamfall-relay-1:") {
		t.Fatal("add-server printed the connection code without being asked to")
	}
	if out := s.must(t, "add-server", "--print-code", "--dir", dir, "cabin.example.com"); !strings.Contains(out, "beamfall-relay-1:") {
		t.Fatalf("add-server --print-code printed %q", out)
	}
	if out := s.must(t, "list", "--dir", dir); out != "cabin.example.com\nhome.example.com\n" {
		t.Fatalf("list printed %q", out)
	}
	s.must(t, "remove-server", "--dir", dir, "cabin.example.com")
	if out := s.must(t, "list", "--dir", dir); out != "home.example.com\n" {
		t.Fatalf("list printed %q", out)
	}
}

func TestCommandsExplainWrongUse(t *testing.T) {
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"add-server"}, "add-server needs a hostname"},
		{[]string{"list", "extra"}, `unexpected argument "extra"`},
		{[]string{"setup", "--layout", "compose"}, "--address is required"},
		{[]string{"start"}, "start"},
	} {
		if err := newSession("").run(context.Background(), test.args); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%v: error = %v, want %q", test.args, err, test.want)
		}
	}
}

func TestSetupChecksTheFirstHomesNameBeforeInstalling(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "relay")
	err := newSession("").run(context.Background(), []string{"setup", "--layout", "compose", "--dir", dir, "--address", "relay.example.com",
		"--image", "ghcr.io/beamfall/relay@sha256:" + strings.Repeat("a", 64), "--server", "not a name"})
	if err == nil || !strings.Contains(err.Error(), "--server") {
		t.Fatalf("error = %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("setup left files behind: %v", err)
	}
}

//go:build linux || darwin

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const route = "123456789abcdef0123456789abcdef012345678"
const script = `#!/bin/sh
set -eu
[ "$2" = -state ] && [ "$4" = -gateway ] && [ "$5" = https://gateway.example.org ] || exit 2
echo "$1" >> "$3/calls"
case "$1" in
 register) test "$6" = -portal && test "$7" = https://www.beamfall.com ;;
 confirm) test "$#" -eq 5 ;;
 route) test "$#" -eq 5 && cat "$3/route" ;;
 *) exit 2 ;;
esac
`

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) options {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(script))
	o := options{state: dir, gateway: "https://gateway.example.org", agent: filepath.Join(dir, "agent"), signature: filepath.Join(dir, "sig"), digest: hex.EncodeToString(digest[:]), signer: hex.EncodeToString(pub)}
	write(t, o.agent, []byte(script))
	write(t, o.signature, ed25519.Sign(key, []byte(script)))
	return o
}

func TestInstall(t *testing.T) {
	o := fixture(t)
	for _, action := range []string{"register", "confirm"} {
		if err := o.run(action); err != nil {
			t.Fatal(err)
		}
	}
	o.approvedHost = route + ".relay.example.org"
	path := filepath.Join(o.state, "relayd-host.env")
	for _, bad := range []string{"", strings.Repeat("f", 40), route + "\nINJECTED=1", route + "\n\n"} {
		write(t, filepath.Join(o.state, "route"), []byte(bad))
		if o.run("route") == nil {
			t.Fatal("bad route accepted")
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("staged an unauthorized route")
		}
	}
	write(t, filepath.Join(o.state, "route"), []byte(route+"\n"))
	if err := o.run("route"); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("wrong host file permissions")
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "RELAYD_HOSTNAMES="+o.approvedHost+"\n" {
		t.Fatal("incorrect host configuration")
	}
	write(t, path, []byte("keep"))
	if o.run("route") == nil {
		t.Fatal("overwrote existing config")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "keep" {
		t.Fatal("existing config changed")
	}
}

func TestRefuseBeforeExecution(t *testing.T) {
	base := fixture(t)
	for _, mutate := range []func(*options){
		func(o *options) { o.gateway = "http://gateway.example.org" },
		func(o *options) { o.gateway = "https://evil@gateway.example.org" },
		func(o *options) { o.gateway = "https://gateway.example.org/path" },
		func(o *options) { o.gateway = "https://127.0.0.1" },
		func(o *options) { o.signer = strings.Repeat("00", 32) },
		func(o *options) { o.digest = strings.Repeat("f", 64) },
		func(o *options) { o.approvedHost = "bad\nvalue" },
		func(o *options) { o.state = "." },
		func(o *options) { write(t, o.signature, make([]byte, 64)) },
	} {
		o := base
		mutate(&o)
		if o.run("register") == nil {
			t.Fatal("invalid install accepted")
		}
		if _, err := os.Stat(filepath.Join(base.state, "calls")); !os.IsNotExist(err) {
			t.Fatal("unverified program executed")
		}
	}
}

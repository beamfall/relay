//go:build linux || darwin

// Command relay-install optionally hands pairing to a signed external agent.
// The relay process never loads the agent, its identity, or its credentials.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

type options struct {
	agent, signature, signer, digest string
	state, gateway, approvedHost     string
}

func main() {
	var o options
	flag.StringVar(&o.agent, "agent", "", "local registration executable")
	flag.StringVar(&o.signature, "signature", "", "detached Ed25519 signature file")
	flag.StringVar(&o.signer, "signer", "", "pinned release signing public key (hex)")
	flag.StringVar(&o.digest, "sha256", "", "pinned release SHA-256 (hex)")
	flag.StringVar(&o.state, "state", "", "absolute 0700 registration directory")
	flag.StringVar(&o.gateway, "gateway", "", "approved HTTPS gateway origin")
	flag.StringVar(&o.approvedHost, "approved-host", "", "independently verified relay hostname (route only)")
	flag.Usage = func() { fmt.Fprintln(os.Stderr, "relay-install [flags] register|confirm|route"); flag.PrintDefaults() }
	flag.Parse()
	if flag.NArg() != 1 || os.Geteuid() == 0 {
		flag.Usage()
		fmt.Fprintln(os.Stderr, "run as a dedicated unprivileged operator")
		os.Exit(2)
	}
	if err := o.run(flag.Arg(0)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var (
	label      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	routeLabel = regexp.MustCompile(`^[a-f0-9]{40}$`)
	suffix     = regexp.MustCompile(`^[a-z]{2,63}$`)
)

func validHost(host string) bool {
	parts := strings.Split(host, ".")
	if len(host) > 253 || len(parts) < 2 || !suffix.MatchString(parts[len(parts)-1]) {
		return false
	}
	for _, part := range parts {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

func (o options) run(action string) error {
	host, ok := strings.CutPrefix(o.gateway, "https://")
	if !ok || !validHost(host) {
		return errors.New("expected an approved HTTPS DNS origin")
	}
	dir, err := os.Lstat(o.state)
	if err != nil || !filepath.IsAbs(o.state) || filepath.Clean(o.state) != o.state || !dir.IsDir() || dir.Mode().Perm() != 0700 || dir.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("expected a private operator-owned 0700 directory")
	}
	args := []string{action, "-state", o.state, "-gateway", o.gateway}
	switch action {
	case "register", "confirm":
		if o.approvedHost != "" {
			return errors.New("approved host applies only to route")
		}
		if action == "register" {
			args = append(args, "-portal", "https://www.beamfall.com")
		}
	case "route":
		name, zone, _ := strings.Cut(o.approvedHost, ".")
		if !routeLabel.MatchString(name) || !validHost(zone) || len(o.approvedHost) > 253 {
			return errors.New("expected a verified fully qualified route hostname")
		}
	default:
		return errors.New("expected register, confirm or route")
	}
	payload, err := o.verify()
	if err != nil {
		return err
	}
	// Execute the verified bytes even if the original download is replaced.
	tmp, err := os.MkdirTemp(o.state, ".install-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	path := filepath.Join(tmp, "beamfall-connect")
	if err := os.WriteFile(path, payload, 0700); err != nil {
		return err
	}
	cmd := exec.Command(path, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if action != "route" {
		return cmd.Run()
	}
	var out routeOutput
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return err
	}
	name, _, _ := strings.Cut(o.approvedHost, ".")
	if strings.TrimSuffix(out.buf.String(), "\n") != name {
		return errors.New("verified route does not match approved ingress")
	}
	staged := filepath.Join(tmp, "host.env")
	if err := os.WriteFile(staged, []byte("RELAYD_HOSTNAMES="+o.approvedHost+"\n"), 0600); err != nil {
		return err
	}
	// Link publishes a complete file and refuses to replace any previous result.
	return os.Link(staged, filepath.Join(o.state, "relayd-host.env"))
}

type routeOutput struct{ buf bytes.Buffer }

func (out *routeOutput) Write(p []byte) (int, error) {
	if len(p) > 41-out.buf.Len() {
		return 0, errors.New("oversized route label")
	}
	return out.buf.Write(p)
}

func readFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("invalid release file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) != info.Size() {
		return nil, errors.New("release file read failed")
	}
	return b, nil
}

func (o options) verify() ([]byte, error) {
	key, err := hex.DecodeString(o.signer)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid release public key")
	}
	sig, err := readFile(o.signature, ed25519.SignatureSize)
	if err != nil {
		return nil, err
	}
	data, err := readFile(o.agent, 128<<20)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != o.digest || !ed25519.Verify(key, data, sig) {
		return nil, errors.New("release digest or signature rejected")
	}
	return data, nil
}

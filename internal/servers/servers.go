// Package servers reads and writes the relay's list of home servers and the
// connection details handed to each home.
package servers

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"

	"github.com/beamfall/relay/internal/config"
)

const (
	fileVersion  = 1
	maxFileBytes = 1 << 20
	secretBytes  = 32
)

// Server is one home server: the hostname visitors use and the secret that home
// signs its connection tokens with.
type Server struct {
	Hostname string `json:"hostname"`
	Secret   string `json:"secret"`
}

// String keeps the secret out of logs and error messages.
func (s Server) String() string { return s.Hostname }

// List is the relay's set of home servers.
type List struct {
	Version int      `json:"version"`
	Servers []Server `json:"servers"`
}

// ReadFile returns a servers file's bytes after checking that only its owner
// can read it.
func ReadFile(path string) ([]byte, error) { return config.ReadPrivateFile(path, maxFileBytes) }

// Parse decodes and validates a servers file.
func Parse(raw []byte) (List, error) {
	var list List
	if err := decodeStrict(raw, &list); err != nil {
		return List{}, fmt.Errorf("servers file: %w", err)
	}
	if err := list.Validate(); err != nil {
		return List{}, fmt.Errorf("servers file: %w", err)
	}
	return list, nil
}

// Load reads and validates the servers file at path.
func Load(path string) (List, error) {
	raw, err := ReadFile(path)
	if err != nil {
		return List{}, err
	}
	return Parse(raw)
}

// Validate refuses a list in which one home could act for another. Its errors
// give entry numbers and never quote the file, so they are safe to log.
func (l List) Validate() error {
	if l.Version != fileVersion {
		return fmt.Errorf("version must be %d", fileVersion)
	}
	hostnames := make(map[string]int, len(l.Servers))
	secrets := make(map[string]int, len(l.Servers))
	for i, server := range l.Servers {
		entry := i + 1
		if hostname, err := NormalizeHostname(server.Hostname); err != nil || hostname != server.Hostname {
			return fmt.Errorf("server %d: the hostname must be a full lowercase hostname without a port", entry)
		}
		if first, taken := hostnames[server.Hostname]; taken {
			return fmt.Errorf("servers %d and %d have the same hostname", first, entry)
		}
		hostnames[server.Hostname] = entry
		if err := validateSecret(server.Secret); err != nil {
			return fmt.Errorf("server %d: %w", entry, err)
		}
		if first, taken := secrets[server.Secret]; taken {
			return fmt.Errorf("servers %d and %d have the same secret; each home needs its own", first, entry)
		}
		secrets[server.Secret] = entry
	}
	return nil
}

func validateSecret(secret string) error {
	if strings.TrimSpace(secret) != secret {
		return errors.New("the secret must not start or end with a space")
	}
	return config.ValidateTokenStrength([]byte(secret))
}

// Marshal validates and encodes the list, sorted by hostname.
func (l List) Marshal() ([]byte, error) {
	l.Version = fileVersion
	l.Servers = append([]Server{}, l.Servers...)
	sort.Slice(l.Servers, func(i, j int) bool { return l.Servers[i].Hostname < l.Servers[j].Hostname })
	if err := l.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	if len(raw) > maxFileBytes {
		return nil, fmt.Errorf("%d homes do not fit in the servers file, which relayd reads up to %d bytes of; run another relay for more homes", len(l.Servers), maxFileBytes)
	}
	return raw, nil
}

// Find returns the entry for hostname.
func (l List) Find(hostname string) (Server, bool) {
	for _, server := range l.Servers {
		if server.Hostname == hostname {
			return server, true
		}
	}
	return Server{}, false
}

// Without returns the list with hostname removed.
func (l List) Without(hostname string) List {
	kept := make([]Server, 0, len(l.Servers))
	for _, server := range l.Servers {
		if server.Hostname != hostname {
			kept = append(kept, server)
		}
	}
	return List{Version: l.Version, Servers: kept}
}

// Secrets maps each hostname to its secret.
func (l List) Secrets() map[string][]byte {
	secrets := make(map[string][]byte, len(l.Servers))
	for _, server := range l.Servers {
		secrets[server.Hostname] = []byte(server.Secret)
	}
	return secrets
}

// NewSecret returns a random secret for one home.
func NewSecret() (string, error) {
	raw := make([]byte, secretBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// NormalizeHostname returns hostname in the form the relay matches, or an error
// that says what is wrong with it.
func NormalizeHostname(hostname string) (string, error) {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	switch {
	case name == "":
		return "", errors.New("a hostname is required, for example home.example.com")
	case strings.ContainsAny(name, ":/"):
		return "", fmt.Errorf("%q must be a hostname only, without https:// or a port", hostname)
	case strings.Contains(name, "*"):
		return "", fmt.Errorf("%q must be one exact hostname; wildcards are not supported", hostname)
	case len(name) > 253:
		return "", errors.New("the hostname is longer than 253 characters")
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", fmt.Errorf("%q is an IP address; visitors are routed by hostname", hostname)
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%q must be a full hostname, for example home.example.com", hostname)
	}
	for _, label := range labels {
		if !validLabel(label) {
			return "", fmt.Errorf("%q is not a valid hostname; write international names in their xn-- form", hostname)
		}
	}
	return name, nil
}

func validLabel(label string) bool {
	if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, c := range label {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func decodeStrict(raw []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return errors.New("not valid JSON in the expected form")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected content after the JSON document")
	}
	return nil
}

package servers

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/beamfall/relay/internal/config"
)

const (
	codePrefix         = "beamfall-relay-1:"
	maxConnectionBytes = 64 << 10
)

// Connection is everything one home needs to connect: it holds a secret, so it
// is shown or written only for its owner.
type Connection struct {
	Version  int    `json:"version"`
	Endpoint string `json:"endpoint"` // carrier host:port
	Hostname string `json:"hostname"`
	CA       string `json:"ca"` // PEM certificate that signs the relay's carrier certificate
	Secret   string `json:"secret"`
}

// String keeps the secret out of logs and error messages.
func (c Connection) String() string { return c.Hostname + " via " + c.Endpoint }

// Validate reports the first problem that would stop a home from connecting.
func (c Connection) Validate() error {
	if c.Version != fileVersion {
		return fmt.Errorf("connection version must be %d; update this program", fileVersion)
	}
	host, port, err := net.SplitHostPort(c.Endpoint)
	if err != nil || host == "" {
		return errors.New("connection endpoint must be host:port")
	}
	if number, err := strconv.ParseUint(port, 10, 16); err != nil || number == 0 {
		return errors.New("connection endpoint must have a port from 1 to 65535")
	}
	if hostname, err := NormalizeHostname(c.Hostname); err != nil || hostname != c.Hostname {
		return errors.New("connection hostname is not valid")
	}
	if err := validateSecret(c.Secret); err != nil {
		return fmt.Errorf("connection secret: %w", err)
	}
	block, _ := pem.Decode([]byte(c.CA))
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("connection CA must be a PEM certificate")
	}
	if ca, err := x509.ParseCertificate(block.Bytes); err != nil || !ca.IsCA {
		return errors.New("connection CA is not a certificate authority")
	}
	return nil
}

// Marshal encodes the connection as the owner-only file handed to a home.
func (c Connection) Marshal() ([]byte, error) {
	c.Version = fileVersion
	if err := c.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// Code encodes the connection as one line that can be pasted.
func (c Connection) Code() (string, error) {
	c.Version = fileVersion
	if err := c.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return codePrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// ParseConnection accepts either form: the file or the one-line code.
func ParseConnection(raw []byte) (Connection, error) {
	raw = bytes.TrimSpace(raw)
	if code, ok := bytes.CutPrefix(raw, []byte(codePrefix)); ok {
		decoded, err := base64.RawURLEncoding.DecodeString(string(code))
		if err != nil {
			return Connection{}, errors.New("the connection code is incomplete or damaged; copy it again")
		}
		raw = decoded
	}
	var connection Connection
	if err := decodeStrict(raw, &connection); err != nil {
		return Connection{}, fmt.Errorf("connection: %w", err)
	}
	return connection, connection.Validate()
}

// LoadConnection reads a connection file that only its owner can access.
func LoadConnection(path string) (Connection, error) {
	raw, err := config.ReadPrivateFile(path, maxConnectionBytes)
	if err != nil {
		return Connection{}, err
	}
	return ParseConnection(raw)
}

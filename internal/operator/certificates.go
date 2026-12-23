package operator

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

const (
	caValidity          = 10 * 365 * 24 * time.Hour
	certificateValidity = 825 * 24 * time.Hour
	// renewWarning is early enough to act on; relayd itself warns 14 days ahead.
	renewWarning = 30 * 24 * time.Hour
	clockSkew    = time.Hour
)

type keyPair struct{ certificate, key []byte } // PEM

func newCA(now time.Time) (keyPair, error) {
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "Beamfall relay carrier CA"},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(caValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	return issue(template, nil, nil)
}

// newCarrierCertificate issues the certificate relayd shows to home servers.
func newCarrierCertificate(ca keyPair, address string, now time.Time) (keyPair, error) {
	parent, err := parseCertificate(ca.certificate)
	if err != nil {
		return keyPair{}, fmt.Errorf("carrier CA: %w", err)
	}
	block, _ := pem.Decode(ca.key)
	if block == nil {
		return keyPair{}, errors.New("carrier CA key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return keyPair{}, fmt.Errorf("carrier CA key: %w", err)
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return keyPair{}, errors.New("carrier CA key cannot sign")
	}
	if !now.Before(parent.NotAfter) {
		return keyPair{}, errors.New("the carrier CA has expired; set up a new installation and give every home its new connection file")
	}
	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "Beamfall relay carrier"},
		NotBefore:   now.Add(-clockSkew),
		NotAfter:    now.Add(certificateValidity),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if template.NotAfter.After(parent.NotAfter) {
		template.NotAfter = parent.NotAfter
	}
	if ip := net.ParseIP(address); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{address}
	}
	return issue(template, parent, signer)
}

// issue creates a key and its certificate, self-signed when parent is nil.
func issue(template, parent *x509.Certificate, signer crypto.Signer) (keyPair, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return keyPair{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return keyPair{}, err
	}
	template.SerialNumber = serial.Add(serial, big.NewInt(1))
	if parent == nil {
		parent, signer = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		return keyPair{}, fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return keyPair{}, err
	}
	return keyPair{
		certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		key:         pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}, nil
}

func parseCertificate(raw []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("not a PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// RenewCertificate replaces the carrier certificate and key. The CA stays the
// same, so homes keep their connection files. It returns the new expiry.
func (i *Installation) RenewCertificate() (time.Time, error) {
	unlock, err := i.lock()
	if err != nil {
		return time.Time{}, err
	}
	defer unlock()
	var ca keyPair
	if ca.certificate, err = os.ReadFile(i.operatorPath("ca.crt")); err != nil {
		return time.Time{}, err
	}
	if ca.key, err = os.ReadFile(i.operatorPath("ca.key")); err != nil {
		return time.Time{}, err
	}
	carrier, err := newCarrierCertificate(ca, i.state.Address, i.host.Now())
	if err != nil {
		return time.Time{}, err
	}
	// Both files are written in full before either replaces the old one, so a full
	// disk leaves the old pair in place.
	keyPath, certificatePath := i.relayPath("carrier.key"), i.relayPath("carrier.crt")
	key, err := i.stageFile(keyPath, carrier.key, 0o600, i.state.RelayUID, i.state.RelayGID)
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = os.Remove(key) }() // No-op once renamed.
	certificate, err := i.stageFile(certificatePath, carrier.certificate, 0o644, i.state.RelayUID, i.state.RelayGID)
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = os.Remove(certificate) }() // No-op once renamed.
	// relayd keeps its current pair while the two files do not match, and picks
	// up the finished pair at its next check.
	if err := os.Rename(key, keyPath); err != nil {
		return time.Time{}, err
	}
	if err := os.Rename(certificate, certificatePath); err != nil {
		return time.Time{}, fmt.Errorf("%w; run renew-certificate again before restarting relayd", err)
	}
	leaf, err := parseCertificate(carrier.certificate)
	if err != nil {
		return time.Time{}, err
	}
	return leaf.NotAfter, nil
}

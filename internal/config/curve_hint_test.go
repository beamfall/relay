package config

import (
	"bytes"
	"encoding/pem"
	"os"
	"strings"
	"testing"
)

// macOS openssl writes explicit curve parameters by default, which Go refuses
// with an error that does not say what to change.
func TestCertificateWithExplicitCurveSaysHowToRecreateIt(t *testing.T) {
	certFile, keyFile := certReloadWritePair(t, 1)
	contents, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(contents)
	// Turn the P-256 object identifier into a sequence, the type explicit parameters use.
	p256 := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}
	explicit := append([]byte{0x30}, p256[1:]...)
	if !bytes.Contains(block.Bytes, p256) {
		t.Fatal("the test certificate does not use P-256")
	}
	block.Bytes = bytes.Replace(block.Bytes, p256, explicit, 1)
	if err := os.WriteFile(certFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCertificateReloader(certFile, keyFile, nil); err == nil || !strings.Contains(err.Error(), "ec_param_enc:named_curve") {
		t.Fatalf("error = %v, want the named_curve hint", err)
	}
}

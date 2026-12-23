package e2e_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A Core server reads the connection file add-server wrote, signs in with it
// and is reachable through the relay under its own identity.
func TestCoreConnectsFromConnectionFile(t *testing.T) {
	if os.Getenv("BEAMFALL_RELAY_CORE_E2E") != "1" {
		t.Skip("set BEAMFALL_RELAY_CORE_E2E=1 with BEAMFALL_CORE_BIN to run the Core connection test")
	}
	core := requireExecutableEnv(t, "BEAMFALL_CORE_BIN")
	if err := exec.Command(core, "relay", "--help").Run(); err != nil {
		t.Fatalf("BEAMFALL_CORE_BIN has no relay command; use a Core version that has it: %v", err)
	}
	relayd, _ := buildPrograms(t)
	installation, publicPort, relayLog := startOperatorRelay(t, relayd)
	const hostname = "home.example.com"
	_, connectionFile, err := installation.AddServer(hostname, false)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, relayLog, func() bool { return strings.Contains(relayLog.String(), "servers=1") })
	connection, err := os.ReadFile(connectionFile)
	if err != nil {
		t.Fatal(err)
	}

	dataDir := filepath.Join(t.TempDir(), "core")
	serve := func() (*exec.Cmd, *output) {
		log := &output{}
		command := exec.Command(core, "serve", "--addr", "127.0.0.1:0", "--data-dir", dataDir, "--discovery-enabled=false")
		command.Stdout, command.Stderr = log, log
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = command.Process.Kill(); _ = command.Wait() })
		return command, log
	}
	relayCommand := func(stdin []byte, args ...string) (string, error) {
		command := exec.Command(core, append([]string{"relay", args[0], "--data-dir", dataDir}, args[1:]...)...)
		command.Stdin = bytes.NewReader(stdin)
		out, err := command.CombinedOutput()
		return string(out), err
	}

	identity := filepath.Join(dataDir, "tls", "self-signed.crt")
	first, firstLog := serve()
	eventually(t, firstLog, func() bool { _, err := os.Stat(identity); return err == nil })
	if out, err := relayCommand(connection, "connect", "-"); err == nil {
		t.Fatalf("connected while the server was running: %s", out)
	}
	_ = first.Process.Signal(os.Interrupt)
	_ = first.Wait()

	wrong := bytes.Replace(connection, []byte(`"`+hostname+`"`), []byte(`"other.example.com"`), 1)
	if out, err := relayCommand(wrong, "connect", "-"); err == nil || !strings.Contains(out, "nothing was saved") {
		t.Fatalf("the relay accepted a hostname the secret is not for: %v\n%s", err, out)
	}
	t.Logf("connection file: %d bytes", len(connection))
	if out, err := relayCommand(nil, "connect", connectionFile); err != nil {
		t.Fatalf("connect: %v\n%s\nrelay log:\n%s", err, out, relayLog)
	}
	_, log := serve()

	want, err := os.ReadFile(identity)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(want)
	client := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{ServerName: hostname, InsecureSkipVerify: true, //nolint:gosec // The pinned identity is compared below.
			VerifyConnection: func(state tls.ConnectionState) error {
				if !bytes.Equal(state.PeerCertificates[0].Raw, block.Bytes) {
					return fmt.Errorf("the relay did not present Core's identity")
				}
				return nil
			}},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", publicPort))
		},
	}}
	eventually(t, log, func() bool {
		response, err := client.Get("https://" + hostname + "/health")
		if err != nil {
			return false
		}
		_ = response.Body.Close()
		return response.StatusCode == http.StatusOK
	})
	if out, err := relayCommand(nil, "status"); err != nil || !strings.Contains(out, hostname) {
		t.Fatalf("status: %v\n%s", err, out)
	}
	if out, err := relayCommand(nil, "certificate-request"); err != nil || !strings.Contains(out, "BEGIN CERTIFICATE REQUEST") {
		t.Fatalf("certificate-request: %v\n%s", err, out)
	}
}

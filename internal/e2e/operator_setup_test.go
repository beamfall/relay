package e2e_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/operator"
)

// TestSetupToVisitor follows an operator from setup to a working home: relayd
// runs from the generated files, and homes are added and removed while it runs.
func TestSetupToVisitor(t *testing.T) {
	relayd, tunnelClient := buildPrograms(t)
	installation, publicPort, relayLog := startOperatorRelay(t, relayd)

	const hostname = "home.example.com"
	_, connectionFile, err := installation.AddServer(hostname, false)
	if err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "from home") }))
	defer backend.Close()
	homeLog := start(t, nil, tunnelClient, "--connection-file", connectionFile, "--backend-addr", backend.Listener.Addr().String())
	eventually(t, homeLog, func() bool { return visit(backend, publicPort, hostname) == "from home" })
	if finding, failed := failure(installation); failed || !reports(installation, "1 home connection open") {
		t.Fatalf("check with a connected home = %+v", finding)
	}

	// The removed home may finish its current token, but cannot connect again.
	if err := installation.RemoveServer(hostname); err != nil {
		t.Fatal(err)
	}
	eventually(t, relayLog, func() bool { return strings.Contains(relayLog.String(), "servers=0") })
	saved := filepath.Join(t.TempDir(), "old.json")
	if _, path, err := installation.AddServer("other.example.com", false); err != nil {
		t.Fatal(err)
	} else if contents, err := os.ReadFile(path); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(saved, bytes.Replace(contents, []byte("other.example.com"), []byte(hostname), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	start(t, nil, tunnelClient, "--connection-file", saved, "--backend-addr", backend.Listener.Addr().String())
	eventually(t, relayLog, func() bool { return reports(installation, "(hostname_not_allowed)") })
}

// startOperatorRelay runs relayd from the files `beamfall-relay setup` writes.
func startOperatorRelay(t *testing.T, relayd string) (*operator.Installation, int, *output) {
	t.Helper()
	host := operator.Host{
		Root:        t.TempDir(),
		Chown:       func(string, int, int) error { return nil },
		ServiceUser: func() (int, int, error) { return os.Getuid(), os.Getgid(), nil },
		Lookup:      func(context.Context, string) []string { return nil },
		Now:         time.Now,
	}
	program := filepath.Join(host.Root, "/usr/local/bin/relayd")
	if err := os.MkdirAll(filepath.Dir(program), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(relayd, program); err != nil {
		t.Fatal(err)
	}
	ports := freePorts(t, 3)
	installation, err := operator.Setup(host, operator.Options{
		Layout: operator.LayoutSystemd, Dir: operator.DefaultDir, Address: "127.0.0.1",
		PublicPort: ports[0], CarrierPort: ports[1], NoStart: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Only the paths and the admin port differ from what systemd would load.
	settingsPath := filepath.Join(host.Root, operator.DefaultDir, "relayd.env")
	raw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	settings := strings.NewReplacer("=/etc/", "="+host.Root+"/etc/", "=/var/", "="+host.Root+"/var/",
		"127.0.0.1:9080", fmt.Sprintf("127.0.0.1:%d", ports[2])).Replace(string(raw))
	if err := os.WriteFile(settingsPath, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(host.Root, "var/lib/beamfall-relay"), 0o700); err != nil {
		t.Fatal(err)
	}
	if finding, failed := failure(installation); !failed || !strings.Contains(finding.Message, "not running") {
		t.Fatalf("check without relayd = %+v", finding)
	}
	var environment []string
	for line := range strings.Lines(settings) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			environment = append(environment, line)
		}
	}
	relayLog := start(t, environment, program)
	eventually(t, relayLog, func() bool {
		_, failed := failure(installation)
		return !failed && reports(installation, "waiting for a home server")
	})
	return installation, ports[0], relayLog
}

func buildPrograms(t *testing.T) (relayd, tunnelClient string) {
	t.Helper()
	dir := t.TempDir()
	command := exec.Command("go", "build", "-o", dir, "../../cmd/relayd", "../../cmd/tunnel-client")
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return filepath.Join(dir, "relayd"), filepath.Join(dir, "tunnel-client")
}

func freePorts(t *testing.T, count int) []int {
	t.Helper()
	var ports []int
	for range count {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close() //nolint:errcheck // Held until all ports are chosen.
		ports = append(ports, listener.Addr().(*net.TCPAddr).Port)
	}
	return ports
}

func failure(installation *operator.Installation) (operator.Finding, bool) {
	for _, finding := range installation.Check(context.Background()) {
		if finding.Level == operator.Failure {
			return finding, true
		}
	}
	return operator.Finding{}, false
}

func reports(installation *operator.Installation, text string) bool {
	for _, finding := range installation.Check(context.Background()) {
		if strings.Contains(finding.Message, text) {
			return true
		}
	}
	return false
}

func visit(backend *httptest.Server, port int, hostname string) string {
	roots := x509.NewCertPool()
	roots.AddCert(backend.Certificate())
	// httptest's certificate is for example.com, so verify that name while asking
	// the relay for the home's.
	config := &tls.Config{RootCAs: roots, ServerName: hostname, InsecureSkipVerify: true, //nolint:gosec // Verified below.
		VerifyConnection: func(state tls.ConnectionState) error {
			_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: "example.com"})
			return err
		}}
	transport := &http.Transport{TLSClientConfig: config, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
		}}
	client := http.Client{Transport: transport, Timeout: 5 * time.Second}
	response, err := client.Get("https://" + hostname)
	if err != nil {
		return ""
	}
	defer response.Body.Close() //nolint:errcheck // Read-only response.
	body, _ := io.ReadAll(response.Body)
	return string(body)
}

type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

func start(t *testing.T, environment []string, name string, args ...string) *output {
	t.Helper()
	log := &output{}
	command := exec.Command(name, args...)
	command.Env, command.Stdout, command.Stderr = append([]string{"PATH="}, environment...), log, log
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = command.Process.Kill(); _ = command.Wait() })
	return log
}

func eventually(t *testing.T, log *output, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if done() {
			return
		}
	}
	t.Fatalf("timed out; log:\n%s", log)
}

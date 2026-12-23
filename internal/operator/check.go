package operator

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/beamfall/relay/internal/servers"
)

// Level says whether a finding stops the relay from serving homes.
type Level string

const (
	OK      Level = "ok"
	Warning Level = "warning"
	Failure Level = "problem"
)

// Finding is one result of Check. It never holds a secret.
type Finding struct {
	Level   Level
	Message string
	Fix     string
}

const (
	checkTimeout = 5 * time.Second
	// noHomeReason is what relayd's /readyz says until the first home connects.
	noHomeReason = "not ready: no home server is connected"
)

// refusalAdvice explains the relayd refusal reasons an operator can act on.
var refusalAdvice = map[string]string{
	"hostname_not_allowed": "a home asked for a hostname that is not registered; compare its settings with the `list` command",
	"wrong_secret":         "a home has an old or wrong connection file; give it the current one, or a new one from `add-server --replace`",
	"token_expired":        "a home's clock is probably wrong; turn on automatic time on the home and on this machine",
	"token_not_yet_valid":  "a home's clock is probably wrong; turn on automatic time on the home and on this machine",
	"malformed_token":      "something other than a current Beamfall server connected; update the home if this keeps rising",
	"legacy_token":         "a home runs an outdated client; update it",
	"nonce_store_full":     "too many connection attempts; see \"Replay Nonce Store Sizing\" in the operator guide",
	"over_capacity":        "the relay is at its connection limit; raise RELAYD_MAX_CARRIER_CONNS",
	"verifier_error":       "relayd could not record a connection; check free space in /var/lib/beamfall-relay and relayd's log",
}

// Check looks for anything that would keep homes or visitors from connecting.
// It cannot see firewalls between this machine and the internet.
func (i *Installation) Check(ctx context.Context) []Finding {
	settings, err := readEnvironment(i.relayPath("relayd.env"))
	if err != nil {
		return []Finding{{Failure, "relayd's settings cannot be read: " + err.Error(), "restore the file, or set the relay up again"}}
	}
	findings := i.checkFiles()
	findings = append(findings, i.checkService(ctx, settings)...)
	return append(findings, i.checkNames(ctx)...)
}

func (i *Installation) checkFiles() []Finding {
	var findings []Finding
	names := []string{"servers.json", "carrier.key"}
	if i.state.Layout == LayoutCompose {
		names = append(names, adminTokenFile)
	}
	for _, name := range names {
		path := i.relayPath(name)
		info, err := os.Stat(path)
		if err != nil {
			findings = append(findings, Finding{Failure, err.Error(), "restore the file, or set the relay up again"})
			continue
		}
		owner, known := info.Sys().(*syscall.Stat_t)
		shown := i.Display(path)
		fix := fmt.Sprintf("sudo chown %d:%d %s && sudo chmod 600 %s", i.state.RelayUID, i.state.RelayGID, shown, shown)
		switch ownedByRelayd := !known || int(owner.Uid) == i.state.RelayUID; {
		case info.Mode().Perm()&0o077 != 0 && name == "carrier.key":
			findings = append(findings, Finding{Warning, shown + " can be read by other users of this machine", fix})
		case info.Mode().Perm()&0o077 != 0:
			findings = append(findings, Finding{Failure, shown + " can be read by other users, so relayd refuses it", fix})
		case !ownedByRelayd && i.state.Layout == LayoutCompose:
			// Docker Desktop shows its own owner for shared files, whatever relayd sees.
			findings = append(findings, Finding{Warning, shown + " does not belong to relayd's user; on Docker Desktop you can ignore this", fix})
		case !ownedByRelayd:
			findings = append(findings, Finding{Failure, shown + " does not belong to relayd's user, so relayd cannot read it", fix})
		}
	}
	if list, err := servers.Load(i.relayPath("servers.json")); err != nil {
		findings = append(findings, Finding{Failure, err.Error(), "restore the file from a backup"})
	} else if len(list.Servers) == 0 {
		findings = append(findings, Finding{Warning, "no home servers are registered", i.Command("add-server home.example.com")})
	} else {
		findings = append(findings, Finding{OK, plural(len(list.Servers), "home server") + " registered", ""})
	}
	return append(findings, i.checkCertificate())
}

func (i *Installation) checkCertificate() Finding {
	fix := i.Command("renew-certificate")
	pair, err := tls.LoadX509KeyPair(i.relayPath("carrier.crt"), i.relayPath("carrier.key"))
	if err != nil {
		return Finding{Failure, "the carrier certificate cannot be used: " + err.Error(), fix}
	}
	roots, err := i.roots()
	if err != nil {
		return Finding{Failure, err.Error(), "restore operator/ca.crt from a backup"}
	}
	now := i.host.Now()
	expiry := pair.Leaf.NotAfter.UTC().Format(time.DateOnly)
	if _, err := pair.Leaf.Verify(x509.VerifyOptions{DNSName: verifyName(i.state.Address), Roots: roots, CurrentTime: now}); err != nil {
		return Finding{Failure, "homes refuse the carrier certificate: " + err.Error(), fix}
	}
	if pair.Leaf.NotAfter.Sub(now) < renewWarning {
		return Finding{Warning, "the carrier certificate expires on " + expiry, fix}
	}
	return Finding{OK, "the carrier certificate is valid until " + expiry, ""}
}

func (i *Installation) roots() (*x509.CertPool, error) {
	raw, err := os.ReadFile(i.operatorPath("ca.crt"))
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return nil, errors.New("the carrier CA certificate is damaged")
	}
	return roots, nil
}

// verifyName puts an IPv6 address in the bracketed form VerifyOptions expects.
func verifyName(address string) string {
	if strings.Contains(address, ":") {
		return "[" + address + "]"
	}
	return address
}

func (i *Installation) checkService(ctx context.Context, settings map[string]string) []Finding {
	logs := "journalctl --namespace beamfall-relayd"
	start := "systemctl start " + serviceUnit
	if i.state.Layout == LayoutCompose {
		logs, start = "docker compose logs relayd", "docker compose up -d"
	}
	adminAddr, err := i.dialAddress(settings["RELAYD_ADMIN_ADDR"])
	if err != nil {
		return []Finding{{Failure, "RELAYD_ADMIN_ADDR is not an address", "correct it in " + i.Display(i.relayPath("relayd.env"))}}
	}
	admin := "http://" + adminAddr
	if status, _, err := get(ctx, admin+"/healthz", ""); err != nil || status != http.StatusOK {
		return []Finding{{Failure, "relayd is not running or does not answer", start + "; if it stops again, `" + logs + "` says why"}}
	}
	findings := []Finding{{OK, "relayd is running", ""}}
	carrierErr := i.dialCarrier(ctx, settings["RELAYD_CARRIER_ADDR"])
	if carrierErr != nil {
		findings = append(findings, Finding{Failure, "homes cannot connect to the carrier port: " + carrierErr.Error(), "restart relayd, then read `" + logs + "`"})
	}

	readyStatus, readyBody, err := get(ctx, admin+"/readyz", "")
	reason := strings.TrimSpace(string(readyBody))
	switch {
	case err == nil && readyStatus == http.StatusOK:
		findings = append(findings, Finding{OK, "the relay is ready for visitors", ""})
	case err == nil && reason == noHomeReason:
		findings = append(findings, Finding{Warning, "the relay is waiting for a home server to connect", "connect it with its connection file; see docs/quickstart.md"})
	default:
		if err != nil {
			reason = err.Error()
		}
		findings = append(findings, Finding{Failure, "the relay cannot serve visitors: " + reason, "read `" + logs + "`, then restart relayd"})
	}

	token, err := i.metricsToken(settings)
	if err != nil {
		return append(findings, Finding{Failure, "the admin token cannot be read: " + err.Error(), "restore the file from a backup"})
	}
	status, body, err := get(ctx, admin+"/metrics", token)
	if err != nil || status != http.StatusOK {
		return append(findings, Finding{Warning, "relayd's counters are not readable, so refused connections are unknown", "restart relayd if you changed its admin settings"})
	}
	connected, refusals := readMetrics(body)
	if connected > 0 {
		findings = append(findings, Finding{OK, plural(connected, "home connection") + " open", ""})
	}
	for _, refusal := range refusals {
		advice, known := refusalAdvice[refusal.reason]
		if !known {
			advice = "read `" + logs + "`"
		}
		findings = append(findings, Finding{Warning, fmt.Sprintf("connections refused since relayd started: %d (%s)", refusal.count, refusal.reason), advice})
	}
	return findings
}

// dialAddress is where this process reaches a relayd listener.
func (i *Installation) dialAddress(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	if i.state.Layout == LayoutCompose {
		// This process runs in another container of the same project.
		host = composeRelaydHost
	} else if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port), nil
}

// metricsToken is the token relayd wants for its counters, if any.
func (i *Installation) metricsToken(settings map[string]string) (string, error) {
	path := settings["RELAYD_ADMIN_METRICS_TOKEN_FILE"]
	if path == "" {
		return settings["RELAYD_ADMIN_METRICS_TOKEN"], nil
	}
	if i.state.Layout == LayoutCompose {
		path = i.relayPath(filepath.Base(path))
	} else {
		path = i.host.path(path)
	}
	raw, err := os.ReadFile(path)
	return strings.TrimSpace(string(raw)), err
}

// dialCarrier connects to the local carrier port the way a home does, without
// signing in.
func (i *Installation) dialCarrier(ctx context.Context, listen string) error {
	address, err := i.dialAddress(listen)
	if err != nil {
		return errors.New("RELAYD_CARRIER_ADDR is not an address")
	}
	roots, err := i.roots()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	dialer := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: i.state.Address}}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	return conn.Close()
}

// checkNames compares DNS for the relay and its homes. Findings are warnings:
// split DNS and new records can differ from what the internet sees.
func (i *Installation) checkNames(ctx context.Context) []Finding {
	var relayIPs []string
	if net.ParseIP(i.state.Address) != nil {
		relayIPs = []string{i.state.Address}
	} else {
		found := i.host.Lookup(ctx, i.state.Address)
		for _, address := range found {
			// Many Linux systems map their own hostname to 127.0.1.1.
			if ip := net.ParseIP(address); ip != nil && !ip.IsLoopback() {
				relayIPs = append(relayIPs, address)
			}
		}
		if len(found) != 0 && len(relayIPs) == 0 {
			return []Finding{{Warning, "DNS cannot be checked here, because this machine resolves " + i.state.Address + " to itself", "from another computer, check that " + i.state.Address + " and every home's name point to this machine's public address"}}
		}
		if len(relayIPs) == 0 {
			return []Finding{{Warning, i.state.Address + " has no DNS address, so homes cannot find the relay", "add an A or AAAA record that points to this machine"}}
		}
	}
	names, err := i.Hostnames()
	if err != nil {
		return nil // checkFiles already reported it.
	}
	var findings []Finding
	for _, name := range names {
		ips := i.host.Lookup(ctx, name)
		if !slices.ContainsFunc(ips, func(ip string) bool { return slices.Contains(relayIPs, ip) }) {
			findings = append(findings, Finding{Warning, name + " does not point to this relay in DNS", "add an A or AAAA record for it with the relay's address, " + strings.Join(relayIPs, " or ")})
		}
	}
	return findings
}

func lookup(ctx context.Context, name string) []string {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	ips, _ := net.DefaultResolver.LookupHost(ctx, name)
	return ips
}

// waitHealthy gives a relayd that systemd just started time to open its ports.
func waitHealthy() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*checkTimeout)
	defer cancel()
	retry := time.NewTicker(250 * time.Millisecond)
	defer retry.Stop()
	for {
		if status, _, err := get(ctx, "http://"+defaultAdminAddr+"/healthz", ""); err == nil && status == http.StatusOK {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("it did not answer within %s", 2*checkTimeout)
		case <-retry.C:
		}
	}
}

func get(ctx context.Context, url, token string) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, nil, err
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	// A proxy setting must not send a local probe elsewhere.
	client := http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close() //nolint:errcheck // Read-only response.
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	return response.StatusCode, body, err
}

type refusalCount struct {
	reason string
	count  int
}

func readMetrics(body []byte) (connected int, refusals []refusalCount) {
	scanner := bufio.NewScanner(bytes.NewReader(body))
	for scanner.Scan() {
		name, value, ok := strings.Cut(scanner.Text(), " ")
		if !ok {
			continue
		}
		number, err := strconv.ParseFloat(value, 64)
		if err != nil {
			continue
		}
		if name == "beamfall_relay_carriers_connected" {
			connected = int(number)
		}
		if reason, ok := strings.CutPrefix(name, `beamfall_relay_carrier_refusals_total{reason="`); ok && number > 0 {
			refusals = append(refusals, refusalCount{strings.TrimSuffix(reason, `"}`), int(number)})
		}
	}
	return connected, refusals
}

func readEnvironment(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	settings := map[string]string{"RELAYD_ADMIN_ADDR": defaultAdminAddr, "RELAYD_CARRIER_ADDR": ":9443"}
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimSpace(line)
		if name, value, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
			settings[name] = strings.Trim(value, `"'`)
		}
	}
	return settings, nil
}

func plural(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", count, noun)
}

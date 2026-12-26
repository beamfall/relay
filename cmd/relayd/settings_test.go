package main

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/relay"
	"github.com/beamfall/relay/internal/servers"
)

func writeServers(t *testing.T, path string, entries ...servers.Server) {
	t.Helper()
	raw, err := servers.List{Version: 1, Servers: entries}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func newServer(t *testing.T, hostname string) servers.Server {
	t.Helper()
	secret, err := servers.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	return servers.Server{Hostname: hostname, Secret: secret}
}

func accepts(t *testing.T, verifier relay.TokenVerifier, server servers.Server) bool {
	t.Helper()
	token, err := relay.MintHMACTunnelToken([]byte(server.Secret), []string{server.Hostname}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	_, err = verifier.VerifyTunnelToken(t.Context(), token, []string{server.Hostname})
	return err == nil
}

// The real binary must name every setting to fix in one run, by flag and by
// variable, without repeating any value.
func TestRelaydReportsEveryStartupProblemAtOnce(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "relayd")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build relayd: %v\n%s", err, out)
	}
	run := func(env ...string) string {
		cmd := exec.Command(bin, "--hmac-nonce-store", filepath.Join(dir, "nonces.json"))
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("relayd started:\n%s", out)
		}
		return string(out)
	}
	wantAll := func(out string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(out, want) {
				t.Errorf("startup error lacks %q:\n%s", want, out)
			}
		}
	}

	wantAll(run(), "--carrier-cert (RELAYD_CARRIER_CERT): is required", "--carrier-key (RELAYD_CARRIER_KEY): is required",
		"--servers-file (RELAYD_SERVERS_FILE)", "--token-file (RELAYD_TOKEN_FILE)")

	out := run("RELAYD_TOKEN=canary-secret", "RELAYD_MAX_PUBLIC_CONNS=canary", "RELAYD_SHUTDOWN_GRACE=canary",
		"RELAYD_STREAM_CAP=canary", "RELAYD_ADMIN_ALLOW_PUBLIC=canary", "RELAYD_TOKEN_MODE=other")
	wantAll(out, "--max-public-conns (RELAYD_MAX_PUBLIC_CONNS): must be a whole number",
		"--shutdown-grace (RELAYD_SHUTDOWN_GRACE): must be a duration", "--stream-cap (RELAYD_STREAM_CAP): must be a whole number",
		"--admin-allow-public (RELAYD_ADMIN_ALLOW_PUBLIC): must be true or false", "--token-mode (RELAYD_TOKEN_MODE)",
		"--hostnames (RELAYD_HOSTNAMES)", "at least 32")
	out += run("RELAYD_PUBLIC_ADDR=canary", "RELAYD_CARRIER_ADDR=:canary", "RELAYD_ADMIN_ADDR=0.0.0.0:9080",
		"RELAYD_FAIR_USE_ENABLED=true", "RELAYD_FAIR_USE_STORE=canary")
	wantAll(out, "--public-addr (RELAYD_PUBLIC_ADDR): must be an address", "--carrier-addr (RELAYD_CARRIER_ADDR): must be an address",
		"needs --admin-allow-public", "needs --admin-metrics-token-file", "fair-use store must be memory or redis",
		"--carrier-cert (RELAYD_CARRIER_CERT): is required")
	hosted := run("RELAYD_TOKEN_MODE=hosted", "BEAMFALL_RELAY_DEV=1",
		"RELAYD_HOSTED_REDIS_URL=redis://user:canary@redis.example",
		"RELAYD_HOSTED_PUBKEYS_FILE=canary", "RELAYD_REDACT_CONNECTION_LOGS=false",
		"RELAYD_FAIR_USE_ALLOW_INSECURE_REDIS=1")
	wantAll(hosted, "RELAYD_RATE_BYTES_PER_SEC", "RELAYD_FAIR_USE_ENABLED", "RELAYD_FAIR_USE_HARD_LIMIT_BYTES",
		"RELAYD_REDACT_CONNECTION_LOGS", "BEAMFALL_RELAY_DEV", "RELAYD_FAIR_USE_ALLOW_INSECURE_REDIS",
		"RELAYD_HOSTED_PUBKEYS_FILE", "RELAYD_HOSTED_REDIS_URL", "rediss://")
	out += hosted
	out += run("RELAYD_TOKEN_MODE=canary")
	if strings.Contains(out, "canary") {
		t.Errorf("startup error repeats a value:\n%s", out)
	}
}

func TestLoadCredentialsRefusesServersFileWithSharedSettings(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "servers.json")
	writeServers(t, file, newServer(t, "a.relay.test"))
	base := credentialSettings{tokenMode: tokenModeHMAC, devMode: "1", serversFile: file, nonceStorePath: filepath.Join(dir, "nonces.json"), nonceStoreCapacity: 100}
	for name, change := range map[string]func(*credentialSettings){
		"nothing else": func(*credentialSettings) {},
		"token":        func(s *credentialSettings) { s.token = "x" },
		"token file":   func(s *credentialSettings) { s.tokenFile = "x" },
		"hostnames":    func(s *credentialSettings) { s.hostnames = []string{"b.relay.test"} },
		"static mode":  func(s *credentialSettings) { s.tokenMode = tokenModeStatic },
	} {
		t.Run(name, func(t *testing.T) {
			settings := base
			change(&settings)
			var problems startupProblems
			loadCredentials(&problems, settings)
			refused := len(problems) == 1 && strings.Contains(problems[0], "cannot be combined")
			if want := name != "nothing else"; refused != want || (!want && len(problems) != 0) {
				t.Fatalf("problems = %v", problems)
			}
		})
	}
}

func TestServersFileAppliesChangesAndKeepsTheLastGoodSet(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "servers.json")
	a, b := newServer(t, "a.relay.test"), newServer(t, "b.relay.test")
	writeServers(t, file, a)
	var problems startupProblems
	creds := loadCredentials(&problems, credentialSettings{tokenMode: tokenModeHMAC, serversFile: file, nonceStorePath: filepath.Join(dir, "nonces.json"), nonceStoreCapacity: 100})
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))

	writeServers(t, file, b)
	creds.servers.refresh(logger)
	if accepts(t, creds.verifier, a) || !accepts(t, creds.verifier, b) {
		t.Fatal("the changed file was not applied")
	}

	breakages := map[string]func() error{
		"missing":     func() error { return os.Remove(file) },
		"invalid":     func() error { return os.WriteFile(file, []byte(`{"canary`), 0o600) },
		"not private": func() error { return os.Chmod(file, 0o644) },
	}
	for name, breakFile := range breakages {
		writeServers(t, file, b)
		creds.servers.refresh(logger)
		logs.Reset()
		if err := breakFile(); err != nil {
			t.Fatal(err)
		}
		creds.servers.refresh(logger)
		creds.servers.refresh(logger)
		if !accepts(t, creds.verifier, b) {
			t.Errorf("%s: the last good set was dropped", name)
		}
		if strings.Count(logs.String(), "level=WARN") != 1 || strings.Contains(logs.String(), "canary") {
			t.Errorf("%s: want one warning without the contents:\n%s", name, logs.String())
		}
		_ = os.Chmod(file, 0o600)
	}
}

func TestServersFileWatchPollsForChanges(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "servers.json")
	a, b := newServer(t, "a.relay.test"), newServer(t, "b.relay.test")
	writeServers(t, file, a)
	var problems startupProblems
	creds := loadCredentials(&problems, credentialSettings{tokenMode: tokenModeHMAC, serversFile: file, nonceStorePath: filepath.Join(dir, "nonces.json"), nonceStoreCapacity: 100})
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	go creds.servers.watch(t.Context(), 5*time.Millisecond, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	writeServers(t, file, a, b)
	deadline := time.Now().Add(5 * time.Second)
	for !accepts(t, creds.verifier, b) {
		if time.Now().After(deadline) {
			t.Fatal("the added server was never accepted")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestHostedTrafficPolicy(t *testing.T) {
	t.Setenv(relay.FairUseAllowInsecureRedisEnv, "")
	for _, tc := range []struct {
		name    string
		rate    int64
		enabled bool
		limit   int64
		redact  bool
		want    string
	}{
		{"custom limits", 125000, true, 900000, true, ""},
		{"lowest positive", 1, true, 1, true, ""},
		{"zero rate", 0, true, 10, true, "RELAYD_RATE_BYTES_PER_SEC"},
		{"negative rate", -1, true, 10, true, "RELAYD_RATE_BYTES_PER_SEC"},
		{"accounting off", 50, false, 10, true, "RELAYD_FAIR_USE_ENABLED"},
		{"zero limit", 50, true, 0, true, "RELAYD_FAIR_USE_HARD_LIMIT_BYTES"},
		{"negative limit", 50, true, -1, true, "RELAYD_FAIR_USE_HARD_LIMIT_BYTES"},
		{"unredacted", 50, true, 10, false, "RELAYD_REDACT_CONNECTION_LOGS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p startupProblems
			checkTrafficPolicy(&p, tokenModeHosted, tc.rate, tc.redact, relay.FairUseConfig{
				Enabled: tc.enabled, HardLimitBytes: tc.limit,
			})
			if tc.want == "" && len(p) != 0 || tc.want != "" && (len(p) != 1 || !strings.Contains(p[0], tc.want)) {
				t.Fatalf("problems %v, want %q", p, tc.want)
			}
		})
	}
	for _, invalid := range []string{"HOSTED", " hosted", "hosted "} {
		if validateTokenMode(invalid, "1") == nil {
			t.Errorf("invalid mode accepted: %q", invalid)
		}
	}
}

func TestHostedFairUseTransport(t *testing.T) {
	t.Setenv(relay.FairUseAllowInsecureRedisEnv, "")
	cfg := relay.FairUseConfig{Enabled: true, Store: "redis", HardLimitBytes: 100}
	for _, url := range []string{"redis://127.0.0.1", "redis://[::1]", "redis://localhost", "unix:///tmp/local.sock", "rediss://redis.example"} {
		cfg.RedisURL = url
		var p startupProblems
		checkTrafficPolicy(&p, tokenModeHosted, 5, true, cfg)
		if err := p.err(); err != nil {
			t.Fatalf("%s: %v", url, err)
		}
	}
	for _, url := range []string{"rediss://canary@redis.example?skip_verify=true", "redis://canary@%invalid", "redis://canary@redis.example"} {
		cfg.RedisURL = url
		var p startupProblems
		checkTrafficPolicy(&p, tokenModeHosted, 5, true, cfg)
		if len(p) != 1 || !strings.Contains(p[0], "RELAYD_FAIR_USE_REDIS_URL") || strings.Contains(p[0], "canary") {
			t.Fatalf("want sanitized hosted Redis refusal, got %v", p)
		}
	}
	t.Setenv(relay.FairUseAllowInsecureRedisEnv, "1")
	var p startupProblems
	checkTrafficPolicy(&p, tokenModeHMAC, 0, false, relay.FairUseConfig{})
	checkTrafficPolicy(&p, tokenModeHMAC, 0, false, cfg)
	if p.err() != nil {
		t.Fatalf("self-hosted settings rejected: %v", p)
	}
}

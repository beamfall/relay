package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"github.com/beamfall/relay/internal/config"
	"github.com/beamfall/relay/internal/relay"
	"github.com/beamfall/relay/internal/servers"
)

// serversPollInterval is how soon an added or removed home server takes effect
// without a signal.
const serversPollInterval = 5 * time.Second

// parseRelaydFlags keeps supplied values out of diagnostics. The flag package
// otherwise prints both malformed arguments and environment-backed defaults.
func parseRelaydFlags(fs *flag.FlagSet, command string, args []string) {
	fs.Init(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	switch fs.Parse(args) {
	case nil:
		return
	case flag.ErrHelp:
		fmt.Fprintf(os.Stderr, "Usage of %s:\n", command)
		fs.VisitAll(func(f *flag.Flag) {
			kind, usage := flag.UnquoteUsage(f)
			if kind != "" {
				kind = " " + kind
			}
			fmt.Fprintf(os.Stderr, "  -%s%s\n    \t%s\n", f.Name, kind, usage)
		})
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "%s: invalid option or value. Run %s --help for accepted options.\n", command, command)
		os.Exit(2)
	}
}

// startupProblems collects every setting that keeps relayd from starting, so an
// operator fixes them in one pass. It must never hold a setting's value.
type startupProblems []string

func (p *startupProblems) add(setting, problem string) {
	*p = append(*p, setting+": "+problem)
}

// addEnv names a setting by its environment variable and the matching flag.
func (p *startupProblems) addEnv(env, problem string) {
	flagName := strings.ReplaceAll(strings.ToLower(strings.TrimPrefix(env, "RELAYD_")), "_", "-")
	p.add("--"+flagName+" ("+env+")", problem)
}

func (p startupProblems) err() error {
	if len(p) == 0 {
		return nil
	}
	return fmt.Errorf("relayd cannot start; fix these settings:\n  - %s", strings.Join(p, "\n  - "))
}

// checkTrafficPolicy validates the resolved flag values before relay.Start.
func checkTrafficPolicy(p *startupProblems, mode string, rate int64, redact bool, fairUse relay.FairUseConfig) {
	if mode == tokenModeHosted {
		if rate <= 0 {
			p.addEnv("RELAYD_RATE_BYTES_PER_SEC", "hosted mode requires a positive per-carrier byte rate")
		}
		if !fairUse.Enabled {
			p.addEnv("RELAYD_FAIR_USE_ENABLED", "must be true in hosted mode")
		}
		if fairUse.HardLimitBytes <= 0 {
			p.addEnv("RELAYD_FAIR_USE_HARD_LIMIT_BYTES", "hosted mode requires a positive byte limit")
		}
		if !redact {
			p.addEnv("RELAYD_REDACT_CONNECTION_LOGS", "must be true in hosted mode")
		}
		if os.Getenv(relay.FairUseAllowInsecureRedisEnv) == "1" {
			p.add(relay.FairUseAllowInsecureRedisEnv, "unset this override in hosted mode")
		}
		// Avoid suggesting a self-hosted plaintext override for a hosted URL.
		if fairUse.Enabled && fairUse.Store == "redis" {
			if err := relay.ValidateHostedRedisURL(fairUse.RedisURL); err != nil {
				p.addEnv("RELAYD_FAIR_USE_REDIS_URL", err.Error())
				return
			}
		}
	}
	if err := fairUse.Validate(); err != nil {
		p.add("--fair-use-* (RELAYD_FAIR_USE_*)", err.Error())
	}
}

// checkListeners finds addresses relayd cannot listen on and an exposed admin
// listener that relay.Start would refuse.
func checkListeners(p *startupProblems, public, carrier, quic, admin string, adminAllowPublic, adminToken bool) {
	for _, listener := range []struct{ env, address string }{
		{"RELAYD_PUBLIC_ADDR", public}, {"RELAYD_CARRIER_ADDR", carrier}, {"RELAYD_QUIC_ADDR", quic}, {"RELAYD_ADMIN_ADDR", admin},
	} {
		if listener.address == "" || (listener.env == "RELAYD_QUIC_ADDR" && listener.address == carrier) {
			continue
		}
		_, port, err := net.SplitHostPort(listener.address)
		if err == nil {
			_, err = net.LookupPort("tcp", port)
		}
		if err != nil {
			p.addEnv(listener.env, "must be an address such as :9443 or 127.0.0.1:9443")
			if listener.env == "RELAYD_ADMIN_ADDR" {
				return
			}
		}
	}
	if admin == "" || config.AdminAddrIsLoopback(admin) {
		return
	}
	if _, err := config.AdminExposureCheck(admin, adminAllowPublic); err != nil {
		p.addEnv("RELAYD_ADMIN_ADDR", "is not a loopback or private address, which needs --admin-allow-public")
	}
	if !adminToken {
		p.addEnv("RELAYD_ADMIN_ADDR", "is not a loopback address, which needs --admin-metrics-token-file")
	}
}

// fromEnv parses an environment default, recording a value that does not parse.
func fromEnv[T any](p *startupProblems, env string, parse func(string, T) (T, error), fallback T) T {
	value, err := parse(os.Getenv(env), fallback)
	if err == nil {
		return value
	}
	want := "must be a whole number"
	switch any(fallback).(type) {
	case bool:
		want = "must be true or false"
	case time.Duration:
		want = "must be a duration such as 30s or 5m"
	}
	p.addEnv(env, want)
	return fallback
}

func loadCarrierCertificate(p *startupProblems, certFile, keyFile string, logger *slog.Logger) *config.CertificateReloader {
	if certFile == "" {
		p.addEnv("RELAYD_CARRIER_CERT", "is required")
	}
	if keyFile == "" {
		p.addEnv("RELAYD_CARRIER_KEY", "is required")
	}
	if certFile == "" || keyFile == "" {
		return nil
	}
	reloader, err := config.NewCertificateReloader(certFile, keyFile, logger)
	if err != nil {
		p.add("--carrier-cert and --carrier-key (RELAYD_CARRIER_CERT and RELAYD_CARRIER_KEY)", err.Error())
	}
	return reloader
}

type credentialSettings struct {
	tokenMode, devMode string
	token, tokenFile   string
	hostedPubkeysFile  string
	hostedRedisURL     string
	hostnames          []string
	serversFile        string
	nonceStorePath     string
	nonceStoreCapacity int
	nonceSnapshotSync  bool
	logger             *slog.Logger
}

type credentials struct {
	verifier       relay.TokenVerifier
	servers        *serversFile           // nil unless --servers-file is used
	hostedReloader *hostedPubkeysReloader // nil unless --token-mode hosted
	hostedStore    *relay.RedisHMACNonceStore
}

// loadCredentials builds the carrier verifier from hosted pubkeys, a servers
// file, or from the shared token, recording every problem it finds.
func loadCredentials(p *startupProblems, s credentialSettings) credentials {
	if err := validateTokenMode(s.tokenMode, s.devMode); err != nil {
		p.addEnv("RELAYD_TOKEN_MODE", err.Error())
	}
	if s.tokenMode == tokenModeHosted {
		return loadHostedCredentials(p, s)
	}
	if s.serversFile != "" {
		return loadServersCredentials(p, s)
	}
	var token []byte
	if s.token == "" && s.tokenFile == "" {
		p.add("--servers-file (RELAYD_SERVERS_FILE)", "is required, or --token-file (RELAYD_TOKEN_FILE) or RELAYD_TOKEN for one shared token")
	} else {
		var err error
		if token, err = config.SecretFromEnvOrFile(s.token, s.tokenFile); err == nil {
			// Fail fast on a weak shared carrier token before any listener binds, so
			// a brute-forceable secret can never reach the carrier-auth path.
			err = relay.ValidateTokenStrength(token)
		}
		if err != nil {
			p.add("--token-file (RELAYD_TOKEN_FILE) or RELAYD_TOKEN", err.Error())
		}
		if len(s.hostnames) == 0 {
			p.addEnv("RELAYD_HOSTNAMES", "at least one hostname is required with a shared token")
		}
	}
	if s.tokenMode != tokenModeHMAC && s.tokenMode != tokenModeStatic {
		return credentials{}
	}
	verifier, err := buildTokenVerifier(s.tokenMode, token, s.hostnames, s.nonceStorePath, s.nonceStoreCapacity)
	if err != nil {
		p.addEnv("RELAYD_HMAC_NONCE_STORE", err.Error())
	} else if hmacVerifier, ok := verifier.(*relay.HMACTokenVerifier); ok {
		if fileStore, ok := hmacVerifier.NonceStore.(*relay.FileHMACNonceStore); ok {
			fileStore.SetSnapshotSync(s.nonceSnapshotSync)
		}
	}
	return credentials{verifier: verifier}
}

func loadServersCredentials(p *startupProblems, s credentialSettings) credentials {
	const setting = "RELAYD_SERVERS_FILE"
	if s.token != "" || s.tokenFile != "" || len(s.hostnames) > 0 || s.tokenMode == tokenModeStatic {
		p.addEnv(setting, "cannot be combined with a shared token, --hostnames or --token-mode static")
	}
	raw, list, err := readServers(s.serversFile)
	if err != nil {
		p.addEnv(setting, err.Error())
	}
	store, err := relay.NewFileHMACNonceStoreWithCapacity(s.nonceStorePath, s.nonceStoreCapacity)
	if err != nil {
		p.addEnv("RELAYD_HMAC_NONCE_STORE", err.Error())
		return credentials{}
	}
	store.SetSnapshotSync(s.nonceSnapshotSync)
	verifier, err := relay.NewServersTokenVerifier(store, list.Secrets())
	if err != nil {
		p.addEnv(setting, err.Error())
		return credentials{}
	}
	return credentials{verifier: verifier, servers: &serversFile{path: s.serversFile, applied: raw, verifier: verifier}}
}

func loadHostedCredentials(p *startupProblems, s credentialSettings) credentials {
	if s.serversFile != "" || s.token != "" || s.tokenFile != "" || len(s.hostnames) > 0 {
		p.addEnv("RELAYD_TOKEN_MODE", "hosted mode cannot be combined with --servers-file, a shared token, or --hostnames")
	}
	if s.devMode == "1" {
		p.add(config.DevModeEnv, "unset development mode for hosted deployments")
	}
	if err := relay.ValidateHostedRedisURL(strings.TrimSpace(s.hostedRedisURL)); err != nil {
		p.add("RELAYD_HOSTED_REDIS_URL", err.Error())
	}
	hv := &relay.HostedTokenVerifier{
		Issuer:   hostedIssuer,
		Audience: hostedAudience,
		Purpose:  hostedPurpose,
		Logger:   s.logger,
	}
	reloader, err := newHostedPubkeysReloader(s.hostedPubkeysFile, hv, s.logger)
	if err != nil {
		p.addEnv("RELAYD_HOSTED_PUBKEYS_FILE", "provide a readable JSON map of key IDs to base64 Ed25519 public keys")
	}
	if len(*p) != 0 {
		return credentials{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	store, err := relay.NewRedisHMACNonceStore(ctx, s.hostedRedisURL)
	if err != nil {
		// URL parsing errors can include credentials.
		p.add("RELAYD_HOSTED_REDIS_URL", "hosted mode requires a valid, reachable Redis server")
		return credentials{}
	}
	hv.NonceStore = store
	return credentials{verifier: hv, hostedReloader: reloader, hostedStore: store}
}

func readServers(path string) ([]byte, servers.List, error) {
	raw, err := servers.ReadFile(path)
	if err != nil {
		return nil, servers.List{}, err
	}
	list, err := servers.Parse(raw)
	return raw, list, err
}

// serversFile keeps a verifier in step with the servers file. A file that
// cannot be used leaves the last good set in force.
type serversFile struct {
	path     string
	applied  []byte
	failure  string
	verifier *relay.ServersTokenVerifier
}

func (f *serversFile) watch(ctx context.Context, interval time.Duration, reload <-chan os.Signal, logger *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-reload:
			f.failure = "" // Answer an explicit request even when nothing changed.
		case <-ticker.C:
		}
		f.refresh(logger)
	}
}

func (f *serversFile) refresh(logger *slog.Logger) {
	raw, list, err := readServers(f.path)
	if err == nil && bytes.Equal(raw, f.applied) {
		f.failure = ""
		return
	}
	if err == nil {
		err = f.verifier.SetSecrets(list.Secrets())
	}
	if err != nil {
		if f.failure != err.Error() {
			f.failure = err.Error()
			logger.Warn("servers file not applied; the last good set stays in use", "err", err)
		}
		return
	}
	f.applied, f.failure = raw, ""
	logger.Info("servers file applied", "servers", len(list.Servers))
}

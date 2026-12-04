package main

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	if err := checkReady(os.Getenv("RELAYD_ADMIN_ADDR")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func readinessURL(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		addr = "127.0.0.1:9080"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid admin address: %w", err)
	}
	switch {
	case host == "":
		host = "127.0.0.1"
	case net.ParseIP(host).IsUnspecified():
		if strings.Contains(host, ":") {
			host = "::1"
		} else {
			host = "127.0.0.1"
		}
	}
	target := url.URL{Scheme: "http", Host: net.JoinHostPort(host, port), Path: "/readyz"}
	return target.String(), nil
}

func checkReady(addr string) error {
	// /readyz (not /healthz) so the container is actually marked unhealthy
	// when the relay has no connected carriers or fair-use isn't ready — see
	// internal/relay/metrics.go healthz/readyz doc comments.
	target, err := readinessURL(addr)
	if err != nil {
		return err
	}
	transport := &http.Transport{} // Probe the listener directly, even when HTTP_PROXY is set.
	defer transport.CloseIdleConnections()
	client := http.Client{
		Transport: transport,
		Timeout:   3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(target)
	if err != nil {
		return err
	}
	defer resp.Body.Close() //nolint:errcheck // healthcheck only reads the status.
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health status %d", resp.StatusCode)
	}
	return nil
}

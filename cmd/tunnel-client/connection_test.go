package main

import (
	"flag"
	"strings"
	"testing"
)

func TestConnectionFileRefusesSettingsItAlreadySupplies(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		env  map[string]string
		want string // empty: accepted
	}{
		{name: "alone"},
		{name: "with a backend", args: []string{"--backend-addr", "127.0.0.1:443"}},
		{name: "with an address", args: []string{"--relay-addr", "other:9443"}, want: "--relay-addr"},
		{name: "without verification", args: []string{"--insecure-skip-verify"}, want: "--insecure-skip-verify"},
		{name: "with a token in the environment", env: map[string]string{"TUNNEL_TOKEN": "do-not-print"}, want: "TUNNEL_TOKEN"},
		{
			name: "with several", args: []string{"--hostnames", "a.example.com"},
			env: map[string]string{"TUNNEL_RELAY_CA": "/ca.pem"}, want: "--hostnames, TUNNEL_RELAY_CA",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			flags := flag.NewFlagSet("tunnel-client", flag.ContinueOnError)
			for _, name := range []string{"backend-addr", "relay-addr", "hostnames"} {
				flags.String(name, "", "")
			}
			flags.Bool("insecure-skip-verify", false, "")
			if err := flags.Parse(test.args); err != nil {
				t.Fatal(err)
			}
			err := refuseMixedConnection(flags, func(name string) string { return test.env[name] })
			if test.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "remove "+test.want+":") || strings.Contains(err.Error(), "do-not-print") {
				t.Fatalf("error = %v, want it to name %s", err, test.want)
			}
		})
	}
}

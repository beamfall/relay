package config

import (
	"bytes"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCertificateReloaderReportsExpiryAndKeyMode(t *testing.T) {
	certFile, keyFile := certReloadWritePair(t, 1) // valid for 24 hours
	if err := os.Chmod(keyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	reloader, err := NewCertificateReloader(certFile, keyFile, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(reloader.NotAfter()); left < 23*time.Hour || left > 25*time.Hour {
		t.Fatalf("NotAfter is %s away, want about 24h", left)
	}
	for _, want := range []string{"carrier TLS certificate loaded", "not_after=", "accessible to other users", "0600"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("startup log lacks %q:\n%s", want, logs.String())
		}
	}
	warnings := func() int { return strings.Count(logs.String(), "level=WARN") }
	before := warnings()
	reloader.warnExpiry(time.Now().Add(time.Hour))
	if warnings() != before {
		t.Error("the expiry warning repeats within a day")
	}
	reloader.warnExpiry(time.Now().Add(25 * time.Hour))
	if warnings() != before+1 {
		t.Error("the expiry warning does not repeat after a day")
	}
}

func TestCertificateReloaderReportsKeyModeChangedWhileRunning(t *testing.T) {
	certFile, keyFile := certReloadWritePair(t, 90)
	if err := os.Chmod(keyFile, 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	reloader, err := NewCertificateReloader(certFile, keyFile, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	for i, step := range []struct {
		mode os.FileMode
		want int // warnings so far
	}{{0o600, 0}, {0o644, 1}, {0o644, 1}, {0o600, 1}, {0o640, 2}} {
		if err := os.Chmod(keyFile, step.mode); err != nil {
			t.Fatal(err)
		}
		if reloaded, err := reloader.ReloadIfChanged("test"); reloaded || err != nil {
			t.Fatalf("step %d: reloaded = %v, %v", i, reloaded, err)
		}
		if got := strings.Count(logs.String(), "accessible to other users"); got != step.want {
			t.Fatalf("step %d: %d warnings, want %d", i, got, step.want)
		}
	}
}

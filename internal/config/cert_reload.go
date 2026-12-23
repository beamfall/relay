package config

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CertificateReloader serves one last-known-good TLS certificate while safely
// replacing it after an explicit signal or a change to the certificate or key.
type CertificateReloader struct {
	certFile string
	keyFile  string
	logger   *slog.Logger

	certificate atomic.Pointer[tls.Certificate]
	mu          sync.Mutex
	certState   os.FileInfo
	keyState    os.FileInfo
	notAfter    atomic.Int64 // Unix seconds
	lastWarned  time.Time
}

const (
	certificateExpiryWarning  = 14 * 24 * time.Hour
	certificateWarnInterval   = 24 * time.Hour
	keyReadableByOthers       = 0o077
	namedCurveHint            = "the key may store its curve as explicit parameters, as macOS openssl does by default; recreate it with -pkeyopt ec_param_enc:named_curve"
	explicitCurveParseFailure = "invalid ECDSA parameters"
)

// NewCertificateReloader loads the initial certificate before any listener can
// bind. Later reload failures leave this initial or most recently loaded pair
// available to GetCertificate.
func NewCertificateReloader(certFile, keyFile string, logger *slog.Logger) (*CertificateReloader, error) {
	if logger == nil {
		logger = slog.Default()
	}
	certificate, certState, keyState, notAfter, err := loadCertificatePair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	reloader := &CertificateReloader{
		certFile:  certFile,
		keyFile:   keyFile,
		logger:    logger,
		certState: certState,
		keyState:  keyState,
	}
	reloader.certificate.Store(certificate)
	reloader.notAfter.Store(notAfter.Unix())
	logger.Info("carrier TLS certificate loaded", "not_after", notAfter.UTC().Format(time.RFC3339))
	reloader.warnKeyMode()
	reloader.warnExpiry(time.Now())
	return reloader, nil
}

// NotAfter is the expiry of the certificate in use.
func (r *CertificateReloader) NotAfter() time.Time { return time.Unix(r.notAfter.Load(), 0) }

// warnKeyMode warns instead of refusing: some deployments grant a group read
// access to the key on purpose.
func (r *CertificateReloader) warnKeyMode() {
	if mode := r.keyState.Mode().Perm(); mode&keyReadableByOthers != 0 {
		r.logger.Warn("carrier TLS key is accessible to other users; set it to 0600", "mode", fmt.Sprintf("%#o", mode))
	}
}

// warnExpiry warns at most daily while the certificate is close to expiry.
func (r *CertificateReloader) warnExpiry(now time.Time) {
	remaining := r.NotAfter().Sub(now)
	if remaining > certificateExpiryWarning || (!r.lastWarned.IsZero() && now.Sub(r.lastWarned) < certificateWarnInterval) {
		return
	}
	r.lastWarned = now
	r.logger.Warn("carrier TLS certificate is expired or close to expiry; homes cannot connect once it expires",
		"not_after", r.NotAfter().UTC().Format(time.RFC3339))
}

// GetCertificate returns the current immutable pair for each new TLS
// handshake. Existing carrier sessions continue with the pair they negotiated.
func (r *CertificateReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return r.certificate.Load(), nil
}

// Reload replaces the active pair even when file metadata is unchanged. It is
// used for explicit operator-triggered reloads such as SIGHUP.
func (r *CertificateReloader) Reload(reason string) error {
	_, err := r.reload(reason, false)
	return err
}

// ReloadIfChanged replaces the active pair after a file identity, mtime or size
// changes. A failed parse leaves the remembered state unchanged so the next
// poll retries the replacement.
func (r *CertificateReloader) ReloadIfChanged(reason string) (bool, error) {
	return r.reload(reason, true)
}

// Watch reloads on an explicit signal and polls file metadata at interval until
// ctx is cancelled. Production uses a one-minute interval; tests use a shorter
// interval to exercise the same path deterministically.
func (r *CertificateReloader) Watch(ctx context.Context, interval time.Duration, reloadSignals <-chan os.Signal) {
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case signal := <-reloadSignals:
			if signal != nil {
				_ = r.Reload(signal.String())
			}
		case <-ticker.C:
			_, _ = r.ReloadIfChanged("mtime poll")
		}
	}
}

func (r *CertificateReloader) reload(reason string, onlyIfChanged bool) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if onlyIfChanged {
		certState, keyState, err := statCertificatePair(r.certFile, r.keyFile)
		if err != nil {
			r.logReloadFailure(reason, err)
			return false, err
		}
		if sameCertificateFile(certState, r.certState) && sameCertificateFile(keyState, r.keyState) {
			// chmod leaves the modification time alone.
			if keyState.Mode() != r.keyState.Mode() {
				r.keyState = keyState
				r.warnKeyMode()
			}
			r.warnExpiry(time.Now())
			return false, nil
		}
	}

	certificate, certState, keyState, notAfter, err := loadCertificatePair(r.certFile, r.keyFile)
	if err != nil {
		r.logReloadFailure(reason, err)
		return false, err
	}
	r.certificate.Store(certificate)
	r.certState = certState
	r.keyState = keyState
	r.notAfter.Store(notAfter.Unix())
	r.lastWarned = time.Time{}
	r.logger.Info("carrier TLS certificate reloaded", "reason", reason, "not_after", notAfter.UTC().Format(time.RFC3339))
	r.warnKeyMode()
	r.warnExpiry(time.Now())
	return true, nil
}

func (r *CertificateReloader) logReloadFailure(reason string, err error) {
	r.logger.Warn("carrier TLS certificate reload failed; keeping last good certificate", "reason", reason, "err", err)
}

func loadCertificatePair(certFile, keyFile string) (*tls.Certificate, os.FileInfo, os.FileInfo, time.Time, error) {
	certBefore, keyBefore, err := statCertificatePair(certFile, keyFile)
	if err != nil {
		return nil, nil, nil, time.Time{}, err
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		if strings.Contains(err.Error(), explicitCurveParseFailure) {
			return nil, nil, nil, time.Time{}, fmt.Errorf("load TLS key pair: %w (%s)", err, namedCurveHint)
		}
		return nil, nil, nil, time.Time{}, fmt.Errorf("load TLS key pair: %w", err)
	}
	certAfter, keyAfter, err := statCertificatePair(certFile, keyFile)
	if err != nil {
		return nil, nil, nil, time.Time{}, err
	}
	if !sameCertificateFile(certBefore, certAfter) || !sameCertificateFile(keyBefore, keyAfter) {
		return nil, nil, nil, time.Time{}, fmt.Errorf("certificate files changed while loading")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, nil, nil, time.Time{}, fmt.Errorf("parse leaf certificate: %w", err)
	}
	return &certificate, certAfter, keyAfter, leaf.NotAfter, nil
}

func statCertificatePair(certFile, keyFile string) (os.FileInfo, os.FileInfo, error) {
	certInfo, err := os.Stat(certFile)
	if err != nil {
		return nil, nil, fmt.Errorf("stat TLS certificate: %w", err)
	}
	keyInfo, err := os.Stat(keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("stat TLS key: %w", err)
	}
	return certInfo, keyInfo, nil
}

func sameCertificateFile(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

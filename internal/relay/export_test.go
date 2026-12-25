package relay

import "time"

// WithQUICRefusalLinger returns cfg holding refused QUIC carriers open for d.
func WithQUICRefusalLinger(cfg Config, d time.Duration) Config {
	cfg.quicRefusalLinger = d
	return cfg
}

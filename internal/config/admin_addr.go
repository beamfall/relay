package config

import (
	"fmt"
	"net"
)

var awsEC2MetadataIPv6 = mustParseCIDR("fd00:ec2::/32")

func mustParseCIDR(s string) *net.IPNet {
	_, ipNet, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return ipNet
}

func isPrivateNonMetadata(ip net.IP) bool {
	if !ip.IsPrivate() {
		return false
	}
	// AWS EC2's IPv6 metadata/instance-local range (IMDSv2, DNS, NTP) falls
	// inside ULA fc00::/7 so net.IP.IsPrivate returns true for it.
	if awsEC2MetadataIPv6.Contains(ip) {
		return false
	}
	return true
}

// AdminExposureCheck classifies a "host:port" admin listener address
// (e.g. --admin-addr) as loopback/private, unparseable, hostname, or public,
// and returns:
//   - err non-nil: addr is bound to a non-local, non-private address (or a
//     non-IP hostname, which cannot be proven local/private without a DNS
//     lookup vulnerable to rebinding/TOCTOU) and allowPublic is false. The
//     caller must refuse to start (SECREV-RELAY-5 / L9a: hard-fail by default;
//     the operator must pass --admin-allow-public to opt in).
//   - warning non-empty: addr could not be parsed as host:port, so exposure
//     can't be verified either way. This is advisory only, never a startup
//     failure.
//
// Both are empty/nil when addr is "" (admin listener disabled), is a literal
// loopback/private IP, or allowPublic is true. The admin endpoints (/healthz,
// /metrics) are aggregate-only per ADR-0103, so there is no per-user data
// leak from broader exposure — but an operator could unknowingly expose them
// beyond the intended local/private network.
func AdminExposureCheck(addr string, allowPublic bool) (warning string, err error) {
	if addr == "" {
		return "", nil
	}
	host, _, splitErr := net.SplitHostPort(addr)
	if splitErr != nil {
		// Not a parseable host:port; nothing to hard-fail on, warn only.
		return fmt.Sprintf("admin listener %q could not be parsed as host:port; exposure cannot be verified as local-only", addr), nil
	}
	if host == "" {
		// e.g. ":9080" binds all interfaces on every address family.
		if allowPublic {
			return "", nil
		}
		return "", fmt.Errorf("admin listener %q binds all network interfaces (host is empty); refusing to start without --admin-allow-public", addr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// A hostname rather than a literal IP cannot be proven loopback or
		// private without DNS resolution (which is vulnerable to rebinding and
		// TOCTOU), so fail closed unless --admin-allow-public is set.
		if allowPublic {
			return "", nil
		}
		return "", fmt.Errorf("admin listener %q uses a hostname, not a loopback or private IP literal; refusing to start without --admin-allow-public", addr)
	}
	if ip.IsLoopback() || isPrivateNonMetadata(ip) {
		return "", nil
	}
	if allowPublic {
		return "", nil
	}
	return "", fmt.Errorf("admin listener %q is not bound to a loopback or private address; refusing to start without --admin-allow-public", addr)
}

// AdminAddrIsLoopback reports whether addr definitively binds a loopback
// interface only. It returns true solely for a literal loopback IP
// (127.0.0.0/8, ::1); an empty host (":9080" binds every interface), a
// non-loopback literal, or a hostname/unparseable address all return false —
// the conservative choice, since ADR-0146 §5 requires an operator credential on
// any non-loopback /metrics bind and false means "treat as exposed, demand the
// credential". An empty addr (admin listener disabled) returns false; there is
// no listener to protect.
func AdminAddrIsLoopback(addr string) bool {
	if addr == "" {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

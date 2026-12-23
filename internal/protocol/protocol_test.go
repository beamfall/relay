package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	hello := Hello{
		Version:   Version,
		Token:     []byte("opaque-token"),
		Hostnames: []string{"home.relay.example"},
	}

	if err := WriteFrame(&buf, Frame{Type: FrameHello, Hello: &hello}); err != nil {
		t.Fatalf("write frame: %v", err)
	}

	frame, err := ReadFrame(&buf)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	if frame.Type != FrameHello {
		t.Fatalf("frame type = %q, want %q", frame.Type, FrameHello)
	}
	if frame.Hello.Version != Version {
		t.Fatalf("version = %d, want %d", frame.Hello.Version, Version)
	}
	if string(frame.Hello.Token) != "opaque-token" {
		t.Fatalf("token did not round-trip")
	}
	if got := frame.Hello.Hostnames; len(got) != 1 || got[0] != "home.relay.example" {
		t.Fatalf("hostnames = %#v", got)
	}
}

func TestHelloSurfaceDefaultsToPassthrough(t *testing.T) {
	surface, err := HelloSurface(&Hello{Version: Version})
	if err != nil {
		t.Fatalf("surface: %v", err)
	}
	if surface != SurfacePassthrough {
		t.Fatalf("surface = %q, want %q", surface, SurfacePassthrough)
	}
}

func TestCacheKeySchemaMatchesHelloSurface(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(vectorsPath(t)), "schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Definitions map[string]struct {
			Properties map[string]struct{ Pattern string }
		}
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(schema.Definitions["Hello"].Properties["cache_verification_key"].Pattern)
	for n := MinCacheVerificationBytes - 3; n <= MinCacheVerificationBytes+5; n++ {
		key := bytes.Repeat([]byte{0xff}, n)
		_, err := HelloSurface(&Hello{Surface: SurfaceCache, CacheProtocolVersion: CacheProtocolVersion, CacheVerificationKey: key})
		if pattern.MatchString(base64.StdEncoding.EncodeToString(key)) != (err == nil) {
			t.Errorf("schema and hello disagree for %d-byte key", n)
		}
	}
}

func TestHelloSurfaceValidatesCacheVersionAndKey(t *testing.T) {
	key := bytes.Repeat([]byte{'k'}, MinCacheVerificationBytes)
	if _, err := HelloSurface(&Hello{
		Version:              Version,
		Surface:              SurfaceCache,
		CacheProtocolVersion: CacheProtocolVersion,
		CacheVerificationKey: key,
	}); err != nil {
		t.Fatalf("cache surface: %v", err)
	}
	if _, err := HelloSurface(&Hello{
		Version:              Version,
		Surface:              SurfaceCache,
		CacheProtocolVersion: CacheProtocolVersion + 1,
		CacheVerificationKey: key,
	}); err != ErrInvalidSurface {
		t.Fatalf("skew err = %v, want %v", err, ErrInvalidSurface)
	}
	if _, err := HelloSurface(&Hello{
		Version:              Version,
		Surface:              SurfacePassthrough,
		CacheProtocolVersion: CacheProtocolVersion,
	}); err != ErrInvalidSurface {
		t.Fatalf("passthrough cache fields err = %v, want %v", err, ErrInvalidSurface)
	}
}

// TestHelloSurfaceReachProbe (CORE-2030): a dial-back request names its
// target, and the target never rides any other surface.
func TestHelloSurfaceReachProbe(t *testing.T) {
	probe := &ReachProbe{Address: "203.0.113.9", Port: 32400, Nonce: "00112233445566778899aabbccddeeff"}
	surface, err := HelloSurface(&Hello{Version: Version, Surface: SurfaceReachProbe, ReachProbe: probe})
	if err != nil || surface != SurfaceReachProbe {
		t.Fatalf("reach probe surface = %q, %v; want %q", surface, err, SurfaceReachProbe)
	}
	if _, err := HelloSurface(&Hello{Version: Version, Surface: SurfaceReachProbe}); err != ErrInvalidSurface {
		t.Fatalf("probe without target err = %v, want %v", err, ErrInvalidSurface)
	}
	if _, err := HelloSurface(&Hello{Version: Version, ReachProbe: probe}); err != ErrInvalidSurface {
		t.Fatalf("passthrough with target err = %v, want %v", err, ErrInvalidSurface)
	}
	if _, err := HelloSurface(&Hello{
		Version:              Version,
		Surface:              SurfaceReachProbe,
		ReachProbe:           probe,
		CacheProtocolVersion: CacheProtocolVersion,
	}); err != ErrInvalidSurface {
		t.Fatalf("probe with cache fields err = %v, want %v", err, ErrInvalidSurface)
	}
}

func TestReadFrameRejectsOversizedPayload(t *testing.T) {
	var buf bytes.Buffer
	buf.Write([]byte{0, 1, 0, 1})
	buf.Write(bytes.Repeat([]byte{'x'}, MaxFrameSize+1))

	if _, err := ReadFrame(&buf); err == nil {
		t.Fatal("expected oversized frame to fail")
	}
}

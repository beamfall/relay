package main

import (
	"testing"
	"time"
)

func TestPacingDeadlineUsesCumulativeBytes(t *testing.T) {
	start := time.Unix(100, 0)
	const bytesPerSecond = 8 * 1024 * 1024
	if got, want := pacingDeadline(start, 4*1024*1024, bytesPerSecond), start.Add(500*time.Millisecond); !got.Equal(want) {
		t.Fatalf("pacing deadline = %s, want %s", got, want)
	}
	if got := pacingDeadline(start, 0, bytesPerSecond); !got.Equal(start) {
		t.Fatalf("zero-byte pacing deadline = %s, want %s", got, start)
	}
}

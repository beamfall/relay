package main

import (
	"math"
	"testing"
	"time"
)

func TestPacingDeadlineUsesCumulativeBytes(t *testing.T) {
	start := time.Unix(100, 0)
	const bytesPerSecond = 8 * 1024 * 1024
	got, err := pacingDeadline(start, 4*1024*1024, bytesPerSecond)
	if err != nil {
		t.Fatal(err)
	}
	if want := start.Add(500 * time.Millisecond); !got.Equal(want) {
		t.Fatalf("pacing deadline = %s, want %s", got, want)
	}
	if got, err := pacingDeadline(start, 0, bytesPerSecond); err != nil || !got.Equal(start) {
		t.Fatalf("zero-byte pacing deadline = %s, want %s", got, start)
	}
}

func TestThroughputBytesPerSecondRejectsUnrepresentableRates(t *testing.T) {
	for _, mbps := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), math.SmallestNonzeroFloat64, math.MaxFloat64} {
		if _, err := throughputBytesPerSecond(mbps, 8); err == nil {
			t.Errorf("throughputBytesPerSecond(%v) succeeded, want error", mbps)
		}
	}
	if got, err := throughputBytesPerSecond(400, 4); err != nil || got != 12_500_000 {
		t.Fatalf("400 Mbps / 4 = %v, %v; want 12500000, nil", got, err)
	}
}

func TestPacingPlanCapsCatchUpAtOneChunk(t *testing.T) {
	start := time.Unix(100, 0)
	now := start.Add(10 * time.Second)
	const rate = float64(32 * 1024) // one chunk per second
	deadline, rebased, err := pacingPlan(start, 32*1024, rate, 32*1024, now)
	if err != nil {
		t.Fatal(err)
	}
	if !deadline.Equal(now) {
		t.Fatalf("rebased deadline = %s, want now %s", deadline, now)
	}
	next, err := pacingDeadline(rebased, 64*1024, rate)
	if err != nil {
		t.Fatal(err)
	}
	if want := now.Add(time.Second); !next.Equal(want) {
		t.Fatalf("next chunk deadline = %s, want %s", next, want)
	}
}

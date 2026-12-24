package relay

import (
	"errors"
	"testing"
)

func TestParseV2TimesNamesMalformedTimestamps(t *testing.T) {
	for _, times := range [][2]string{{"abc", "2"}, {"-1", "2"}, {"01", "2"}, {"1", "abc"}, {"1", ""}} {
		_, _, err := parseV2Times(times[0], times[1])
		if !errors.Is(err, ErrUnauthorized) || carrierRefusalReason(err) != refusalMalformed {
			t.Errorf("parseV2Times(%q, %q) = %v, want a %s refusal", times[0], times[1], err, refusalMalformed)
		}
	}
}

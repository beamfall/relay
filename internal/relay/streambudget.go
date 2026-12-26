package relay

import (
	"errors"
	"net"
	"os"
	"time"

	"github.com/beamfall/relay/internal/protocol"
)

const (
	// DefaultClientWriteStallTimeout is how long a public client may accept no
	// bytes at all while the relay has data for it before its stream is closed.
	DefaultClientWriteStallTimeout = 5 * time.Minute

	// DefaultStreamMemoryBudgetBytes is the memory the relay lets relayed
	// streams buffer in total. It fits the shipped 512 MiB limit: see
	// StreamMemoryHeadroomBytes.
	DefaultStreamMemoryBudgetBytes = 320 * 1024 * 1024

	// StreamMemoryHeadroomBytes is the memory the relay needs besides stream
	// buffers at the default connection caps: goroutine stacks, TLS state, copy
	// buffers, the fair-use and replay maps, and garbage not yet collected. A
	// memory limit should be at least the stream memory budget plus this.
	StreamMemoryHeadroomBytes = 128 * 1024 * 1024
)

// errIdentityStreamCapReached reports that a carrier identity already holds
// its full stream cap across its live and superseded carriers.
var errIdentityStreamCapReached = errors.New("identity stream cap reached")

// streamMemoryCostBytes reserves for a stalled stream in the
// relay when its public client stops reading: the carrier's receive window,
// which the home can fill before flow control stops it. A yamux stream holds
// that window in a buffer that grows by doubling, so its capacity can reach
// twice the bytes it holds. quic-go keeps an entry for each frame. On
// Linux with v0.66.0, one-byte frames retained about 168x their payload,
// well above the 13.25x for the smallest pooled frames (128 bytes).
// Reserve 256x to allow for allocator and map growth variation.
func streamMemoryCostBytes(yamuxStreamWindowBytes int, quicEnabled bool) int64 {
	window := int64(yamuxStreamWindowBytes)
	if window <= 0 {
		window = protocol.DefaultYamuxStreamWindowBytes
	}
	cost := 2 * window
	if quicEnabled {
		cost = max(cost, 256*protocol.QUICRelayStreamReceiveWindowBytes)
	}
	return cost
}

// StreamMemoryStreamLimit is how many streams the relay carries at once for a
// stream memory budget: the budget divided by one stream's worst-case cost,
// or zero if one stream cannot fit. A nonpositive budget selects the default.
func StreamMemoryStreamLimit(budgetBytes int64, yamuxStreamWindowBytes int, quicEnabled bool) int {
	if budgetBytes <= 0 {
		budgetBytes = DefaultStreamMemoryBudgetBytes
	}
	if protocol.ValidateYamuxStreamWindowBytes(int64(yamuxStreamWindowBytes)) != nil {
		return 0
	}
	return int(budgetBytes / streamMemoryCostBytes(yamuxStreamWindowBytes, quicEnabled))
}

// StreamMemoryPerSourceLimit is the default number of stream memory slots one
// source prefix (IPv4 /32 or IPv6 /64) may hold across all carriers at once.
// Keeping it strictly below streamLimit (for any streamLimit >= 2) prevents a
// single source targeting multiple carriers from exhausting the relay-wide
// stream memory budget for unrelated tenants.
func StreamMemoryPerSourceLimit(streamLimit int) int {
	return max(1, streamLimit/4)
}

// stallWriter writes to a public client and gives up when the client accepts
// no bytes for a whole timeout. A write that makes any progress starts a fresh
// timeout, so a slow reader, or a stream with nothing to send, is never cut:
// only a client whose receive window stays shut while the relay holds data
// for it. The carrier buffers up to a stream window for such a client, so
// leaving it open pins that memory for as long as the client likes.
type stallWriter struct {
	conn    net.Conn
	timeout time.Duration
	stalled func()
	lastSet time.Time
}

func (w *stallWriter) Write(p []byte) (int, error) {
	written := 0
	forceRefresh := false
	refreshInterval := min(w.timeout/4, time.Second)
	for {
		now := time.Now()
		if forceRefresh || w.lastSet.IsZero() || now.Sub(w.lastSet) >= refreshInterval {
			if err := w.conn.SetWriteDeadline(now.Add(w.timeout)); err != nil {
				return written, err
			}
			w.lastSet = now
		}
		n, err := w.conn.Write(p[written:])
		written += n
		if err == nil || written == len(p) {
			return written, err
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			return written, err
		}
		if n == 0 {
			if w.stalled != nil {
				w.stalled()
			}
			return written, err
		}
		// Partial progress before the deadline fired: grant a fresh timeout.
		forceRefresh = true
	}
}

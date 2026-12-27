package relay

import (
	"math"
	"testing"

	"github.com/quic-go/quic-go/quicvarint"

	"github.com/beamfall/relay/internal/protocol"
)

func TestQUICListenerCredit(t *testing.T) {
	const window = protocol.QUICRelayStreamReceiveWindowBytes
	for _, tc := range []struct{ cap, limit, slots int }{
		{1, 40, 1}, {64, 40, 40}, {3, 40, 3}, {64, 3, 3},
		{math.MaxInt, math.MaxInt, math.MaxInt},
	} {
		for _, cacheEnabled := range []bool{false, true} {
			q := quicListenerConfig(Config{StreamCap: tc.cap, CacheCarrierEnabled: cacheEnabled}, tc.limit)
			want := min(uint64(tc.slots), quicvarint.Max/(2*window)) * 2 * window
			if q.InitialStreamReceiveWindow != window || q.MaxStreamReceiveWindow != window || q.MaxIncomingStreams != 1 || q.MaxIncomingUniStreams != -1 ||
				q.InitialConnectionReceiveWindow != want || q.MaxConnectionReceiveWindow != want {
				t.Fatalf("cap %d limit %d cache %t: unexpected listener credit %+v", tc.cap, tc.limit, cacheEnabled, q)
			}
		}
	}
	base := protocol.QUICConfig()
	if base.InitialStreamReceiveWindow != 0 || base.MaxStreamReceiveWindow != 8<<20 || base.MaxConnectionReceiveWindow != 64<<20 || base.InitialConnectionReceiveWindow != 0 {
		t.Fatal("tunnel receive defaults changed")
	}
}

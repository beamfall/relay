package relay

import (
	"math"
	"reflect"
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
		q := quicListenerConfig(Config{StreamCap: tc.cap}, tc.limit)
		want := min(uint64(tc.slots), quicvarint.Max/(2*window)) * 2 * window
		if q.InitialStreamReceiveWindow != window || q.MaxStreamReceiveWindow != window || q.MaxIncomingStreams != 1 || q.MaxIncomingUniStreams != -1 ||
			q.InitialConnectionReceiveWindow != want || q.MaxConnectionReceiveWindow != want {
			t.Fatalf("cap %d limit %d: unexpected listener credit %+v", tc.cap, tc.limit, q)
		}
	}
	base := protocol.QUICConfig()
	if base.InitialStreamReceiveWindow != 0 || base.MaxStreamReceiveWindow != 8<<20 || base.MaxConnectionReceiveWindow != 64<<20 || base.InitialConnectionReceiveWindow != 0 {
		t.Fatal("tunnel receive defaults changed")
	}
	base.InitialStreamReceiveWindow = window
	base.MaxStreamReceiveWindow = window
	if !reflect.DeepEqual(quicListenerConfig(Config{CacheCarrierEnabled: true}, 40), base) {
		t.Fatal("mixed listener changed more than the stream memory bound")
	}
}

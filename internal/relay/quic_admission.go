package relay

import (
	"context"
	"errors"
	"sync"

	"github.com/quic-go/quic-go"
)

// quicHandshakeBudgetFactor sizes the total for unfinished QUIC handshakes as a
// multiple of the pending-carrier cap. Unlike pending carriers, an unfinished
// handshake cannot be evicted for a newer one, so the larger total keeps a few
// sources at their own limit from locking everyone else out of QUIC.
const quicHandshakeBudgetFactor = 4

var errQUICHandshakeOverCap = errors.New("too many unfinished QUIC handshakes")

type quicHandshakeKey struct{}

// admitQUICHandshake runs for each new QUIC connection, after Retry has proved
// its source address and before any TLS work. The pending-carrier caps apply
// only once Accept returns a finished handshake, so without this an unfinished
// one is counted by nothing. The slot is returned when the handshake is
// accepted or the connection ends, whichever is first.
func (s *Server) admitQUICHandshake(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
	source := sourcePrefix(info.RemoteAddr)
	if !s.quicHandshakesPerIP.acquire(source) {
		s.metrics.carrierPendingPerSourceOverCap.Add(1)
		return nil, errQUICHandshakeOverCap
	}
	select {
	case s.quicHandshakes <- struct{}{}:
	default:
		s.quicHandshakesPerIP.release(source)
		s.metrics.carrierOverCap.Add(1)
		return nil, errQUICHandshakeOverCap
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			<-s.quicHandshakes
			s.quicHandshakesPerIP.release(source)
		})
	}
	context.AfterFunc(ctx, release)
	return context.WithValue(ctx, quicHandshakeKey{}, release), nil
}

func finishQUICHandshake(conn *quic.Conn) {
	if release, ok := conn.Context().Value(quicHandshakeKey{}).(func()); ok {
		release()
	}
}

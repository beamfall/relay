// Package protocol: QUIC carrier (ADR-0018 §1 v2 upgrade).
//
// The v1 carrier multiplexes every relayed stream over one yamux session on
// top of a single TLS/TCP connection, so all streams share one congestion
// window and one yamux stream window (4 MiB by default): a loss event on one stream (or a
// high-bitrate stream saturating its window) stalls every other stream on the
// same carrier. QUIC gives each stream its own flow-control window and loss
// recovery, so a stalled or throttled stream no longer head-of-line-blocks
// its siblings, and per-stream windows can be sized well past yamux's default
// window without cross-stream interference.
//
// QuicSession adapts *quic.Conn to the Session interface so relay.go and
// tunnel/client.go drive both transports through the same seam.
package protocol

import (
	"context"
	"net"
	"time"

	"github.com/quic-go/quic-go"
)

// QUICStreamReceiveWindowBytes is the tunnel-side stream receive limit.
const QUICStreamReceiveWindowBytes = 8 * 1024 * 1024

// QUICRelayStreamReceiveWindowBytes limits a stalled relay-side stream's
// payload. The relay reserves additional space for queued frame buffers.
const QUICRelayStreamReceiveWindowBytes = 512 * 1024

// QUICConfig returns the base carrier config. The relay specializes receive
// limits on its listener independently of the tunnel's receive limits.
//
//   - MaxStreamReceiveWindow / MaxConnectionReceiveWindow are the tunnel
//     receive limits (8 MiB / 64 MiB). The smaller relay stream limit trades
//     throughput on high bandwidth-delay paths for bounded memory use.
//   - MaxIncomingStreams bounds concurrent peer-initiated streams per carrier,
//     mirroring the relay's own StreamCap accounting (belt-and-suspenders: the
//     relay's carrier.open() still enforces the authoritative cap).
//   - KeepAlivePeriod keeps a idle carrier's NAT/firewall mapping alive and
//     lets a dead peer be detected, mirroring yamux's EnableKeepAlive default.
func QUICConfig() *quic.Config {
	return &quic.Config{
		MaxStreamReceiveWindow:     QUICStreamReceiveWindowBytes,
		MaxConnectionReceiveWindow: 64 * 1024 * 1024,
		MaxIncomingStreams:         1024,
		MaxIncomingUniStreams:      -1,
		KeepAlivePeriod:            15 * time.Second,
	}
}

// QuicSession adapts a *quic.Conn to the Session interface.
type QuicSession struct {
	conn *quic.Conn
}

// NewQUICSession wraps an established QUIC connection as a Session.
func NewQUICSession(conn *quic.Conn) *QuicSession {
	return &QuicSession{conn: conn}
}

var _ Session = (*QuicSession)(nil)

// openStreamTimeout bounds OpenStreamSync so a peer withholding MAX_STREAMS
// cannot stall a caller indefinitely.
var openStreamTimeout = 5 * time.Second

func (s *QuicSession) Open() (net.Conn, error) {
	ctx, cancel := context.WithTimeout(s.conn.Context(), openStreamTimeout)
	defer cancel()
	stream, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return &quicStreamConn{Stream: stream, conn: s.conn}, nil
}

func (s *QuicSession) Accept() (net.Conn, error) {
	stream, err := s.conn.AcceptStream(context.Background())
	if err != nil {
		return nil, err
	}
	return &quicStreamConn{Stream: stream, conn: s.conn}, nil
}

func (s *QuicSession) Close() error {
	return s.conn.CloseWithError(0, "")
}

func (s *QuicSession) IsClosed() bool {
	select {
	case <-s.conn.Context().Done():
		return true
	default:
		return false
	}
}

func (s *QuicSession) CloseChan() <-chan struct{} {
	return s.conn.Context().Done()
}

// quicStreamConn adapts a *quic.Stream (Read/Write/Close/deadlines, no
// addresses) to net.Conn by sourcing LocalAddr/RemoteAddr from the parent
// connection, matching how yamux.Stream reports its session's addresses.
type quicStreamConn struct {
	*quic.Stream
	conn *quic.Conn
}

func (c *quicStreamConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *quicStreamConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

func (c *quicStreamConn) abort() {
	c.CancelRead(0)
	c.CancelWrite(0)
}

package relay

import (
	"net"
	"sync"

	"github.com/beamfall/relay/internal/protocol"
)

// ackGatedSession holds back Open until the carrier's Ack has been written. A
// carrier becomes routable just before its Ack, and on the TLS/TCP carrier both
// share one byte stream: a stream opened in that gap would put a yamux frame in
// front of the Ack and the home would drop the connection. The wait is bounded
// by the Ack write deadline.
type ackGatedSession struct {
	protocol.Session
	acked chan struct{}
	once  sync.Once
}

func newAckGatedSession(session protocol.Session) *ackGatedSession {
	return &ackGatedSession{Session: session, acked: make(chan struct{})}
}

func (s *ackGatedSession) Open() (net.Conn, error) {
	<-s.acked
	return s.Session.Open()
}

// release lets waiting and later Opens proceed. Call it after the Ack is
// written, or after closing the session when the Ack failed.
func (s *ackGatedSession) release() { s.once.Do(func() { close(s.acked) }) }

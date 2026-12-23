package relay

import (
	"net"
	"testing"
	"time"

	"github.com/beamfall/relay/internal/protocol"
)

type openCountingSession struct {
	protocol.Session
	opened chan struct{}
}

func (s *openCountingSession) Open() (net.Conn, error) {
	s.opened <- struct{}{}
	return nil, net.ErrClosed
}

// A visitor can find the carrier's route before the Ack is on the wire. Its
// stream must wait: on the TCP carrier it would otherwise precede the Ack.
func TestAckGatedSessionOpensOnlyAfterRelease(t *testing.T) {
	inner := &openCountingSession{opened: make(chan struct{}, 2)}
	session := newAckGatedSession(inner)
	go func() { _, _ = session.Open() }()
	select {
	case <-inner.opened:
		t.Fatal("stream opened before the Ack")
	case <-time.After(50 * time.Millisecond):
	}
	session.release()
	session.release()
	select {
	case <-inner.opened:
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not open after the Ack")
	}
	_, _ = session.Open()
	<-inner.opened
}

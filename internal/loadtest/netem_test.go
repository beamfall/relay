package loadtest

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

type writeFailureConn struct{ net.Conn }

func (writeFailureConn) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestProxyTCPExitsAfterDestinationWriteFailure(t *testing.T) {
	upstream, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upstream.Close() }()
	if err := upstream.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	down, downPeer := net.Pipe()
	defer func() { _ = downPeer.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		proxyTCPConn(ctx, writeFailureConn{down}, upstream.Addr().String(), Link{})
	}()

	upPeer, err := upstream.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upPeer.Close() }()
	if err := upPeer.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := upPeer.Write([]byte("media")); err != nil {
		t.Fatal(err)
	}

	// Leave both input sides open and idle. A failure to deliver the chunk
	// must retire the connection without waiting for another read.
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("proxy kept both readers open after a destination write failed")
	}
}

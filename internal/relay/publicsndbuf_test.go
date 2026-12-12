package relay

import (
	"net"
	"syscall"
	"testing"
)

func sndbuf(t *testing.T, conn *net.TCPConn) int {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got int
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		got, gerr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF)
	}); err != nil {
		t.Fatal(err)
	}
	if gerr != nil {
		t.Fatal(gerr)
	}
	return got
}

func TestCapPublicSendBufferBoundsSocketSendBuffer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	defer server.Close()

	capPublicSendBuffer(server)
	// Linux reports twice the requested size; allow that and nothing near the
	// 4 MiB autotuning ceiling.
	if got := sndbuf(t, server.(*net.TCPConn)); got > 2*PublicSendBufferBytes {
		t.Fatalf("SO_SNDBUF = %d, want <= %d", got, 2*PublicSendBufferBytes)
	}
}

func TestCapPublicSendBufferIgnoresNonTCP(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	capPublicSendBuffer(a) // must not panic
}

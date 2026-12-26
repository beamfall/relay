package relay

import "net"

// PublicSendBufferBytes is the SO_SNDBUF requested for every accepted public
// client connection. A stalled client otherwise lets the kernel's send-buffer
// autotuning grow to tcp_wmem max (4 MiB by default), and that memory counts
// against the systemd MemoryMax or compose mem_limit while the stream memory
// budget does not count it. Setting SO_SNDBUF turns autotuning off; Linux then
// doubles the value for bookkeeping, so a stalled stream holds about 2 MiB of
// kernel memory. The default 20 streams use about 40 MiB (80 MiB for the
// 40 streams with QUIC disabled). Both fit inside
// the 128 MiB headroom. 2 MiB in flight still sustains about 160 Mbit/s at a
// 100 ms round trip.
const PublicSendBufferBytes = 1 << 20

// capPublicSendBuffer bounds the kernel send buffer of an accepted public
// connection. Connections that are not TCP are left alone, and a failure to set
// the option is ignored: the connection then keeps the kernel's default.
func capPublicSendBuffer(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetWriteBuffer(PublicSendBufferBytes)
	}
}

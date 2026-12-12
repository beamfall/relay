//go:build !linux && !darwin && !windows

package protocol

import "net"

func boundUnsentBacklog(conn *net.TCPConn) net.Conn { return conn }

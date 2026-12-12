//go:build unix

package udpbuffer

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func Grow(pc net.PacketConn, targetBytes int) error {
	sc, ok := pc.(syscall.Conn)
	if !ok {
		return nil
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var setErr error
	_ = raw.Control(func(fd uintptr) {
		cur, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		if err == nil && cur < targetBytes {
			setErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, targetBytes)
		}
	})
	return setErr
}

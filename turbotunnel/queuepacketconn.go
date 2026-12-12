package turbotunnel

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type taggedPacket struct {
	data []byte
	addr net.Addr
}

type QueuePacketConn struct {
	localAddr net.Addr
	remotes   *RemoteMap
	incoming  chan taggedPacket
	closed    chan struct{}
	closeOnce sync.Once
	closeErr  atomic.Value
}

func NewQueuePacketConn(localAddr net.Addr, timeout time.Duration) *QueuePacketConn {
	return &QueuePacketConn{
		localAddr: localAddr,
		remotes:   NewRemoteMap(timeout),
		incoming:  make(chan taggedPacket, 128),
		closed:    make(chan struct{}),
	}
}

func (c *QueuePacketConn) QueueIncoming(p []byte, addr net.Addr) {
	buf := make([]byte, len(p))
	copy(buf, p)
	select {
	case c.incoming <- taggedPacket{data: buf, addr: addr}:
	case <-c.closed:
	default:
	}
}

func (c *QueuePacketConn) OutgoingQueue(addr net.Addr) <-chan []byte {
	return c.remotes.SendQueue(addr)
}

func (c *QueuePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-c.incoming:
		n := copy(p, pkt.data)
		return n, pkt.addr, nil
	case <-c.closed:
		if err, ok := c.closeErr.Load().(error); ok && err != nil {
			return 0, nil, err
		}
		return 0, nil, net.ErrClosed
	}
}

func (c *QueuePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	buf := make([]byte, len(p))
	copy(buf, p)
	q := c.remotes.SendQueue(addr)
	select {
	case q <- buf:
		return len(p), nil
	case <-c.closed:
		return 0, net.ErrClosed
	default:
		return len(p), nil
	}
}

func (c *QueuePacketConn) CloseWithError(err error) error {
	c.closeOnce.Do(func() {
		if err == nil {
			err = errors.New("closed")
		}
		c.closeErr.Store(err)
		close(c.closed)
	})
	return nil
}

func (c *QueuePacketConn) Close() error                       { return c.CloseWithError(net.ErrClosed) }
func (c *QueuePacketConn) LocalAddr() net.Addr                { return c.localAddr }
func (c *QueuePacketConn) SetDeadline(t time.Time) error      { return nil }
func (c *QueuePacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *QueuePacketConn) SetWriteDeadline(t time.Time) error { return nil }

package slowdns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"

	"libdnstt/dns"
	"libdnstt/turbotunnel"
)

type TLSPacketConn struct {
	*turbotunnel.QueuePacketConn
	dialer   *net.Dialer
	addr     string
	helloID  utls.ClientHelloID
	domain   dns.Name
	clientID turbotunnel.ClientID
	mtu      int
	ctx      context.Context
	cancel   context.CancelFunc
	connMu   sync.Mutex
	conn     net.Conn
}

func NewTLSPacketConn(ctx context.Context, dialer *net.Dialer, addr string, helloID utls.ClientHelloID, domain dns.Name) *TLSPacketConn {
	cctx, cancel := context.WithCancel(ctx)
	cid := turbotunnel.NewClientID()
	c := &TLSPacketConn{
		QueuePacketConn: turbotunnel.NewQueuePacketConn(cid, 30*time.Second),
		dialer:          dialer,
		addr:            addr,
		helloID:         helloID,
		domain:          domain,
		clientID:        cid,
		mtu:             computeUploadMTU(domain),
		ctx:             cctx,
		cancel:          cancel,
	}
	go c.runConnLoop()
	return c
}

func (c *TLSPacketConn) MTU() int { return c.mtu }

func (c *TLSPacketConn) Close() error {
	c.cancel()
	c.connMu.Lock()
	if c.conn != nil {
		_ = c.conn.Close()
	}
	c.connMu.Unlock()
	return c.QueuePacketConn.Close()
}

func (c *TLSPacketConn) runConnLoop() {
	helper := &DNSPacketConn{domain: c.domain, clientID: c.clientID}
	outQ := c.OutgoingQueue(turbotunnel.DummyAddr{})

	for c.ctx.Err() == nil {
		conn, err := utlsDialContextWithDialer(c.ctx, c.dialer, "tcp", c.addr, &utls.Config{}, c.helloID)
		if err != nil {
			select {
			case <-time.After(time.Second):
			case <-c.ctx.Done():
				return
			}
			continue
		}
		c.connMu.Lock()
		c.conn = conn
		c.connMu.Unlock()

		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(hdr[:]))
				buf := make([]byte, n)
				if _, err := io.ReadFull(conn, buf); err != nil {
					return
				}
				msg, err := dns.MessageFromWireFormat(buf)
				if err != nil {
					continue
				}
				for _, ans := range msg.Answers {
					if ans.Type == dns.RRTypeTXT {
						if data, err := dns.DecodeRDataTXT(ans.Data); err == nil && len(data) > 0 {
							c.QueueIncoming(data, turbotunnel.DummyAddr{})
						}
					}
				}
			}
		}()

		ticker := time.NewTicker(100 * time.Millisecond)
	sendLoop:
		for {
			var payload []byte
			select {
			case <-done:
				break sendLoop
			case <-c.ctx.Done():
				break sendLoop
			case pkt, ok := <-outQ:
				if !ok {
					break sendLoop
				}
				payload = pkt
			case <-ticker.C:
				payload = nil
			}
			wire, err := helper.encodeQuery(payload)
			if err != nil {
				continue
			}
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(len(wire)))
			if _, err := conn.Write(append(hdr[:], wire...)); err != nil {
				break sendLoop
			}
		}
		ticker.Stop()
		_ = conn.Close()
	}
}

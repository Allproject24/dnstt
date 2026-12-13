package slowdns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	"libdnstt/dns"
	"libdnstt/turbotunnel"
)

type TLSPacketConn struct {
	*turbotunnel.QueuePacketConn
	dialer     *net.Dialer
	addr       string
	helloID    utls.ClientHelloID
	domain     dns.Name
	clientID   turbotunnel.ClientID
	mtu         int
	ednsUDPSize atomic.Int32
	recordType string
	ctx        context.Context
	cancel     context.CancelFunc
	connMu     sync.Mutex
	conn       net.Conn
}

func NewTLSPacketConn(ctx context.Context, dialer *net.Dialer, addr string, helloID utls.ClientHelloID, domain dns.Name) *TLSPacketConn {
	return NewTLSPacketConnWithRecordType(ctx, dialer, addr, helloID, domain, "txt")
}

func NewTLSPacketConnWithRecordType(ctx context.Context, dialer *net.Dialer, addr string, helloID utls.ClientHelloID, domain dns.Name, recordType string) *TLSPacketConn {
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
		recordType:      recordType,
		ctx:             cctx,
		cancel:          cancel,
	}
	go c.runConnLoop()
	return c
}

func (c *TLSPacketConn) MTU() int { return c.mtu }

func (c *TLSPacketConn) SetEDNSUDPSize(size int) {
	if size >= 512 && size <= 65507 {
		c.ednsUDPSize.Store(int32(size))
	}
}

func (c *TLSPacketConn) SetMaxQName(maxQName int) {
	if maxQName > 0 && maxQName <= 255 {
		m := computeUploadMTUForQNameLimit(c.domain, maxQName)
		if m < c.mtu {
			c.mtu = m
		}
	}
}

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
	qtype, isShort := parseClientRecordType(c.recordType)
	helper := &DNSPacketConn{domain: c.domain, clientID: c.clientID, qtype: qtype, shortTXT: isShort}
	outQ := c.OutgoingQueue(turbotunnel.DummyAddr{})

	for c.ctx.Err() == nil {
		tlsHost, _, _ := net.SplitHostPort(c.addr)
		conn, err := utlsDialContextWithDialer(c.ctx, c.dialer, "tcp", c.addr, &utls.Config{ServerName: tlsHost}, c.helloID)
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
				if combined := dns.DecodeAnswersPayload(msg.Answers, c.domain); len(combined) > 0 {
					c.QueueIncoming(combined, turbotunnel.DummyAddr{})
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
			helper.ednsUDPSize = int(c.ednsUDPSize.Load())
			wire, err := helper.encodeQuery(payload)
			if err != nil {
				continue
			}
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(len(wire)))
			if _, err := conn.Write(hdr[:]); err != nil {
				break sendLoop
			}
			if _, err := conn.Write(wire); err != nil {
				break sendLoop
			}
		}
		ticker.Stop()
		_ = conn.Close()
		<-done
	}
}

var _ net.PacketConn = (*TLSPacketConn)(nil)

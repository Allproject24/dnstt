package slowdns

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"libdnstt/dns"
	"libdnstt/turbotunnel"
)

type HTTPPacketConn struct {
	*turbotunnel.QueuePacketConn
	client     *http.Client
	url        string
	domain     dns.Name
	clientID   turbotunnel.ClientID
	mtu         int
	ednsUDPSize atomic.Int32
	recordType string
	ctx        context.Context
	cancel     context.CancelFunc
	pauseMu    sync.RWMutex
	pauseTill  time.Time
}

func NewHTTPPacketConn(ctx context.Context, client *http.Client, dohURL string, domain dns.Name) *HTTPPacketConn {
	return NewHTTPPacketConnWithRecordType(ctx, client, dohURL, domain, "txt")
}

func NewHTTPPacketConnWithRecordType(ctx context.Context, client *http.Client, dohURL string, domain dns.Name, recordType string) *HTTPPacketConn {
	cctx, cancel := context.WithCancel(ctx)
	cid := turbotunnel.NewClientID()
	c := &HTTPPacketConn{
		QueuePacketConn: turbotunnel.NewQueuePacketConn(cid, 30*time.Second),
		client:          client,
		url:             dohURL,
		domain:          domain,
		clientID:        cid,
		mtu:             computeUploadMTU(domain),
		recordType:      recordType,
		ctx:             cctx,
		cancel:          cancel,
	}
	go c.sendLoop()
	return c
}

func (c *HTTPPacketConn) MTU() int { return c.mtu }

func (c *HTTPPacketConn) SetEDNSUDPSize(size int) {
	if size >= 512 && size <= 65507 {
		c.ednsUDPSize.Store(int32(size))
	}
}

func (c *HTTPPacketConn) SetMaxQName(maxQName int) {
	if maxQName > 0 && maxQName <= 255 {
		m := computeUploadMTUForQNameLimit(c.domain, maxQName)
		if m < c.mtu {
			c.mtu = m
		}
	}
}

func (c *HTTPPacketConn) Close() error {
	c.cancel()
	return c.QueuePacketConn.Close()
}

func (c *HTTPPacketConn) sendLoop() {
	outQ := c.OutgoingQueue(turbotunnel.DummyAddr{})
	qtype, isShort := parseClientRecordType(c.recordType)
	helper := &DNSPacketConn{domain: c.domain, clientID: c.clientID, qtype: qtype, shortTXT: isShort}
	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()

	for {
		var payload []byte
		select {
		case <-c.ctx.Done():
			return
		case pkt, ok := <-outQ:
			if !ok {
				return
			}
			payload = pkt
		case <-ticker.C:
			payload = nil
		}

		c.pauseMu.RLock()
		wait := time.Until(c.pauseTill)
		c.pauseMu.RUnlock()
		if wait > 0 {
			select {
			case <-time.After(wait):
			case <-c.ctx.Done():
				return
			}
		}

		helper.ednsUDPSize = int(c.ednsUDPSize.Load())
		wire, err := helper.encodeQuery(payload)
		if err != nil {
			continue
		}
		go c.postQuery(wire)
	}
}

func (c *HTTPPacketConn) postQuery(wire []byte) {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodPost, c.url, bytes.NewReader(wire))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := c.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if sec, err := strconv.ParseUint(ra, 10, 64); err == nil {
			c.pauseMu.Lock()
			c.pauseTill = time.Now().Add(time.Duration(sec) * time.Second)
			c.pauseMu.Unlock()
		}
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return
	}
	msg, err := dns.MessageFromWireFormat(body)
	if err != nil {
		return
	}
	if combined := dns.DecodeAnswersPayload(msg.Answers, c.domain); len(combined) > 0 {
		c.QueueIncoming(combined, turbotunnel.DummyAddr{})
	}
}

var _ net.PacketConn = (*HTTPPacketConn)(nil)

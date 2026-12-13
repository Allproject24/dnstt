package slowdns

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"net"
	"strings"
	"time"

	"libdnstt/dns"
	"libdnstt/internal/shorttxt"
	"libdnstt/turbotunnel"
)

var base32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

type DNSPacketConn struct {
	*turbotunnel.QueuePacketConn
	transport  net.PacketConn
	remoteAddr net.Addr
	domain     dns.Name
	clientID   turbotunnel.ClientID
	mtu         int
	ednsUDPSize int
	shortTXT    bool
	qtype      uint16
	pollNow    chan struct{}
}

func computeUploadMTUForQNameLimit(domain dns.Name, maxQName int) int {
	if maxQName <= 0 || maxQName > 255 {
		maxQName = 223
	}
	domainWireLen := len(domain.WireFormat())
	avail := maxQName - domainWireLen
	if avail < 24 {
		return 24
	}
	// Account for 8-byte ClientID + Base32 expansion (5/8)
	maxRaw := (avail * 5 / 8) - 10
	if maxRaw < 24 {
		maxRaw = 24
	}
	return maxRaw
}

func computeUploadMTU(domain dns.Name) int {
	return computeUploadMTUForQNameLimit(domain, 223)
}

func parseClientRecordType(recordType string) (uint16, bool) {
	rt := strings.ToLower(strings.TrimSpace(recordType))
	switch {
	case rt == "st" || rt == "ft" || rt == "bx" || strings.Contains(rt, "short") || strings.Contains(rt, "bond"):
		return dns.RRTypeTXT, true
	case rt == "lc" || strings.Contains(rt, "cname"):
		return dns.RRTypeCNAME, false
	case rt == "mx" || strings.Contains(rt, "mx"):
		return dns.RRTypeMX, false
	case rt == "ns" || strings.Contains(rt, "ns"):
		return dns.RRTypeNS, false
	case rt == "tu" || rt == "srv" || strings.Contains(rt, "srv"):
		return dns.RRTypeSRV, false
	case rt == "nl" || rt == "null" || strings.Contains(rt, "null"):
		return dns.RRTypeNULL, false
	case rt == "svcb" || strings.Contains(rt, "svcb"):
		return dns.RRTypeSVCB, false
	case rt == "vx" || rt == "https" || strings.Contains(rt, "https"):
		return dns.RRTypeHTTPS, false
	case rt == "rx":
		return dns.RRTypeTXT, false
	default:
		return dns.RRTypeTXT, false
	}
}

func NewDNSPacketConn(transport net.PacketConn, remoteAddr net.Addr, domain dns.Name) *DNSPacketConn {
	return NewDNSPacketConnWithRecordType(transport, remoteAddr, domain, "txt")
}

func NewDNSPacketConnWithMode(transport net.PacketConn, remoteAddr net.Addr, domain dns.Name, isShortTXT bool) *DNSPacketConn {
	rt := "txt"
	if isShortTXT {
		rt = "short"
	}
	return NewDNSPacketConnWithRecordType(transport, remoteAddr, domain, rt)
}

func NewDNSPacketConnWithRecordType(transport net.PacketConn, remoteAddr net.Addr, domain dns.Name, recordType string) *DNSPacketConn {
	qtype, isShortTXT := parseClientRecordType(recordType)

	cid := turbotunnel.NewClientID()
	mtu := computeUploadMTU(domain)
	if isShortTXT {
		if smtu := shorttxt.PayloadSizeForQName(domain); smtu >= 32 {
			mtu = smtu
		}
	}
	c := &DNSPacketConn{
		QueuePacketConn: turbotunnel.NewQueuePacketConn(cid, 30*time.Second),
		transport:       transport,
		remoteAddr:      remoteAddr,
		domain:          domain,
		clientID:        cid,
		mtu:             mtu,
		shortTXT:        isShortTXT,
		qtype:           qtype,
		pollNow:         make(chan struct{}, 1),
	}
	go c.recvLoop()
	go c.sendLoop()
	return c
}

func (c *DNSPacketConn) MTU() int { return c.mtu }

func (c *DNSPacketConn) SetEDNSUDPSize(size int) {
	if size >= 512 && size <= 65507 {
		c.ednsUDPSize = size
	}
}

func (c *DNSPacketConn) SetMaxQName(maxQName int) {
	if maxQName > 0 && maxQName <= 255 {
		m := computeUploadMTUForQNameLimit(c.domain, maxQName)
		if m < c.mtu {
			c.mtu = m
		}
	}
}

func (c *DNSPacketConn) encodeQuery(payload []byte) ([]byte, error) {
	raw := make([]byte, 8+len(payload))
	copy(raw[:8], c.clientID[:])
	copy(raw[8:], payload)

	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	id := binary.BigEndian.Uint16(idBytes[:])

	if c.shortTXT {
		return shorttxt.BuildQueryWithEDNS(id, c.domain, raw, c.ednsUDPSize)
	}

	encoded := strings.ToLower(base32Encoding.EncodeToString(raw))

	var qname dns.Name
	for len(encoded) > 0 {
		n := len(encoded)
		if n > 63 {
			n = 63
		}
		qname = append(qname, []byte(encoded[:n]))
		encoded = encoded[n:]
	}
	qname = append(qname, c.domain...)

	qtype := c.qtype
	if qtype == 0 {
		qtype = dns.RRTypeTXT
	}

	msg := dns.Message{
		ID:    id,
		Flags: 0x0100, // RD
		Questions: []dns.Question{{
			Name:  qname,
			Type:  qtype,
			Class: dns.ClassIN,
		}},
	}
	if c.ednsUDPSize >= 512 {
		msg.Additional = []dns.RR{{
			Name:  dns.Name{},
			Type:  dns.RRTypeOPT,
			Class: uint16(c.ednsUDPSize),
		}}
	}
	return msg.WireFormat()
}

func (c *DNSPacketConn) sendLoop() {
	outQ := c.OutgoingQueue(turbotunnel.DummyAddr{})
	pollTimer := time.NewTimer(100 * time.Millisecond)
	defer pollTimer.Stop()

	for {
		var payload []byte
		select {
		case pkt, ok := <-outQ:
			if !ok {
				return
			}
			payload = pkt
			pollTimer.Reset(100 * time.Millisecond)
		case <-c.pollNow:
			payload = nil // immediate poll for queued downstream packets
			pollTimer.Reset(100 * time.Millisecond)
		case <-pollTimer.C:
			payload = nil // keepalive / poll
			pollTimer.Reset(100 * time.Millisecond)
		}
		wire, err := c.encodeQuery(payload)
		if err != nil {
			continue
		}
		if _, err := c.transport.WriteTo(wire, c.remoteAddr); err != nil {
			return
		}
	}
}

func (c *DNSPacketConn) recvLoop() {
	buf := make([]byte, 65535)
	for {
		n, _, err := c.transport.ReadFrom(buf)
		if err != nil {
			_ = c.CloseWithError(err)
			return
		}
		msg, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil {
			continue
		}
		if combined := dns.DecodeAnswersPayload(msg.Answers, c.domain); len(combined) > 0 {
			c.QueueIncoming(combined, turbotunnel.DummyAddr{})
			select {
			case c.pollNow <- struct{}{}:
			default:
			}
		}
	}
}

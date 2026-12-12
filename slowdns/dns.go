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
	mtu        int
	shortTXT   bool
	useCNAME   bool
}

func computeUploadMTU(domain dns.Name) int {
	domainWireLen := len(domain.WireFormat())
	avail := 223 - domainWireLen
	if avail < 32 {
		return 32
	}
	// Account for 8-byte ClientID + Base32 expansion (5/8)
	maxRaw := (avail * 5 / 8) - 10
	if maxRaw < 32 {
		maxRaw = 32
	}
	return maxRaw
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
	rt := strings.ToLower(strings.TrimSpace(recordType))
	isShortTXT := strings.Contains(rt, "short") || strings.Contains(rt, "bond")
	useCNAME := strings.Contains(rt, "cname")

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
		useCNAME:        useCNAME,
	}
	go c.recvLoop()
	go c.sendLoop()
	return c
}

func (c *DNSPacketConn) MTU() int { return c.mtu }

func (c *DNSPacketConn) encodeQuery(payload []byte) ([]byte, error) {
	raw := make([]byte, 8+len(payload))
	copy(raw[:8], c.clientID[:])
	copy(raw[8:], payload)

	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	id := binary.BigEndian.Uint16(idBytes[:])

	if c.shortTXT {
		return shorttxt.BuildQuery(id, c.domain, raw)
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

	qtype := dns.RRTypeTXT
	if c.useCNAME {
		qtype = dns.RRTypeCNAME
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
	buf := make([]byte, 4096)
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
		var combined []byte
		for _, ans := range msg.Answers {
			switch ans.Type {
			case dns.RRTypeTXT:
				if data, err := dns.DecodeRDataTXT(ans.Data); err == nil && len(data) > 0 {
					combined = append(combined, data...)
				}
			case dns.RRTypeCNAME:
				if data, err := dns.DecodeRDataCNAME(ans.Data, c.domain); err == nil && len(data) > 0 {
					combined = append(combined, data...)
				}
			}
		}
		if len(combined) > 0 {
			c.QueueIncoming(combined, turbotunnel.DummyAddr{})
		}
	}
}

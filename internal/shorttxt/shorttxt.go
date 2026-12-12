package shorttxt

import (
	"encoding/base32"
	"errors"
	"strings"

	"libdnstt/dns"
)

const (
	MaxQNameLen         = 253
	Base32BudgetDefault = 158
	DefaultEDNSUDPSize  = 1232
)

var (
	b32Encoding     = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	ErrInvalidQuery = errors.New("invalid shorttxt query")
)

func PayloadSizeForQName(domain dns.Name) int {
	domainWire := 1
	for _, label := range domain {
		domainWire += 1 + len(label)
	}
	avail := MaxQNameLen - domainWire
	if avail <= 0 {
		return 0
	}
	labels := (avail + 63) / 64
	usableChars := avail - labels
	if usableChars > Base32BudgetDefault {
		usableChars = Base32BudgetDefault
	}
	decoded := (usableChars * 5) / 8
	if decoded <= 8 {
		return 0
	}
	return decoded - 8
}

func ExtendedPayloadSize(domain dns.Name, ednsUDPSize int) int {
	base := PayloadSizeForQName(domain)
	if ednsUDPSize <= 512 {
		return base
	}
	return base
}

func buildBaseMessage(id uint16, domain dns.Name, raw []byte) dns.Message {
	encoded := b32Encoding.EncodeToString(raw)
	var labels [][]byte
	for len(encoded) > 0 {
		n := len(encoded)
		if n > 63 {
			n = 63
		}
		labels = append(labels, []byte(encoded[:n]))
		encoded = encoded[n:]
	}
	qname := make(dns.Name, 0, len(labels)+len(domain))
	qname = append(qname, labels...)
	qname = append(qname, domain...)

	return dns.Message{
		ID:    id,
		Flags: 0x0100,
		Questions: []dns.Question{{
			Name:  qname,
			Type:  dns.RRTypeTXT,
			Class: dns.ClassIN,
		}},
	}
}

func BuildQuery(id uint16, domain dns.Name, raw []byte) ([]byte, error) {
	msg := buildBaseMessage(id, domain, raw)
	return msg.WireFormat()
}

func BuildQueryWithEDNS(id uint16, domain dns.Name, raw []byte, ednsUDPSize int) ([]byte, error) {
	if ednsUDPSize <= 0 {
		ednsUDPSize = DefaultEDNSUDPSize
	}
	msg := buildBaseMessage(id, domain, raw)
	msg.Additional = []dns.RR{{
		Name:  dns.Name{},
		Type:  dns.RRTypeOPT,
		Class: uint16(ednsUDPSize),
		TTL:   0,
		Data:  nil,
	}}
	return msg.WireFormat()
}

func BuildExtendedQuery(id uint16, domain dns.Name, raw []byte) ([]byte, error) {
	return BuildQueryWithEDNS(id, domain, raw, DefaultEDNSUDPSize)
}

func ExtractEDNSUDPSize(msg dns.Message) (int, bool) {
	for _, rr := range msg.Additional {
		if rr.Type == dns.RRTypeOPT {
			return int(rr.Class), true
		}
	}
	return 0, false
}

func ParseQueryWithEDNS(wire []byte, domain dns.Name) (uint16, dns.Question, []byte, int, error) {
	msg, err := dns.MessageFromWireFormat(wire)
	if err != nil || len(msg.Questions) == 0 {
		return 0, dns.Question{}, nil, 0, ErrInvalidQuery
	}
	q := msg.Questions[0]
	prefix, ok := q.Name.TrimSuffix(domain)
	if !ok || len(prefix) == 0 {
		return 0, dns.Question{}, nil, 0, ErrInvalidQuery
	}
	var sb strings.Builder
	for _, label := range prefix {
		sb.Write(label)
	}
	raw, err := b32Encoding.DecodeString(strings.ToLower(sb.String()))
	if err != nil || len(raw) < 8 {
		return 0, dns.Question{}, nil, 0, ErrInvalidQuery
	}
	ednsSize, _ := ExtractEDNSUDPSize(msg)
	return msg.ID, q, raw, ednsSize, nil
}

func ParseQuery(wire []byte, domain dns.Name) (uint16, dns.Question, []byte, error) {
	id, q, raw, _, err := ParseQueryWithEDNS(wire, domain)
	return id, q, raw, err
}

func IsQuery(wire []byte, domain dns.Name) bool {
	_, _, _, err := ParseQuery(wire, domain)
	return err == nil
}

func IsExtendedQuery(wire []byte, domain dns.Name) bool {
	_, _, _, edns, err := ParseQueryWithEDNS(wire, domain)
	return err == nil && edns > 0
}

func ParseExtendedQuery(wire []byte, domain dns.Name) (uint16, dns.Question, []byte, error) {
	id, q, raw, edns, err := ParseQueryWithEDNS(wire, domain)
	if err != nil {
		return 0, dns.Question{}, nil, err
	}
	if edns <= 0 {
		return 0, dns.Question{}, nil, ErrInvalidQuery
	}
	return id, q, raw, nil
}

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
)

var (
	b32Encoding    = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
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
	// Account for label length octets (1 byte per up to 63 chars).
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

func BuildQuery(id uint16, domain dns.Name, raw []byte) ([]byte, error) {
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

	msg := dns.Message{
		ID:    id,
		Flags: 0x0100,
		Questions: []dns.Question{{
			Name:  qname,
			Type:  dns.RRTypeTXT,
			Class: dns.ClassIN,
		}},
	}
	return msg.WireFormat()
}

func ParseQuery(wire []byte, domain dns.Name) (uint16, dns.Question, []byte, error) {
	msg, err := dns.MessageFromWireFormat(wire)
	if err != nil || len(msg.Questions) == 0 {
		return 0, dns.Question{}, nil, ErrInvalidQuery
	}
	q := msg.Questions[0]
	prefix, ok := q.Name.TrimSuffix(domain)
	if !ok || len(prefix) == 0 {
		return 0, dns.Question{}, nil, ErrInvalidQuery
	}
	var sb strings.Builder
	for _, label := range prefix {
		sb.Write(label)
	}
	raw, err := b32Encoding.DecodeString(strings.ToLower(sb.String()))
	if err != nil || len(raw) < 8 {
		return 0, dns.Question{}, nil, ErrInvalidQuery
	}
	return msg.ID, q, raw, nil
}

func IsQuery(wire []byte, domain dns.Name) bool {
	_, _, _, err := ParseQuery(wire, domain)
	return err == nil
}

func IsExtendedQuery(wire []byte, domain dns.Name) bool {
	_, _, _, err := ParseExtendedQuery(wire, domain)
	return err == nil
}

func BuildExtendedQuery(id uint16, domain dns.Name, raw []byte) ([]byte, error) {
	return BuildQuery(id, domain, raw)
}

func ParseExtendedQuery(wire []byte, domain dns.Name) (uint16, dns.Question, []byte, error) {
	return ParseQuery(wire, domain)
}

package dns

import (
	"bytes"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	RRTypeNS    uint16 = 2
	RRTypeCNAME uint16 = 5
	RRTypeNULL  uint16 = 10
	RRTypeMX    uint16 = 15
	RRTypeTXT   uint16 = 16
	RRTypeSRV   uint16 = 33
	RRTypeOPT   uint16 = 41
	RRTypeSVCB  uint16 = 64
	RRTypeHTTPS uint16 = 65
	ClassIN     uint16 = 1
)

type Name [][]byte

func ParseName(s string) (Name, error) {
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return nil, errors.New("empty domain name")
	}
	parts := strings.Split(s, ".")
	var name Name
	total := 1
	for _, p := range parts {
		if len(p) == 0 || len(p) > 63 {
			return nil, fmt.Errorf("invalid DNS label length: %q", p)
		}
		total += 1 + len(p)
		if total > 255 {
			return nil, errors.New("DNS name exceeds 255 bytes")
		}
		name = append(name, []byte(p))
	}
	return name, nil
}

func (n Name) String() string {
	parts := make([]string, len(n))
	for i, l := range n {
		parts[i] = string(l)
	}
	return strings.Join(parts, ".")
}

func (n Name) WireFormat() []byte {
	var buf bytes.Buffer
	for _, l := range n {
		buf.WriteByte(byte(len(l)))
		buf.Write(l)
	}
	buf.WriteByte(0)
	return buf.Bytes()
}

func (n Name) TrimSuffix(suffix Name) (Name, bool) {
	if len(n) < len(suffix) {
		return nil, false
	}
	off := len(n) - len(suffix)
	for i := range suffix {
		if !bytes.EqualFold(n[off+i], suffix[i]) {
			return nil, false
		}
	}
	return n[:off], true
}

type Question struct {
	Name  Name
	Type  uint16
	Class uint16
}

type RR struct {
	Name  Name
	Type  uint16
	Class uint16
	TTL   uint32
	Data  []byte
}

type Message struct {
	ID         uint16
	Flags      uint16
	Questions  []Question
	Answers    []RR
	Authority  []RR
	Additional []RR
}

func (m *Message) WireFormat() ([]byte, error) {
	var buf bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], m.ID)
	binary.BigEndian.PutUint16(hdr[2:4], m.Flags)
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(m.Questions)))
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(m.Answers)))
	binary.BigEndian.PutUint16(hdr[8:10], uint16(len(m.Authority)))
	binary.BigEndian.PutUint16(hdr[10:12], uint16(len(m.Additional)))
	buf.Write(hdr[:])

	for _, q := range m.Questions {
		buf.Write(q.Name.WireFormat())
		_ = binary.Write(&buf, binary.BigEndian, q.Type)
		_ = binary.Write(&buf, binary.BigEndian, q.Class)
	}
	writeRRs := func(rrs []RR) {
		for _, rr := range rrs {
			buf.Write(rr.Name.WireFormat())
			_ = binary.Write(&buf, binary.BigEndian, rr.Type)
			_ = binary.Write(&buf, binary.BigEndian, rr.Class)
			_ = binary.Write(&buf, binary.BigEndian, rr.TTL)
			_ = binary.Write(&buf, binary.BigEndian, uint16(len(rr.Data)))
			buf.Write(rr.Data)
		}
	}
	writeRRs(m.Answers)
	writeRRs(m.Authority)
	writeRRs(m.Additional)
	return buf.Bytes(), nil
}

func readName(raw []byte, off int) (Name, int, error) {
	var name Name
	jumped := false
	nextOff := off
	seen := 0
	for {
		if off >= len(raw) {
			return nil, 0, io.ErrUnexpectedEOF
		}
		seen++
		if seen > len(raw) {
			return nil, 0, errors.New("DNS name compression loop")
		}
		l := int(raw[off])
		if l == 0 {
			if !jumped {
				nextOff = off + 1
			}
			break
		}
		if l&0xc0 == 0xc0 {
			if off+1 >= len(raw) {
				return nil, 0, io.ErrUnexpectedEOF
			}
			ptr := int(binary.BigEndian.Uint16(raw[off:off+2]) & 0x3fff)
			if !jumped {
				nextOff = off + 2
			}
			jumped = true
			off = ptr
			continue
		}
		if l > 63 || off+1+l > len(raw) {
			return nil, 0, errors.New("invalid DNS label")
		}
		label := make([]byte, l)
		copy(label, raw[off+1:off+1+l])
		name = append(name, label)
		off += 1 + l
		if !jumped {
			nextOff = off
		}
	}
	return name, nextOff, nil
}

func MessageFromWireFormat(raw []byte) (Message, error) {
	if len(raw) < 12 {
		return Message{}, io.ErrUnexpectedEOF
	}
	var msg Message
	msg.ID = binary.BigEndian.Uint16(raw[0:2])
	msg.Flags = binary.BigEndian.Uint16(raw[2:4])
	qCount := int(binary.BigEndian.Uint16(raw[4:6]))
	aCount := int(binary.BigEndian.Uint16(raw[6:8]))
	nsCount := int(binary.BigEndian.Uint16(raw[8:10]))
	arCount := int(binary.BigEndian.Uint16(raw[10:12]))

	off := 12
	for i := 0; i < qCount; i++ {
		name, nOff, err := readName(raw, off)
		if err != nil {
			return Message{}, err
		}
		off = nOff
		if off+4 > len(raw) {
			return Message{}, io.ErrUnexpectedEOF
		}
		msg.Questions = append(msg.Questions, Question{
			Name:  name,
			Type:  binary.BigEndian.Uint16(raw[off : off+2]),
			Class: binary.BigEndian.Uint16(raw[off+2 : off+4]),
		})
		off += 4
	}

	readRRs := func(count int) ([]RR, error) {
		rrs := make([]RR, 0, count)
		for i := 0; i < count; i++ {
			name, nOff, err := readName(raw, off)
			if err != nil {
				return nil, err
			}
			off = nOff
			if off+10 > len(raw) {
				return nil, io.ErrUnexpectedEOF
			}
			rtype := binary.BigEndian.Uint16(raw[off : off+2])
			rclass := binary.BigEndian.Uint16(raw[off+2 : off+4])
			rttl := binary.BigEndian.Uint32(raw[off+4 : off+8])
			rdlen := int(binary.BigEndian.Uint16(raw[off+8 : off+10]))
			off += 10
			if off+rdlen > len(raw) {
				return nil, io.ErrUnexpectedEOF
			}
			data := make([]byte, rdlen)
			copy(data, raw[off:off+rdlen])
			off += rdlen
			rrs = append(rrs, RR{
				Name:  name,
				Type:  rtype,
				Class: rclass,
				TTL:   rttl,
				Data:  data,
			})
		}
		return rrs, nil
	}

	var err error
	if msg.Answers, err = readRRs(aCount); err != nil {
		return Message{}, err
	}
	if msg.Authority, err = readRRs(nsCount); err != nil {
		return Message{}, err
	}
	if msg.Additional, err = readRRs(arCount); err != nil {
		return Message{}, err
	}
	return msg, nil
}

func EncodeRDataTXT(payload []byte) []byte {
	var buf bytes.Buffer
	for len(payload) > 0 {
		n := len(payload)
		if n > 255 {
			n = 255
		}
		buf.WriteByte(byte(n))
		buf.Write(payload[:n])
		payload = payload[n:]
	}
	if buf.Len() == 0 {
		buf.WriteByte(0)
	}
	return buf.Bytes()
}

func DecodeRDataTXT(rdata []byte) ([]byte, error) {
	var out bytes.Buffer
	for len(rdata) > 0 {
		n := int(rdata[0])
		if 1+n > len(rdata) {
			return nil, io.ErrUnexpectedEOF
		}
		out.Write(rdata[1 : 1+n])
		rdata = rdata[1+n:]
	}
	return out.Bytes(), nil
}

var cnameBase32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func NameCarrierCapacity(domain Name) int {
	avail := 255 - len(domain.WireFormat())
	if avail <= 1 {
		return 24
	}
	maxChars := (avail / 64) * 63
	if rem := avail % 64; rem > 1 {
		maxChars += rem - 1
	}
	capBytes := (maxChars * 5) / 8
	if capBytes < 24 {
		return 24
	}
	return capBytes
}

func EncodeRDataCNAME(payload []byte, domain Name) []byte {
	enc := cnameBase32.EncodeToString(payload)
	var name Name
	for len(enc) > 0 {
		n := len(enc)
		if n > 63 {
			n = 63
		}
		name = append(name, []byte(enc[:n]))
		enc = enc[n:]
	}
	name = append(name, domain...)
	return name.WireFormat()
}

func DecodeRDataCNAME(rdata []byte, domain Name) ([]byte, error) {
	name, _, err := readName(rdata, 0)
	if err != nil {
		return nil, err
	}
	prefix, ok := name.TrimSuffix(domain)
	if !ok || len(prefix) == 0 {
		return nil, errors.New("invalid CNAME tunnel data")
	}
	var sb strings.Builder
	for _, l := range prefix {
		sb.Write(l)
	}
	return cnameBase32.DecodeString(strings.ToLower(sb.String()))
}

func EncodeRDataForType(rrType uint16, payload []byte, domain Name) []byte {
	switch rrType {
	case RRTypeNULL:
		out := make([]byte, len(payload))
		copy(out, payload)
		return out
	case RRTypeCNAME, RRTypeNS:
		return EncodeRDataCNAME(payload, domain)
	case RRTypeMX:
		nameWire := EncodeRDataCNAME(payload, domain)
		out := make([]byte, 2+len(nameWire))
		binary.BigEndian.PutUint16(out[:2], 10)
		copy(out[2:], nameWire)
		return out
	case RRTypeSRV:
		nameWire := EncodeRDataCNAME(payload, domain)
		out := make([]byte, 6+len(nameWire))
		binary.BigEndian.PutUint16(out[0:2], 0)
		binary.BigEndian.PutUint16(out[2:4], 0)
		binary.BigEndian.PutUint16(out[4:6], 53)
		copy(out[6:], nameWire)
		return out
	case RRTypeSVCB, RRTypeHTTPS:
		out := make([]byte, 7+len(payload))
		binary.BigEndian.PutUint16(out[0:2], 1)     // SvcPriority = 1
		out[2] = 0x00                             // TargetName = "."
		binary.BigEndian.PutUint16(out[3:5], 0xff00) // Private-use SvcParamKey
		binary.BigEndian.PutUint16(out[5:7], uint16(len(payload)))
		copy(out[7:], payload)
		return out
	default:
		return EncodeRDataTXT(payload)
	}
}

func DecodeAnswersPayload(answers []RR, domain Name) []byte {
	var combined []byte
	for _, ans := range answers {
		switch ans.Type {
		case RRTypeTXT:
			if data, err := DecodeRDataTXT(ans.Data); err == nil && len(data) > 0 {
				combined = append(combined, data...)
			}
		case RRTypeNULL:
			if len(ans.Data) > 0 {
				combined = append(combined, ans.Data...)
			}
		case RRTypeCNAME, RRTypeNS:
			if data, err := DecodeRDataCNAME(ans.Data, domain); err == nil && len(data) > 0 {
				combined = append(combined, data...)
			}
		case RRTypeMX:
			if len(ans.Data) > 2 {
				if data, err := DecodeRDataCNAME(ans.Data[2:], domain); err == nil && len(data) > 0 {
					combined = append(combined, data...)
				}
			}
		case RRTypeSRV:
			if len(ans.Data) > 6 {
				if data, err := DecodeRDataCNAME(ans.Data[6:], domain); err == nil && len(data) > 0 {
					combined = append(combined, data...)
				}
			}
		case RRTypeSVCB, RRTypeHTTPS:
			if len(ans.Data) > 2 {
				if _, off, err := readName(ans.Data, 2); err == nil {
					for off+4 <= len(ans.Data) {
						key := binary.BigEndian.Uint16(ans.Data[off : off+2])
						vlen := int(binary.BigEndian.Uint16(ans.Data[off+2 : off+4]))
						off += 4
						if off+vlen > len(ans.Data) {
							break
						}
						if key == 0xff00 && vlen > 0 {
							combined = append(combined, ans.Data[off:off+vlen]...)
						}
						off += vlen
					}
				}
			}
		}
	}
	return combined
}

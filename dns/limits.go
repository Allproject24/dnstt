package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	DefaultNameSize    = 223
	DefaultReceiveSize = 240
	MinNameSize        = 1
	MaxNameSize        = 255
	MinReceiveSize     = 512
	MaxReceiveSize     = 65507
)

var ErrInvalidLimits = errors.New("invalid DNS size limits")

type Limits struct {
	NameSize    int
	ReceiveSize int
	Custom      bool
	Domain      Name
}

func DefaultLimits(domain Name) Limits {
	return Limits{
		NameSize:    DefaultNameSize,
		ReceiveSize: DefaultReceiveSize,
		Custom:      false,
		Domain:      domain,
	}
}

func (l Limits) Validate() error {
	if l.NameSize < MinNameSize || l.NameSize > MaxNameSize {
		return ErrInvalidLimits
	}
	if l.ReceiveSize < MinReceiveSize || l.ReceiveSize > MaxReceiveSize {
		return ErrInvalidLimits
	}
	if len(l.Domain) == 0 {
		return ErrInvalidLimits
	}
	return nil
}

func (l Limits) Token() string {
	custom := 0
	if l.Custom {
		custom = 1
	}
	return fmt.Sprintf("dnstt-limits/1:%d:%d:%d", l.NameSize, l.ReceiveSize, custom)
}

func CompactRecord(payload []byte, maxChunk int) [][]byte {
	if maxChunk <= 0 || maxChunk > 255 {
		maxChunk = 255
	}
	if len(payload) == 0 {
		return nil
	}
	var chunks [][]byte
	for len(payload) > 0 {
		n := len(payload)
		if n > maxChunk {
			n = maxChunk
		}
		chunk := make([]byte, n)
		copy(chunk, payload[:n])
		chunks = append(chunks, chunk)
		payload = payload[n:]
	}
	return chunks
}

func EncodeCompactUpload(clientID []byte, seq uint16, payload []byte) []byte {
	out := make([]byte, len(clientID)+2+len(payload))
	copy(out, clientID)
	binary.BigEndian.PutUint16(out[len(clientID):], seq)
	copy(out[len(clientID)+2:], payload)
	return out
}

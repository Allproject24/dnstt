package bond

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

const MaxBondFrameSize = 8194

var (
	ErrInvalidFrameSize = errors.New("invalid bond frame size")
	ErrInvalidLaneCount = errors.New("invalid bond lane count")
)

type BondHeader struct {
	ConnID    [16]byte
	LaneCount uint8
}

func WriteBondHeader(w io.Writer, connID [16]byte, laneCount uint8) error {
	var buf [17]byte
	copy(buf[:16], connID[:])
	buf[16] = laneCount
	return writeAll(w, buf[:])
}

func ReadBondHeader(r io.Reader) (BondHeader, error) {
	var buf [17]byte
	if _, err := io.ReadFull(r, buf[:]); err != nil {
		return BondHeader{}, err
	}
	var h BondHeader
	copy(h.ConnID[:], buf[:16])
	h.LaneCount = buf[16]
	if h.LaneCount == 0 {
		return BondHeader{}, ErrInvalidLaneCount
	}
	return h, nil
}

type frame struct {
	seq     uint32
	payload []byte
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func writeLane(w io.Writer, seq uint32, payload []byte) error {
	if 6+len(payload) > MaxBondFrameSize {
		return ErrInvalidFrameSize
	}
	pkt := make([]byte, 6+len(payload))
	binary.BigEndian.PutUint32(pkt[:4], seq)
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	copy(pkt[6:], payload)
	return writeAll(w, pkt)
}

func readLane(r io.Reader) (frame, error) {
	var hdr [6]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return frame{}, err
	}
	seq := binary.BigEndian.Uint32(hdr[:4])
	sz := int(binary.BigEndian.Uint16(hdr[4:6]))
	if sz < 0 || 6+sz > MaxBondFrameSize {
		return frame{}, ErrInvalidFrameSize
	}
	buf := make([]byte, sz)
	if _, err := io.ReadFull(r, buf); err != nil {
		return frame{}, err
	}
	return frame{seq: seq, payload: buf}, nil
}

// Bridge multiplexes a local stream across multiple bonded lanes with in-order reassembly.
func Bridge(local io.ReadWriteCloser, lanes []io.ReadWriteCloser) error {
	if len(lanes) == 0 {
		return ErrInvalidLaneCount
	}
	defer local.Close()
	defer closeLanes(lanes)

	errCh := make(chan error, 2+len(lanes))
	go send(local, lanes, errCh)
	go receive(local, lanes, errCh)
	return <-errCh
}

func send(local io.Reader, lanes []io.ReadWriteCloser, errCh chan<- error) {
	buf := make([]byte, MaxBondFrameSize-6)
	var seq uint32
	idx := 0
	for {
		n, err := local.Read(buf)
		if n > 0 {
			lane := lanes[idx%len(lanes)]
			idx++
			if werr := writeLane(lane, seq, buf[:n]); werr != nil {
				errCh <- werr
				return
			}
			seq++
		}
		if err != nil {
			errCh <- err
			return
		}
	}
}

func receive(local io.Writer, lanes []io.ReadWriteCloser, errCh chan<- error) {
	var mu sync.Mutex
	pending := make(map[uint32][]byte)
	var nextSeq uint32

	var wg sync.WaitGroup
	for _, l := range lanes {
		wg.Add(1)
		go func(lane io.Reader) {
			defer wg.Done()
			for {
				f, err := readLane(lane)
				if err != nil {
					errCh <- err
					return
				}
				mu.Lock()
				pending[f.seq] = f.payload
				for {
					data, ok := pending[nextSeq]
					if !ok {
						break
					}
					delete(pending, nextSeq)
					nextSeq++
					if werr := writeAll(local, data); werr != nil {
						mu.Unlock()
						errCh <- werr
						return
					}
				}
				mu.Unlock()
			}
		}(l)
	}
	wg.Wait()
}

func closeLanes(lanes []io.ReadWriteCloser) {
	for _, l := range lanes {
		if l != nil {
			_ = l.Close()
		}
	}
}

// Client connects a local stream across multiple bonded lanes.
func Client(local io.ReadWriteCloser, lanes []io.ReadWriteCloser) error {
	return Bridge(local, lanes)
}

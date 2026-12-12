package calibration

import (
	"encoding/binary"
	"errors"
	"io"
)

var (
	ErrCalibrationMismatch   = errors.New("calibration payload mismatch")
	ErrInvalidCompletion     = errors.New("invalid calibration completion")
	DefaultProbeSizes        = []int{72, 112, 160, 223}
	MaxCalibrationProbeBytes = 1400
)

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// MeasureClient probes the peer with increasing payload sizes and returns the
// largest reply size confirmed by the server.
func MeasureClient(rw io.ReadWriter, probeSizes []int) (int, error) {
	if len(probeSizes) == 0 {
		probeSizes = DefaultProbeSizes
	}
	largest := 0
	hdr := make([]byte, 2)

	for _, sz := range probeSizes {
		if sz <= 0 || sz > MaxCalibrationProbeBytes {
			continue
		}
		binary.BigEndian.PutUint16(hdr, uint16(sz))
		payload := make([]byte, sz)
		for i := range payload {
			payload[i] = byte(i ^ sz)
		}
		if err := writeAll(rw, hdr); err != nil {
			break
		}
		if err := writeAll(rw, payload); err != nil {
			break
		}

		respHdr := make([]byte, 2)
		if _, err := io.ReadFull(rw, respHdr); err != nil {
			break
		}
		ackLen := int(binary.BigEndian.Uint16(respHdr))
		if ackLen == 0 {
			break
		}
		if ackLen != sz {
			return largest, ErrInvalidCompletion
		}
		echo := make([]byte, ackLen)
		if _, err := io.ReadFull(rw, echo); err != nil {
			break
		}
		for i := range echo {
			if echo[i] != payload[i] {
				return largest, ErrCalibrationMismatch
			}
		}
		largest = ackLen
	}

	// Send zero-length terminator frame to end calibration phase cleanly.
	binary.BigEndian.PutUint16(hdr, 0)
	_ = writeAll(rw, hdr)
	if largest == 0 {
		return 0, ErrInvalidCompletion
	}
	return largest, nil
}

// ServeCalibration echoes calibration probe frames until a zero-length terminator.
func ServeCalibration(rw io.ReadWriter) (int, error) {
	hdr := make([]byte, 2)
	largest := 0
	for {
		if _, err := io.ReadFull(rw, hdr); err != nil {
			return largest, err
		}
		sz := int(binary.BigEndian.Uint16(hdr))
		if sz == 0 {
			return largest, nil
		}
		if sz > MaxCalibrationProbeBytes {
			return largest, ErrInvalidCompletion
		}
		buf := make([]byte, sz)
		if _, err := io.ReadFull(rw, buf); err != nil {
			return largest, err
		}
		if err := writeAll(rw, hdr); err != nil {
			return largest, err
		}
		if err := writeAll(rw, buf); err != nil {
			return largest, err
		}
		if sz > largest {
			largest = sz
		}
	}
}

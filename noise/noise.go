package noise

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/flynn/noise"
	"golang.org/x/crypto/curve25519"
)

const (
	PrologueStandard            = "dnstt 2020-04-13"
	PrologueShortTXT            = "dnstt-txt-short/1"
	PrologueShortTXTBond        = "dnstt-txt-short/1/bond"
	PrologueCalibration         = "dnstt-calibration/1:"
	PrologueShortTXTCalibration = "dnstt-calibration/1:dnstt-txt-short/1"
	PrologueLimits              = "dnstt-limits/1:"
)

var cipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

func DecodeKey(hexKey string) ([]byte, error) {
	b, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("length is %d, expected 32", len(b))
	}
	return b, nil
}

func GenerateKeypair() (noise.DHKey, error) {
	return cipherSuite.GenerateKeypair(rand.Reader)
}

func writeMessage(w io.Writer, msg []byte) error {
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(msg)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(msg)
	return err
}

func readMessage(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

type Socket struct {
	rwc  io.ReadWriteCloser
	send *noise.CipherState
	recv *noise.CipherState

	writeMu sync.Mutex
	pr      *io.PipeReader
	pw      *io.PipeWriter
}

func newSocket(rwc io.ReadWriteCloser, send, recv *noise.CipherState) *Socket {
	pr, pw := io.Pipe()
	s := &Socket{rwc: rwc, send: send, recv: recv, pr: pr, pw: pw}
	go s.recvLoop()
	return s
}

func (s *Socket) recvLoop() {
	defer s.pw.Close()
	for {
		ct, err := readMessage(s.rwc)
		if err != nil {
			_ = s.pw.CloseWithError(err)
			return
		}
		pt, err := s.recv.Decrypt(nil, nil, ct)
		if err != nil {
			_ = s.pw.CloseWithError(err)
			return
		}
		if len(pt) == 0 {
			return
		}
		if _, err := s.pw.Write(pt); err != nil {
			return
		}
	}
}

func (s *Socket) Read(p []byte) (int, error) {
	return s.pr.Read(p)
}

func (s *Socket) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	const maxChunk = 4096
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > maxChunk {
			n = maxChunk
		}
		ct, err := s.send.Encrypt(nil, nil, p[:n])
		if err != nil {
			return total, err
		}
		if err := writeMessage(s.rwc, ct); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (s *Socket) Close() error {
	_ = s.pr.Close()
	return s.rwc.Close()
}

func RequestClose(rwc io.ReadWriteCloser) error {
	if s, ok := rwc.(*Socket); ok {
		s.writeMu.Lock()
		ct, err := s.send.Encrypt(nil, nil, nil)
		if err == nil {
			_ = writeMessage(s.rwc, ct)
		}
		s.writeMu.Unlock()
	}
	return rwc.Close()
}

func NewClientWithPrologue(rwc io.ReadWriteCloser, serverPubkey []byte, prologue []byte) (*Socket, error) {
	if len(serverPubkey) != 32 {
		return nil, errors.New("invalid server public key length")
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: cipherSuite,
		Pattern:     noise.HandshakeNK,
		Initiator:   true,
		Prologue:    prologue,
		PeerStatic:  serverPubkey,
		Random:      rand.Reader,
	})
	if err != nil {
		return nil, err
	}
	msg1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	if err := writeMessage(rwc, msg1); err != nil {
		return nil, err
	}
	msg2, err := readMessage(rwc)
	if err != nil {
		return nil, err
	}
	_, cs1, cs2, err := hs.ReadMessage(nil, msg2)
	if err != nil {
		return nil, err
	}
	return newSocket(rwc, cs1, cs2), nil
}

func NewServerWithPrologue(rwc io.ReadWriteCloser, serverPrivkey []byte, prologue []byte) (*Socket, error) {
	if len(serverPrivkey) != 32 {
		return nil, errors.New("invalid server private key length")
	}
	pubkey, err := curve25519.X25519(serverPrivkey, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: cipherSuite,
		Pattern:     noise.HandshakeNK,
		Initiator:   false,
		Prologue:    prologue,
		StaticKeypair: noise.DHKey{
			Private: serverPrivkey,
			Public:  pubkey,
		},
		Random: rand.Reader,
	})
	if err != nil {
		return nil, err
	}
	msg1, err := readMessage(rwc)
	if err != nil {
		return nil, err
	}
	if _, _, _, err := hs.ReadMessage(nil, msg1); err != nil {
		return nil, err
	}
	msg2, cs1, cs2, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	if err := writeMessage(rwc, msg2); err != nil {
		return nil, err
	}
	return newSocket(rwc, cs2, cs1), nil
}

func NewClient(rwc io.ReadWriteCloser, serverPubkey []byte) (*Socket, error) {
	return NewClientWithPrologue(rwc, serverPubkey, []byte(PrologueStandard))
}

func NewServer(rwc io.ReadWriteCloser, serverPrivkey []byte) (*Socket, error) {
	return NewServerWithPrologue(rwc, serverPrivkey, []byte(PrologueStandard))
}

func NewShortTXTClient(rwc io.ReadWriteCloser, serverPubkey []byte, bond bool) (*Socket, error) {
	p := PrologueShortTXT
	if bond {
		p = PrologueShortTXTBond
	}
	return NewClientWithPrologue(rwc, serverPubkey, []byte(p))
}

func NewShortTXTServer(rwc io.ReadWriteCloser, serverPrivkey []byte, bond bool) (*Socket, error) {
	p := PrologueShortTXT
	if bond {
		p = PrologueShortTXTBond
	}
	return NewServerWithPrologue(rwc, serverPrivkey, []byte(p))
}

func NewBondClient(rwc io.ReadWriteCloser, serverPubkey []byte) (*Socket, error) {
	return NewClientWithPrologue(rwc, serverPubkey, []byte(PrologueShortTXTBond))
}

func NewBondServer(rwc io.ReadWriteCloser, serverPrivkey []byte) (*Socket, error) {
	return NewServerWithPrologue(rwc, serverPrivkey, []byte(PrologueShortTXTBond))
}

func NewCalibrationClient(rwc io.ReadWriteCloser, serverPubkey []byte) (*Socket, error) {
	return NewClientWithPrologue(rwc, serverPubkey, []byte(PrologueCalibration))
}

func NewCalibrationServer(rwc io.ReadWriteCloser, serverPrivkey []byte) (*Socket, error) {
	return NewServerWithPrologue(rwc, serverPrivkey, []byte(PrologueCalibration))
}

func NewShortTXTCalibrationClient(rwc io.ReadWriteCloser, serverPubkey []byte) (*Socket, error) {
	return NewClientWithPrologue(rwc, serverPubkey, []byte(PrologueShortTXTCalibration))
}

func NewShortTXTCalibrationServer(rwc io.ReadWriteCloser, serverPrivkey []byte) (*Socket, error) {
	return NewServerWithPrologue(rwc, serverPrivkey, []byte(PrologueShortTXTCalibration))
}

func NewLimitClient(rwc io.ReadWriteCloser, serverPubkey []byte) (*Socket, error) {
	return NewClientWithPrologue(rwc, serverPubkey, []byte(PrologueLimits))
}

func NewLimitServer(rwc io.ReadWriteCloser, serverPrivkey []byte) (*Socket, error) {
	return NewServerWithPrologue(rwc, serverPrivkey, []byte(PrologueLimits))
}

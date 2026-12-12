package sessionauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	certDomainSep  = "slowdns-certificate/v1:"
	proofDomainSep = "slowdns-proof/v2:"
)

var (
	ErrAuthFailed      = errors.New("session authentication failed")
	ErrCertExpired     = errors.New("client certificate expired")
	ErrInvalidCert     = errors.New("invalid client certificate")
	ErrInvalidProof    = errors.New("invalid client proof")
)

type Certificate struct {
	Version   int    `json:"v"`
	Label     string `json:"label"`
	ClientPub string `json:"pub"`
	ExpiresAt int64  `json:"exp"`
	Signature string `json:"sig"`
}

func certSigningPayload(version int, label, clientPubHex string, expiresAt int64) []byte {
	return []byte(fmt.Sprintf("%s%d:%s:%s:%d", certDomainSep, version, label, clientPubHex, expiresAt))
}

func proofSigningPayload(challenge []byte, expiresAt int64) []byte {
	out := make([]byte, 0, len(proofDomainSep)+len(challenge)+8)
	out = append(out, proofDomainSep...)
	out = append(out, challenge...)
	var exp [8]byte
	binary.BigEndian.PutUint64(exp[:], uint64(expiresAt))
	out = append(out, exp[:]...)
	return out
}

func GenerateCA() (pubHex, privHex string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(pub), hex.EncodeToString(priv), nil
}

func IssueClientCert(caPrivHex string, validDays int, label string) (certHex, clientPrivHex string, err error) {
	caPrivBytes, err := hex.DecodeString(caPrivHex)
	if err != nil || len(caPrivBytes) != ed25519.PrivateKeySize {
		return "", "", errors.New("invalid CA private key")
	}
	if validDays <= 0 {
		validDays = 30
	}
	if label == "" {
		label = "client"
	}

	cPub, cPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	cPubHex := hex.EncodeToString(cPub)
	exp := time.Now().Add(time.Duration(validDays) * 24 * time.Hour).Unix()
	msg := certSigningPayload(1, label, cPubHex, exp)
	sig := ed25519.Sign(ed25519.PrivateKey(caPrivBytes), msg)

	cert := Certificate{
		Version:   1,
		Label:     label,
		ClientPub: cPubHex,
		ExpiresAt: exp,
		Signature: hex.EncodeToString(sig),
	}
	raw, err := json.Marshal(cert)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(raw), hex.EncodeToString(cPriv), nil
}

func writeFrame(w io.Writer, data []byte) error {
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

func readFrame(r io.Reader, maxLen int) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n <= 0 || n > maxLen {
		return nil, ErrAuthFailed
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func ClientAuthenticate(rw io.ReadWriter, certHex, clientPrivHex string) error {
	certRaw, err := hex.DecodeString(certHex)
	if err != nil {
		return ErrInvalidCert
	}
	var cert Certificate
	if err := json.Unmarshal(certRaw, &cert); err != nil {
		return ErrInvalidCert
	}
	privBytes, err := hex.DecodeString(clientPrivHex)
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		return ErrAuthFailed
	}

	challenge, err := readFrame(rw, 128)
	if err != nil {
		return err
	}
	if err := writeFrame(rw, certRaw); err != nil {
		return err
	}
	proof := ed25519.Sign(ed25519.PrivateKey(privBytes), proofSigningPayload(challenge, cert.ExpiresAt))
	if err := writeFrame(rw, proof); err != nil {
		return err
	}

	var status [1]byte
	if _, err := io.ReadFull(rw, status[:]); err != nil {
		return err
	}
	if status[0] != 0x01 {
		return ErrAuthFailed
	}
	return nil
}

func ServerRequire(rw io.ReadWriter, caPubHex string) (string, error) {
	caPubBytes, err := hex.DecodeString(caPubHex)
	if err != nil || len(caPubBytes) != ed25519.PublicKeySize {
		return "", errors.New("invalid CA public key")
	}

	challenge := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, challenge); err != nil {
		return "", err
	}
	if err := writeFrame(rw, challenge); err != nil {
		return "", err
	}

	certRaw, err := readFrame(rw, 4096)
	if err != nil {
		_, _ = rw.Write([]byte{0x00})
		return "", ErrInvalidCert
	}
	var cert Certificate
	if err := json.Unmarshal(certRaw, &cert); err != nil || cert.Version != 1 {
		_, _ = rw.Write([]byte{0x00})
		return "", ErrInvalidCert
	}
	if time.Now().Unix() > cert.ExpiresAt {
		_, _ = rw.Write([]byte{0x00})
		return "", ErrCertExpired
	}

	caSig, err := hex.DecodeString(cert.Signature)
	if err != nil || len(caSig) != ed25519.SignatureSize {
		_, _ = rw.Write([]byte{0x00})
		return "", ErrInvalidCert
	}
	cPubBytes, err := hex.DecodeString(cert.ClientPub)
	if err != nil || len(cPubBytes) != ed25519.PublicKeySize {
		_, _ = rw.Write([]byte{0x00})
		return "", ErrInvalidCert
	}
	if !ed25519.Verify(ed25519.PublicKey(caPubBytes), certSigningPayload(cert.Version, cert.Label, cert.ClientPub, cert.ExpiresAt), caSig) {
		_, _ = rw.Write([]byte{0x00})
		return "", ErrInvalidCert
	}

	proof, err := readFrame(rw, 256)
	if err != nil || len(proof) != ed25519.SignatureSize {
		_, _ = rw.Write([]byte{0x00})
		return "", ErrInvalidProof
	}
	if !ed25519.Verify(ed25519.PublicKey(cPubBytes), proofSigningPayload(challenge, cert.ExpiresAt), proof) {
		_, _ = rw.Write([]byte{0x00})
		return "", ErrInvalidProof
	}

	if _, err := rw.Write([]byte{0x01}); err != nil {
		return "", err
	}
	return cert.Label, nil
}

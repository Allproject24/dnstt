package turbotunnel

import (
	"crypto/rand"
	"encoding/hex"
)

type ClientID [8]byte

func NewClientID() ClientID {
	var id ClientID
	_, _ = rand.Read(id[:])
	return id
}

func (id ClientID) Network() string { return "clientid" }
func (id ClientID) String() string  { return hex.EncodeToString(id[:]) }

type DummyAddr struct{}

func (DummyAddr) Network() string { return "dummy" }
func (DummyAddr) String() string  { return "dummy" }

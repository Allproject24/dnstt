package slowdns

import (
	"io"

	"github.com/xtaci/smux"
)

func newClientMultiplexer(rwc io.ReadWriteCloser) (*smux.Session, error) {
	cfg := smux.DefaultConfig()
	return smux.Client(rwc, cfg)
}

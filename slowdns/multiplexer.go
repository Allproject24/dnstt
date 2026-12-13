package slowdns

import (
	"io"
	"time"

	"github.com/xtaci/smux"
)

func newClientMultiplexer(rwc io.ReadWriteCloser) (*smux.Session, error) {
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveDisabled = true
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.KeepAliveTimeout = 2 * time.Minute
	cfg.MaxFrameSize = 32768
	cfg.MaxReceiveBuffer = 16 * 1024 * 1024
	cfg.MaxStreamBuffer = 4 * 1024 * 1024
	return smux.Client(rwc, cfg)
}

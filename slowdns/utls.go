package slowdns

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"

	utls "github.com/refraction-networking/utls"
)

func utlsLookup(name string) (utls.ClientHelloID, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "auto", "chrome", "chrome_120":
		return utls.HelloChrome_120, nil
	case "firefox", "firefox_120":
		return utls.HelloFirefox_120, nil
	case "ios", "ios_14":
		return utls.HelloIOS_14, nil
	case "random":
		return utls.HelloRandomized, nil
	default:
		return utls.ClientHelloID{}, fmt.Errorf("unknown TLS fingerprint %q", name)
	}
}

func utlsDialContextWithDialer(ctx context.Context, dialer *net.Dialer, network, addr string, cfg *utls.Config, helloID utls.ClientHelloID) (net.Conn, error) {
	rawConn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	host, _, _ := net.SplitHostPort(addr)
	cloned := cfg.Clone()
	if cloned.ServerName == "" {
		cloned.ServerName = host
	}
	uconn := utls.UClient(rawConn, cloned, helloID)
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = uconn.Close()
		return nil, err
	}
	return uconn, nil
}

func makeDoTTransport(dialer *net.Dialer, helloID utls.ClientHelloID) *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return utlsDialContextWithDialer(ctx, dialer, network, addr, &utls.Config{
			NextProtos: []string{"h2", "http/1.1"},
		}, helloID)
	}
	return tr
}

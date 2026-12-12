package slowdns

import (
	"context"
	"net"

	"libdnstt/dns"
	"libdnstt/noise"
)

func Start(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType string, kcpWindow int) error {
	return StartWithSocketProtector(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType, kcpWindow, nil, nil)
}

func StartWithDestinationObserver(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType string, kcpWindow int, observer DestinationObserver) error {
	return StartWithSocketProtector(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType, kcpWindow, observer, nil)
}

func StartWithSocketProtector(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType string, kcpWindow int, observer DestinationObserver, protector SocketProtector) error {
	_ = recordType // Fase 1: TXT standar
	domain, err := dns.ParseName(nsDomain)
	if err != nil {
		return err
	}
	pubkey, err := noise.DecodeKey(pubkeyHex)
	if err != nil {
		return err
	}
	listenTCP, err := net.ResolveTCPAddr("tcp", listenAddr)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	inst := registerInstance(listenAddr, cancel)

	go func() {
		defer unregisterInstance(listenAddr, inst)
		_ = runClient(ctx, inst, listenTCP, domain, dnsAddr, pubkey, utlsDist, kcpWindow, observer, protector)
	}()
	return nil
}

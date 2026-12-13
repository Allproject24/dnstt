package slowdns

import (
	"context"
	"net"

	"libdnstt/dns"
	"libdnstt/noise"
)

func SetAuthCredentials(certHex, clientPrivHex string) {
	authMu.Lock()
	defer authMu.Unlock()
	authCertHex = certHex
	authClientPrivHex = clientPrivHex
}

func ClearAuthCredentials() {
	SetAuthCredentials("", "")
}

func Start(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType string, kcpWindow int) error {
	return StartWithSocketProtector(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType, kcpWindow, nil, nil)
}

func StartWithDestinationObserver(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType string, kcpWindow int, observer DestinationObserver) error {
	return StartWithSocketProtector(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType, kcpWindow, observer, nil)
}

func StartWithSocketProtector(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType string, kcpWindow int, observer DestinationObserver, protector SocketProtector) error {
	return startWithOptions(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType, kcpWindow, 0, 0, false, 1, observer, protector)
}

func StartConfiguredWithSocketProtector(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType string, kcpWindow int, nameSize, receiveSize int, observer DestinationObserver, protector SocketProtector) error {
	return startWithOptions(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType, kcpWindow, nameSize, receiveSize, false, 1, observer, protector)
}

func StartLimitedSessionsWithSocketProtector(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType string, kcpWindow int, nameSize, receiveSize, sessions int, observer DestinationObserver, protector SocketProtector) error {
	return startWithOptions(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType, kcpWindow, nameSize, receiveSize, false, sessions, observer, protector)
}

func StartCalibratedLimitedSessionsWithSocketProtector(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType string, kcpWindow int, nameSize, receiveSize, sessions int, observer DestinationObserver, protector SocketProtector) error {
	return startWithOptions(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType, kcpWindow, nameSize, receiveSize, true, sessions, observer, protector)
}

func StartAutomaticWithSocketProtector(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist string, kcpWindow int, observer DestinationObserver, protector SocketProtector) error {
	return startWithOptions(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, "auto", kcpWindow, 0, 0, true, 1, observer, protector)
}

func StartCalibratedSessionsWithSocketProtector(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType string, kcpWindow int, sessions int, observer DestinationObserver, protector SocketProtector) error {
	return startWithOptions(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType, kcpWindow, 0, 0, true, sessions, observer, protector)
}

func StartConfiguredSessionsWithSocketProtector(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType string, kcpWindow int, nameSize, receiveSize, sessions int, observer DestinationObserver, protector SocketProtector) error {
	return startWithOptions(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType, kcpWindow, nameSize, receiveSize, false, sessions, observer, protector)
}

func StartBondedSessionsWithSocketProtector(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType string, kcpWindow int, sessions int, observer DestinationObserver, protector SocketProtector) error {
	if recordType == "" || recordType == "auto" {
		recordType = "bond"
	}
	return startWithOptions(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType, kcpWindow, 0, 0, false, sessions, observer, protector)
}

func StartResolverSelectedSessionsWithSocketProtector(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType string, kcpWindow int, sessions int, observer DestinationObserver, protector SocketProtector) error {
	return startWithOptions(listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType, kcpWindow, 0, 0, true, sessions, observer, protector)
}

func startWithOptions(
	listenAddr, nsDomain, dnsAddr, pubkeyHex, utlsDist, recordType string,
	kcpWindow, nameSize, receiveSize int,
	calibrate bool,
	sessions int,
	observer DestinationObserver,
	protector SocketProtector,
) error {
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
	if sessions <= 0 {
		sessions = 1
	}

	certHex, privHex := getAuthCredentials()
	opts := clientOptions{
		recordType:  recordType,
		kcpWindow:   kcpWindow,
		nameSize:    nameSize,
		receiveSize: receiveSize,
		calibrate:   calibrate,
		sessions:    sessions,
		certHex:     certHex,
		privHex:     privHex,
	}

	ctx, cancel := context.WithCancel(context.Background())
	inst := registerInstance(listenAddr, cancel)
	if calibrate {
		inst.calibrationPending.Store(true)
	}

	go func() {
		defer unregisterInstance(listenAddr, inst)
		_ = runClient(ctx, inst, listenTCP, domain, dnsAddr, pubkey, utlsDist, opts, observer, protector)
	}()
	return nil
}

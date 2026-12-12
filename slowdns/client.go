package slowdns

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"sync"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"libdnstt/dns"
	"libdnstt/noise"
	"libdnstt/turbotunnel"
)

func configureClientKCP(conn *kcp.UDPSession, mtu int, kcpWindow int) {
	if kcpWindow <= 0 {
		kcpWindow = 512
	}
	conn.SetStreamMode(true)
	conn.SetNoDelay(1, 20, 2, 1)
	conn.SetACKNoDelay(true)
	conn.SetWriteDelay(false)
	conn.SetWindowSize(kcpWindow, kcpWindow)
	conn.SetMtu(mtu)
}

func handleLocalConn(local net.Conn, sess *smux.Session) {
	defer local.Close()
	stream, err := sess.OpenStream()
	if err != nil {
		log.Printf("opening stream: %v", err)
		return
	}
	defer stream.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, local)
		_ = stream.Close()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(local, stream)
		_ = local.Close()
	}()
	wg.Wait()
}

func runClient(ctx context.Context, inst *instanceEntry, listenTCP *net.TCPAddr, domain dns.Name, dnsAddr string, pubkey []byte, utlsDist string, kcpWindow int, observer DestinationObserver, protector SocketProtector) error {
	scheme, target, err := parseResolverMode(dnsAddr)
	if err != nil {
		return err
	}

	items, err := parseWeightedList(utlsDist)
	if err != nil {
		return err
	}
	helloID, err := utlsLookup(sampleWeighted(items))
	if err != nil {
		return err
	}

	var pconn net.PacketConn
	var mtu int

	switch scheme {
	case "udp":
		udpConn, remoteAddr, err := openUDPPacketConn(target, observer, protector)
		if err != nil {
			return err
		}
		dnsConn := NewDNSPacketConn(udpConn, remoteAddr, domain)
		pconn = dnsConn
		mtu = dnsConn.MTU()
	case "doh":
		dialer := protectedDialer(protector)
		httpClient := &http.Client{Transport: makeDoTTransport(dialer, helloID)}
		dohConn := NewHTTPPacketConn(ctx, httpClient, target, domain)
		pconn = dohConn
		mtu = dohConn.MTU()
	case "dot":
		dialer := protectedDialer(protector)
		dotConn := NewTLSPacketConn(ctx, dialer, target, helloID, domain)
		pconn = dotConn
		mtu = dotConn.MTU()
	}
	defer pconn.Close()

	kcpConn, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, pconn)
	if err != nil {
		return err
	}
	defer kcpConn.Close()
	configureClientKCP(kcpConn, mtu, kcpWindow)

	noiseSock, err := noise.NewClient(kcpConn, pubkey)
	if err != nil {
		return err
	}
	defer noise.RequestClose(noiseSock)

	smuxSess, err := newClientMultiplexer(noiseSock)
	if err != nil {
		return err
	}
	defer smuxSess.Close()

	ln, err := net.ListenTCP("tcp", listenTCP)
	if err != nil {
		return err
	}
	inst.ln = ln
	inst.ready.Store(true)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleLocalConn(conn, smuxSess)
	}
}

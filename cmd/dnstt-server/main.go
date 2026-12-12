package main

import (
	"encoding/base32"
	"encoding/hex"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"libdnstt/dns"
	"libdnstt/noise"
	"libdnstt/turbotunnel"
)

var base32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func main() {
	udpAddr := flag.String("udp", ":5300", "UDP listen address")
	privKeyFile := flag.String("privkey-file", "server.key", "Noise private key hex file")
	pubKeyFile := flag.String("pubkey-file", "server.pub", "Noise public key hex file (for -gen-key)")
	genKey := flag.Bool("gen-key", false, "Generate Noise keypair and exit")
	nsDomain := flag.String("ns", "", "NS domain name (e.g. t.example.com)")
	targetAddr := flag.String("target", "127.0.0.1:22", "Upstream TCP target (e.g. SSH/SOCKS5)")
	kcpWindow := flag.Int("kcp-window", 512, "KCP window size")
	flag.Parse()

	if *genKey {
		kp, err := noise.GenerateKeypair()
		if err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(*privKeyFile, []byte(hex.EncodeToString(kp.Private)+"\n"), 0600); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(*pubKeyFile, []byte(hex.EncodeToString(kp.Public)+"\n"), 0644); err != nil {
			log.Fatal(err)
		}
		log.Printf("Generated keypair: %s / %s", *privKeyFile, *pubKeyFile)
		return
	}

	if *nsDomain == "" {
		log.Fatal("-ns is required")
	}
	domain, err := dns.ParseName(*nsDomain)
	if err != nil {
		log.Fatal(err)
	}
	keyBytes, err := os.ReadFile(*privKeyFile)
	if err != nil {
		log.Fatal(err)
	}
	privKey, err := noise.DecodeKey(strings.TrimSpace(string(keyBytes)))
	if err != nil {
		log.Fatal(err)
	}

	pc, err := net.ListenPacket("udp", *udpAddr)
	if err != nil {
		log.Fatal(err)
	}
	defer pc.Close()
	log.Printf("dnstt-server listening UDP %s for %s -> %s", *udpAddr, *nsDomain, *targetAddr)

	qconn := turbotunnel.NewQueuePacketConn(pc.LocalAddr(), 30*time.Second)
	defer qconn.Close()

	go serveDNS(pc, qconn, domain)

	kcpLn, err := kcp.ServeConn(nil, 0, 0, qconn)
	if err != nil {
		log.Fatal(err)
	}
	defer kcpLn.Close()

	for {
		conn, err := kcpLn.AcceptKCP()
		if err != nil {
			log.Fatal(err)
		}
		conn.SetStreamMode(true)
		conn.SetNoDelay(1, 20, 2, 1)
		conn.SetACKNoDelay(true)
		conn.SetWriteDelay(false)
		conn.SetWindowSize(*kcpWindow, *kcpWindow)

		go handleSession(conn, privKey, *targetAddr)
	}
}

func serveDNS(pc net.PacketConn, qconn *turbotunnel.QueuePacketConn, domain dns.Name) {
	buf := make([]byte, 4096)
	for {
		n, peer, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		msg, err := dns.MessageFromWireFormat(buf[:n])
		if err != nil || len(msg.Questions) == 0 {
			continue
		}
		q := msg.Questions[0]
		prefix, ok := q.Name.TrimSuffix(domain)
		if !ok || len(prefix) == 0 {
			continue
		}
		var b32 strings.Builder
		for _, l := range prefix {
			b32.Write(l)
		}
		raw, err := base32Encoding.DecodeString(strings.ToUpper(b32.String()))
		if err != nil || len(raw) < 8 {
			continue
		}
		var cid turbotunnel.ClientID
		copy(cid[:], raw[:8])
		if len(raw) > 8 {
			qconn.QueueIncoming(raw[8:], cid)
		}

		var respPayload []byte
		select {
		case pkt := <-qconn.OutgoingQueue(cid):
			respPayload = pkt
		default:
		}

		resp := dns.Message{
			ID:        msg.ID,
			Flags:     0x8180,
			Questions: []dns.Question{q},
		}
		if len(respPayload) > 0 {
			resp.Answers = []dns.RR{{
				Name:  q.Name,
				Type:  dns.RRTypeTXT,
				Class: dns.ClassIN,
				TTL:   60,
				Data:  dns.EncodeRDataTXT(respPayload),
			}}
		}
		if wire, err := resp.WireFormat(); err == nil {
			_, _ = pc.WriteTo(wire, peer)
		}
	}
}

func handleSession(conn *kcp.UDPSession, privKey []byte, targetAddr string) {
	defer conn.Close()
	noiseSock, err := noise.NewServer(conn, privKey)
	if err != nil {
		return
	}
	defer noise.RequestClose(noiseSock)

	sess, err := smux.Server(noiseSock, smux.DefaultConfig())
	if err != nil {
		return
	}
	defer sess.Close()

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}
		go func(s *smux.Stream) {
			defer s.Close()
			remote, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
			if err != nil {
				return
			}
			defer remote.Close()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); _, _ = io.Copy(remote, s); _ = remote.Close() }()
			go func() { defer wg.Done(); _, _ = io.Copy(s, remote); _ = s.Close() }()
			wg.Wait()
		}(stream)
	}
}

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
	"libdnstt/internal/calibration"
	"libdnstt/noise"
	"libdnstt/sessionauth"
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
	mode := flag.String("mode", "standard", "Noise/protocol mode: standard, shorttxt, bond")
	calibrate := flag.Bool("calibrate", false, "Enable dnstt-calibration/1: handshake phase")

	genAuthCA := flag.Bool("gen-auth-ca", false, "Generate self-hosted Ed25519 auth CA keypair and exit")
	authCAPrivFile := flag.String("auth-ca-key", "auth_ca.key", "Auth CA private key file")
	authCAPubFile := flag.String("auth-ca-pub", "auth_ca.pub", "Auth CA public key file")
	genClientCert := flag.Bool("gen-client-cert", false, "Issue a signed client certificate and exit")
	certDays := flag.Int("cert-days", 30, "Client certificate validity in days")
	certLabel := flag.String("cert-label", "client-1", "Client certificate label")
	clientCertFile := flag.String("client-cert-out", "client.cert", "Output client certificate hex file")
	clientKeyFile := flag.String("client-key-out", "client.key", "Output client private key hex file")
	requireAuth := flag.Bool("require-auth", false, "Require self-hosted Ed25519 session authentication")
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

	if *genAuthCA {
		pubHex, privHex, err := sessionauth.GenerateCA()
		if err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(*authCAPrivFile, []byte(privHex+"\n"), 0600); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(*authCAPubFile, []byte(pubHex+"\n"), 0644); err != nil {
			log.Fatal(err)
		}
		log.Printf("Generated auth CA: %s / %s", *authCAPrivFile, *authCAPubFile)
		return
	}

	if *genClientCert {
		raw, err := os.ReadFile(*authCAPrivFile)
		if err != nil {
			log.Fatal(err)
		}
		certHex, cPrivHex, err := sessionauth.IssueClientCert(strings.TrimSpace(string(raw)), *certDays, *certLabel)
		if err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(*clientCertFile, []byte(certHex+"\n"), 0644); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(*clientKeyFile, []byte(cPrivHex+"\n"), 0600); err != nil {
			log.Fatal(err)
		}
		log.Printf("Issued client cert: %s / %s", *clientCertFile, *clientKeyFile)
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

	var caPubHex string
	if *requireAuth {
		b, err := os.ReadFile(*authCAPubFile)
		if err != nil {
			log.Fatal(err)
		}
		caPubHex = strings.TrimSpace(string(b))
	}

	pc, err := net.ListenPacket("udp", *udpAddr)
	if err != nil {
		log.Fatal(err)
	}
	defer pc.Close()
	log.Printf("dnstt-server (%s, calibrate=%v, auth=%v) listening UDP %s for %s -> %s", *mode, *calibrate, *requireAuth, *udpAddr, *nsDomain, *targetAddr)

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

		go handleSession(conn, privKey, *targetAddr, *mode, *calibrate, *requireAuth, caPubHex)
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

func openNoiseServer(conn *kcp.UDPSession, privKey []byte, mode string, calibrate bool) (*noise.Socket, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "bond":
		return noise.NewBondServer(conn, privKey)
	case "shorttxt":
		if calibrate {
			return noise.NewShortTXTCalibrationServer(conn, privKey)
		}
		return noise.NewShortTXTServer(conn, privKey, false)
	default:
		if calibrate {
			return noise.NewCalibrationServer(conn, privKey)
		}
		return noise.NewServer(conn, privKey)
	}
}

func handleSession(conn *kcp.UDPSession, privKey []byte, targetAddr, mode string, calibrate, requireAuth bool, caPubHex string) {
	defer conn.Close()
	noiseSock, err := openNoiseServer(conn, privKey, mode, calibrate)
	if err != nil {
		return
	}
	defer noise.RequestClose(noiseSock)

	if calibrate {
		if _, err := calibration.ServeCalibration(noiseSock); err != nil {
			return
		}
	}

	if requireAuth {
		if _, err := sessionauth.ServerRequire(noiseSock, caPubHex); err != nil {
			return
		}
	}

	smuxCfg := smux.DefaultConfig()
	smuxCfg.Version = 2
	smuxCfg.KeepAliveDisabled = true
	smuxCfg.MaxReceiveBuffer = 4 * 1024 * 1024
	smuxCfg.MaxStreamBuffer = 1 * 1024 * 1024

	sess, err := smux.Server(noiseSock, smuxCfg)
	if err != nil {
		return
	}
	defer sess.Close()

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}
		go proxyStream(stream, targetAddr)
	}
}

func proxyStream(stream *smux.Stream, targetAddr string) {
	defer stream.Close()
	up, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
		return
	}
	defer up.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, stream)
		_ = up.Close()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, up)
		_ = stream.Close()
	}()
	wg.Wait()
}

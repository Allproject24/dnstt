package main

import (
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"libdnstt/bond"
	"libdnstt/dns"
	"libdnstt/internal/calibration"
	"libdnstt/internal/shorttxt"
	"libdnstt/noise"
	"libdnstt/sessionauth"
	"libdnstt/turbotunnel"
)

var base32Encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

type bondGroup struct {
	laneCount int
	lanes     []io.ReadWriteCloser
	createdAt time.Time
}

type bondManager struct {
	mu     sync.Mutex
	groups map[[16]byte]*bondGroup
}

func newBondManager() *bondManager {
	bm := &bondManager{groups: make(map[[16]byte]*bondGroup)}
	go bm.reapLoop()
	return bm
}

func (bm *bondManager) reapLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		bm.mu.Lock()
		for k, g := range bm.groups {
			if now.Sub(g.createdAt) > 20*time.Second {
				for _, l := range g.lanes {
					_ = l.Close()
				}
				delete(bm.groups, k)
			}
		}
		bm.mu.Unlock()
	}
}

func (bm *bondManager) attach(stream *smux.Stream, targetAddr string, socks5, socks5AllowRemote bool) {
	hdr, err := bond.ReadBondHeader(stream)
	if err != nil {
		_ = stream.Close()
		return
	}
	if hdr.LaneCount <= 1 {
		proxyStream(stream, targetAddr, socks5, socks5AllowRemote)
		return
	}

	var readyLanes []io.ReadWriteCloser
	bm.mu.Lock()
	g, ok := bm.groups[hdr.ConnID]
	if !ok {
		g = &bondGroup{laneCount: int(hdr.LaneCount), createdAt: time.Now()}
		bm.groups[hdr.ConnID] = g
	}
	g.lanes = append(g.lanes, stream)
	if len(g.lanes) >= g.laneCount {
		readyLanes = g.lanes
		delete(bm.groups, hdr.ConnID)
	}
	bm.mu.Unlock()

	if readyLanes != nil {
		if socks5 {
			// For bonded SOCKS5, bridge lanes over an in-memory pipe into handleSOCKS5.
			c1, c2 := net.Pipe()
			go func() {
				_ = bond.Bridge(c1, readyLanes)
			}()
			handleSOCKS5(c2, socks5AllowRemote)
			return
		}
		up, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
		if err != nil {
			for _, l := range readyLanes {
				_ = l.Close()
			}
			return
		}
		_ = bond.Bridge(up, readyLanes)
	}
}

func main() {
	udpAddr := flag.String("udp", ":5300", "UDP listen address")
	privKeyFile := flag.String("privkey-file", "server.key", "Noise private key hex file")
	pubKeyFile := flag.String("pubkey-file", "server.pub", "Noise public key hex file (for -gen-key)")
	genKey := flag.Bool("gen-key", false, "Generate Noise keypair and exit")
	nsDomain := flag.String("ns", "", "NS domain name (e.g. t.example.com)")
	targetAddr := flag.String("target", "127.0.0.1:22", "Upstream TCP target (e.g. 127.0.0.1:22 for SSH or 127.0.0.1:10000 for V2Ray)")
	socks5 := flag.Bool("socks5", false, "Enable built-in SOCKS5 mode to route both SSH and V2Ray dynamically")
	socks5AllowRemote := flag.Bool("socks5-allow-remote", false, "Allow SOCKS5 connections to non-loopback addresses")
	kcpWindow := flag.Int("kcp-window", 512, "KCP window size")
	mtuFlag := flag.Int("mtu", 0, "Server KCP MTU (0 = auto safe DNS MTU)")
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
	log.Printf("dnstt-server (%s, calibrate=%v, auth=%v, socks5=%v) listening UDP %s for %s -> %s", *mode, *calibrate, *requireAuth, *socks5, *udpAddr, *nsDomain, *targetAddr)

	qconn := turbotunnel.NewQueuePacketConn(pc.LocalAddr(), 30*time.Second)
	defer qconn.Close()

	normMode := strings.ToLower(strings.TrimSpace(*mode))
	isShortTXT := normMode == "shorttxt" || normMode == "bond"
	go serveDNS(pc, qconn, domain, isShortTXT)

	var bm *bondManager
	if normMode == "bond" {
		bm = newBondManager()
	}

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
		serverMTU := *mtuFlag
		if serverMTU <= 0 {
			serverMTU = 220
		}
		conn.SetMtu(serverMTU)

		go handleSession(conn, privKey, *targetAddr, normMode, *calibrate, *requireAuth, caPubHex, bm, *socks5, *socks5AllowRemote)
	}
}

func serveDNS(pc net.PacketConn, qconn *turbotunnel.QueuePacketConn, domain dns.Name, isShortTXT bool) {
	buf := make([]byte, 4096)
	for {
		n, peer, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		var (
			msgID    uint16
			q        dns.Question
			raw      []byte
			ednsSize int
		)
		if isShortTXT {
			id, qq, r, esz, perr := shorttxt.ParseQueryWithEDNS(buf[:n], domain)
			if perr != nil {
				continue
			}
			msgID, q, raw, ednsSize = id, qq, r, esz
		} else {
			msg, perr := dns.MessageFromWireFormat(buf[:n])
			if perr != nil || len(msg.Questions) == 0 {
				continue
			}
			q = msg.Questions[0]
			prefix, ok := q.Name.TrimSuffix(domain)
			if !ok || len(prefix) == 0 {
				continue
			}
			var b32 strings.Builder
			for _, l := range prefix {
				b32.Write(l)
			}
			r, derr := base32Encoding.DecodeString(strings.ToUpper(b32.String()))
			if derr != nil || len(r) < 8 {
				continue
			}
			msgID, raw = msg.ID, r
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
			ID:        msgID,
			Flags:     0x8180,
			Questions: []dns.Question{q},
		}
		if ednsSize > 0 {
			resp.Additional = []dns.RR{{
				Name:  dns.Name{},
				Type:  dns.RRTypeOPT,
				Class: uint16(ednsSize),
			}}
		}
		if len(respPayload) > 0 {
			if isShortTXT && q.Type == dns.RRTypeTXT {
				for _, chunk := range dns.CompactRecord(respPayload, 255) {
					resp.Answers = append(resp.Answers, dns.RR{
						Name:  q.Name,
						Type:  dns.RRTypeTXT,
						Class: dns.ClassIN,
						TTL:   60,
						Data:  dns.EncodeRDataTXT(chunk),
					})
				}
			} else {
				ansType := q.Type
				if ansType == 0 {
					ansType = dns.RRTypeTXT
				}
				switch ansType {
				case dns.RRTypeCNAME, dns.RRTypeNS, dns.RRTypeMX, dns.RRTypeSRV:
					maxChunk := dns.NameCarrierCapacity(domain)
					for _, chunk := range dns.CompactRecord(respPayload, maxChunk) {
						resp.Answers = append(resp.Answers, dns.RR{
							Name:  q.Name,
							Type:  ansType,
							Class: dns.ClassIN,
							TTL:   60,
							Data:  dns.EncodeRDataForType(ansType, chunk, domain),
						})
					}
				default:
					resp.Answers = []dns.RR{{
						Name:  q.Name,
						Type:  ansType,
						Class: dns.ClassIN,
						TTL:   60,
						Data:  dns.EncodeRDataForType(ansType, respPayload, domain),
					}}
				}
			}
		}
		if wire, err := resp.WireFormat(); err == nil {
			_, _ = pc.WriteTo(wire, peer)
		}
	}
}

func openNoiseServer(conn *kcp.UDPSession, privKey []byte, mode string, calibrate bool) (*noise.Socket, error) {
	switch mode {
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

func handleSession(conn *kcp.UDPSession, privKey []byte, targetAddr, mode string, calibrate, requireAuth bool, caPubHex string, bm *bondManager, socks5, socks5AllowRemote bool) {
	defer conn.Close()
	noiseSock, err := openNoiseServer(conn, privKey, mode, calibrate)
	if err != nil {
		log.Printf("noise handshake failed: %v", err)
		return
	}
	defer noise.RequestClose(noiseSock)

	if calibrate {
		if _, err := calibration.ServeCalibration(noiseSock); err != nil {
			log.Printf("calibration failed: %v", err)
			return
		}
	}

	if requireAuth {
		if _, err := sessionauth.ServerRequire(noiseSock, caPubHex); err != nil {
			log.Printf("sessionauth failed: %v", err)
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
		if bm != nil {
			go bm.attach(stream, targetAddr, socks5, socks5AllowRemote)
		} else {
			go proxyStream(stream, targetAddr, socks5, socks5AllowRemote)
		}
	}
}

func proxyStream(stream io.ReadWriteCloser, targetAddr string, socks5, socks5AllowRemote bool) {
	if socks5 {
		handleSOCKS5(stream, socks5AllowRemote)
		return
	}
	defer stream.Close()
	up, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	pipeBidirectional(stream, up)
}

func handleSOCKS5(client io.ReadWriteCloser, allowRemote bool) {
	defer client.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(client, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(client, l[:]); err != nil {
			return
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(client, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(client, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])

	if !allowRemote && !isLoopbackHost(host) {
		_, _ = client.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	dest := net.JoinHostPort(host, strconv.Itoa(int(port)))
	up, err := net.DialTimeout("tcp", dest, 10*time.Second)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()

	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	pipeBidirectional(client, up)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func pipeBidirectional(a, b io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		_ = b.Close()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		_ = a.Close()
	}()
	wg.Wait()
	_ = fmt.Sprintf("") // keep fmt available if needed
}

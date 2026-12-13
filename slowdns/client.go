package slowdns

import (
	"context"
	"crypto/rand"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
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

type clientOptions struct {
	recordType  string
	kcpWindow   int
	nameSize    int
	receiveSize int
	calibrate   bool
	sessions    int
	certHex     string
	privHex     string
}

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

func automaticTuningLimits(domain dns.Name, opts clientOptions) dns.Limits {
	lim := dns.DefaultLimits(domain)
	if opts.nameSize > 0 {
		lim.NameSize = opts.nameSize
		lim.Custom = true
	} else if strings.Contains(strings.ToLower(opts.recordType), "short") || strings.Contains(strings.ToLower(opts.recordType), "bond") {
		if p := shorttxt.PayloadSizeForQName(domain); p > 0 {
			lim.NameSize = p + 8
		}
	}
	if opts.receiveSize > 0 {
		lim.ReceiveSize = opts.receiveSize
		lim.Custom = true
	}
	if err := lim.Validate(); err != nil {
		return dns.DefaultLimits(domain)
	}
	return lim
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

func handleBondedConn(local net.Conn, sessions []*smux.Session) {
	var connID [16]byte
	_, _ = rand.Read(connID[:])
	laneCount := uint8(len(sessions))

	lanes := make([]io.ReadWriteCloser, 0, len(sessions))
	for _, s := range sessions {
		st, err := s.OpenStream()
		if err != nil {
			for _, l := range lanes {
				_ = l.Close()
			}
			_ = local.Close()
			return
		}
		if err := bond.WriteBondHeader(st, connID, laneCount); err != nil {
			_ = st.Close()
			for _, l := range lanes {
				_ = l.Close()
			}
			_ = local.Close()
			return
		}
		lanes = append(lanes, st)
	}
	if len(lanes) == 1 {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(lanes[0], local)
			_ = lanes[0].Close()
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(local, lanes[0])
			_ = local.Close()
		}()
		wg.Wait()
		return
	}
	_ = bond.Bridge(local, lanes)
}

func openTransportPacketConn(ctx context.Context, scheme, target string, domain dns.Name, helloID utls.ClientHelloID, recordType string, observer DestinationObserver, protector SocketProtector) (net.PacketConn, int, error) {
	switch scheme {
	case "udp":
		udpConn, remoteAddr, err := openUDPPacketConn(target, observer, protector)
		if err != nil {
			return nil, 0, err
		}
		dnsConn := NewDNSPacketConnWithRecordType(udpConn, remoteAddr, domain, recordType)
		return dnsConn, dnsConn.MTU(), nil
	case "doh":
		dialer := protectedDialer(protector)
		httpClient := &http.Client{Transport: makeDoTTransport(dialer, helloID)}
		dohConn := NewHTTPPacketConnWithRecordType(ctx, httpClient, target, domain, recordType)
		return dohConn, dohConn.MTU(), nil
	case "dot":
		dialer := protectedDialer(protector)
		dotConn := NewTLSPacketConnWithRecordType(ctx, dialer, target, helloID, domain, recordType)
		return dotConn, dotConn.MTU(), nil
	default:
		return nil, 0, net.InvalidAddrError("unsupported scheme")
	}
}

func isBondType(rt string) bool {
	rt = strings.ToLower(strings.TrimSpace(rt))
	return rt == "bx" || strings.Contains(rt, "bond")
}

func openNoiseClient(kcpConn *kcp.UDPSession, pubkey []byte, recordType string, calibrate bool) (*noise.Socket, error) {
	rt := strings.ToLower(strings.TrimSpace(recordType))
	switch {
	case isBondType(rt):
		return noise.NewBondClient(kcpConn, pubkey)
	case (rt == "st" || rt == "ft" || strings.Contains(rt, "short")) && calibrate:
		return noise.NewShortTXTCalibrationClient(kcpConn, pubkey)
	case rt == "st" || rt == "ft" || strings.Contains(rt, "short"):
		return noise.NewShortTXTClient(kcpConn, pubkey, false)
	case calibrate:
		return noise.NewCalibrationClient(kcpConn, pubkey)
	default:
		return noise.NewClient(kcpConn, pubkey)
	}
}

func attemptRecordSession(
	ctx context.Context,
	probeCtx context.Context,
	inst *instanceEntry,
	scheme, target string,
	domain dns.Name,
	dnsAddr string,
	pubkey []byte,
	helloID utls.ClientHelloID,
	opts clientOptions,
	recordType string,
	handshakeTimeout time.Duration,
	observer DestinationObserver,
	protector SocketProtector,
) ([]*smux.Session, []io.Closer, error) {
	localOpts := opts
	localOpts.recordType = recordType
	lim := automaticTuningLimits(domain, localOpts)

	rt := strings.ToLower(recordType)
	useBond := isBondType(rt) && opts.sessions > 1
	laneCount := 1
	if useBond {
		laneCount = opts.sessions
	}

	var closers []io.Closer
	cleanup := func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}

	sessions := make([]*smux.Session, 0, laneCount)
	calKey := domain.String() + "|" + dnsAddr + "|" + recordType

	for i := 0; i < laneCount; i++ {
		pconn, mtu, err := openTransportPacketConn(ctx, scheme, target, domain, helloID, recordType, observer, protector)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		closers = append(closers, pconn)

		if lim.Custom {
			if tc, ok := pconn.(interface {
				SetEDNSUDPSize(int)
				SetMaxQName(int)
				MTU() int
			}); ok {
				if opts.receiveSize > 0 {
					tc.SetEDNSUDPSize(opts.receiveSize)
				}
				if opts.nameSize > 0 {
					tc.SetMaxQName(opts.nameSize)
					mtu = tc.MTU()
				}
			}
		}

		kcpConn, err := kcp.NewConn2(turbotunnel.DummyAddr{}, nil, 0, 0, pconn)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		closers = append(closers, kcpConn)
		configureClientKCP(kcpConn, mtu, opts.kcpWindow)
		if handshakeTimeout <= 0 {
			handshakeTimeout = automaticHandshakeTimeout
		}
		_ = kcpConn.SetDeadline(time.Now().Add(handshakeTimeout))
		if probeCtx == nil {
			probeCtx = ctx
		}
		doneWatch := make(chan struct{})
		go func(kc *kcp.UDPSession, pc net.PacketConn, dw chan struct{}) {
			select {
			case <-probeCtx.Done():
				_ = kc.SetDeadline(time.Now())
				_ = pc.Close()
			case <-dw:
			}
		}(kcpConn, pconn, doneWatch)

		doCalibrate := opts.calibrate && i == 0
		noiseSock, err := openNoiseClient(kcpConn, pubkey, recordType, doCalibrate)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				startupTimeoutMs.Store(8000)
			}
			close(doneWatch)
			cleanup()
			return nil, nil, err
		}
		closers = append(closers, noiseSock)

		if doCalibrate {
			if cached, ok := globalCalibrationCache.get(calKey); ok {
				log.Printf("calibration cached largest reply: %d", cached)
			}
			largest, calErr := calibration.MeasureClient(noiseSock, nil)
			inst.calibrationPending.Store(false)
			if calErr == nil && largest > 0 {
				globalCalibrationCache.putFor(calKey, largest)
				log.Printf("calibration largest reply: %d", largest)
			} else {
				globalCalibrationCache.forget(calKey)
			}
		}

		if opts.certHex != "" && opts.privHex != "" {
			if err := sessionauth.ClientAuthenticate(noiseSock, opts.certHex, opts.privHex); err != nil {
				close(doneWatch)
				cleanup()
				return nil, nil, err
			}
		}

		smuxSess, err := newClientMultiplexer(noiseSock)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				startupTimeoutMs.Store(8000)
			}
			close(doneWatch)
			cleanup()
			return nil, nil, err
		}
		close(doneWatch)
		_ = kcpConn.SetDeadline(time.Time{})
		closers = append(closers, smuxSess)
		sessions = append(sessions, smuxSess)
	}
	return sessions, closers, nil
}

func runClient(ctx context.Context, inst *instanceEntry, listenTCP *net.TCPAddr, domain dns.Name, dnsAddr string, pubkey []byte, utlsDist string, opts clientOptions, observer DestinationObserver, protector SocketProtector) error {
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

	var (
		sessions []*smux.Session
		closers  []io.Closer
		lastErr  error
	)
	selKey := domain.String() + "|" + dnsAddr
	if isAutoRecordType(opts.recordType) {
		candidates := automaticStartingChoices(domain.String(), dnsAddr)
		won, s, c, err := probeAutomaticChoices(ctx, candidates, func(pctx context.Context, cand string) ([]*smux.Session, []io.Closer, error) {
			return attemptRecordSession(ctx, pctx, inst, scheme, target, domain, dnsAddr, pubkey, helloID, opts, cand, automaticProbeBudget, observer, protector)
		})
		if err == nil {
			sessions, closers = s, c
			globalRecordCache.remember(selKey, won)
		} else {
			lastErr = err
			for _, cand := range automaticRetryChoices(domain.String(), dnsAddr) {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				s, c, retryErr := attemptRecordSession(ctx, ctx, inst, scheme, target, domain, dnsAddr, pubkey, helloID, opts, cand, automaticHandshakeTimeout, observer, protector)
				if retryErr == nil {
					sessions, closers = s, c
					globalRecordCache.remember(selKey, cand)
					break
				}
				lastErr = retryErr
			}
		}
	} else {
		candidates := recordOrder(domain.String(), dnsAddr, opts.recordType)
		for _, cand := range candidates {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			s, c, err := attemptRecordSession(ctx, ctx, inst, scheme, target, domain, dnsAddr, pubkey, helloID, opts, cand, automaticHandshakeTimeout, observer, protector)
			if err == nil {
				sessions, closers = s, c
				globalRecordCache.remember(selKey, cand)
				break
			}
			lastErr = err
		}
	}
	if len(sessions) == 0 {
		globalRecordCache.forget(selKey)
		return lastErr
	}
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()
	inst.calibrationPending.Store(false)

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
		if len(sessions) > 1 || isBondType(opts.recordType) {
			go handleBondedConn(conn, sessions)
		} else {
			go handleLocalConn(conn, sessions[0])
		}
	}
}

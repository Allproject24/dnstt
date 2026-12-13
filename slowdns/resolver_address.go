package slowdns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"libdnstt/internal/udpbuffer"
)

var fallbackIPv4Resolvers = []string{
	"8.8.8.8:53",
	"8.8.4.4:53",
	"1.1.1.1:53",
	"1.0.0.1:53",
	"9.9.9.9:53",
	"9.9.9.10:53",
}

type switchingPacketConn struct {
	mu           sync.RWMutex
	primary      net.PacketConn
	fallback     net.PacketConn
	primaryAddr  net.Addr
	fallbackAddr net.Addr
	useFallback  bool
	closed       bool
	responseSeen bool
	fallbackTmr  *time.Timer
}

func newSwitchingPacketConn(primary, fallback net.PacketConn, primaryAddr, fallbackAddr net.Addr) *switchingPacketConn {
	return &switchingPacketConn{
		primary:      primary,
		fallback:     fallback,
		primaryAddr:  primaryAddr,
		fallbackAddr: fallbackAddr,
	}
}

func (s *switchingPacketConn) armFallbackTimer() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.useFallback || s.responseSeen || s.fallback == nil || s.fallbackTmr != nil {
		return
	}
	s.fallbackTmr = time.AfterFunc(1200*time.Millisecond, s.switchToFallback)
}

func (s *switchingPacketConn) markResponseSeen() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.responseSeen = true
	if s.fallbackTmr != nil {
		s.fallbackTmr.Stop()
		s.fallbackTmr = nil
	}
}

func (s *switchingPacketConn) switchToFallback() {
	s.mu.Lock()
	if s.useFallback || s.responseSeen || s.fallback == nil || s.closed {
		s.mu.Unlock()
		return
	}
	s.useFallback = true
	primary := s.primary
	s.mu.Unlock()
	if primary != nil {
		_ = primary.SetReadDeadline(time.Now())
	}
}

func (s *switchingPacketConn) current() (net.PacketConn, net.Addr) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.useFallback && s.fallback != nil {
		return s.fallback, s.fallbackAddr
	}
	return s.primary, s.primaryAddr
}

func (s *switchingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		conn, _ := s.current()
		n, addr, err := conn.ReadFrom(p)
		if err == nil {
			s.markResponseSeen()
			return n, addr, nil
		}
		s.mu.RLock()
		switched := s.useFallback && conn == s.primary && !s.closed
		s.mu.RUnlock()
		if switched {
			continue
		}
		return n, addr, err
	}
}

func (s *switchingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	s.armFallbackTimer()
	conn, target := s.current()
	if target != nil {
		addr = target
	}
	n, err := conn.WriteTo(p, addr)
	if err != nil && isNetworkUnreachableError(err) {
		s.switchToFallback()
		conn, target = s.current()
		if target != nil {
			addr = target
		}
		return conn.WriteTo(p, addr)
	}
	return n, err
}

func (s *switchingPacketConn) Close() error {
	s.mu.Lock()
	s.closed = true
	if s.fallbackTmr != nil {
		s.fallbackTmr.Stop()
	}
	s.mu.Unlock()
	var err error
	if s.primary != nil {
		err = s.primary.Close()
	}
	if s.fallback != nil {
		_ = s.fallback.Close()
	}
	return err
}

func (s *switchingPacketConn) LocalAddr() net.Addr                { conn, _ := s.current(); return conn.LocalAddr() }
func (s *switchingPacketConn) SetDeadline(t time.Time) error      { conn, _ := s.current(); return conn.SetDeadline(t) }
func (s *switchingPacketConn) SetReadDeadline(t time.Time) error  { conn, _ := s.current(); return conn.SetReadDeadline(t) }
func (s *switchingPacketConn) SetWriteDeadline(t time.Time) error { conn, _ := s.current(); return conn.SetWriteDeadline(t) }

func isNetworkUnreachableError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "network is unreachable") || strings.Contains(msg, "no route to host")
}

func protectedDialer(protector SocketProtector) *net.Dialer {
	return &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if protector == nil {
				return nil
			}
			var ok bool
			_ = c.Control(func(fd uintptr) {
				ok = protector.Protect(int32(fd))
			})
			if !ok {
				return errors.New("socket protect rejected by host")
			}
			return nil
		},
	}
}

func listenProtectedUDP(network string, protector SocketProtector) (net.PacketConn, error) {
	lc := net.ListenConfig{
		Control: func(netw, addr string, c syscall.RawConn) error {
			if protector == nil {
				return nil
			}
			var ok bool
			_ = c.Control(func(fd uintptr) {
				ok = protector.Protect(int32(fd))
			})
			if !ok {
				return errors.New("socket protect rejected by host")
			}
			return nil
		},
	}
	pc, err := lc.ListenPacket(context.Background(), network, ":0")
	if err != nil {
		return nil, err
	}
	_ = udpbuffer.Grow(pc, 4*1024*1024)
	return pc, nil
}

func ensurePort(rawAddr, defaultPort string) string {
	addr := strings.TrimSpace(rawAddr)
	if addr == "" {
		return addr
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		return addr + ":" + defaultPort
	}
	if ip, err := netip.ParseAddr(addr); err == nil {
		if ip.Is6() {
			return "[" + addr + "]:" + defaultPort
		}
		return addr + ":" + defaultPort
	}
	return net.JoinHostPort(addr, defaultPort)
}

func udpNetworkForRemote(addr *net.UDPAddr) string {
	if addr != nil {
		if ip, ok := netip.AddrFromSlice(addr.IP); ok && ip.Unmap().Is6() {
			return "udp6"
		}
	}
	return "udp4"
}

func openUDPPacketConn(rawAddr string, observer DestinationObserver, protector SocketProtector) (net.PacketConn, net.Addr, error) {
	addrStr := strings.TrimSpace(rawAddr)
	if len(addrStr) >= 6 && strings.EqualFold(addrStr[:6], "udp://") {
		addrStr = addrStr[6:]
	}
	addrStr = ensurePort(addrStr, "53")
	udpAddr, err := net.ResolveUDPAddr("udp", addrStr)
	if err != nil {
		return nil, nil, err
	}
	if observer != nil && observer.CanReportDestination() {
		observer.OnDestination(udpAddr.String())
	}
	netw := udpNetworkForRemote(udpAddr)
	primary, err := listenProtectedUDP(netw, protector)
	if err != nil {
		return nil, nil, err
	}
	if netw == "udp6" {
		if fbConn, err := listenProtectedUDP("udp4", protector); err == nil {
			if fbAddr, err := net.ResolveUDPAddr("udp4", fallbackIPv4Resolvers[0]); err == nil {
				return newSwitchingPacketConn(primary, fbConn, udpAddr, fbAddr), udpAddr, nil
			}
			_ = fbConn.Close()
		}
	}
	return primary, udpAddr, nil
}

func parseResolverMode(dnsAddr string) (scheme string, target string, err error) {
	trimmed := strings.TrimSpace(dnsAddr)
	lower := strings.ToLower(trimmed)
	switch {
	case lower == "" || lower == "auto" || lower == "otomatis":
		return "udp", fallbackIPv4Resolvers[0], nil
	case strings.HasPrefix(lower, "https://"):
		return "doh", trimmed, nil
	case strings.HasPrefix(lower, "tls://"):
		return "dot", ensurePort(trimmed[len("tls://"):], "853"), nil
	case strings.HasPrefix(lower, "dot://"):
		return "dot", ensurePort(trimmed[len("dot://"):], "853"), nil
	case strings.HasPrefix(lower, "udp://"):
		return "udp", trimmed, nil
	case strings.Contains(lower, "://"):
		return "", "", fmt.Errorf("unsupported URL scheme %q", dnsAddr)
	default:
		return "udp", trimmed, nil
	}
}

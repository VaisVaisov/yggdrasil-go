// Package exitnode provides a gomobile binding for routing device traffic
// through a SOCKS5 proxy over Yggdrasil using sing-tun with a channel-based TUN.
package exitnode

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/proxy"
)

var (
	mu       sync.Mutex
	running  bool
	cancelFn context.CancelFunc
	theStack tun.Stack
	theTun   *chanTun
)

// chanTun implements tun.Tun via Go channels — no file descriptor needed.
// Kotlin feeds packets via SendPacket and reads responses via RecvPacket.
type chanTun struct {
	inCh   chan []byte
	outCh  chan []byte
	closed chan struct{}
}

func (t *chanTun) Read(p []byte) (int, error) {
	select {
	case <-t.closed:
		return 0, io.EOF
	case pkt := <-t.inCh:
		return copy(p, pkt), nil
	}
}

func (t *chanTun) Write(p []byte) (int, error) {
	cp := make([]byte, len(p))
	copy(cp, p)
	select {
	case <-t.closed:
		return 0, io.EOF
	case t.outCh <- cp:
		return len(p), nil
	default:
		// Drop if consumer is slow — TCP will retransmit.
		return len(p), nil
	}
}

func (t *chanTun) Name() (string, error)                   { return "exitnode", nil }
func (t *chanTun) Start() error                             { return nil }
func (t *chanTun) Close() error                             { close(t.closed); return nil }
func (t *chanTun) UpdateRouteOptions(_ tun.Options) error   { return nil }

type socks5Handler struct {
	dialer    proxy.Dialer
	proxyAddr string
	username  string
	password  string
}

func (h *socks5Handler) PrepareConnection(_ string, _ M.Socksaddr, _ M.Socksaddr, _ tun.DirectRouteContext, _ time.Duration) (tun.DirectRouteDestination, error) {
	return nil, nil
}

// dnsFallbackPool is tried in order when the requested DNS server fails.
var dnsFallbackPool = []string{"8.8.8.8:53", "1.1.1.1:53", "8.8.4.4:53", "1.0.0.1:53"}

// tryDNSviaTCP sends one DNS query to addr via TCP SOCKS5 CONNECT (RFC 1035).
// Returns the raw response payload or an error.
func (h *socks5Handler) tryDNSviaTCP(addr string, query []byte) ([]byte, error) {
	remote, err := h.dialer.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	defer remote.Close()

	length := []byte{byte(len(query) >> 8), byte(len(query))}
	if _, err = remote.Write(append(length, query...)); err != nil {
		return nil, err
	}
	var respLen [2]byte
	if _, err = io.ReadFull(remote, respLen[:]); err != nil {
		return nil, err
	}
	n := int(respLen[0])<<8 | int(respLen[1])
	resp := make([]byte, n)
	if _, err = io.ReadFull(remote, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// forwardDNSviaTCP reads one UDP DNS query from conn and forwards it via TCP
// SOCKS5 CONNECT. Tries the original destination up to 3 times, then falls
// back through dnsFallbackPool. Using TCP avoids UDP Associate setup latency.
func (h *socks5Handler) forwardDNSviaTCP(_ context.Context, conn N.PacketConn, dst M.Socksaddr) {
	pkt := buf.New()
	defer pkt.Release()
	if _, err := conn.ReadPacket(pkt); err != nil {
		log.Printf("exitnode: DNS ReadPacket error: %v", err)
		return
	}
	query := pkt.Bytes()

	// Build candidate list: original server (3 attempts) then fallback pool.
	candidates := []string{dst.String(), dst.String(), dst.String()}
	for _, fb := range dnsFallbackPool {
		if fb != dst.String() {
			candidates = append(candidates, fb)
		}
	}

	for _, addr := range candidates {
		resp, err := h.tryDNSviaTCP(addr, query)
		if err != nil {
			log.Printf("exitnode: DNS TCP failed dst=%s: %v", addr, err)
			continue
		}
		rpkt := buf.NewSize(len(resp))
		rpkt.Write(resp)
		if werr := conn.WritePacket(rpkt, dst); werr != nil {
			log.Printf("exitnode: DNS WritePacket error: %v", werr)
		}
		return
	}
	log.Printf("exitnode: DNS all candidates failed for %s", dst)
}

// NewConnectionEx forwards TCP through SOCKS5.
func (h *socks5Handler) NewConnectionEx(ctx context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer func() {
		conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()

	remote, err := h.dialer.Dial("tcp", destination.String())
	if err != nil {
		return
	}
	defer remote.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(remote, conn)
	}()
	io.Copy(conn, remote)
	<-done
}

// NewPacketConnectionEx forwards UDP through SOCKS5.
// DNS (port 53) is forwarded via TCP SOCKS5 CONNECT to avoid UDP Associate
// setup latency during Yggdrasil startup. Other UDP uses UDP Associate.
func (h *socks5Handler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, src M.Socksaddr, dst M.Socksaddr, onClose N.CloseHandlerFunc) {
	defer func() {
		conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()

	if dst.Port == 53 {
		h.forwardDNSviaTCP(ctx, conn, dst)
		return
	}

	ctrl, relayAddr, err := socks5UDPAssociate(h.proxyAddr, h.username, h.password)
	if err != nil {
		log.Printf("exitnode: UDP Associate failed: %v", err)
		return
	}
	defer ctrl.Close()

	network := "udp4"
	listenAddr := "0.0.0.0:0"
	if relayAddr.IP.To4() == nil {
		network = "udp6"
		listenAddr = "[::]:0"
	}
	udpConn, err := net.ListenPacket(network, listenAddr)
	if err != nil {
		log.Printf("exitnode: ListenPacket(%s) failed: %v", network, err)
		return
	}
	defer udpConn.Close()

	// TUN → SOCKS5 relay
	go func() {
		for {
			pkt := buf.New()
			dst, err := conn.ReadPacket(pkt)
			if err != nil {
				pkt.Release()
				return
			}
			wrapped := buildUDPPacket(dst, pkt.Bytes())
			pkt.Release()
			if _, werr := udpConn.WriteTo(wrapped, relayAddr); werr != nil {
				log.Printf("exitnode: WriteTo relay failed: %v", werr)
			}
		}
	}()

	// SOCKS5 relay → TUN
	raw := make([]byte, 65535)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		udpConn.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := udpConn.ReadFrom(raw)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			log.Printf("exitnode: ReadFrom relay error: %v", err)
			return
		}
		src, payload, err := parseUDPPacket(raw[:n])
		if err != nil {
			log.Printf("exitnode: parseUDPPacket error: %v", err)
			continue
		}
		pkt := buf.NewSize(len(payload))
		pkt.Write(payload)
		if werr := conn.WritePacket(pkt, src); werr != nil {
			log.Printf("exitnode: WritePacket error: %v", werr)
		}
	}
}

func socks5UDPAssociate(proxyAddr, username, password string) (net.Conn, *net.UDPAddr, error) {
	ctrl, err := (&net.Dialer{Timeout: 10 * time.Second}).Dial("tcp", proxyAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("socks5: dial: %w", err)
	}

	methods := []byte{0x00}
	if username != "" {
		methods = []byte{0x00, 0x02}
	}
	if _, err = ctrl.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		ctrl.Close()
		return nil, nil, fmt.Errorf("socks5: handshake: %w", err)
	}
	resp := make([]byte, 2)
	if _, err = io.ReadFull(ctrl, resp); err != nil {
		ctrl.Close()
		return nil, nil, fmt.Errorf("socks5: handshake: %w", err)
	}
	if resp[0] != 0x05 {
		ctrl.Close()
		return nil, nil, fmt.Errorf("socks5: bad version: %x", resp[0])
	}
	switch resp[1] {
	case 0x00:
		// no auth
	case 0x02:
		// RFC 1929 username/password auth
		auth := []byte{0x01, byte(len(username))}
		auth = append(auth, username...)
		auth = append(auth, byte(len(password)))
		auth = append(auth, password...)
		if _, err = ctrl.Write(auth); err != nil {
			ctrl.Close()
			return nil, nil, fmt.Errorf("socks5: auth write: %w", err)
		}
		authResp := make([]byte, 2)
		if _, err = io.ReadFull(ctrl, authResp); err != nil {
			ctrl.Close()
			return nil, nil, fmt.Errorf("socks5: auth reply: %w", err)
		}
		if authResp[0] != 0x01 || authResp[1] != 0x00 {
			ctrl.Close()
			return nil, nil, fmt.Errorf("socks5: auth failed: %x %x", authResp[0], authResp[1])
		}
	default:
		ctrl.Close()
		return nil, nil, fmt.Errorf("socks5: auth rejected: %x", resp[1])
	}

	// UDP ASSOCIATE with IPv6 bind address (ATYP=0x04, [::]:0)
	// so dante finds our IPv6 internal address and returns an IPv6 relay endpoint.
	if _, err = ctrl.Write([]byte{
		0x05, 0x03, 0x00, 0x04,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0x00, 0x00,
	}); err != nil {
		ctrl.Close()
		return nil, nil, fmt.Errorf("socks5: udp associate: %w", err)
	}
	hdr := make([]byte, 4)
	if _, err = io.ReadFull(ctrl, hdr); err != nil {
		ctrl.Close()
		return nil, nil, fmt.Errorf("socks5: udp associate reply: %w", err)
	}
	if hdr[1] != 0x00 {
		ctrl.Close()
		return nil, nil, fmt.Errorf("socks5: udp associate failed: code %d", hdr[1])
	}

	var relayAddr *net.UDPAddr
	switch hdr[3] {
	case 0x01:
		b := make([]byte, 6)
		if _, err = io.ReadFull(ctrl, b); err != nil {
			ctrl.Close()
			return nil, nil, err
		}
		relayAddr = &net.UDPAddr{IP: net.IP(b[:4]), Port: int(binary.BigEndian.Uint16(b[4:6]))}
	case 0x04:
		b := make([]byte, 18)
		if _, err = io.ReadFull(ctrl, b); err != nil {
			ctrl.Close()
			return nil, nil, err
		}
		relayAddr = &net.UDPAddr{IP: net.IP(b[:16]), Port: int(binary.BigEndian.Uint16(b[16:18]))}
	default:
		ctrl.Close()
		return nil, nil, fmt.Errorf("socks5: unsupported atyp %d in udp associate reply", hdr[3])
	}

	if relayAddr.IP.IsUnspecified() {
		host, _, splitErr := net.SplitHostPort(proxyAddr)
		if splitErr == nil {
			if ip := net.ParseIP(host); ip != nil {
				log.Printf("exitnode: relay IP was unspecified, substituting proxy host %s", ip)
				relayAddr.IP = ip
			}
		}
	}

	log.Printf("exitnode: UDP ASSOCIATE relay=%s", relayAddr)
	return ctrl, relayAddr, nil
}

func buildUDPPacket(dst M.Socksaddr, payload []byte) []byte {
	var pkt []byte
	pkt = append(pkt, 0x00, 0x00, 0x00)
	if dst.Addr.Is4() {
		pkt = append(pkt, 0x01)
		ip := dst.Addr.As4()
		pkt = append(pkt, ip[:]...)
	} else {
		pkt = append(pkt, 0x04)
		ip := dst.Addr.As16()
		pkt = append(pkt, ip[:]...)
	}
	pkt = append(pkt, byte(dst.Port>>8), byte(dst.Port))
	return append(pkt, payload...)
}

func parseUDPPacket(data []byte) (M.Socksaddr, []byte, error) {
	if len(data) < 10 {
		return M.Socksaddr{}, nil, fmt.Errorf("socks5 udp: packet too short")
	}
	switch data[3] {
	case 0x01:
		ip, _ := netip.AddrFromSlice(data[4:8])
		port := binary.BigEndian.Uint16(data[8:10])
		return M.SocksaddrFrom(ip.Unmap(), port), data[10:], nil
	case 0x04:
		if len(data) < 22 {
			return M.Socksaddr{}, nil, fmt.Errorf("socks5 udp: ipv6 packet too short")
		}
		ip, _ := netip.AddrFromSlice(data[4:20])
		port := binary.BigEndian.Uint16(data[20:22])
		return M.SocksaddrFrom(ip, port), data[22:], nil
	default:
		return M.Socksaddr{}, nil, fmt.Errorf("socks5 udp: unsupported atyp %d", data[3])
	}
}

// Start routes non-Yggdrasil traffic from SendPacket through a SOCKS5 proxy.
// tunIPv6 is the Yggdrasil IPv6 address of the TUN interface (e.g. "200:...").
// Yggdrasil traffic (200::/7) is handled by Kotlin directly via yggdrasil.sendBuffer.
// Start routes non-Yggdrasil traffic from SendPacket through a SOCKS5 proxy.
// username and password are optional — pass empty strings for no auth.
func Start(tunIPv6 string, gatewayAddr string, port int, mtu int, username string, password string) error {
	mu.Lock()
	defer mu.Unlock()

	if running {
		stopLocked()
	}

	proxyAddr := fmt.Sprintf("[%s]:%d", gatewayAddr, port)
	var auth *proxy.Auth
	if username != "" {
		auth = &proxy.Auth{User: username, Password: password}
	}
	dialer, err := proxy.SOCKS5("tcp", proxyAddr, auth, proxy.Direct)
	if err != nil {
		return fmt.Errorf("exitnode: socks5 dialer: %w", err)
	}

	tunAddr, err := netip.ParseAddr(tunIPv6)
	if err != nil {
		return fmt.Errorf("exitnode: parse tun ipv6 %q: %w", tunIPv6, err)
	}

	ct := &chanTun{
		inCh:   make(chan []byte, 256),
		outCh:  make(chan []byte, 256),
		closed: make(chan struct{}),
	}

	tunOptions := tun.Options{
		Inet4Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/30")},
		Inet6Address: []netip.Prefix{netip.PrefixFrom(tunAddr, 7)},
		MTU:          uint32(mtu),
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancelFn = cancel

	stack, err := tun.NewStack("system", tun.StackOptions{
		Context:    ctx,
		Tun:        ct,
		TunOptions: tunOptions,
		Handler:    &socks5Handler{dialer: dialer, proxyAddr: proxyAddr, username: username, password: password},
		UDPTimeout: 5 * time.Minute,
	})
	if err != nil {
		cancel()
		ct.Close()
		return fmt.Errorf("exitnode: create stack: %w", err)
	}

	if err := stack.Start(); err != nil {
		cancel()
		stack.Close()
		ct.Close()
		return fmt.Errorf("exitnode: start stack: %w", err)
	}

	theTun = ct
	theStack = stack
	running = true
	return nil
}

// SendPacket delivers an IP packet from Kotlin into the sing-tun stack.
// Call this for packets whose destination is NOT in 200::/7 (i.e. non-Yggdrasil traffic).
func SendPacket(data []byte) {
	mu.Lock()
	ct := theTun
	mu.Unlock()
	if ct == nil {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	select {
	case ct.inCh <- cp:
	case <-ct.closed:
	default:
		// Drop: consumer is busy; TCP retransmit will recover.
	}
}

// RecvPacket blocks until sing-tun produces a response packet for Kotlin to write into TUN.
// Returns nil when Stop() has been called.
func RecvPacket() []byte {
	mu.Lock()
	ct := theTun
	mu.Unlock()
	if ct == nil {
		return nil
	}
	select {
	case pkt := <-ct.outCh:
		return pkt
	case <-ct.closed:
		return nil
	}
}

func Stop() {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()
}

func stopLocked() {
	if !running {
		return
	}
	if cancelFn != nil {
		cancelFn()
		cancelFn = nil
	}
	if theStack != nil {
		theStack.Close()
		theStack = nil
	}
	if theTun != nil {
		theTun.Close()
		theTun = nil
	}
	running = false
}

func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return running
}

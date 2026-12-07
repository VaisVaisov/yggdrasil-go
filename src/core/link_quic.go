package core

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"syscall"
	"time"

	"github.com/Arceliar/phony"
	"github.com/quic-go/quic-go"
)

type linkQUIC struct {
	phony.Inbox
	*links
	tlsconfig  *tls.Config
	quicconfig *quic.Config
}

type linkQUICStream struct {
	*quic.Conn
	*quic.Stream
}

type linkQUICListener struct {
	*quic.Listener
	ch <-chan *linkQUICStream
}

func (l *linkQUICListener) Accept() (net.Conn, error) {
	qs := <-l.ch
	if qs == nil {
		return nil, context.Canceled
	}
	return qs, nil
}

func (l *links) newLinkQUIC() *linkQUIC {
	lt := &linkQUIC{
		links:     l,
		tlsconfig: l.core.config.tls.Clone(),
		quicconfig: &quic.Config{
			MaxIdleTimeout:  time.Minute,
			KeepAlivePeriod: time.Second * 20,
			TokenStore:      quic.NewLRUTokenStore(255, 255),
		},
	}
	return lt
}

// protectControl marks a socket so that it bypasses the VPN tunnel (Android
// VpnService.protect). It is a net.ListenConfig / net.Dialer Control function.
func (c *Core) protectControl(network, address string, rc syscall.RawConn) error {
	if p := c.protector; p != nil {
		_ = rc.Control(func(fd uintptr) {
			p.Protect(int64(fd))
		})
	}
	return nil
}

// dialQUIC opens a QUIC connection. With a protector the UDP socket is created
// here and protected: quic.DialAddr makes its own socket, which cannot be
// protected, so under a full-tunnel VPN it would be routed into the tunnel and
// the link would die a few seconds after its handshake.
func (l *linkQUIC) dialQUIC(ctx context.Context, ip net.IP, port int, tlsconfig *tls.Config) (*quic.Conn, func(), error) {
	if l.core.protector == nil {
		hostport := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
		qc, err := quic.DialAddr(ctx, hostport, tlsconfig, l.quicconfig)
		return qc, func() {}, err
	}
	network, laddr := "udp4", "0.0.0.0:0"
	if ip.To4() == nil {
		network, laddr = "udp6", "[::]:0"
	}
	lc := net.ListenConfig{Control: l.core.protectControl}
	pc, err := lc.ListenPacket(ctx, network, laddr)
	if err != nil {
		return nil, nil, err
	}
	tr := &quic.Transport{Conn: pc}
	cleanup := func() {
		_ = tr.Close()
		_ = pc.Close()
	}
	qc, err := tr.Dial(ctx, &net.UDPAddr{IP: ip, Port: port}, tlsconfig, l.quicconfig)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	// The socket lives as long as the connection.
	go func() {
		<-qc.Context().Done()
		cleanup()
	}()
	return qc, cleanup, nil
}

func (l *linkQUIC) dial(ctx context.Context, url *url.URL, info linkInfo, options linkOptions) (net.Conn, error) {
	tlsconfig := l.tlsconfig.Clone()
	return l.findSuitableIP(url, func(hostname string, ip net.IP, port int) (net.Conn, error) {
		tlsconfig.ServerName = hostname
		tlsconfig.MinVersion = tls.VersionTLS12
		tlsconfig.MaxVersion = tls.VersionTLS13
		qc, cleanup, err := l.dialQUIC(ctx, ip, port, l.tlsconfig)
		if err != nil {
			return nil, err
		}
		qs, err := qc.OpenStreamSync(ctx)
		if err != nil {
			_ = qc.CloseWithError(0, "")
			cleanup()
			return nil, err
		}
		return &linkQUICStream{
			Conn:   qc,
			Stream: qs,
		}, nil
	})
}

func (l *linkQUIC) listen(ctx context.Context, url *url.URL, _ string) (net.Listener, error) {
	ql, err := quic.ListenAddr(url.Host, l.tlsconfig, l.quicconfig)
	if err != nil {
		return nil, err
	}
	ch := make(chan *linkQUICStream)
	lql := &linkQUICListener{
		Listener: ql,
		ch:       ch,
	}
	go func() {
		for {
			qc, err := ql.Accept(ctx)
			switch err {
			case context.Canceled, context.DeadlineExceeded:
				ql.Close()
				fallthrough
			case quic.ErrServerClosed:
				return
			case nil:
				qs, err := qc.AcceptStream(ctx)
				if err != nil {
					_ = qc.CloseWithError(1, fmt.Sprintf("stream error: %s", err))
					continue
				}
				ch <- &linkQUICStream{
					Conn:   qc,
					Stream: qs,
				}
			}
		}
	}()
	return lql, nil
}

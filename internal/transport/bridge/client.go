// Package bridge carries the existing services over an optional HTTP/3 listener.
// The CONNECT authorities are selectors, never DNS names or dial targets.
package bridge

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/jEUGENEdev/vpn/internal/secure"
)

const (
	VPN = "vpn.invalid:443"
	SSH = "ssh.invalid:22"
)

type socketDial func(context.Context, string, string) (net.Conn, error)

// Use a connected UDP socket from the native dialer. Both protect() and
// interface binding must succeed before quic-go can transmit any packet.
type packets struct{ net.Conn }

func (p packets) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.RemoteAddr(), err
}
func (p packets) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr.String() != p.RemoteAddr().String() {
		return 0, errors.New("unexpected QUIC peer")
	}
	return p.Write(b)
}

func connect(ctx context.Context, dial socketDial, endpoint netip.AddrPort, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
	socket, err := dial(ctx, "udp", endpoint.String())
	if err != nil {
		return nil, err
	}
	conn, err := quic.Dial(ctx, packets{socket}, socket.RemoteAddr(), tc, qc)
	if err != nil {
		socket.Close()
		return nil, err
	}
	// quic.Dial doesn't own externally supplied packet connections.
	context.AfterFunc(conn.Context(), func() { socket.Close() })
	return conn, nil
}

func options() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout: 5 * time.Second, MaxIdleTimeout: 45 * time.Second,
		MaxIncomingStreams: -1, MaxIncomingUniStreams: 8,
		InitialPacketSize: 1200, DisablePathMTUDiscovery: true,
	}
}

// HTTPClient keeps the original origin, certificate verifier, redirect policy
// and overall timeout. Only the UDP destination port changes.
func HTTPClient(pin string, dial socketDial) *http.Client {
	h := secure.HTTPClient(pin)
	h.Transport = &http3.Transport{
		TLSClientConfig: h.Transport.(*http.Transport).TLSClientConfig,
		QUICConfig:      options(), MaxResponseHeaderBytes: 16384,
		Dial: func(ctx context.Context, addr string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			peer, err := netip.ParseAddrPort(addr)
			if err != nil || peer.Port() != 8443 || !peer.Addr().Is4() {
				return nil, errors.New("invalid HTTP/3 origin")
			}
			return connect(ctx, dial, netip.AddrPortFrom(peer.Addr(), 443), tc, qc)
		},
	}
	return h
}

type tunnel struct {
	*http3.RequestStream
	conn *quic.Conn
}

func (t *tunnel) LocalAddr() net.Addr  { return t.conn.LocalAddr() }
func (t *tunnel) RemoteAddr() net.Addr { return t.conn.RemoteAddr() }
func (t *tunnel) CloseWrite() error    { return t.RequestStream.Close() }
func (t *tunnel) Close() error         { return t.conn.CloseWithError(0, "") }

// Dial opens one CONNECT stream. The context governs establishment only.
// Never send the SSH gate key before TLS has authenticated the server.
func Dial(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), endpoint netip.AddrPort, pin, service, key string) (net.Conn, error) {
	if !endpoint.IsValid() || endpoint.Port() == 0 || pin == "" || !((service == VPN && key == "") || (service == SSH && key != "")) {
		return nil, errors.New("invalid HTTP/3 connection settings")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tc := secure.PinnedTLSConfig(pin)
	tc.NextProtos = []string{http3.NextProtoH3}
	qc := options()
	qc.KeepAlivePeriod = 15 * time.Second
	conn, err := connect(ctx, dial, endpoint, tc, qc)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.CloseWithError(0, "") })
	client := (&http3.Transport{DisableCompression: true, MaxResponseHeaderBytes: 16384}).NewClientConn(conn)
	stream, err := client.OpenRequestStream(ctx)
	if err == nil {
		req, _ := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+service, nil)
		if service == SSH {
			req.Header.Set("Proxy-Authorization", "Bearer "+key)
		}
		err = stream.SendRequestHeader(req)
	}
	if err == nil {
		var resp *http.Response
		resp, err = stream.ReadResponse()
		if err == nil && resp.StatusCode != http.StatusOK {
			err = errors.New("HTTP/3 connection refused")
		}
	}
	if !stop() {
		err = ctx.Err()
	}
	if err != nil {
		conn.CloseWithError(0, "")
		return nil, err
	}
	return &tunnel{stream, conn}, nil
}

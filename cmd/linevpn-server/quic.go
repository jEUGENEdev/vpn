package main

import (
	"net"
	"net/http"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/jEUGENEdev/vpn/internal/server"
	"github.com/jEUGENEdev/vpn/internal/transport/bridge"
)

type quicServer struct {
	*http3.Server
	listener *quic.Listener
	socket   net.PacketConn
}

func listenQUIC(address string, cfg server.Config, api *http.Server, vpnReady func() bool) (*quicServer, error) {
	if !cfg.QUICEnabled {
		return nil, nil
	}
	socket, err := net.ListenPacket("udp4", address)
	if err != nil {
		return nil, err
	}
	// Complete the handshake before accepting requests. Login, pairing and
	// administrative changes must never be accepted as replayable early data.
	listener, err := quic.Listen(socket, http3.ConfigureTLSConfig(api.TLSConfig), &quic.Config{
		Allow0RTT: false, HandshakeIdleTimeout: api.ReadHeaderTimeout, MaxIdleTimeout: api.IdleTimeout,
		InitialPacketSize: 1200, DisablePathMTUDiscovery: true,
		MaxIncomingStreams: 16, MaxIncomingUniStreams: 4,
		MaxStreamReceiveWindow: 2 << 20, MaxConnectionReceiveWindow: 4 << 20,
	})
	if err != nil {
		socket.Close()
		return nil, err
	}
	handler := bridge.Handler(api.Handler, cfg.Transport.Port, cfg.QUICSSHKeyHash)
	h3 := &http3.Server{
		MaxHeaderBytes: api.MaxHeaderBytes, IdleTimeout: api.IdleTimeout,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// A different process might own TCP/443 if Xray failed to bind.
			if r.Method == http.MethodConnect && r.Host == bridge.VPN && !vpnReady() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			handler.ServeHTTP(w, r)
		}),
	}
	return &quicServer{h3, listener, socket}, nil
}

// ServeListener leaves both the listener and its packet socket with the caller.
func (s *quicServer) Close() {
	s.Server.Close()
	s.listener.Close()
	s.socket.Close()
}

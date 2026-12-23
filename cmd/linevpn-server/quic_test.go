//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/apernet/quic-go/http3"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/server"
	"github.com/jEUGENEdev/vpn/internal/transport/bridge"
)

func TestQUICPublicListener(t *testing.T) {
	t.Run("private admin", func(t *testing.T) { testQUICPublicListener(t, false, http.StatusNotFound) })
	t.Run("public admin", func(t *testing.T) { testQUICPublicListener(t, true, http.StatusUnauthorized) })
}

func testQUICPublicListener(t *testing.T, publicAdmin bool, adminStatus int) {
	cfg := drillConfig(t, t.TempDir())
	cfg.Address, cfg.Transport.Listen = ":8443", "0.0.0.0"
	cfg.PublicAdmin = publicAdmin
	loader, err := secure.CertificateLoader(cfg.Cert, cfg.Key)
	drillOK(t, err)
	cert, err := loader(nil)
	drillOK(t, err)
	api := &http.Server{
		Handler:           (&server.Server{Config: cfg}).Handler(nil),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: loader},
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384,
	}
	down := func() bool { return false }
	if s, err := listenQUIC("127.0.0.1:0", cfg, api, down); err != nil || s != nil {
		t.Fatal("legacy configuration opened a UDP listener", err)
	}
	cfg.QUICEnabled = true
	drillOK(t, cfg.Validate())
	s, err := listenQUIC("127.0.0.1:0", cfg, api, down)
	drillOK(t, err)
	defer s.Close()
	addr := s.listener.Addr().String()
	if extra, err := listenQUIC(addr, cfg, api, down); err == nil {
		extra.Close()
		t.Fatal("ignored a UDP port conflict")
	}
	done := make(chan error, 1)
	go func() { done <- s.ServeListener(s.listener) }()
	transport := &http3.Transport{TLSClientConfig: secure.PinnedTLSConfig(secure.Pin(cert.Leaf))}
	defer transport.Close()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	for _, tc := range []struct {
		method, path, host string
		status             int
	}{
		{"GET", "/healthz", addr, http.StatusOK},
		{"GET", "/api/admin/accounts", "127.0.0.1:8444", adminStatus},
		{"CONNECT", "", bridge.VPN, http.StatusServiceUnavailable},
		{"CONNECT", "", bridge.SSH, http.StatusNotFound},
	} {
		req, err := http.NewRequest(tc.method, "https://"+addr+tc.path, nil)
		drillOK(t, err)
		req.Host = tc.host
		response, err := client.Do(req)
		drillOK(t, err)
		_, err = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		drillOK(t, err)
		if response.ProtoMajor != 3 || response.StatusCode != tc.status {
			t.Fatalf("%s %s: %s %d", tc.method, tc.path, response.Proto, response.StatusCode)
		}
	}
	drillOK(t, transport.Close())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	drillOK(t, s.Shutdown(ctx))
	select {
	case err := <-done:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("HTTP/3 listener failed to exit")
	}
	s.Close()
	reused, err := net.ListenPacket("udp4", addr)
	drillOK(t, err)
	reused.Close()
}

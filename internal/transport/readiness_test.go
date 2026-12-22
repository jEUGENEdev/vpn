package transport_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/server"
	"github.com/jEUGENEdev/vpn/internal/store"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

// TestAuthorizedXrayReadinessRecovery is a separate, authenticated data-plane
// check. No real account, production listener or external destination is used.
func TestAuthorizedXrayReadinessRecovery(t *testing.T) {
	target := httptest.NewUnstartedServer(http.NotFoundHandler())
	target.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	tcp, udp, hits := echoTargets(t)

	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	opts := transport.ServerOptions{
		Listen: "127.0.0.1", Port: free.Addr().(*net.TCPAddr).Port,
		PrivateKey: base64.RawURLEncoding.EncodeToString(key.Bytes()),
		PublicKey:  base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
		Target:     target.Listener.Addr().String(), SNI: "example.com", ShortID: "12ab34cd", Path: "/readiness",
	}
	free.Close()
	db, err := store.Initialize(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	token, active, old, oldApp := secure.Token(), secure.UUID(), secure.UUID(), secure.UUID()
	expires := time.Now().Add(time.Hour)
	if err := db.Update(func(s *store.State) error {
		s.Accounts["a"] = store.Account{Account: model.Account{ID: "a", Status: "active", Rules: []string{"127.0.0.1"}}}
		s.Devices["active"] = store.Device{Device: model.Device{AccountID: "a", ID: "active", Expires: expires}, Secret: active, Hash: secure.Hash(token)}
		s.Devices["old"] = store.Device{Device: model.Device{AccountID: "a", ID: "old", Expires: expires}, Secret: old, AppSecret: oldApp}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	transport.InstallDialer(&transport.Dialer{})
	var vpn transport.Runtime
	defer vpn.Close()
	var conflict atomic.Bool
	s, err := server.New(db, server.Config{Transport: opts}, secure.Token(), func(state store.State) error {
		current := opts
		if conflict.Load() {
			// A valid configuration that cannot bind its listener.
			current.Port = tcp.(*net.TCPAddr).Port
		}
		cfg := transport.ServerConfig(state, current, time.Now())
		// Permit only the loopback fixture in this test's Freedom outbound.
		type obj = map[string]any
		cfg["outbounds"].([]obj)[1]["settings"] = obj{"finalRules": []obj{{"action": "allow", "ip": []string{"127.0.0.1/32"}}}}
		return vpn.Apply(cfg)
	})
	if err != nil {
		t.Fatal(err)
	}
	s.TransportReady = vpn.Ready
	api := s.Handler(nil)
	status := func() int {
		w := httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
		return w.Code
	}
	waitReady := func() {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for code := status(); code != http.StatusOK; code = status() {
			if code != http.StatusServiceUnavailable || time.Now().After(deadline) {
				t.Fatalf("waiting for automatic recovery: readiness HTTP %d", code)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	probe := func(uuid string, allowed bool) {
		t.Helper()
		var client transport.Runtime
		defer client.Close()
		p := model.Profile{Server: opts.Listen, Port: opts.Port, UUID: uuid, SNI: opts.SNI, PublicKey: opts.PublicKey, ShortID: opts.ShortID, Path: opts.Path}
		if err := client.Apply(transport.ClientConfig(p)); err != nil {
			t.Fatal("cannot start test client")
		}
		for _, addr := range []net.Addr{tcp, udp} {
			before := hits.Load()
			timeout := 5 * time.Second
			if allowed {
				timeout = 30 * time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			conn, err := client.Dial(ctx, addr.Network(), addr.String())
			if err != nil {
				cancel()
				t.Fatalf("%s local dial failed", addr.Network())
			}
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			payload := secure.Token()
			buf := make([]byte, len(payload)+1)
			_, err = conn.Write([]byte(payload))
			var n int
			if err == nil {
				if addr.Network() == "udp" {
					n, err = conn.Read(buf)
				} else {
					n, err = io.ReadFull(conn, buf[:len(payload)])
				}
			}
			stop()
			conn.Close()
			cancel()
			if allowed && (err != nil || string(buf[:n]) != payload || hits.Load() <= before) {
				t.Fatalf("%s authenticated round trip failed (%T, %d target hits)", addr.Network(), err, hits.Load()-before)
			}
			if !allowed && (n != 0 || hits.Load() != before) {
				t.Fatalf("%s traffic reached the destination during denial", addr.Network())
			}
		}
	}

	if code := status(); code != http.StatusServiceUnavailable {
		t.Fatalf("readiness before startup returned %d", code)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.RunMaintenance(ctx)
	}()
	defer func() { cancel(); <-done }()
	waitReady()
	probe(active, true)
	probe(old, true)
	probe(oldApp, true)
	conflict.Store(true)
	req := httptest.NewRequest("POST", "/api/revoke", strings.NewReader(`{"id":"old"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("revoke during listener failure returned %d", w.Code)
	}
	if code := status(); code != http.StatusServiceUnavailable || vpn.Ready() {
		t.Fatalf("listener failure left readiness HTTP %d", code)
	}
	probe(active, false)
	conflict.Store(false)
	waitReady()
	probe(old, false)
	probe(oldApp, false)
	probe(active, true)
}

func echoTargets(t *testing.T) (net.Addr, net.Addr, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close() })
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, peer, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			udp.WriteTo(buf[:n], peer)
		}
	}()
	return tcp.Addr(), udp.LocalAddr(), &hits
}

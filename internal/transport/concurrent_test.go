package transport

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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/store"
)

// Verify that Xray propagates the authenticated context to the system dialer
// for both ordinary TCP and multiplexed UDP. A round trip alone can't show
// whether a later revocation can synchronously close the target socket.
func checkTrackedEgress(t *testing.T, server *Runtime, tcp, udp net.Addr) {
	t.Helper()
	server.mu.RLock()
	defer server.mu.RUnlock()
	d := server.sessions
	if d == nil {
		t.Fatal("server has no session dispatcher")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, email := range []string{"first", "first:apps", "second", "second:apps"} {
		var hasTCP, hasUDP bool
		for stream := range d.active[email] {
			stream.mu.Lock()
			for _, conn := range stream.sockets {
				peer := conn.RemoteAddr()
				switch peer.Network() {
				case "tcp":
					hasTCP = hasTCP || peer.String() == tcp.String()
				case "udp":
					hasUDP = hasUDP || peer.String() == udp.String()
				}
			}
			stream.mu.Unlock()
		}
		if !hasTCP || !hasUDP {
			t.Errorf("%s tracked target sockets: tcp=%t udp=%t", email, hasTCP, hasUDP)
		}
	}
}

func TestConcurrentDevicesSurviveEnrollment(t *testing.T) {
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ordinary HTTPS site")) }))
	target.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	var deniedHits atomic.Int32
	// A silent client timeout is insufficient: fail if any forbidden data
	// reached either local target, even if the return path was interrupted.
	record := func(b []byte) {
		for _, v := range b {
			if v == '!' {
				deniedHits.Add(1)
			}
		}
	}
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var buf [256]byte
				for {
					n, err := conn.Read(buf[:])
					if n > 0 {
						record(buf[:n])
						if _, e := conn.Write(buf[:n]); e != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		b := make([]byte, 65535)
		for {
			n, peer, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			record(b[:n])
			udp.WriteTo(b[:n], peer)
		}
	}()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	o := ServerOptions{Listen: "127.0.0.1", Port: port, PrivateKey: base64.RawURLEncoding.EncodeToString(key.Bytes()), PublicKey: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), SNI: "example.com", Target: target.Listener.Addr().String(), ShortID: "12ab34cd", Path: "/concurrent"}
	s := store.Empty()
	s.Accounts["a"] = store.Account{Account: model.Account{ID: "a", Status: "active", Rules: []string{"127.0.0.1"}}}
	device := func(id string) store.Device {
		return store.Device{Device: model.Device{ID: id, AccountID: "a", Expires: time.Now().Add(time.Hour)}, Secret: secure.UUID(), AppSecret: secure.UUID()}
	}
	s.Devices["first"] = device("first")
	InstallDialer(&Dialer{})
	var server Runtime
	defer server.Close()
	apply := func() {
		t.Helper()
		cfg := loopbackTestConfig(ServerConfig(s, o, time.Now()))
		if err := server.Apply(cfg); err != nil {
			t.Fatal(err)
		}
	}
	apply()
	instance := server.instance
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	var flows []net.Conn
	type endpoint struct {
		client           *Runtime
		network, address string
	}
	var endpoints []endpoint
	open := func(id string) {
		t.Helper()
		for _, uuid := range []string{s.Devices[id].Secret, s.Devices[id].AppSecret} {
			client := new(Runtime)
			t.Cleanup(func() { client.Close() })
			p := model.Profile{Server: "127.0.0.1", Port: port, UUID: uuid, SNI: o.SNI, PublicKey: o.PublicKey, ShortID: o.ShortID, Path: o.Path}
			cfg := ClientConfig(p)
			if err := client.Apply(cfg); err != nil {
				t.Fatal(err)
			}
			for network, address := range map[string]string{"tcp": tcp.Addr().String(), "udp": udp.LocalAddr().String()} {
				conn, err := client.Dial(ctx, network, address)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				flows = append(flows, conn)
				endpoints = append(endpoints, endpoint{client, network, address})
			}
		}
	}
	probe := func(stage string) {
		t.Helper()
		var wg sync.WaitGroup
		for i, conn := range flows {
			wg.Add(1)
			go func() {
				defer wg.Done()
				timer := time.AfterFunc(10*time.Second, func() { conn.Close() })
				defer timer.Stop()
				if _, err := conn.Write([]byte("media")); err != nil {
					t.Errorf("%s flow %d write: %v", stage, i, err)
					return
				}
				b := make([]byte, 5)
				if _, err := io.ReadFull(conn, b); err != nil || string(b) != "media" {
					t.Errorf("%s flow %d round trip: %q %v", stage, i, b, err)
				}
			}()
		}
		wg.Wait()
	}
	open("first")
	probe("before enrollment")
	if t.Failed() {
		return
	}
	account := store.Account{Account: model.Account{ID: "b", Status: "active", Rules: []string{"127.0.0.1"}}}
	s.Accounts["b"] = account
	b := device("second")
	b.AccountID = "b"
	s.Devices["second"] = b
	apply()
	if server.instance != instance {
		t.Fatal("enrolling another device restarted active transport")
	}
	open("second")
	probe("after enrollment") // Both devices, both credentials, TCP and UDP remain usable together.
	checkTrackedEgress(t, &server, tcp.Addr(), udp.LocalAddr())
	apply()
	if server.instance != instance {
		t.Fatal("unchanged state restarted transport")
	}
	probe("after no-op")

	if t.Failed() {
		return
	}
	// Keep the first four streams alive throughout. Re-provision the second
	// device between independent policy transitions; never reopen A for it.
	for step, stage := range []string{"disable app", "narrow address", "rotate", "expire", "revoke", "delete"} {
		if step > 0 {
			for _, conn := range flows[4:] {
				conn.Close()
			}
			flows, endpoints = flows[:4], endpoints[:4]
			b.Secret, b.AppSecret = secure.UUID(), secure.UUID()
			s.Devices["second"] = b
			s.Accounts["b"] = account
			apply()
			open("second")
			probe("before " + stage)
			if t.Failed() {
				return
			}
		}
		changed := b
		switch stage {
		case "disable app":
			changed.AppSecret = ""
		case "narrow address":
			narrowed := account
			narrowed.Rules = []string{"127.0.0.2"}
			s.Accounts["b"] = narrowed
		case "rotate":
			changed.Secret, changed.AppSecret = secure.UUID(), secure.UUID()
		case "expire":
			changed.Expires = time.Now().Add(-time.Minute)
		case "revoke":
			changed.Revoked = true
		}
		if stage == "delete" {
			delete(s.Devices, "second")
		} else {
			s.Devices["second"] = changed
		}
		apply()
		var wg sync.WaitGroup
		for i, ep := range endpoints {
			allowed := i < 4 || (stage == "disable app" && i < 6) || (stage == "narrow address" && i >= 6)
			for _, fresh := range []bool{false, true} {
				wg.Go(func() {
					conn := flows[i]
					if fresh {
						var err error
						conn, err = ep.client.Dial(ctx, ep.network, ep.address)
						if err != nil {
							if allowed {
								t.Errorf("%s flow %d fresh: %v", stage, i, err)
							}
							return
						}
						defer conn.Close()
					}
					if allowed {
						if err := mediaRoundTrip(conn, "still-authorized", ep.network == "udp"); err != nil {
							t.Errorf("%s flow %d fresh=%t: %v", stage, i, fresh, err)
						}
						return
					}
					timer := time.AfterFunc(4*time.Second, func() { conn.Close() })
					_, err := conn.Write([]byte("!"))
					if err == nil {
						var buf [8]byte
						var n int
						n, err = conn.Read(buf[:])
						if n != 0 {
							t.Errorf("%s flow %d returned revoked bytes", stage, i)
						}
					}
					if !timer.Stop() && !fresh {
						t.Errorf("%s flow %d: existing session did not terminate", stage, i)
					}
				})
			}
		}
		wg.Wait()
		if deniedHits.Load() != 0 {
			t.Fatalf("%s: revoked data reached a target", stage)
		}
		if server.instance != instance {
			t.Fatalf("%s restarted unrelated sessions", stage)
		}
		if t.Failed() {
			return
		}
		t.Logf("%s: verified all eight original and eight fresh paths", stage)
	}
	// A failed replacement must never leave the old credentials enabled.
	if err := server.Apply(obj{"inbounds": "invalid"}); err == nil || server.instance != nil {
		t.Fatal("failed update retained the previous server")
	}
	for i, conn := range flows[:4] {
		timer := time.AfterFunc(4*time.Second, func() { conn.Close() })
		_, writeErr := conn.Write([]byte("!"))
		if writeErr == nil {
			if n, _ := conn.Read(make([]byte, 8)); n != 0 {
				t.Errorf("failed update left accepted flow %d usable", i)
			}
		}
		if !timer.Stop() {
			t.Errorf("accepted flow %d did not terminate on failed update", i)
		}
	}
	if deniedHits.Load() != 0 {
		t.Fatal("data reached a target after the failed update")
	}

}

package transport

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/store"
	"github.com/jEUGENEdev/vpn/internal/transport/bridge"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Exercises actual Xray VLESS + XHTTP + REALITY sockets, not a mocked proxy.
func TestREALITYXHTTPRoundTripAndDeny(t *testing.T) {
	for _, destinationIP := range []string{"127.0.0.1", "::1"} {
		t.Run(destinationIP, func(t *testing.T) { realityRoundTripAndDeny(t, destinationIP, false) })
	}
}

func TestREALITYOverHTTP3(t *testing.T) {
	realityRoundTripAndDeny(t, "127.0.0.1", true)
}

func realityRoundTripAndDeny(t *testing.T, destinationIP string, useQUIC bool) {
	originHeaders := make(chan http.Header, 1)
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/transparent-origin" {
			originHeaders <- r.Header.Clone()
		}
		w.Write([]byte("ordinary HTTPS site"))
	}))
	target.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	echo, e := net.Listen("tcp", net.JoinHostPort(destinationIP, "0"))
	if e != nil {
		t.Fatal(e)
	}
	defer echo.Close()
	var hits atomic.Int32
	go func() {
		for {
			c, e := echo.Accept()
			if e != nil {
				return
			}
			hits.Add(1)
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	free, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()
	key, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pub := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	secret := base64.RawURLEncoding.EncodeToString(key.Bytes())
	uuid := secure.UUID()
	o := ServerOptions{Listen: "127.0.0.1", Port: port, PrivateKey: secret, PublicKey: pub, SNI: "example.com", Target: target.Listener.Addr().String(), ShortID: "12ab34cd", Path: "/test-xhttp"}
	st := store.Empty()
	approved := []string{"127.0.0.1"}
	if destinationIP != "127.0.0.1" {
		approved = append(approved, destinationIP)
	}
	st.Accounts["a"] = store.Account{Account: model.Account{ID: "a", Status: "active", Rules: approved}}
	st.Devices["d"] = store.Device{Device: model.Device{ID: "d", AccountID: "a", Expires: time.Now().Add(time.Hour)}, Secret: uuid, AppSecret: secure.UUID()}
	InstallDialer(&Dialer{})
	var server, client, appClient Runtime
	defer server.Close()
	defer client.Close()
	defer appClient.Close()
	if e = server.Apply(loopbackTestConfig(ServerConfig(st, o, time.Now()))); e != nil {
		t.Fatal(e)
	}
	p := model.Profile{Server: "127.0.0.1", Port: port, UUID: uuid, SNI: o.SNI, PublicKey: pub, ShortID: o.ShortID, Path: o.Path}
	clientConfig := ClientConfig
	if useQUIC {
		// The externally reachable port is UDP only. Xray still owns its
		// original TCP port inside the server.
		socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		if socket.LocalAddr().(*net.UDPAddr).Port == port {
			// Keep the first UDP reservation until the second is bound.
			socket, err = net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
		}
		serverH3 := &http3.Server{
			Handler:    bridge.Handler(http.NotFoundHandler(), port, ""),
			TLSConfig:  target.TLS.Clone(),
			QUICConfig: &quic.Config{Allow0RTT: false},
		}
		defer serverH3.Close()
		go serverH3.Serve(socket)
		p.Port = socket.LocalAddr().(*net.UDPAddr).Port
		clientConfig = func(p model.Profile) obj { return QUICClientConfig(p, secure.Pin(target.Certificate())) }
	}
	if e = client.Apply(clientConfig(p)); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, e := client.Dial(ctx, "tcp", echo.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	go func() { <-ctx.Done(); conn.Close() }()
	if _, e = conn.Write([]byte("round-trip")); e != nil {
		t.Fatal(e)
	}
	reply := make([]byte, 10)
	if _, e = io.ReadFull(conn, reply); e != nil {
		t.Fatal(e)
	}
	if string(reply) != "round-trip" {
		t.Fatal(string(reply))
	}
	// The original application's TLS session terminates at the origin. The
	// outer REALITY fingerprint and XHTTP headers must not reach that origin.
	originTransport := &http.Transport{DialContext: client.Dial, TLSClientConfig: target.Client().Transport.(*http.Transport).TLSClientConfig.Clone(), ForceAttemptHTTP2: true}
	defer originTransport.CloseIdleConnections()
	originClient := &http.Client{Transport: originTransport, Timeout: 5 * time.Second}
	req, _ := http.NewRequestWithContext(ctx, "GET", target.URL+"/transparent-origin", nil)
	req.Header.Set("User-Agent", "original-application/1.0")
	req.Header.Set("X-Application-Value", "unchanged")
	resp, err := originClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != "ordinary HTTPS site" {
		t.Fatal("origin response changed", err)
	}
	if resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, target.Certificate().Raw) {
		t.Fatal("TLS did not authenticate the original site")
	}
	headers := <-originHeaders
	if headers.Get("User-Agent") != "original-application/1.0" || headers.Get("X-Application-Value") != "unchanged" {
		t.Fatal("application headers changed")
	}
	for _, name := range []string{"Forwarded", "X-Forwarded-For", "Via", "Proxy-Authorization", "X-LineVPN-Profile"} {
		if headers.Get(name) != "" {
			t.Fatalf("origin received proxy marker %s", name)
		}
	}
	udpEcho, e := net.ListenPacket("udp", net.JoinHostPort(destinationIP, "0"))
	if e != nil {
		t.Fatal(e)
	}
	defer udpEcho.Close()
	go func() {
		b := make([]byte, 65535)
		for {
			n, address, e := udpEcho.ReadFrom(b)
			if e != nil {
				return
			}
			udpEcho.WriteTo(b[:n], address)
		}
	}()
	udp, e := client.Dial(ctx, "udp", udpEcho.LocalAddr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	udpTimer := time.AfterFunc(5*time.Second, func() { udp.Close() })
	defer udpTimer.Stop()
	for _, size := range []int{7, 1300, 3000} {
		payload := bytes.Repeat([]byte{byte(size)}, size)
		if _, e = udp.Write(payload); e != nil {
			t.Fatal(e)
		}
		response := make([]byte, 65535)
		n, e := udp.Read(response)
		if e != nil || !bytes.Equal(payload, response[:n]) {
			t.Fatalf("UDP datagram size %d: got %d bytes: %v", size, n, e)
		}
	}
	if !udpTimer.Stop() {
		t.Fatal("initial UDP exchange exceeded its deadline")
	}
	// Enrolling another device used to close both streams on the first one.
	original := server.instance
	st.Devices["second"] = store.Device{Device: model.Device{ID: "second", AccountID: "a", Expires: time.Now().Add(time.Hour)}, Secret: secure.UUID()}
	if e = server.Apply(loopbackTestConfig(ServerConfig(st, o, time.Now()))); e != nil {
		t.Fatal(e)
	}
	if server.instance != original {
		t.Fatal("enrolling a second device restarted every active tunnel")
	}
	var second Runtime
	defer second.Close()
	secondProfile := p
	secondProfile.UUID = st.Devices["second"].Secret
	if e = second.Apply(clientConfig(secondProfile)); e != nil {
		t.Fatal(e)
	}
	secondTCP, e := second.Dial(ctx, "tcp", echo.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer secondTCP.Close()
	secondUDP, e := second.Dial(ctx, "udp", udpEcho.LocalAddr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer secondUDP.Close()
	// No-op API retries, app trust, and additive domain/IP approvals must also
	// leave already authenticated streams on both devices running.
	for step := 0; step < 3; step++ {
		if step == 1 {
			d := st.Devices["second"]
			d.AppSecret = secure.UUID()
			st.Devices["second"] = d
		}
		if step == 2 {
			a := st.Accounts["a"]
			a.Rules = append(a.Rules, "127.0.0.2", "media.example.com")
			st.Accounts["a"] = a
		}
		if e = server.Apply(loopbackTestConfig(ServerConfig(st, o, time.Now()))); e != nil {
			t.Fatal(e)
		}
		if server.instance != original {
			t.Fatal("additive permission change restarted active devices")
		}
		results := make(chan error, 4)
		for i, stream := range []net.Conn{conn, udp, secondTCP, secondUDP} {
			go func() {
				results <- mediaRoundTrip(stream, fmt.Sprintf("device-media-%d-%d", step, i), i%2 == 1)
			}()
		}
		for range 4 {
			if err := <-results; err != nil {
				t.Fatal(err)
			}
		}
	}
	conn.Close()
	udp.Close()
	secondTCP.Close()
	secondUDP.Close()
	a := st.Accounts["a"]
	a.Rules = nil
	st.Accounts["a"] = a
	if e = server.Apply(loopbackTestConfig(ServerConfig(st, o, time.Now()))); e != nil {
		t.Fatal(e)
	}
	client.Close()
	if e = client.Apply(clientConfig(p)); e != nil {
		t.Fatal(e)
	}
	before := hits.Load()
	blocked, e := client.Dial(ctx, "tcp", echo.Addr().String())
	if e == nil {
		timer := time.AfterFunc(3*time.Second, func() { blocked.Close() })
		blocked.Write([]byte("must-not-pass"))
		n, _ := blocked.Read(make([]byte, 20))
		timer.Stop()
		blocked.Close()
		if n != 0 || hits.Load() != before {
			t.Fatal("server routed an unapproved destination")
		}
	}
	p.UUID = st.Devices["d"].AppSecret
	if e = appClient.Apply(clientConfig(p)); e != nil {
		t.Fatal(e)
	}
	trusted, e := appClient.Dial(ctx, "tcp", echo.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	timer := time.AfterFunc(5*time.Second, func() { trusted.Close() })
	trusted.Write([]byte("trusted-app"))
	reply = make([]byte, len("trusted-app"))
	_, e = io.ReadFull(trusted, reply)
	timer.Stop()
	defer trusted.Close()
	if e != nil || string(reply) != "trusted-app" {
		t.Fatalf("trusted app tunnel failed for a destination outside address rules: %q %v", reply, e)
	}
	trustedUDP, e := appClient.Dial(ctx, "udp", udpEcho.LocalAddr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer trustedUDP.Close()
	udpDeadline := time.AfterFunc(5*time.Second, func() { trustedUDP.Close() })
	trustedUDP.Write([]byte("before-delete"))
	udpReply := make([]byte, 64)
	nUDP, e := trustedUDP.Read(udpReply)
	if e != nil || string(udpReply[:nUDP]) != "before-delete" {
		t.Fatal("trusted UDP probe failed", e)
	}
	udpDeadline.Stop()
	// Keep address rules permitted: denial below must come from deletion.
	a.Rules = approved
	st.Accounts["a"] = a
	delete(st.Devices, "d")
	if e = server.Apply(loopbackTestConfig(ServerConfig(st, o, time.Now()))); e != nil {
		t.Fatal(e)
	}
	closeTimer := time.AfterFunc(3*time.Second, func() { trusted.Close() })
	trusted.Write([]byte("after-deletion"))
	n, _ := trusted.Read(make([]byte, 32))
	closeTimer.Stop()
	if n != 0 {
		t.Fatal("existing trusted flow survived device deletion")
	}
	udpDeadline = time.AfterFunc(3*time.Second, func() { trustedUDP.Close() })
	trustedUDP.Write([]byte("after-delete"))
	nUDP, _ = trustedUDP.Read(udpReply)
	udpDeadline.Stop()
	if nUDP != 0 {
		t.Fatal("existing trusted UDP flow survived deletion")
	}
	appClient.Close()
	if e = appClient.Apply(clientConfig(p)); e != nil {
		t.Fatal(e)
	}
	before = hits.Load()
	blocked, e = appClient.Dial(ctx, "tcp", echo.Addr().String())
	if e == nil {
		timer := time.AfterFunc(3*time.Second, func() { blocked.Close() })
		blocked.Write([]byte("revoked-app"))
		n, _ := blocked.Read(make([]byte, 20))
		timer.Stop()
		blocked.Close()
		if n != 0 || hits.Load() != before {
			t.Fatal("deleted device retained its app tunnel")
		}
	}
	p.UUID = uuid
	if e = client.Apply(clientConfig(p)); e != nil {
		t.Fatal(e)
	}
	before = hits.Load()
	blocked, e = client.Dial(ctx, "tcp", echo.Addr().String())
	if e == nil {
		timer := time.AfterFunc(3*time.Second, func() { blocked.Close() })
		blocked.Write([]byte("deleted-address-key"))
		n, _ := blocked.Read(make([]byte, 32))
		timer.Stop()
		blocked.Close()
		if n != 0 || hits.Load() != before {
			t.Fatal("deleted device retained address tunnel")
		}
	}

}

// Xray 26.11 blocks private destinations in Freedom by default. Only this local
// transport test overrides that guard; production retains it and PublicOnly.
func loopbackTestConfig(c obj) obj {
	c["outbounds"].([]obj)[1]["settings"] = obj{"finalRules": []obj{{"action": "allow", "ip": []string{"127.0.0.1/32", "::1/128"}}}}
	return c
}

// Bound failures even when an Xray connection does not implement deadlines.
func mediaRoundTrip(conn net.Conn, payload string, udp bool) error {
	timer := time.AfterFunc(3*time.Second, func() { conn.Close() })
	defer timer.Stop()
	if _, err := conn.Write([]byte(payload)); err != nil {
		return err
	}
	response := make([]byte, len(payload))
	var n int
	var err error
	if udp {
		n, err = conn.Read(response)
	} else {
		n, err = io.ReadFull(conn, response)
	}
	if err != nil || string(response[:n]) != payload {
		return fmt.Errorf("simultaneous media round trip: %q: %w", response[:n], err)
	}
	return nil
}

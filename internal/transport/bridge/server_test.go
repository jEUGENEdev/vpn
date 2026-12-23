package bridge

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/jEUGENEdev/vpn/internal/secure"
)

type bridgeRecorder struct {
	*httptest.ResponseRecorder
	read, write time.Time
}

func (w *bridgeRecorder) SetReadDeadline(t time.Time) error  { w.read = t; return nil }
func (w *bridgeRecorder) SetWriteDeadline(t time.Time) error { w.write = t; return nil }
func (w *bridgeRecorder) HTTPStream() *http3.Stream          { panic("took stream before a successful dial") }

func TestHTTP3ConnectTargets(t *testing.T) {
	key := secure.Token()
	hash, auth := secure.Hash(key), "Bearer "+key
	badKey := strings.Repeat("!", 43)
	for _, test := range []struct {
		name, host, hash, credentials string
		vpnPort                       int
		want                          string
	}{
		{"Xray", "vpn.invalid:443", "", "", 34433, "127.0.0.1:34433"},
		{"disabled", "vpn.invalid:443", "", "", 0, ""},
		{"wrong port", "vpn.invalid:8444", hash, auth, 443, ""},
		{"admin as Xray", "vpn.invalid:443", hash, auth, 8444, ""},
		{"SSH as Xray", "vpn.invalid:443", "", "", 22, ""},
		{"admin", "127.0.0.1:8444", hash, auth, 443, ""},
		{"arbitrary target", "example.org:443", hash, auth, 443, ""},
		{"disabled SSH", "ssh.invalid:22", "", auth, 443, ""},
		{"missing SSH key", "ssh.invalid:22", hash, "", 443, ""},
		{"wrong SSH key", "ssh.invalid:22", hash, "Bearer " + secure.Token(), 443, ""},
		{"bad SSH encoding", "ssh.invalid:22", secure.Hash(badKey), "Bearer " + badKey, 443, ""},
		{"SSH", "ssh.invalid:22", hash, auth, 443, "127.0.0.1:22"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var dialed string
			h := Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("CONNECT reached API") }), test.vpnPort, test.hash).(*serverHandler)
			h.dial = func(_ context.Context, network, addr string) (net.Conn, error) {
				if network != "tcp" || dialed != "" {
					t.Fatal("unexpected dial")
				}
				dialed = addr
				return nil, errors.New("synthetic private error")
			}
			r := httptest.NewRequest(http.MethodConnect, test.host, nil)
			r.ProtoMajor, r.Proto = 3, "HTTP/3.0"
			if test.credentials != "" {
				r.Header.Set("Proxy-Authorization", test.credentials)
			}
			r.Header.Set("Authorization", auth)
			r.Header.Set("X-Forwarded-Host", "127.0.0.1:8444")
			check := func(want string) {
				t.Helper()
				dialed = ""
				w := &bridgeRecorder{ResponseRecorder: httptest.NewRecorder()}
				h.ServeHTTP(w, r)
				code := http.StatusNotFound
				if want != "" {
					code = http.StatusBadGateway
				}
				if dialed != want || w.Code != code || strings.Contains(w.Body.String(), key) || strings.Contains(w.Body.String(), "synthetic") {
					t.Fatalf("unexpected dial %q, HTTP %d", dialed, w.Code)
				}
			}
			check(test.want)
			r.ProtoMajor, r.Proto = 2, "HTTP/2.0"
			check("")
			r.ProtoMajor, r.Proto = 3, "webtransport"
			check("")
			if test.host == "ssh.invalid:22" {
				r.Proto = "HTTP/3.0"
				r.Header.Add("Proxy-Authorization", "Bearer "+secure.Token())
				check("")
			}
		})
	}
}

func TestHTTP3APIPreservesRequestAndBoundsIO(t *testing.T) {
	r := httptest.NewRequest("GET", "https://example.test/api/sync", nil)
	r.ProtoMajor, r.Proto = 3, "HTTP/3.0"
	r.RemoteAddr = "192.0.2.1:3210"
	w := &bridgeRecorder{ResponseRecorder: httptest.NewRecorder()}
	start := time.Now()
	h := Handler(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.RemoteAddr != "192.0.2.1:3210" || req.URL.Path != "/api/sync" {
			t.Fatal("API request changed")
		}
		w.WriteHeader(http.StatusUnauthorized)
	}), 443, "")
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || w.read.Before(start.Add(20*time.Second)) || w.read.After(time.Now().Add(20*time.Second)) || w.write.Before(start.Add(30*time.Second)) || w.write.After(time.Now().Add(30*time.Second)) {
		t.Fatal("API status or I/O deadlines changed")
	}
}

func TestSSHBridgeHalfCloseAndCancel(t *testing.T) {
	// Replace only the fixed SSH backend. Use a real HTTP/3 stream for
	// authentication, capacity, TCP half-close, and client cancellation.
	ssh, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ssh.Close()
	key := secure.Token()
	h := Handler(http.NotFoundHandler(), 0, secure.Hash(key)).(*serverHandler)
	h.sshSlots = make(chan struct{}, 1)
	h.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "127.0.0.1:22" || network != "tcp" {
			return nil, errors.New("unexpected backend")
		}
		return (&net.Dialer{}).DialContext(ctx, network, ssh.Addr().String())
	}

	origin := httptest.NewTLSServer(http.NotFoundHandler())
	defer origin.Close()
	packet, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	server := &http3.Server{TLSConfig: origin.TLS.Clone(), Handler: h, QUICConfig: &quic.Config{}}
	done := make(chan error, 1)
	go func() { done <- server.Serve(packet) }()
	defer func() {
		server.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	}()
	endpoint := packet.LocalAddr().(*net.UDPAddr).AddrPort()
	dial := func() (net.Conn, error) {
		return Dial(t.Context(), (&net.Dialer{}).DialContext, endpoint, secure.Pin(origin.Certificate()), SSH, key)
	}
	open := func() (net.Conn, *net.TCPConn) {
		t.Helper()
		stream, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { stream.Close() })
		deadline := time.Now().Add(4 * time.Second)
		ssh.SetDeadline(deadline)
		peer, err := ssh.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { peer.Close() })
		peer.SetDeadline(deadline)
		stream.SetDeadline(deadline)
		return stream, peer
	}
	stream, peer := open()
	if extra, err := dial(); err == nil {
		extra.Close()
		t.Fatal("connection limit ignored")
	}
	if _, err := io.WriteString(stream, "payload"); err != nil {
		t.Fatal(err)
	}
	if err := stream.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(peer); err != nil || string(b) != "payload" {
		t.Fatal("TCP peer missed request or EOF", err)
	}
	if _, err := io.WriteString(peer, "response"); err != nil {
		t.Fatal(err)
	}
	peer.Close()
	if b, err := io.ReadAll(stream); err != nil || string(b) != "response" {
		t.Fatal("client missed response after FIN", err)
	}
	waitFree := func() {
		t.Helper()
		until := time.Now().Add(2 * time.Second)
		for len(h.sshSlots) != 0 {
			if time.Now().After(until) {
				t.Fatal("SSH slot not released")
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitFree()
	stream2, peer2 := open()
	stream2.Close()
	if _, err := peer2.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("cancelled SSH did not close upstream", err)
	}
	waitFree()
}

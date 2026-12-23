package bridge

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/jEUGENEdev/vpn/internal/secure"
)

func TestHTTP3APIPinOriginAndRedirect(t *testing.T) {
	origin := httptest.NewTLSServer(http.NotFoundHandler())
	defer origin.Close()
	pin := secure.Pin(origin.Certificate())
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	var calls atomic.Int32
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.ProtoMajor != 3 || r.Host != "127.0.0.1:8443" || r.TLS == nil || r.TLS.DidResume || r.Method != "POST" {
			t.Error("HTTP/3 origin or method changed")
		}
		b, err := io.ReadAll(r.Body)
		if err != nil || string(b) != "sample" {
			t.Error("request body missing", err)
		}
		switch r.URL.Path {
		case "/sync":
			w.WriteHeader(http.StatusUnauthorized)
		case "/redirect":
			http.Redirect(w, r, "/never", http.StatusTemporaryRedirect)
		default:
			t.Error("followed redirect or forwarded CONNECT")
		}
	})
	srv := &http3.Server{Handler: Handler(api, 0, ""), TLSConfig: origin.TLS.Clone(), QUICConfig: &quic.Config{Allow0RTT: false}}
	defer srv.Close()
	go srv.Serve(packet)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "udp" || addr != "127.0.0.1:443" {
			return nil, errors.New("unexpected socket")
		}
		return (&net.Dialer{}).DialContext(ctx, network, packet.LocalAddr().String())
	}
	post := func(pin, path string) (int, error) {
		h := HTTPClient(pin, dial)
		defer h.CloseIdleConnections()
		h.Timeout = 3 * time.Second
		resp, err := h.Post("https://127.0.0.1:8443"+path, "application/json", strings.NewReader("sample"))
		if resp != nil {
			resp.Body.Close()
			return resp.StatusCode, err
		}
		return 0, err
	}
	for _, wrong := range []string{"", secure.Token()} {
		if status, err := post(wrong, "/sync"); status != 0 || err == nil {
			t.Fatal("API accepted a mismatched pin")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("sent API body before authenticating server")
	}
	if code, err := post(pin, "/sync"); code != 401 || err != nil {
		t.Fatal("lost revocation status", code, err)
	}
	if code, err := post(pin, "/redirect"); code != 307 || !errors.Is(err, secure.ErrRedirect) {
		t.Fatal("redirect policy changed", code, err)
	}
	if calls.Load() != 2 {
		t.Fatal("replayed a request")
	}
}

func TestHTTP3ConnectCancelDoesNotRetryTCP(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	endpoint := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls atomic.Int32
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		calls.Add(1)
		if network != "udp" || addr != endpoint.String() {
			return nil, errors.New("unexpected dial")
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	done := make(chan error, 1)
	go func() {
		c, err := Dial(ctx, dial, endpoint, secure.Token(), VPN, "")
		if c != nil {
			c.Close()
		}
		done <- err
	}()
	socket.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := socket.ReadFrom(make([]byte, 1500)); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil || calls.Load() != 1 {
			t.Fatal("cancellation did not stop the dial")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP/3 handshake did not stop")
	}
}

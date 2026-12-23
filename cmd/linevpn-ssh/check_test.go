package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/jEUGENEdev/vpn/internal/secure"
)

func TestCheckComparesBothPathsWithoutCredentials(t *testing.T) {
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/readyz" || r.Header.Get("Authorization")+r.Header.Get("X-LineVPN-Profile")+r.Header.Get("Proxy-Authorization") != "" {
			t.Error("unexpected request")
		}
		if r.ProtoMajor == 3 {
			w.Write([]byte(`{"ok":true}`))
			return
		}
		w.WriteHeader(503)
	})
	tcp := httptest.NewTLSServer(api)
	defer tcp.Close()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	srv := &http3.Server{Handler: api, TLSConfig: tcp.TLS.Clone(), QUICConfig: &quic.Config{}}
	defer srv.Close()
	go srv.Serve(socket)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		var endpoint string
		switch network + " " + addr {
		case "tcp 192.0.2.1:8443":
			endpoint = tcp.Listener.Addr().String()
		case "udp 192.0.2.1:443":
			endpoint = socket.LocalAddr().String()
		default:
			return nil, errors.New("unexpected connection")
		}
		return (&net.Dialer{}).DialContext(ctx, network, endpoint)
	}
	for _, ok := range []bool{false, true} {
		pin := secure.Token()
		if ok {
			pin = secure.Pin(tcp.Certificate())
		}
		var out bytes.Buffer
		err := check("192.0.2.1", pin, dial, &out)
		if ok != (err == nil) || ok != strings.Contains(out.String(), "HTTP 200") || ok != strings.Contains(out.String(), "HTTP 503") || strings.Contains(out.String(), pin) || strings.Contains(out.String(), "192.0.2.1") {
			t.Fatal("incorrect or unsafe result", out.String(), err)
		}
	}
}

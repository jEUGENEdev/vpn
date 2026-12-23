package bridge

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/jEUGENEdev/vpn/internal/secure"
)

type serverHandler struct {
	api                http.Handler
	vpnAddr            string
	sshHash            string
	vpnSlots, sshSlots chan struct{}
	dial               socketDial
}

// Handler runs on the HTTP/3 listener with the same public API as HTTPS.
// The SSH gate is separate so a busy Xray cannot consume the operator slots.
func Handler(api http.Handler, vpnPort int, sshHash string) http.Handler {
	// Only the server configuration supplies the Xray port. It is fixed
	// at 443 in production. Never forward VPN sessions to SSH or either API.
	var vpnAddr string
	if vpnPort > 0 && vpnPort <= 65535 && vpnPort != 22 && vpnPort != 8443 && vpnPort != 8444 {
		vpnAddr = "127.0.0.1:" + strconv.Itoa(vpnPort)
	}
	return &serverHandler{
		api: api, vpnAddr: vpnAddr, sshHash: sshHash,
		vpnSlots: make(chan struct{}, 256), sshSlots: make(chan struct{}, 8),
		dial: (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	}
}

func (h *serverHandler) sshAuthorized(r *http.Request) bool {
	values := r.Header.Values("Proxy-Authorization")
	if len(values) != 1 || h.sshHash == "" {
		return false
	}
	key, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok || len(key) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(key)
	return err == nil && len(raw) == 32 && secure.Equal(secure.Hash(key), h.sshHash)
}

func (h *serverHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	streamer, ok := w.(http3.HTTPStreamer)
	if r.Method == http.MethodConnect && (!ok || r.ProtoMajor != 3 || r.Proto != "HTTP/3.0" || r.URL.Path != "") {
		http.NotFound(w, r)
		return
	}
	rc := http.NewResponseController(w)
	start := time.Now()
	if rc.SetReadDeadline(start.Add(20*time.Second)) != nil || rc.SetWriteDeadline(start.Add(30*time.Second)) != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if r.Method != http.MethodConnect {
		h.api.ServeHTTP(w, r)
		return
	}

	// Never resolve or dial a request-supplied host.
	var addr string
	var slots chan struct{}
	switch {
	case r.Host == VPN && h.vpnAddr != "":
		addr, slots = h.vpnAddr, h.vpnSlots
	case r.Host == SSH && h.sshAuthorized(r):
		addr, slots = "127.0.0.1:22", h.sshSlots
	default:
		http.NotFound(w, r)
		return
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	conn, err := h.dial(r.Context(), "tcp", addr)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer conn.Close()
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusOK)
	if rc.Flush() != nil {
		return
	}
	stream := streamer.HTTPStream()
	stream.SetDeadline(time.Time{})
	relay(r.Context(), stream, tcp)
}

func relay(ctx context.Context, stream *http3.Stream, tcp *net.TCPConn) {
	// A client FIN is a TCP half-close. Keep the return path alive for
	// the final response, but wake both directions on reset or cancellation.
	abort := func() {
		tcp.Close()
		stream.SetWriteDeadline(time.Now())
	}
	stop := context.AfterFunc(ctx, abort)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := io.Copy(tcp, stream); err != nil || tcp.CloseWrite() != nil {
			abort()
		}
	}()
	_, err := io.Copy(stream, tcp)
	stop()
	if err != nil {
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeConnectError))
	} else {
		stream.Close()
	}
	stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
	tcp.Close()
	<-done
}

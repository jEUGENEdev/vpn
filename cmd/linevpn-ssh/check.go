package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/transport/bridge"
)

// Run from the affected network before switching profiles. No device, profile
// or SSH credentials are needed. Do not write server addresses or bodies.
func check(ip, pin string, dial func(context.Context, string, string) (net.Conn, error), out io.Writer) error {
	tcp := secure.HTTPClient(pin)
	tcp.Transport.(*http.Transport).DialContext = dial
	url := "https://" + net.JoinHostPort(ip, "8443") + "/readyz"
	run := func(name string, h *http.Client) bool {
		defer h.CloseIdleConnections()
		h.Timeout = 7 * time.Second
		start := time.Now()
		resp, err := h.Get(url)
		result := "no verified response"
		var status struct {
			OK bool `json:"ok"`
		}
		if err == nil {
			defer resp.Body.Close()
			result = fmt.Sprintf("HTTP %d", resp.StatusCode)
			if resp.StatusCode == http.StatusOK {
				err = json.NewDecoder(io.LimitReader(resp.Body, 1024)).Decode(&status)
				if err != nil || !status.OK {
					result = "invalid readiness response"
				}
			}
		} else if errors.Is(err, secure.ErrPinMismatch) || errors.Is(err, secure.ErrCertificateExpired) || errors.Is(err, secure.ErrCertificateNotYetValid) {
			result = "certificate rejected"
		} else if errors.Is(err, context.DeadlineExceeded) {
			result = "timeout"
		}
		fmt.Fprintf(out, "%s /readyz  %s  %d ms\n", name, result, time.Since(start).Milliseconds())
		return err == nil && status.OK
	}
	run("TCP 8443", tcp)
	if !run("HTTP/3 UDP 443", bridge.HTTPClient(pin, dial)) {
		return errors.New("HTTP/3 readiness not confirmed")
	}
	return nil
}

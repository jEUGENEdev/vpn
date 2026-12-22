package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

// Exercise the local proxy on a real TCP socket. Only the OS process lookup
// and the companion's remote end are simulated.
func TestCompanionSOCKSOwnerAndDestination(t *testing.T) {
	proxy, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	local := proxy.Addr().(*net.TCPAddr).AddrPort()
	c := testTrafficClient(t)
	c.Direct.Control = func(string, string, syscall.RawConn) error {
		t.Error("attempted direct connection")
		return errors.New("direct forbidden")
	}
	c.Direct.Resolver = transport.DirectResolver(func(string, string, syscall.RawConn) error {
		t.Error("attempted direct DNS")
		return errors.New("DNS forbidden")
	})
	companion, ordinary := testApp("a"), testApp("b")
	c.apps[companion.ID] = model.Application{ApplicationInfo: companion, Decision: "pending"}
	c.apps[ordinary.ID] = model.Application{ApplicationInfo: ordinary, Decision: "addresses"}
	c.config.Profile.Rules = []string{"protected.test"}
	c.ready = true

	var replaced atomic.Bool
	var checks atomic.Int32
	c.SetOwnerLookup(func(_ context.Context, network string, src, dst netip.AddrPort) (model.ApplicationInfo, error) {
		checks.Add(1)
		if network != "tcp" || src != local || dst.Addr() != local.Addr() || dst.Port() == 0 || dst == local {
			return model.ApplicationInfo{}, errors.New("incorrect proxy socket tuple")
		}
		if replaced.Load() {
			return testApp("c"), nil
		}
		return companion, nil
	})
	if err := c.secondaryAction(map[string]any{"confirm": true, "app_id": companion.ID, "endpoint": "1.1.1.1:443", "port": float64(local.Port())}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	proxy.SetDeadline(deadline)
	// The primary runtime is deliberately unavailable. An approved hostname
	// must never be disclosed to a secondary provider, even on failure.
	const host = "origin.test"
	for _, tc := range []struct {
		target string
		app    model.ApplicationInfo
	}{
		{"sub.protected.test", ordinary},
		{host, companion}, // Prevent recursion into the same local proxy.
		{host, model.ApplicationInfo{}},
	} {
		if conn, err := c.dialApplication(ctx, "tcp", tc.target, 443, tc.app); conn != nil || !errors.Is(err, ErrVPNUnavailable) || checks.Load() != 0 {
			t.Fatal("blocked flow escaped to the proxy or another route", err)
		}
	}

	type result struct {
		conn net.Conn
		err  error
	}
	await := func(done <-chan result) result {
		t.Helper()
		select {
		case r := <-done:
			return r
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return result{}
		}
	}
	connect := func() (net.Conn, <-chan result) {
		t.Helper()
		done := make(chan result, 1)
		go func() {
			conn, err := c.dialApplication(ctx, "tcp", host, 443, ordinary)
			done <- result{conn, err}
		}()
		server, err := proxy.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { server.Close() })
		server.SetDeadline(deadline)
		return server, done
	}
	exchange := func(conn net.Conn, request, response []byte) {
		t.Helper()
		wire := make([]byte, len(request))
		if _, err := io.ReadFull(conn, wire); err != nil || !bytes.Equal(wire, request) {
			t.Fatal("unexpected SOCKS5 request or echo", err)
		}
		if _, err := conn.Write(response); err != nil {
			t.Fatal(err)
		}
	}
	server, done := connect()
	exchange(server, []byte{5, 1, 0}, []byte{5, 0})
	request := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	exchange(server, append(request, 1, 187), []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
	first := await(done)
	if first.err != nil || first.conn == nil || checks.Load() == 0 {
		t.Fatal("missing verified connection", first.err)
	}
	defer first.conn.Close()
	first.conn.SetDeadline(deadline)
	payload := []byte("local echo")
	if _, err := first.conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	exchange(server, payload, payload)
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(first.conn, reply); err != nil || !bytes.Equal(reply, payload) {
		t.Fatal("proxy echo failed", err)
	}

	// A new process on the same port must not receive even the destination.
	replaced.Store(true)
	wrongOwner, done := connect()
	if n, err := wrongOwner.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("unverified local proxy received data or remained connected", err)
	}
	if next := await(done); next.conn != nil || !errors.Is(next.err, ErrVPNUnavailable) {
		t.Fatal("unverified proxy did not fail closed", next.err)
	}

	// Receiving the method reply may take seconds. A new approval must
	// prevent disclosure to the old proxy even before CONNECT is sent.
	replaced.Store(false)
	stale, done := connect()
	var greeting [3]byte
	if _, err := io.ReadFull(stale, greeting[:]); err != nil || greeting != [3]byte{5, 1, 0} {
		t.Fatal("expected greeting", err)
	}
	if _, err := c.Action(ctx, "rules", map[string]any{"action": "approve", "target": host}); err == nil {
		t.Fatal("offline approval unexpectedly synced")
	}
	if _, err := stale.Write([]byte{5, 0}); err != nil {
		t.Fatal(err)
	}
	if n, err := stale.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("old proxy received CONNECT after approval", err)
	}
	if result := await(done); result.conn != nil || result.err == nil {
		t.Fatal("stale handshake was accepted")
	}
}

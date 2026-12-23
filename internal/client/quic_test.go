package client

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

func TestQUICBootstrapUsesOnlyProtectedUDP(t *testing.T) {
	dir := t.TempDir()
	const host = "127.0.0.1"
	uri := "linevpn://" + host + ":8443?pin=" + secure.Token() + "&access=" + secure.Token()
	denied := errors.New("bind denied")
	var calls []string
	dial := &transport.Dialer{Control: func(network, addr string, _ syscall.RawConn) error {
		calls = append(calls, network+" "+addr)
		return denied
	}}
	open := func() *Client {
		c, err := New(dir, dial)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	check := func(c *Client, expected string) {
		t.Helper()
		calls = nil
		err := c.request(context.Background(), "POST", "/api/login", map[string]string{}, nil)
		if err == nil || !strings.Contains(err.Error(), denied.Error()) || len(calls) != 1 || calls[0] != expected {
			t.Fatalf("expected only %s, got %v (%v)", expected, calls, err)
		}
	}
	c := open()
	if err := c.SetBootstrap(uri + "&via=quic"); err != nil {
		t.Fatal(err)
	}
	check(c, "udp4 "+net.JoinHostPort(host, "443"))
	c.Close()
	c = open()
	defer c.Close()
	for _, bad := range []string{"&via=tcp2", "&via=quic&via=tcp", "&via=quic%XX"} {
		if c.SetBootstrap(uri+bad) == nil {
			t.Fatal("invalid transport accepted")
		}
	}
	check(c, "udp4 "+net.JoinHostPort(host, "443"))
	if err := c.SetBootstrap(uri); err != nil {
		t.Fatal(err)
	}
	check(c, "tcp4 "+net.JoinHostPort(host, "8443"))
}

func TestQUICSwitchKeepsAccountAndSecondaryFlows(t *testing.T) {
	c := testTrafficClient(t)
	uri := "linevpn://127.0.0.1:8443?pin=" + secure.Token() + "&access=" + secure.Token()
	if err := c.SetBootstrap(uri); err != nil {
		t.Fatal(err)
	}
	c.config.Profile = model.Profile{AccountID: "test", Token: "sample", Rules: []string{"example.org"}}
	c.ready = true
	var peers []net.Conn
	for _, route := range []policy.Route{policy.VPN, policy.AppVPN, policy.Secondary, policy.Direct} {
		local, peer := net.Pipe()
		defer peer.Close()
		c.active[local] = activeFlow{Target: "example.org", Route: route}
		peers = append(peers, peer)
	}
	secondary := activeFlow{Route: policy.Secondary, Target: "other.example.org"}
	c.failVPNLocked(secondary)
	epoch := c.routeEpoch
	if err := c.SetBootstrap(uri + "&via=quic"); err != nil {
		t.Fatal(err)
	}
	if c.ready || c.routeEpoch == epoch || len(c.active) != 2 || c.config.Profile.Token != "sample" || len(c.config.Profile.Rules) != 1 || !c.config.QUIC {
		t.Fatal("switch lost policy or kept obsolete connections")
	}
	for _, peer := range peers[:2] {
		peer.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatal("old VPN flow survived")
		}
	}
	if _, ok := c.vpnFailures[secondary]; !ok {
		t.Fatal("switch cleared an unrelated provider outage")
	}
	for _, flow := range c.active {
		if flow.Route != policy.Direct && flow.Route != policy.Secondary {
			t.Fatal("wrong flow retained")
		}
	}
	p := c.config.Profile
	p.Server, p.Port = "127.0.0.2", 443
	if err := c.apply(p); err == nil {
		t.Fatal("accepted different QUIC server")
	}
	p.Server, p.Port = "127.0.0.1", 8444
	if err := c.apply(p); err == nil {
		t.Fatal("accepted different QUIC port")
	}
}

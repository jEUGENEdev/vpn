package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

// Both applications talk to the same echo socket. Observe the actual REALITY
// connections to distinguish the two paths independently of the routing table.
func TestDualIndependentTunnels(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			var contacted sync.Map
			transport.InstallDialer(&transport.Dialer{Control: func(_, addr string, _ syscall.RawConn) error {
				endpoint, err := netip.ParseAddrPort(addr)
				if err != nil || !endpoint.Addr().IsLoopback() {
					return errors.New("dual VPN test permits only loopback")
				}
				contacted.Store(endpoint, true)
				return nil
			}})
			t.Cleanup(func() { transport.InstallDialer(&transport.Dialer{}) })

			// Reuse two local VLESS/XHTTP servers with independent keys.
			// Install their loopback profiles directly, outside the URI importer.
			first, second := testTrafficClient(t), testTrafficClient(t)
			configureHalfCloseXHTTP(t, first)
			configureHalfCloseXHTTP(t, second)
			c := testTrafficClient(t)
			c.Direct.Control = func(string, string, syscall.RawConn) error {
				t.Error("attempted direct egress in dual mode")
				return errors.New("direct forbidden")
			}
			c.config.TrafficMode = TrafficDual
			c.ready = true
			c.config.Profile.AppUUID = first.config.Profile.UUID
			if err := c.appVPN.Apply(transport.ClientConfig(first.config.Profile)); err != nil {
				t.Fatal(err)
			}
			c.secondary = &transport.Runtime{}
			if err := c.secondary.Apply(transport.ClientConfig(second.config.Profile)); err != nil {
				t.Fatal(err)
			}
			trusted, ordinary := testApp("a"), testApp("b")
			c.apps[trusted.ID] = model.Application{ApplicationInfo: trusted, Decision: "trusted"}
			port := dualEchoPort(t, network)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			dial := func(app model.ApplicationInfo) net.Conn {
				t.Helper()
				conn, err := c.dialApplication(ctx, network, "::1", port, app)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				return conn
			}
			roundTrip := func(conn net.Conn, data string) {
				t.Helper()
				stop := context.AfterFunc(ctx, func() { conn.Close() })
				defer stop()
				if _, err := conn.Write([]byte(data)); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, len(data))
				if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != data {
					t.Fatal("echo failed", err)
				}
			}
			used := func(fixture *Client) bool {
				p := fixture.config.Profile
				_, ok := contacted.Load(netip.AddrPortFrom(netip.MustParseAddr(p.Server), uint16(p.Port)))
				return ok
			}
			main := dial(trusted)
			roundTrip(main, "trusted")
			if !used(first) || used(second) {
				t.Fatal("trusted application did not exclusively use the primary server")
			}
			other := dial(ordinary)
			roundTrip(other, "ordinary")
			if !used(second) {
				t.Fatal("ordinary application did not use the second server")
			}
			roundTrip(main, "both active")
			other.Close()
			if err := c.secondary.Close(); err != nil {
				t.Fatal(err)
			}
			if conn, err := c.dialApplication(ctx, network, "::1", port, ordinary); conn != nil || !errors.Is(err, ErrVPNUnavailable) {
				t.Fatal("second VPN failure did not block the ordinary application", err)
			}
			roundTrip(main, "primary survives")
			issues := c.State().(map[string]any)["vpn_issues"].([]vpnIssue)
			if len(issues) != 1 || issues[0].Route != policy.Secondary || issues[0].Source.ID != ordinary.ID {
				t.Fatal("primary response masked or misattributed the secondary failure")
			}
		})
	}
}

func dualEchoPort(t *testing.T, network string) uint16 {
	t.Helper()
	if network == "udp" {
		echo, err := net.ListenPacket("udp6", "[::1]:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { echo.Close() })
		go func() {
			buf := make([]byte, 1024)
			for {
				n, addr, err := echo.ReadFrom(buf)
				if err != nil {
					return
				}
				echo.WriteTo(buf[:n], addr)
			}
		}()
		return echo.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	}
	echo, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(25 * time.Second))
				io.Copy(conn, conn)
			}()
		}
	}()
	return echo.Addr().(*net.TCPAddr).AddrPort().Port()
}

package client

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
	"testing"

	"github.com/jEUGENEdev/vpn/internal/model"
)

func TestMacOwnerTimeoutDoesNotOpenDirectSockets(t *testing.T) {
	c := testTrafficClient(t)
	c.SetDesktopHealth(make(chan struct{}), make(chan struct{}))
	app := testApp("a")
	app.Platform = "darwin"
	c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "trusted"}
	c.SetOwnerLookup(func(context.Context, string, netip.AddrPort, netip.AddrPort) (model.ApplicationInfo, error) {
		return model.ApplicationInfo{}, context.DeadlineExceeded
	})
	direct := 0
	c.Direct.Control = func(string, string, syscall.RawConn) error { direct++; return errors.New("stop before connect") }
	for _, network := range []string{"tcp", "udp"} {
		for _, target := range []string{"127.0.0.1", "::1"} {
			addr := netip.MustParseAddr(target)
			info := c.lookupApplication(t.Context(), network, netip.AddrPortFrom(addr, 1212), netip.AddrPortFrom(addr, 443))
			if conn, err := c.dialApplication(t.Context(), network, target, 443, info); err == nil {
				conn.Close()
				t.Fatal("unidentified protected flow connected")
			}
		}
	}
	// A restored application permission may predate the first local lookup.
	delete(c.apps, app.ID)
	c.config.Profile.ApplicationRules = []model.ApplicationRule{{ID: app.ID, Platform: app.Platform, Decision: "trusted"}}
	if conn, err := c.Dial(t.Context(), "tcp", "127.0.0.1", 443); err == nil {
		conn.Close()
		t.Fatal("restored rule failed to protect an unknown owner")
	}
	if direct != 0 {
		t.Fatalf("owner timeout opened %d direct sockets", direct)
	}
}

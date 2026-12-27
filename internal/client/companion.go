package client

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

// A second VPN process is also a client of this TUN. Only its OS-verified executable
// may reach the pinned gateway. Never exempt a whole process or destination.
func (c *Client) companionAllowedLocked(p *transport.Companion) bool {
	if p == nil || !p.Valid() {
		return false
	}
	app, ok := c.apps[p.AppID]
	return ok && app.Decision != "trusted" && (c.appInventory == nil || c.appInventory[p.AppID]) &&
		!policy.Approved(c.effectiveRules(), p.Endpoint.Addr().String())
}

func (c *Client) secondaryAvailableLocked() bool {
	if p := c.config.External; p != nil {
		return c.config.Secondary == "" && c.companionAllowedLocked(p) && c.adapterAvailableLocked(p.Adapter)
	}
	return c.secondary != nil
}

// Verify the server end of the actual loopback socket before disclosing the
// destination. A replacement program occupying the same port is not trusted.
func (c *Client) dialCompanion(ctx context.Context, p *transport.Companion, network, address string, epoch uint64) (net.Conn, error) {
	current := func() bool {
		c.mu.RLock()
		defer c.mu.RUnlock()
		return !c.closed && !c.powerPending && c.powerError == "" && epoch == c.routeEpoch &&
			c.config.External == p && c.companionAllowedLocked(p)
	}
	verify := func(ctx context.Context, network string, local, remote netip.AddrPort) bool {
		app := c.lookupApplication(ctx, network, local, remote)
		// The peer may not have called accept yet. Never retry a mismatched identity.
		if app.ID == "" && network == "tcp" {
			select {
			case <-ctx.Done():
				return false
			case <-time.After(25 * time.Millisecond):
				app = c.lookupApplication(ctx, network, local, remote)
			}
		}
		return app.ID == p.AppID && current()
	}
	return transport.DialLocalSOCKS(ctx, p.Port, network, address, verify, current)
}

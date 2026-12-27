package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"syscall"

	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

// VPNAdapters is installed by the desktop service only. Interface names and
// indices from a saved profile or from the UI are never binding instructions.
type VPNAdapters interface {
	// Select publishes the excluded uplink to the socket controller. It must
	// only store the selection and must not call back into the client.
	Select(*transport.VPNAdapter)
	List() []transport.VPNAdapter
	Bind(transport.VPNAdapter, string, string, syscall.RawConn) error
}

// SetVPNAdapters is called once at startup, before the control UI is exposed.
func (c *Client) SetVPNAdapters(source VPNAdapters) {
	c.change.Lock()
	defer c.change.Unlock()
	c.mu.Lock()
	c.adapterSlots = make(chan struct{}, 32)
	c.adapterSource = source
	c.selectAdapterLocked()
	c.mu.Unlock()
	c.refreshVPNAdapters()
}

func (c *Client) selectAdapterLocked() {
	if c.adapterSource == nil {
		return
	}
	var selected *transport.VPNAdapter
	if p := c.config.External; !c.config.Disabled && c.config.TrafficMode == TrafficDual && p != nil {
		selected = p.Adapter
	}
	c.adapterSource.Select(selected)
}

// Serialized with mode changes by c.change.
func (c *Client) refreshVPNAdapters() {
	c.mu.RLock()
	source := c.adapterSource
	c.mu.RUnlock()
	if source == nil {
		return
	}
	// Enumeration may block in the OS. Never hold the traffic lock across it.
	list := append([]transport.VPNAdapter{}, source.List()...)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	previous := c.adapters
	c.adapters = list
	p := c.config.External
	if c.config.Disabled || c.config.TrafficMode != TrafficDual || p == nil || p.Adapter == nil ||
		slices.Contains(previous, *p.Adapter) == slices.Contains(list, *p.Adapter) {
		return
	}
	// An unrelated NIC change must not interrupt either provider. Reject late
	// dials on loss or recovery. Keep the pinned gateway alive, since it
	// may be the very connection that creates the new tunnel.
	c.routeEpoch++
	for conn, flow := range c.active {
		if flow.Route == policy.Secondary {
			delete(c.active, conn)
			conn.Close()
		}
	}
}

func (c *Client) adapterAvailableLocked(a *transport.VPNAdapter) bool {
	return a == nil || c.adapterSource != nil && slices.Contains(c.adapters, *a)
}

func (c *Client) dialVPNAdapter(ctx context.Context, p *transport.Companion, key flowKey, address string, epoch uint64) (net.Conn, error) {
	c.mu.RLock()
	source, slots := c.adapterSource, c.adapterSlots
	c.mu.RUnlock()
	if source == nil || p.Adapter == nil {
		return nil, ErrVPNUnavailable
	}
	// A per-flow resolver must not multiply the DNS concurrency budget.
	if _, err := netip.ParseAddr(key.Target); err != nil {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			return nil, ErrVPNUnavailable
		}
	}
	// The same mandatory bind protects A/AAAA, DNS retries, TCP and UDP.
	// Recheck the resolved IP as well as the original domain before connect.
	bind := func(network, addr string, raw syscall.RawConn) error {
		dst, err := netip.ParseAddrPort(addr)
		if err != nil || !policy.Public(dst.Addr()) || dst == p.Endpoint {
			return errors.New("недопустимый адрес для второго VPN")
		}
		c.mu.RLock()
		ok := !c.closed && epoch == c.routeEpoch && c.config.External == p &&
			c.routeFlowLocked(key) == policy.Secondary && !policy.Approved(c.effectiveRules(), dst.Addr().String())
		c.mu.RUnlock()
		if !ok {
			return context.Canceled
		}
		return source.Bind(*p.Adapter, network, addr, raw)
	}
	dialer := transport.Dialer{PublicOnly: true, Control: bind, Resolver: transport.DirectResolver(bind)}
	return dialer.DialContext(ctx, key.Network, address)
}

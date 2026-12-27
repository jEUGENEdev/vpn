package client

import (
	"sort"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
)

// Failures describe endpoints, never a change in the user's routing policy.
type flowKey struct {
	Target, AppID, Network string
	Port                   uint16
}

func (f activeFlow) key() flowKey {
	return flowKey{Target: f.Target, AppID: f.AppID, Network: f.Network, Port: f.Port}
}

// Caller holds c.mu (at least for reading).
func (c *Client) routeFlowLocked(key flowKey) policy.Route {
	p := c.config.External
	if c.config.Disabled || c.config.TrafficMode != TrafficDual || p == nil {
		return c.routeLocked(key.Target, key.AppID)
	}
	gateway := key.Target == p.Endpoint.Addr().String() && key.Port == p.Endpoint.Port()
	if key.AppID == p.AppID {
		// The selected VPN may need to reach its server before creating a
		// TUN. Only the exact gateway can bootstrap without a live adapter.
		if gateway && !c.powerPending && c.networkErrorLocked() == "" && c.config.Secondary == "" &&
			c.companionAllowedLocked(p) && (p.Adapter == nil || c.adapterSource != nil) &&
			(key.Network == "tcp" || key.Network == "udp") {
			return policy.CompanionGateway
		}
		return policy.Block
	}
	route := c.routeLocked(key.Target, key.AppID)
	// A separate helper reaching the same gateway would feed the proxy back into itself.
	if gateway && route == policy.Secondary {
		return policy.Block
	}
	return route
}

// Keep provider-specific failures independent when consent or rules change.
func (key flowKey) via(route policy.Route) activeFlow {
	return activeFlow{Target: key.Target, AppID: key.AppID, Network: key.Network, Port: key.Port, Route: route}
}

// Primary credential changes do not mean the other provider has recovered.
func (c *Client) clearPrimaryFailuresLocked() {
	for key := range c.vpnFailures {
		if key.Route != policy.Secondary && key.Route != policy.CompanionGateway {
			delete(c.vpnFailures, key)
		}
	}
	c.vpnFailed = len(c.vpnFailures) != 0
}

// Caller holds c.mu for writing. Keep memory bounded even during a long outage.
func (c *Client) failVPNLocked(key activeFlow) {
	if c.vpnFailures == nil {
		c.vpnFailures = map[activeFlow]time.Time{}
	}
	now := time.Now()
	if _, exists := c.vpnFailures[key]; !exists && len(c.vpnFailures) >= maxDiagnostics {
		var oldest activeFlow
		var at time.Time
		for flow, until := range c.vpnFailures {
			if at.IsZero() || until.Before(at) {
				oldest, at = flow, until
			}
		}
		delete(c.vpnFailures, oldest)
	}
	c.vpnFailures[key] = now
	c.vpnFailed = true
}

func (c *Client) recoverVPNLocked(key activeFlow) {
	delete(c.vpnFailures, key)
	// An unrelated response or elapsed cooldown cannot prove recovery of this
	// endpoint. History expiry is handled separately and silently.
	c.vpnFailed = len(c.vpnFailures) != 0
}

type vpnIssue struct {
	Route   policy.Route          `json:"route"`
	Target  string                `json:"target"`
	Network string                `json:"network"`
	Port    uint16                `json:"port"`
	At      time.Time             `json:"at"`
	Source  model.ApplicationInfo `json:"source"`
}

// Caller holds c.mu. Expose bounded diagnostics without credentials or payloads.
func (c *Client) vpnIssuesLocked() []vpnIssue {
	return (&statusSnapshot{vpnFailures: c.vpnFailures, apps: c.apps}).vpnIssues()
}
func (c *statusSnapshot) vpnIssues() []vpnIssue {
	issues := make([]vpnIssue, 0, len(c.vpnFailures))
	for key, at := range c.vpnFailures {
		route := key.Route
		if route == policy.CompanionGateway {
			route = policy.Secondary
		}
		issues = append(issues, vpnIssue{Route: route, Target: key.Target, Network: key.Network, Port: key.Port, At: at, Source: c.apps[key.AppID].ApplicationInfo})
	}
	sort.Slice(issues, func(i, j int) bool {
		if issues[i].Target != issues[j].Target {
			return issues[i].Target < issues[j].Target
		}
		if issues[i].Source.ID != issues[j].Source.ID {
			return issues[i].Source.ID < issues[j].Source.ID
		}
		if issues[i].Network != issues[j].Network {
			return issues[i].Network < issues[j].Network
		}
		if issues[i].Port != issues[j].Port {
			return issues[i].Port < issues[j].Port
		}
		return issues[i].Route < issues[j].Route
	})
	return issues
}

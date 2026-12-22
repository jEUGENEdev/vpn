package client

import (
	"maps"
	"slices"
	"time"

	"github.com/jEUGENEdev/vpn/internal/events"
	"github.com/jEUGENEdev/vpn/internal/model"
)

const maxDiagnostics = 1000

// Caller holds c.mu. The pending/sent/resolved maps are discovery reports.
// User choices and their delivery queues live in Config, apps and dismissed.
func (c *Client) resetDiagnosticsLocked() {
	clear(c.vpnFailures)
	c.vpnFailed = false
	c.resetPrimaryDiagnosticsLocked()
}

// Revoking the primary device does not retire the separate provider or
// confirm that its failed endpoints have recovered. Logout and re-login
// still clear both providers, as does a change of profile.
func (c *Client) resetPrimaryDiagnosticsLocked() {
	clear(c.observed)
	clear(c.pending)
	clear(c.sent)
	clear(c.resolved)
	c.clearPrimaryFailuresLocked()
	c.requests = nil
	for id, app := range c.apps {
		c.apps[id] = app.Policy()
	}
	c.resetProfileNotificationsLocked()
}

// Run even when the API is unreachable or the VPN is disabled. A source
// expires independently of other applications still using the same address.
func (c *Client) pruneDiagnostics(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	expired := func(at time.Time) bool { return now.Sub(at) >= events.Retention }
	for id, app := range c.apps {
		if expired(app.LastSeen) {
			app.Target, app.LastSeen = "", time.Time{}
		}
		if expired(app.FirstSeen) {
			app.FirstSeen = app.LastSeen
		}
		c.apps[id] = app
	}
	for target, o := range c.observed {
		if expired(o.LastSeen) {
			delete(c.observed, target)
			delete(c.pending, target)
			delete(c.sent, target)
			delete(c.resolved, target)
			continue
		}
		maps.DeleteFunc(o.Sources, func(_ string, src observedSource) bool { return expired(src.at) })
		if expired(o.Unknown) {
			o.Unknown = time.Time{}
		}
		if expired(o.Recovered) {
			o.Recovered = time.Time{}
		}
		if expired(o.FirstSeen) {
			o.FirstSeen, o.Count = o.LastSeen, 1
		}
		o.Failed = false
		o.LastFailure = time.Time{}
		for id, f := range o.Failures {
			if expired(f.Last) {
				delete(o.Failures, id)
				continue
			}
			f.Times = slices.DeleteFunc(f.Times, func(at time.Time) bool { return now.Sub(at) >= time.Minute })
			if f.Failed {
				o.Failed = true
				if f.Last.After(o.LastFailure) {
					o.LastFailure = f.Last
				}
			}
		}
		if !o.Failed {
			delete(c.pending, target)
			delete(c.sent, target)
		}
	}
	stale := func(_ string, at time.Time) bool { return expired(at) }
	maps.DeleteFunc(c.pending, stale)
	maps.DeleteFunc(c.sent, stale)
	maps.DeleteFunc(c.resolved, stale)
	c.requests = slices.DeleteFunc(c.requests, func(r model.Request) bool { return expired(r.LastSeen) })
	maps.DeleteFunc(c.vpnFailures, func(_ activeFlow, at time.Time) bool { return expired(at) })
	if c.vpnFailed && len(c.vpnFailures) == 0 {
		c.vpnFailed = false
		c.Events.ForgetOutage()
	}
	c.Events.Prune(now)
}

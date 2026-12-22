package client

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

func TestNotificationMatchesControlState(t *testing.T) {
	c, err := New(t.TempDir(), &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tests := []struct {
		name   string
		setup  func()
		guard  bool
		status string
	}{
		{"unconfigured", func() {}, false, "setup"},
		{"healthy", func() { c.ready = true; c.tunnel = true; c.status = "ready" }, true, "ready"},
		{"pending credential", func() { c.apps["fixture"] = model.Application{Decision: "trusted"} }, false, "degraded"},
		{"all", func() { c.config.TrafficMode = TrafficAll; c.config.Profile.AppUUID = "fixture"; c.syncPending = true }, true, "ready"},
		{"dual unavailable", func() { c.config.TrafficMode = TrafficDual }, false, "degraded"},
		{"outage", func() { c.vpnFailed = true }, false, "degraded"},
		{"off", func() { c.config.Disabled = true; c.tunnel = false }, false, "disabled"},
		{"lockdown", func() {}, true, "system_blocked"},
		{"failed off", func() { c.powerError = "failed" }, true, "network_error"},
		{"transition", func() { c.powerPending = true }, true, "switching"},
	}
	for _, tt := range tests {
		tt.setup()
		t.Run(tt.name, func(t *testing.T) {
			snapshot := c.Notifications(tt.guard, 0)
			if snapshot.Status != tt.status || snapshot.Guard != tt.guard {
				t.Fatal("unexpected protection state")
			}
			full := c.State().(map[string]any)
			raw, err := json.Marshal(snapshot)
			if err != nil {
				t.Fatal(err)
			}
			var compact map[string]any
			if err = json.Unmarshal(raw, &compact); err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{"status", "vpn_enabled", "traffic_mode", "guard", "power_transition", "protection_blocked", "partial_outage", "sync_pending"} {
				if compact[k] == nil || compact[k] != full[k] {
					t.Fatalf("inconsistent %s", k)
				}
			}
		})
	}
}

func TestNotificationCursorAndInvalidation(t *testing.T) {
	c, err := New(t.TempDir(), &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	now := time.Now()
	c.Events.Outage(now, "test outage")
	c.Events.Recovered(now)
	first := c.Notifications(false, 0)
	if !c.NotificationsCurrent(first.Version) || len(first.Events) != 2 || first.Events[0].Kind != "outage" || first.Events[1].Kind != "recovered" {
		t.Fatal("missing or reordered events")
	}
	// Failed delivery, partial delivery, and a new event between reads.
	c.Events.DirectUnavailable(now, "one.example", model.ApplicationInfo{})
	if len(c.Notifications(false, 0).Events) != 3 {
		t.Fatal("read consumed an unacknowledged event")
	}
	retry := c.Notifications(false, first.Events[0].ID)
	if len(retry.Events) != 2 || retry.Events[0] != first.Events[1] || retry.Events[1].Kind != "suggestion" {
		t.Fatal("partial acknowledgement lost events")
	}
	if len(c.Notifications(false, retry.Events[1].ID).Events) != 0 {
		t.Fatal("replayed delivered events")
	}
	if err = c.SetVPNEnabled(false); err != nil {
		t.Fatal(err)
	}
	off := c.Notifications(false, 0)
	if off.VPNEnabled || len(off.Events) != 0 || c.NotificationsCurrent(first.Version) {
		t.Fatal("stale notification after OFF")
	}
	if err = c.SetVPNEnabled(true); err != nil {
		t.Fatal(err)
	}
	on := c.Notifications(false, 0)
	if !on.VPNEnabled || c.NotificationsCurrent(off.Version) || len(on.Events) != 0 {
		t.Fatal("power cycle replayed old events")
	}
	c.Events.Outage(now.Add(time.Hour), "old session")
	c.change.Lock()
	c.mu.Lock()
	err = c.forgetAccessLocked()
	c.mu.Unlock()
	c.change.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	revoked := c.Notifications(false, 0)
	if c.NotificationsCurrent(on.Version) || len(revoked.Events) != 1 || revoked.Events[0].Kind != "revoked" || len(c.Events.List()) != 1 {
		t.Fatal("revocation replayed old state or lost new event")
	}
	c.Close()
	if c.NotificationsCurrent(revoked.Version) {
		t.Fatal("closed client validated a notification")
	}
}

func TestEventHistoryFollowsProfile(t *testing.T) {
	c := testTrafficClient(t)
	c.config.Disabled = true // No real tunnel or account.
	now := time.Now()
	c.Events.ConnectionOutage(now, "before login", "private.invalid", testApp("a"))
	profile := model.Profile{AccountID: "A", DeviceID: "first", Token: "dummy"}
	if err := c.apply(profile); err != nil {
		t.Fatal(err)
	}
	if len(c.Events.List()) != 0 {
		t.Fatal("pre-login history exposed to new profile")
	}
	c.Events.ConnectionOutage(now, "offline", "private.invalid", testApp("a"))
	if err := c.apply(profile); err != nil {
		t.Fatal(err)
	}
	if len(c.Events.List()) != 1 {
		t.Fatal("sync erased history or old throttle suppressed new profile")
	}
	other := profile
	other.AccountID = "B"
	if c.apply(other) == nil || len(c.Events.List()) != 1 {
		t.Fatal("a rejected account change altered history")
	}
	c.mu.Lock()
	err := c.forgetAccessLocked()
	c.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if items := c.Events.List(); len(items) != 1 || items[0].Kind != "revoked" || items[0].Target != "" || items[0].Source != nil {
		t.Fatal("revocation suppressed by outage or old diagnostics retained")
	}
	if err := c.apply(profile); err != nil {
		t.Fatal(err)
	}
	if len(c.Events.List()) != 0 {
		t.Fatal("reauthentication replayed old events")
	}
	c.Events.Outage(now, "offline")
	profile.DeviceID = "second"
	if err := c.apply(profile); err != nil {
		t.Fatal(err)
	}
	if len(c.Events.List()) != 0 {
		t.Fatal("device change replayed old events")
	}
}

package client

import (
	"sync/atomic"

	"github.com/jEUGENEdev/vpn/internal/events"
)

// This is the entire foreground notification contract. The control UI and
// Android must use the same precedence, including lockdown and failed OFF.
type protectionStatus struct {
	Status               string `json:"status"`
	VPNEnabled           bool   `json:"vpn_enabled"`
	Guard                bool   `json:"guard"`
	TrafficMode          string `json:"traffic_mode"`
	ProtectionBlocked    bool   `json:"protection_blocked"`
	PartialOutage        bool   `json:"partial_outage"`
	PowerTransition      bool   `json:"power_transition"`
	SyncPending          bool   `json:"sync_pending"`
	SecondaryUnavailable bool   `json:"secondary_unavailable,omitempty"`
	CataloguePending     bool   `json:"catalogue_pending,omitempty"`
}

func (c *Client) protectionStatusLocked() protectionStatus {
	status := c.status
	appPending := c.config.Profile.AppUUID == "" && c.needsApplicationTunnelLocked()
	secondaryBlocked := c.config.TrafficMode == TrafficDual && (!c.secondaryAvailableLocked() || (c.config.External != nil && c.ownerLookup == nil))
	degraded := c.vpnFailed || appPending || secondaryBlocked
	if c.ready && degraded {
		status = "degraded"
	}
	if c.config.Disabled {
		status = "disabled"
	}
	if c.config.Disabled && c.guard && !c.tunnel {
		status = "system_blocked"
	}
	if c.networkErrorLocked() != "" {
		status = "network_error"
	}
	if c.powerPending {
		status = "switching"
	}
	return protectionStatus{
		Status: status, VPNEnabled: !c.config.Disabled, Guard: c.guard, TrafficMode: c.trafficModeLocked(),
		ProtectionBlocked:    !c.config.Disabled && (!c.ready || degraded || !c.tunnel || c.networkErrorLocked() != ""),
		PartialOutage:        !c.config.Disabled && c.ready && c.tunnel && degraded,
		SecondaryUnavailable: !c.config.Disabled && secondaryBlocked, CataloguePending: c.catalogueError != "",
		PowerTransition: c.powerPending, SyncPending: c.syncPending,
	}
}

type NotificationSnapshot struct {
	protectionStatus
	Version int64           `json:"version"`
	Events  []events.Notice `json:"events,omitempty"`
}

// Versions are process-wide so a new session cannot validate old work.
var nextNotificationVersion atomic.Int64

// Account changes also clear the diagnostic history and rate limits.
func (c *Client) resetProfileNotificationsLocked() {
	c.Events.Reset()
	c.resetNotificationsLocked()
}

// Caller holds c.mu. Preserve UI history, but do not replay events across
// power or authorization boundaries, even when OFF -> ON falls between polls.
func (c *Client) resetNotificationsLocked() {
	c.noticeVersion = nextNotificationVersion.Add(1)
	c.noticeFloor = c.Events.LastID()
}

func (c *Client) Notifications(guard bool, after int64) NotificationSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.guard = guard
	s := NotificationSnapshot{protectionStatus: c.protectionStatusLocked(), Version: c.noticeVersion}
	if !c.closed && s.VPNEnabled && !s.PowerTransition {
		s.Events = c.Events.NoticesAfter(max(after, c.noticeFloor))
	}
	return s
}

func (c *Client) NotificationsCurrent(version int64) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return !c.closed && version == c.noticeVersion
}

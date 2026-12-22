package client

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/secure"
)

// Unlike revocation, local logout forgets the account and its protection
// policy. Only the normal, explicitly confirmed VPN off path may release it.
func (c *Client) logout() error {
	c.change.Lock()
	defer c.change.Unlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errors.New("client stopped")
	}
	if !c.config.Disabled || c.powerPending || c.powerError != "" {
		return errors.New("перед выходом выключите VPN и дождитесь завершения переключения")
	}

	// Keep off across service restarts. A missing profile defaults to VPN on.
	next := Config{Disabled: true}
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	// Keep Android's installed package identities for the next sign-in, never
	// the former account's consent, pending uploads or observed destinations.
	apps := make(map[string]model.Application)
	for id, app := range c.apps {
		if c.appInventory[id] {
			apps[id] = model.Application{ApplicationInfo: app.ApplicationInfo, Decision: "pending"}
		}
	}
	// Write the catalogue first so a crash cannot leave an unbound profile
	// with grants that would be uploaded to a different account.
	if err := c.saveApplications(apps); err != nil {
		return err
	}
	path := filepath.Join(c.dir, "profile.json")
	if err := secure.Save(path, raw); err != nil {
		// Directory sync can fail after rename. Only restore grants if the
		// previous binding is still on disk, never next to a blank profile.
		saved, readErr := secure.ReadPrivateFile(path)
		var previous Config
		if readErr == nil && json.Unmarshal(saved, &previous) == nil &&
			previous.API == c.config.API && previous.Pin == c.config.Pin &&
			previous.Profile.AccountID != "" && previous.Profile.AccountID == c.config.Profile.AccountID {
			return errors.Join(err, c.saveApplications(c.apps))
		}
		return err
	}

	c.config, c.apps = next, apps
	c.routeEpoch++
	for flow := range c.active {
		delete(c.active, flow)
		flow.Close()
	}
	c.vpn.Close()
	c.appVPN.Close()
	if c.http != nil {
		c.http.CloseIdleConnections()
		c.http = nil
	}
	c.status, c.ready, c.vpnFailed = "setup", false, false
	c.lastSync, c.syncPending, c.policySyncError = time.Time{}, false, ""
	c.requests, c.devices = nil, nil
	clear(c.vpnFailures)
	clear(c.observed)
	clear(c.pending)
	clear(c.sent)
	clear(c.resolved)
	clear(c.dismissed)
	c.resetProfileNotificationsLocked()
	return nil
}

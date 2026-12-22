package client

import (
	"errors"
	"maps"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
)

// Android scopes the OS VPN itself, not just the upstream route. Desktop
// controllers deliberately do not implement this optional interface.
type ApplicationScopeController interface {
	ApplyApplicationScope(all bool, apps []model.ApplicationInfo) error
}

// Use the same identity for inventory comparisons and the mobile TUN cache.
// A label is UI data. A different signer or UID changes the captured source.
func scopeIdentity(app model.Application, installed map[string]bool) model.ApplicationInfo {
	if app.Decision != "trusted" && app.Decision != "addresses" {
		return model.ApplicationInfo{}
	}
	return installedIdentity(app, installed)
}

func installedIdentity(app model.Application, installed map[string]bool) model.ApplicationInfo {
	if installed != nil && !installed[app.ID] {
		return model.ApplicationInfo{}
	}
	app.Name = ""
	return app.ApplicationInfo
}

func applicationScope(mode string, apps map[string]model.Application, installed map[string]bool) (bool, []model.ApplicationInfo) {
	selected := []model.ApplicationInfo{}
	for _, app := range apps {
		if info := scopeIdentity(app, installed); info.ID != "" {
			selected = append(selected, info)
		}
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].ID < selected[j].ID })
	return mode == TrafficAll || mode == TrafficDual, selected
}

func (c *Client) ApplicationScope() (bool, []model.ApplicationInfo) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return applicationScope(c.trafficModeLocked(), c.apps, c.appInventory)
}

// Drop flows and invalidate late dial results when Android replaces the TUN.
func (c *Client) NetworkScopeChanged() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.routeEpoch++
	for flow := range c.active {
		delete(c.active, flow)
		flow.Close()
	}
}

// Caller holds change, never mu. Capture the union BEFORE persisting a grant.
// A failed native call must not grant protection to an app still outside TUN;
// a failed save must not release an app protected by the old policy.
func (c *Client) prepareApplicationScope(mode string, apps map[string]model.Application) error {
	c.mu.RLock()
	installed := c.appInventory
	// A stale catalogue cannot prove a new grant. Allow revocations and
	// existing grants, but verify promotions against the current signer/UID.
	var verify []model.ApplicationInfo
	if c.catalogueError != "" {
		for id, app := range apps {
			old := c.apps[id].Decision
			if old != "trusted" && (app.Decision == "trusted" || app.Decision == "addresses" && old != "addresses") {
				verify = append(verify, app.ApplicationInfo)
			}
		}
	}
	c.mu.RUnlock()
	for _, app := range verify {
		resolver, ok := c.power.(installedPackageResolver)
		if !ok {
			return errors.New("каталог приложений Android недоступен")
		}
		actual, err := resolver.InstalledPackage(app.Path)
		if err != nil || actual.ID != app.ID || actual.Path != app.Path || actual.Platform != "android" || actual.AndroidUID != app.AndroidUID {
			return errors.New("Android не подтвердил приложение")
		}
	}
	return c.prepareInstalledScope(mode, apps, installed)
}

func (c *Client) prepareInstalledScope(mode string, apps map[string]model.Application, installed map[string]bool) error {
	controller, ok := c.power.(ApplicationScopeController)
	if !ok {
		return nil
	}
	all, next := applicationScope(mode, apps, installed)
	oldAll, old := c.ApplicationScope()
	byID := map[string]model.ApplicationInfo{}
	for _, app := range append(old, next...) {
		byID[app.ID] = app
	}
	union := make([]model.ApplicationInfo, 0, len(byID))
	for _, app := range byID {
		union = append(union, app)
	}
	sort.Slice(union, func(i, j int) bool { return union[i].ID < union[j].ID })
	return controller.ApplyApplicationScope(all || oldAll, union)
}

// Caller holds change, never mu. Restrict only after the new policy is saved.
func (c *Client) applyApplicationScope() error {
	controller, ok := c.power.(ApplicationScopeController)
	if !ok {
		return nil
	}
	all, apps := c.ApplicationScope()
	err := controller.ApplyApplicationScope(all, apps)
	c.mu.Lock()
	if err != nil {
		c.powerError = err.Error()
	} else {
		c.powerError = ""
	}
	c.mu.Unlock()
	return err
}

// Applications excluded from TUN cannot discover themselves through traffic.
// Accept a complete, locally signed package inventory from Android instead.
// No names/paths are uploaded by the existing account permission sync.
func (c *Client) SetInstalledApplications(installed []model.ApplicationInfo) error {
	c.change.Lock()
	defer c.change.Unlock()
	return c.updateInstalledApplications(installed, true)
}

type installedPackageResolver interface {
	InstalledPackage(name string) (model.ApplicationInfo, error)
}

// A package broadcast and a manual selection can race. Take the snapshot and
// verify omissions under the same change lock used to publish the catalogue.
func (c *Client) RefreshAndroidApplications(scan func() ([]model.ApplicationInfo, error), resolve func(string) (model.ApplicationInfo, error)) (result error) {
	c.change.Lock()
	defer c.change.Unlock()
	// An inventory failure must not disable transport sync or change routes.
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.catalogueError = ""
		if result != nil {
			c.catalogueError = result.Error()
		}
	}()
	apps, err := scan()
	if err != nil {
		return err
	}
	listed := make(map[string]bool, len(apps))
	for _, app := range apps {
		listed[app.Path] = true
	}
	c.mu.RLock()
	missing := map[string]bool{}
	for _, app := range c.apps {
		if app.Platform == "android" && !listed[app.Path] {
			missing[app.Path] = true
		}
	}
	c.mu.RUnlock()
	for name := range missing {
		if resolve == nil {
			return errors.New("Android не подтвердил отсутствие приложения")
		}
		info, err := resolve(name)
		if err != nil {
			return err
		} // Keep the installed scope on a transient PackageManager failure.
		if info == (model.ApplicationInfo{}) {
			continue
		}
		if info.Path != name || info.Platform != "android" {
			return errors.New("Android не подтвердил приложение")
		}
		apps = append(apps, info)
	}
	return c.updateInstalledApplications(apps, true)
}

func (c *Client) addAndroidPackage(name string) (model.Application, error) {
	c.change.Lock()
	defer c.change.Unlock()
	resolver, ok := c.power.(installedPackageResolver)
	if !ok || name == "" || len(name) > 255 || strings.TrimSpace(name) != name {
		return model.Application{}, errors.New("укажите имя установленного пакета Android")
	}
	info, err := resolver.InstalledPackage(name)
	if err != nil {
		return model.Application{}, err
	}
	if info == (model.ApplicationInfo{}) {
		return model.Application{}, errors.New("Пакет недоступен. Проверьте установку в этом профиле Android, разрешение на интернет и отдельный UID приложения.")
	}
	if info.Platform != "android" || info.Path != name || !validApplication(info) {
		return model.Application{}, errors.New("Android не подтвердил приложение")
	}
	c.pruneDiagnostics(time.Now())
	c.mu.RLock()
	existing, found := c.apps[info.ID]
	visible := c.appInventory == nil || c.appInventory[info.ID]
	c.mu.RUnlock()
	if found && visible && existing.ApplicationInfo == info {
		return existing, nil
	}
	if err = c.updateInstalledApplications([]model.ApplicationInfo{info}, false); err != nil {
		return model.Application{}, err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.apps[info.ID], nil
}

// Caller holds change. A single verified package updates only its own entry.
// A nil inventory means the full scan is unavailable, so keep its existing scope.
func (c *Client) updateInstalledApplications(installed []model.ApplicationInfo, full bool) error {
	if len(installed) > 512 {
		return errors.New("слишком много установленных приложений")
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("client stopped")
	}
	// Keep absent apps' decisions for account sync and reinstall. In particular,
	// an unsynced denial must not disappear and restore old server-side trust.
	next := maps.Clone(c.apps)
	inventory := make(map[string]bool, len(installed))
	if !full {
		// If the initial enumeration failed, preserve the saved scope for
		// all other packages, but retire a previous signer of this one.
		for id, app := range c.apps {
			if app.Path != installed[0].Path && (c.appInventory == nil || c.appInventory[id]) {
				inventory[id] = true
			}
		}
	}
	paths := map[string]bool{}
	for _, info := range installed {
		if !validApplication(info) || info.Platform != "android" || paths[info.Path] || inventory[info.ID] {
			c.mu.Unlock()
			return errors.New("неверный каталог Android")
		}
		paths[info.Path] = true
		inventory[info.ID] = true
		app, exists := c.apps[info.ID]
		if !exists {
			app = model.Application{ApplicationInfo: info, FirstSeen: time.Now()}
			app.Decision, app.SyncConfirmed = c.restoredApplicationDecisionLocked(info)
		}
		app.ApplicationInfo = info
		next[info.ID] = app
	}
	for id, app := range next {
		if !inventory[id] && app.Decision == "pending" {
			delete(next, id)
		}
	}
	if len(next) > 512 {
		c.mu.Unlock()
		return errors.New("слишком много сохранённых приложений")
	}
	// next retains every saved grant, even when the package is now absent.
	affected := make(map[string]bool)
	var expands, removes bool
	for id, app := range next {
		before, after := scopeIdentity(c.apps[id], c.appInventory), scopeIdentity(app, inventory)
		if before != after {
			affected[id] = true
			expands = expands || after.ID != ""
			removes = removes || after.ID == ""
		}
	}
	mode := c.trafficModeLocked()
	// A companion is allowed to be pending. Its verified identity controls
	// both the gateway connection and every stream relayed through it.
	proxyChanged := false
	if p := c.config.External; mode == TrafficDual && p != nil {
		proxyChanged = installedIdentity(c.apps[p.AppID], c.appInventory) != installedIdentity(next[p.AppID], inventory)
	}
	if c.config.Disabled {
		defer c.mu.Unlock()
		return c.saveInventoryLocked(next, inventory)
	}
	retry := full && c.powerError != ""
	if len(affected) == 0 && !proxyChanged {
		var err error
		if !reflect.DeepEqual(next, c.apps) || !reflect.DeepEqual(inventory, c.appInventory) {
			err = c.saveInventoryLocked(next, inventory)
		}
		c.mu.Unlock()
		if err == nil && retry {
			return c.applyApplicationScope()
		}
		return err
	}
	if mode == TrafficSelective && expands {
		c.mu.Unlock()
		// A vanished package cannot be added to a new Android allowlist.
		// For a mixed replacement capture the superset under the OLD policy
		// until the save commits. This does not grant device-wide VPN access.
		capture := mode
		if removes {
			capture = TrafficAll
		}
		if err := c.prepareInstalledScope(capture, next, inventory); err != nil {
			return err
		}
		c.mu.Lock()
	}
	if err := c.saveInventoryLocked(next, inventory); err != nil {
		c.mu.Unlock()
		if mode != TrafficSelective || !expands {
			return err
		}
		return errors.Join(err, c.applyApplicationScope())
	}
	c.routeEpoch++
	// An actual TUN replacement independently invalidates the entire stack.
	// On the device-wide TUN only stale owners need to lose their sessions.
	for conn, flow := range c.active {
		secondary := mode == TrafficDual && (flow.Route == policy.Secondary || flow.Route == policy.CompanionGateway)
		if affected[flow.AppID] || (secondary && (proxyChanged || c.routeFlowLocked(flow.key()) != flow.Route)) {
			delete(c.active, conn)
			conn.Close()
		}
	}
	c.mu.Unlock()
	if mode != TrafficSelective && !retry {
		return nil
	}
	return c.applyApplicationScope()
}

func (c *Client) saveInventoryLocked(apps map[string]model.Application, inventory map[string]bool) error {
	if err := c.saveApplications(apps); err != nil {
		return err
	}
	c.apps, c.appInventory = apps, inventory
	return nil
}

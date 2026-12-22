package client

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/jEUGENEdev/vpn/internal/events"
	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/owner"
	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/jEUGENEdev/vpn/internal/secure"
)

type observedSource struct {
	model.ApplicationInfo
	at time.Time
}

type observation struct {
	Failures               map[string]*directFailureState
	LastFailure, Recovered time.Time
	Failed                 bool
	FirstSeen, LastSeen    time.Time
	Count                  int
	Sources                map[string]observedSource
	Unknown                time.Time
}
type directFailureState struct {
	Times  []time.Time
	Last   time.Time
	Failed bool
}

type activeFlow struct {
	Target, AppID string
	Network       string
	Port          uint16
	Route         policy.Route
}

func validApplication(a model.ApplicationInfo) bool {
	id, err := hex.DecodeString(a.ID)
	return err == nil && len(id) == 32 && len(a.Name) > 0 && len(a.Name) <= 200 && len(a.Path) > 0 && len(a.Path) <= 4096 && (a.Platform == "android" || a.Platform == "windows" || a.Platform == "darwin" || a.Platform == "linux")
}
func (c *Client) loadApplications() error {
	raw, err := secure.ReadPrivateFile(filepath.Join(c.dir, "applications.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var apps map[string]model.Application
	if err = json.Unmarshal(raw, &apps); err != nil {
		return errors.New("повреждён список приложений")
	}
	if len(apps) > 512 {
		return errors.New("слишком много приложений")
	}
	for id, a := range apps {
		if id != a.ID || !validApplication(a.ApplicationInfo) || (a.Decision != "pending" && a.Decision != "addresses" && a.Decision != "trusted" && a.Decision != "denied") {
			return errors.New("неверное разрешение приложения")
		}
		apps[id] = a.Policy()
	}
	if apps != nil {
		// Validate the whole catalogue before replacing an old snapshot, even
		// when there is no remote rule change to trigger a normal save.
		clean, err := json.Marshal(apps)
		if err != nil {
			return err
		}
		if !bytes.Equal(raw, clean) {
			if err := secure.Save(filepath.Join(c.dir, "applications.json"), clean); err != nil {
				return err
			}
		}
		c.apps = apps
	}
	return nil
}
func (c *Client) saveApplications(apps map[string]model.Application) error {
	saved := make(map[string]model.Application, len(apps))
	for id, app := range apps {
		saved[id] = app.Policy()
	}
	raw, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	return secure.Save(filepath.Join(c.dir, "applications.json"), raw)
}

// A manual selection adds an identity to the local catalogue without inventing
// a connection. Routing still requires a matching OS-attributed socket owner.
func (c *Client) addDesktopApplication(info model.ApplicationInfo) (model.Application, error) {
	if runtime.GOOS == "android" || info.Platform != runtime.GOOS || !validApplication(info) ||
		info.ID != strings.ToLower(info.ID) || !filepath.IsAbs(info.Path) {
		return model.Application{}, errors.New("неверный исполняемый файл приложения")
	}
	c.change.Lock()
	defer c.change.Unlock()
	c.pruneDiagnostics(time.Now())
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return model.Application{}, errors.New("клиент остановлен")
	}
	if c.appScope {
		return model.Application{}, errors.New("выберите установленный пакет Android")
	}
	if app, ok := c.apps[info.ID]; ok {
		return app, nil
	}
	if len(c.apps) >= 512 {
		return model.Application{}, errors.New("список приложений заполнен")
	}
	app := model.Application{ApplicationInfo: info, FirstSeen: time.Now()}
	app.Decision, app.SyncConfirmed = c.restoredApplicationDecisionLocked(info)
	next := maps.Clone(c.apps)
	next[info.ID] = app
	if err := c.saveApplications(next); err != nil {
		return model.Application{}, err
	}
	c.apps = next
	if app.Decision != "pending" {
		c.invalidateApplicationFlowsLocked(info.ID)
	}
	return app, nil
}

// SetDesktopHealth binds the two privileged child lifetimes to this worker.
// A closed channel stops new flows synchronously, even before the service
// receives its restart notification. Other platforms have no child channels.
func (c *Client) SetDesktopHealth(ownerStopped, dnsStopped <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ownerStopped, c.dnsStopped = ownerStopped, dnsStopped
}

func stopped(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

func (c *Client) SetOwnerLookup(lookup owner.Lookup) {
	c.mu.Lock()
	c.ownerLookup = lookup
	c.mu.Unlock()
}
func (c *Client) lookupApplication(ctx context.Context, network string, source, dest netip.AddrPort) model.ApplicationInfo {
	c.mu.RLock()
	lookup := c.ownerLookup
	c.mu.RUnlock()
	if lookup == nil {
		return model.ApplicationInfo{}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	app, err := lookup(ctx, network, source, dest)
	if err != nil || ctx.Err() != nil || !validApplication(app) {
		return model.ApplicationInfo{}
	}
	return app
}

// Caller holds c.mu. Persistent decisions are written only on first discovery
// or a user's action, not on every packet or polling interval.
func (c *Client) observeLocked(target string, app model.ApplicationInfo, now time.Time) {
	if validApplication(app) {
		a, exists := c.apps[app.ID]
		if !exists && len(c.apps) < 512 {
			a = model.Application{ApplicationInfo: app, Decision: "pending", FirstSeen: now, LastSeen: now, Target: target}
			a.Decision, a.SyncConfirmed = c.restoredApplicationDecisionLocked(app)
			c.apps[app.ID] = a
			if a.Decision == "trusted" {
				c.invalidateApplicationFlowsLocked(app.ID)
			}
			_ = c.saveApplications(c.apps)
		} else if exists {
			if a.FirstSeen.IsZero() || now.Sub(a.FirstSeen) >= events.Retention {
				a.FirstSeen = now
			}
			a.LastSeen = now
			a.Target = target
			c.apps[app.ID] = a
		}
	}
	o, exists := c.observed[target]
	if !exists {
		if len(c.observed) >= maxDiagnostics {
			oldest := ""
			var at time.Time
			for host, v := range c.observed {
				if (!v.Failed || now.Sub(v.LastFailure) >= events.Retention) && (oldest == "" || v.LastSeen.Before(at)) {
					oldest = host
					at = v.LastSeen
				}
			}
			if oldest == "" {
				return
			}
			delete(c.observed, oldest)
			delete(c.pending, oldest)
			delete(c.sent, oldest)
			delete(c.resolved, oldest)
		}
		o = &observation{FirstSeen: now, Sources: map[string]observedSource{}}
		c.observed[target] = o
	}
	if now.Sub(o.FirstSeen) >= events.Retention {
		o.FirstSeen, o.Count = now, 0
	}
	o.LastSeen = now
	o.Count++
	if validApplication(app) {
		if _, ok := o.Sources[app.ID]; ok || len(o.Sources) < 16 {
			o.Sources[app.ID] = observedSource{app, now}
		} else {
			o.Unknown = now
		}
	} else {
		o.Unknown = now
	}
}

// A destination permission never grants application consent. Full mode is an
// explicit device-wide grant; selective mode requires an OS-identified app.
func (c *Client) routeLocked(target, appID string) policy.Route {
	if _, err := policy.NormalizeTarget(target); err != nil {
		return policy.Block
	}
	if c.config.Disabled {
		return policy.Direct
	}
	if stopped(c.ownerStopped) || stopped(c.dnsStopped) {
		return policy.Block
	}
	ready := c.ready && !c.powerPending && c.powerError == ""
	if c.config.TrafficMode == TrafficAll {
		if !ready || c.config.Profile.AppUUID == "" {
			return policy.Block
		}
		return policy.AppVPN
	}
	// A socket lookup may have started before a package was removed or
	// lost its unique UID. Saved consent alone no longer authorizes it.
	if c.appInventory != nil && !c.appInventory[appID] && c.apps[appID].Platform == "android" {
		return policy.Block
	}
	route := policy.Decide(c.effectiveRules(), target, ready)
	if route != policy.Direct {
		if !c.applicationAllowedLocked(appID) {
			return policy.Block
		}
		return route
	}
	app, known := c.apps[appID]
	if !known && c.couldBeTrustedLocked(appID) {
		return policy.Block
	}
	if app.Decision == "trusted" {
		if !ready || c.config.Profile.AppUUID == "" {
			return policy.Block
		}
		return policy.AppVPN
	}
	// Only the selective direct branch can use the second provider. Never
	// send primary denials, protected addresses or trusted apps to it.
	if c.config.TrafficMode == TrafficDual {
		if c.powerPending || c.powerError != "" || !c.secondaryAvailableLocked() {
			return policy.Block
		}
		// An unknown source might be a trusted app. Do not disclose its
		// destination to a different provider when owner lookup fails.
		if appID == "" && c.needsApplicationTunnelLocked() {
			return policy.Block
		}
		if p := c.config.External; p != nil && (appID == "" || appID == p.AppID) {
			return policy.Block
		}
		return policy.Secondary
	}
	return route
}

// An unidentified flow may belong to any trusted app in scope, even
// before the server acknowledges local trust or issues an app credential.
func (c *Client) couldBeTrustedLocked(appID string) bool {
	if appID == "" && c.needsApplicationTunnelLocked() {
		return true
	}
	// A restored account rule may precede first discovery (or the local
	// catalogue may be full). It can prevent direct, never grant access.
	for _, rule := range c.config.Profile.ApplicationRules {
		if rule.Decision != "trusted" || (appID != "" && rule.ID != appID) {
			continue
		}
		if _, local := c.apps[rule.ID]; !local && (c.appInventory == nil || c.appInventory[rule.ID]) {
			return true
		}
	}
	return false
}

func (c *Client) applicationAllowedLocked(appID string) bool {
	return scopeIdentity(c.apps[appID], c.appInventory).ID != ""
}

func (c *Client) wantsVPNLocked(target, appID string) bool {
	return !c.config.Disabled && (c.config.TrafficMode == TrafficAll || c.config.TrafficMode == TrafficDual || policy.Approved(c.effectiveRules(), target) || c.apps[appID].Decision == "trusted")
}
func (c *Client) needsApplicationTunnelLocked() bool {
	if c.config.TrafficMode == TrafficAll {
		return true
	}
	for _, a := range c.apps {
		if a.Decision == "trusted" && (c.appInventory == nil || c.appInventory[a.ID]) {
			return true
		}
	}
	return false
}

// Caller holds c.change, but not c.mu.
func (c *Client) ensureApplicationTunnel(ctx context.Context) error {
	c.mu.RLock()
	disabled := c.config.Disabled
	enabled := c.needsApplicationTunnelLocked()
	configured := c.config.Profile.AppUUID != ""
	logged := c.config.Profile.Token != ""
	c.mu.RUnlock()
	if disabled || enabled == configured || !logged {
		return nil
	}
	var profile model.Profile
	if err := c.request(ctx, "POST", "/api/app-vpn", map[string]bool{"enabled": enabled}, &profile); err != nil {
		return err
	}
	return c.apply(profile)
}
func (c *Client) applicationAction(ctx context.Context, data any) (any, error) {
	fields, ok := data.(map[string]any)
	if !ok {
		return nil, errors.New("неверное приложение")
	}
	id, _ := fields["id"].(string)
	decision, _ := fields["decision"].(string)
	if decision != "trusted" && decision != "addresses" && decision != "denied" {
		return nil, errors.New("неверное решение")
	}
	c.change.Lock()
	defer c.change.Unlock()
	c.mu.Lock()
	if p := c.config.External; c.config.TrafficMode == TrafficDual && p != nil && id == p.AppID && decision == "trusted" {
		c.mu.Unlock()
		return nil, errors.New("клиент второго VPN нельзя одновременно направлять через «Сеть»")
	}
	app, ok := c.apps[id]
	if !ok {
		c.mu.Unlock()
		return nil, errors.New("приложение ещё не обнаружено на этом устройстве")
	}
	next := make(map[string]model.Application, len(c.apps))
	for key, value := range c.apps {
		next[key] = value
	}
	app.Decision = decision
	app.SyncPending = true
	next[id] = app
	if c.appScope {
		mode := c.trafficModeLocked()
		c.mu.Unlock()
		if err := c.prepareApplicationScope(mode, next); err != nil {
			return nil, err
		}
		c.mu.Lock()
	}
	if err := c.saveApplications(next); err != nil {
		c.mu.Unlock()
		return nil, errors.Join(err, c.applyApplicationScope())
	}
	c.apps = next
	c.invalidateApplicationFlowsLocked(id)
	c.mu.Unlock()
	if err := c.applyApplicationScope(); err != nil {
		return nil, err
	}
	policyErr := c.syncSavedPolicy(ctx)
	if err := c.ensureApplicationTunnel(ctx); err != nil {
		return map[string]any{"ok": true, "pending": true, "message": "Решение сохранено. Для VPN приложения ждём подтверждения сервера."}, nil
	}
	if policyErr != nil {
		return map[string]any{"ok": true, "pending": true, "message": "Решение сохранено на устройстве. Перед переустановкой дождитесь сохранения в аккаунте. " + policyErr.Error()}, nil
	}
	return map[string]bool{"ok": true}, nil
}

// With a new trust grant a previously unidentified flow may also belong
// to this app. Retire it before the second provider receives more data.
func (c *Client) invalidateApplicationFlowsLocked(id string) {
	c.routeEpoch++
	trusted := c.apps[id].Decision == "trusted"
	for conn, flow := range c.active {
		if flow.AppID == id || (trusted && flow.AppID == "" && (flow.Route == policy.Secondary || flow.Route == policy.Direct) && c.routeFlowLocked(flow.key()) != flow.Route) {
			delete(c.active, conn)
			conn.Close()
		}
	}
}

func (c *statusSnapshot) applicationList() ([]model.Application, []model.Application) {
	apps := make([]model.Application, 0, len(c.apps))
	pending := []model.Application{}
	for _, a := range c.apps {
		if c.appInventory != nil && !c.appInventory[a.ID] {
			continue
		}
		apps = append(apps, a)
	}
	sort.Slice(apps, func(i, j int) bool {
		if apps[i].FirstSeen.Equal(apps[j].FirstSeen) {
			return apps[i].ID < apps[j].ID
		}
		return apps[i].FirstSeen.Before(apps[j].FirstSeen)
	})
	for _, a := range apps {
		if target, ok := c.prompts[a.ID]; ok && a.Decision == "pending" {
			a.Target = target
			pending = append(pending, a)
		}
	}
	return apps, pending
}
func (c *Client) isDismissedLocked(target string) bool {
	for rule := range c.dismissed {
		if policy.Matches(rule, target) {
			return true
		}
	}
	return false
}
func (c *statusSnapshot) requestList() []model.Request {
	requests := []model.Request{}
	seen := map[string]bool{}
	appendRequest := func(r model.Request) {
		o := c.observed[r.Target]
		if o != nil && !o.Recovered.IsZero() && !o.Failed {
			return
		}
		recentLocal := o != nil && o.Failed && c.now.Sub(o.LastFailure) < events.Retention
		if !r.DirectFailed && !recentLocal {
			return
		}
		if seen[r.Target] || r.Dismissed || c.hidden[r.Target] || c.approved[r.Target] {
			return
		}
		seen[r.Target] = true
		if o := c.observed[r.Target]; o != nil {
			if r.FirstSeen.IsZero() || o.FirstSeen.Before(r.FirstSeen) {
				r.FirstSeen = o.FirstSeen
			}
			if o.LastSeen.After(r.LastSeen) {
				r.LastSeen = o.LastSeen
			}
			if o.Count > r.Count {
				r.Count = o.Count
			}
			failedSources := map[string]model.ApplicationInfo{}
			r.Unknown = false
			for id, failure := range o.Failures {
				if failure.Failed && c.now.Sub(failure.Last) < events.Retention {
					if app, ok := o.Sources[id]; ok {
						failedSources[id] = app.ApplicationInfo
					} else {
						r.Unknown = true
					}
				}
			}
			r.Sources = sourceList(failedSources)
			if len(r.Sources) == 0 {
				r.Unknown = true
			}
		} else {
			r.Unknown = true
		}
		requests = append(requests, r)
	}
	for _, r := range c.requests {
		appendRequest(r)
	}
	for target, at := range c.pending {
		appendRequest(model.Request{Target: target, FirstSeen: at, LastSeen: at, Count: 1})
	}
	sort.Slice(requests, func(i, j int) bool {
		if requests[i].FirstSeen.Equal(requests[j].FirstSeen) {
			return requests[i].Target < requests[j].Target
		}
		return requests[i].FirstSeen.Before(requests[j].FirstSeen)
	})
	return requests
}
func sourceList(sources map[string]model.ApplicationInfo) []model.ApplicationInfo {
	out := make([]model.ApplicationInfo, 0, len(sources))
	for _, a := range sources {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].ID < out[j].ID
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Caller holds c.mu. Match exact IPs and domain boundaries using the routing
// policy; applications merely visiting a similar address are not attributed.
func groupRequests(requests []model.Request) []model.RequestGroup {
	groups := []model.RequestGroup{}
	indices := map[string]int{}
	sources := map[string]map[string]model.ApplicationInfo{}
	for _, r := range requests {
		target := policy.Group(r.Target)
		index, exists := indices[target]
		if !exists {
			index = len(groups)
			indices[target] = index
			groups = append(groups, model.RequestGroup{Target: target, FirstSeen: r.FirstSeen, LastSeen: r.LastSeen, Requests: []model.Request{}})
			sources[target] = map[string]model.ApplicationInfo{}
		}
		g := &groups[index]
		g.Requests = append(g.Requests, r)
		g.Count += r.Count
		g.Unknown = g.Unknown || r.Unknown
		if r.FirstSeen.Before(g.FirstSeen) {
			g.FirstSeen = r.FirstSeen
		}
		if r.LastSeen.After(g.LastSeen) {
			g.LastSeen = r.LastSeen
		}
		for _, a := range r.Sources {
			sources[target][a.ID] = a
		}
	}
	for i := range groups {
		g := &groups[i]
		g.Sources = sourceList(sources[g.Target])
		sort.Slice(g.Requests, func(i, j int) bool { return g.Requests[i].Target < g.Requests[j].Target })
	}
	return groups
}

// Only repeated failures of real direct connections create suggestions. A
// successful response clears both the local proposal and this device's report.
func (c *Client) directFailure(target, appID string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.directFailureLocked(target, appID, now)
}
func (c *Client) directFailureLocked(target, appID string, now time.Time) {
	if c.closed || c.config.Disabled || c.routeLocked(target, appID) != policy.Direct || c.isDismissedLocked(target) {
		return
	}
	o := c.observed[target]
	if o == nil {
		return
	}
	if o.Failures == nil {
		o.Failures = map[string]*directFailureState{}
	}
	f := o.Failures[appID]
	if f == nil {
		if len(o.Failures) >= 17 {
			return
		}
		f = &directFailureState{}
		o.Failures[appID] = f
	} else if now.Sub(f.Last) >= events.Retention {
		// A packet can precede the first maintenance tick after wake.
		f.Failed = false
	}
	recent := f.Times[:0]
	for _, at := range f.Times {
		if now.Sub(at) < time.Minute {
			recent = append(recent, at)
		}
	}
	f.Times = append(recent, now)
	if len(f.Times) > 8 {
		f.Times = f.Times[len(f.Times)-8:]
	}
	f.Last = now
	o.LastSeen = now
	if len(f.Times) < 2 {
		return
	}
	o.LastFailure = now
	f.Failed = true
	o.Failed = true
	if app, ok := c.apps[appID]; ok && app.Decision == "pending" {
		c.Events.NewApplication(now, app.ApplicationInfo, target)
	}
	// Discovery proposes inheritable address rules. A suffix host can prompt
	// for application trust, but sending it as a rule rejects the whole batch.
	if _, err := policy.NormalizeRule(target); err != nil {
		return
	}
	if len(c.pending) < maxDiagnostics {
		c.pending[target] = now
	}
	delete(c.resolved, target)
	c.Events.DirectUnavailable(now, target, o.Sources[appID].ApplicationInfo)
}
func (c *Client) directRecovered(target, appID string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.config.Disabled {
		return
	}
	o := c.observed[target]
	if o == nil {
		return
	}
	wasFailed := o.Failed && now.Sub(o.LastFailure) < events.Retention
	delete(o.Failures, appID)
	o.Failed = false
	for _, f := range o.Failures {
		if f.Failed && now.Sub(f.Last) < events.Retention {
			o.Failed = true
			break
		}
	}
	if o.Failed {
		return
	}
	if wasFailed {
		if _, err := policy.NormalizeRule(target); err == nil {
			c.resolved[target] = now
		}
	}
	o.Recovered, o.LastSeen = now, now
	delete(c.pending, target)
	delete(c.sent, target)
}

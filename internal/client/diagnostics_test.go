package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/transport"
	"go.etcd.io/bbolt"
)

// Only synthetic data. Keep an untouched source and open a copy of the old
// profile, including the closed bbolt file and both directions of the mapping.
func legacyDiagnosticsCopy(t *testing.T) (string, Config, map[string]model.Application, uint32) {
	t.Helper()
	src, dir := t.TempDir(), t.TempDir()
	cfg := Config{BootstrapKey: secure.Token(), Pin: secure.Token(), Pinned: []string{"queued.example"},
		Profile: model.Profile{AccountID: "one", DeviceID: "device", Token: secure.Token(),
			UUID: secure.UUID(), AppUUID: secure.UUID(), Rules: []string{"protected.example"}, Revision: 7}}
	apps := map[string]model.Application{}
	for i, choice := range []string{"trusted", "denied", "addresses", "pending"} {
		info := testApp(string(rune('a' + i)))
		info.Platform = runtime.GOOS
		apps[info.ID] = model.Application{ApplicationInfo: info, Decision: choice, SyncConfirmed: i < 2, SyncPending: i == 1}
	}
	cfg.Profile.ApplicationRules = []model.ApplicationRule{{Platform: runtime.GOOS, ID: testApp("b").ID, Decision: "trusted"}}
	legacy := map[string]model.Application{}
	for id, app := range apps {
		app.FirstSeen, app.LastSeen = time.Unix(1, 0), time.Unix(2, 0)
		app.Target = "history.example"
		legacy[id] = app
	}
	for name, obj := range map[string]any{"profile.json": cfg, "applications.json": legacy} {
		raw, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		if err := secure.Save(filepath.Join(src, name), raw); err != nil {
			t.Fatal(err)
		}
	}
	db, err := OpenDNS(src)
	if err != nil {
		t.Fatal(err)
	}
	id, err := db.ID("protected.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(dir, os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	return dir, cfg, apps, id
}

func checkCatalogue(t *testing.T, dir string, count int) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "applications.json"))
	if err != nil {
		t.Fatal(err)
	}
	var entries map[string]map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) != count {
		t.Fatal("catalogue damaged")
	}
	for _, entry := range entries {
		for k := range entry {
			switch k {
			case "id", "name", "path", "platform", "decision", "sync_pending", "sync_confirmed":
			default:
				t.Errorf("diagnostic field on disk: %s", k)
				return
			}
		}
	}
}

func TestDiagnosticsLegacyProfile(t *testing.T) {
	dir, cfg, apps, id := legacyDiagnosticsCopy(t)
	profile := filepath.Join(dir, "profile.json")
	before, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		c, err := New(dir, &transport.Dialer{})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(c.config, cfg) || c.pendingPolicyCountLocked() != 3 {
			t.Fatal("profile, credentials or unsynchronized policy changed")
		}
		if !reflect.DeepEqual(c.apps, apps) {
			t.Error("legacy observations restored or decisions changed")
		}
		checkCatalogue(t, dir, len(apps))
		if after, err := os.ReadFile(profile); err != nil || !bytes.Equal(before, after) {
			t.Fatal("migration rewrote the profile")
		}
		if err := c.DNS.db.View(func(tx *bbolt.Tx) error {
			return tx.ForEach(func(name []byte, bucket *bbolt.Bucket) error {
				if (string(name) != "names" && string(name) != "ids") || bucket.Stats().KeyN != 1 {
					return fmt.Errorf("unexpected DNS data")
				}
				return nil
			})
		}); err != nil {
			t.Fatal(err)
		}
		for _, addr := range []string{"queued.example", "protected.example"} {
			if c.routeLocked(addr, testApp("a").ID) != policy.Block {
				t.Fatal("protection lost at startup")
			}
		}
		got, err := c.DNS.ID("protected.example")
		if err != nil || got != id {
			t.Fatal("forward mapping changed")
		}
		v4, e4 := c.target(fake4(id))
		v6, e6 := c.target(fake6(id))
		if e4 != nil || e6 != nil || v4 != "protected.example" || v6 != v4 {
			t.Fatal("reverse mapping changed")
		}
		if _, err := c.target(fake4(id + 1)); err == nil {
			t.Fatal("unmapped fake address accepted")
		}
		c.Close()
	}
	c, err := New(dir, &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	observe(t, c, "new.example", testApp("e"), time.Now())
	checkCatalogue(t, dir, len(apps)+1)
}

func TestDiagnosticsMigrationWriteFailure(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("requires unprivileged Unix directory permissions")
	}
	dir, _, apps, _ := legacyDiagnosticsCopy(t)
	path := filepath.Join(dir, "applications.json")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if c, err := New(dir, &transport.Dialer{}); err == nil {
		c.Close()
		t.Error("failed migration not reported")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("old decisions lost on write failure")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c, err := New(dir, &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !reflect.DeepEqual(c.apps, apps) || c.pendingPolicyCountLocked() != 3 {
		t.Fatal("retry lost policy or loaded history")
	}
}

func TestDiagnosticsExpireWithoutChangingRoutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := testTrafficClient(t)
		app, other := testApp("a"), testApp("b")
		c.config.Profile.Rules = []string{"protected.example"}
		c.config.Pinned = []string{"queued.example"}
		c.ready = true
		now := time.Now()
		observe(t, c, "protected.example", app, now)
		for _, target := range []string{"failed.example", "resolved.example"} {
			observe(t, c, target, app, now)
			c.directFailure(target, app.ID, now)
			c.directFailure(target, app.ID, now)
		}
		c.sent["failed.example"] = now
		c.directRecovered("resolved.example", app.ID, now)
		c.requests = []model.Request{{Target: "remote.example", DirectFailed: true, FirstSeen: now, LastSeen: now}}
		c.dismissed["choice.example"] = true
		a := c.apps[app.ID]
		a.Decision, a.SyncPending = "trusted", true
		c.apps[a.ID] = a
		c.failVPNLocked(flowKey{Target: "protected.example", AppID: app.ID}.via(policy.AppVPN))
		c.Events.ConnectionOutage(now, "offline", "protected.example", app)
		epoch := c.routeEpoch
		time.Sleep(29 * time.Minute)
		observe(t, c, "protected.example", other, time.Now())
		if len(pendingRequests(c)) != 2 || !c.vpnFailed {
			t.Fatal("premature expiry")
		}
		time.Sleep(time.Minute)
		state := c.State().(map[string]any)
		if len(c.pending)+len(c.sent)+len(c.resolved)+len(c.requests)+len(c.vpnFailures) != 0 ||
			len(c.observed) != 1 || len(state["requests"].([]model.Request)) != 0 || len(state["vpn_issues"].([]vpnIssue)) != 0 {
			t.Error("expired diagnostics retained")
		}
		sources := state["rule_sources"].(map[string]model.RuleSources)["protected.example"].Sources
		if len(sources) != 1 || sources[0] != other {
			t.Error("another visit extended the old source or recent source lost")
		}
		if a := c.apps[app.ID]; a.Target != "" || !a.FirstSeen.IsZero() || !a.LastSeen.IsZero() {
			t.Error("old app activity retained")
		}
		c.Events.Recovered(time.Now())
		if len(c.Events.List()) != 0 {
			t.Error("old event or spurious recovery")
		}
		if !c.dismissed["choice.example"] || !c.apps[app.ID].SyncPending || epoch != c.routeEpoch ||
			c.routeLocked("queued.example", app.ID) != policy.VPN || c.routeLocked("protected.example", app.ID) != policy.VPN ||
			c.routeLocked("other.example", app.ID) != policy.Block {
			t.Fatal("cleanup changed protection or user decisions")
		}
	})
}

func TestDiagnosticsRecoveryQueueBounded(t *testing.T) {
	c := testTrafficClient(t)
	for i := 0; i < 1001; i++ {
		now := time.Now()
		target := fmt.Sprintf("host%d.example", i)
		observe(t, c, target, model.ApplicationInfo{}, now)
		c.directFailure(target, "", now)
		c.directFailure(target, "", now)
		c.directRecovered(target, "", now)
	}
	if len(c.resolved) > 1000 || len(c.observed) > 1000 {
		t.Fatal("unbounded offline recovery queue")
	}
}

// The client pins the installation to its account. A rejected switch must
// not import other policy. A new session starts with clean diagnostics.
func TestDiagnosticsAccountBoundary(t *testing.T) {
	s, api, offline := policyServer(t)
	c := loginPolicyClient(t, s, api)
	app := policyApp(c, "a")
	ctx := t.Context()
	offline.Store(true)
	observe(t, c, "first.example", app, time.Now())
	if _, err := c.Action(ctx, "applications", map[string]any{"id": app.ID, "decision": "denied"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Action(ctx, "rules", map[string]any{"target": "queued.example", "action": "approve"}); err == nil {
		t.Fatal("expected queued offline approval")
	}
	offline.Store(false)
	old := c.config.Profile
	foreign := old
	foreign.AccountID = "another"
	if err := c.apply(foreign); err == nil || !reflect.DeepEqual(old, c.config.Profile) {
		t.Fatal("linked profile replaced")
	}
	seed := func() {
		now := time.Now()
		observe(t, c, "private.example", app, now)
		c.requests = []model.Request{{Target: "private.example", LastSeen: now, DirectFailed: true}}
		c.pending["private.example"] = now
		c.sent["private.example"] = now
		c.resolved["cleared.example"] = now
		c.Events.DirectUnavailable(now, "private.example", app)
	}
	check := func(revoked bool) {
		t.Helper()
		events := c.Events.List()
		if revoked {
			if len(events) != 1 || events[0].Kind != "revoked" || events[0].Target != "" || events[0].Source != nil || strings.Contains(events[0].Message, "private.example") {
				t.Fatal("expected only a non-identifying revocation notice")
			}
		} else if len(events) != 0 {
			t.Fatal("diagnostics survived sign-in")
		}
		if len(c.pending)+len(c.sent)+len(c.resolved)+len(c.requests)+len(c.observed) != 0 || c.apps[app.ID].Target != "" {
			t.Error("cross-session network history")
		}
		if c.pendingPolicyCountLocked() != 2 || c.apps[app.ID].Decision != "denied" || !c.apps[app.ID].SyncPending || !policy.Approved(c.config.Pinned, "queued.example") {
			t.Fatal("queued decisions lost")
		}
	}
	seed()
	c.change.Lock()
	c.mu.Lock()
	err := c.forgetAccessLocked()
	c.mu.Unlock()
	c.change.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	check(true)
	seed()
	if _, err := c.Auth(ctx, "login", map[string]any{"access_key": "lnv_" + strings.Repeat("a", 43)}); err != nil {
		t.Fatal(err)
	}
	check(false)
	if err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if c.pendingPolicyCountLocked() != 0 || c.apps[app.ID].Decision != "denied" || !policy.Approved(c.config.Profile.Rules, "queued.example") {
		t.Fatal("queued changes were not delivered after re-login")
	}
}

func TestDiagnosticsOfflineAndDisabled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := testTrafficClient(t)
		c.config.Pinned = []string{"protected.example"}
		observe(t, c, "old.example", testApp("a"), time.Now())
		c.config.Disabled = true
		time.Sleep(30 * time.Minute)
		if err := c.sync(t.Context(), true); err != nil {
			t.Fatal(err)
		}
		if len(c.observed) != 0 || c.apps[testApp("a").ID].Target != "" {
			t.Error("idle offline cleanup requires a successful API call or opening the UI")
		}
		if !c.config.Disabled || c.pendingPolicyCountLocked() != 1 {
			t.Fatal("cleanup changed offline intent")
		}
	})
}

func TestDiagnosticsLateReports(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := testTrafficClient(t)
		app := testApp("a")
		for _, target := range []string{"reply.example", "retry.example"} {
			observe(t, c, target, app, time.Now())
			c.directFailure(target, app.ID, time.Now())
			c.directFailure(target, app.ID, time.Now())
		}
		time.Sleep(29 * time.Minute)
		c.directRecovered("reply.example", app.ID, time.Now())
		time.Sleep(time.Minute)
		// The first packet after sleep can arrive before Run gets a tick.
		observe(t, c, "retry.example", app, time.Now())
		c.directFailure("retry.example", app.ID, time.Now())
		state := c.State().(map[string]any)
		if len(state["pending_applications"].([]model.Application)) != 0 {
			t.Error("one new failure revived an expired suggestion")
		}
		if len(c.resolved) != 1 {
			t.Error("late recovery expired with the original request")
		}
		time.Sleep(29 * time.Minute)
		c.State()
		if len(c.resolved) != 0 {
			t.Error("old recovery retained")
		}
	})
}

func TestDiagnosticsManualSelectionAfterSleep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := testTrafficClient(t)
		app := policyApp(c, "a")
		app.Path = filepath.Join(c.dir, "Example")
		observe(t, c, "old.example", app, time.Now())
		time.Sleep(30 * time.Minute)
		got, err := c.addDesktopApplication(app)
		if err != nil {
			t.Fatal(err)
		}
		if got.Target != "" || !got.FirstSeen.IsZero() || !got.LastSeen.IsZero() {
			t.Error("manual selection returned stale activity before next sync")
		}
	})
}

package client

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
)

type scopeRecorder struct {
	calls int
	all   bool
	apps  []model.ApplicationInfo
	apply func(bool, []model.ApplicationInfo) error
}

func TestNativeScopeProfileRestoreAndCatalogue(t *testing.T) {
	c := testTrafficClient(t)
	c.identity.Platform = "android"
	a := model.ApplicationInfo{ID: strings.Repeat("a", 64), Name: "Approved", Path: "example.allowed", Platform: "android"}
	b := model.ApplicationInfo{ID: strings.Repeat("b", 64), Name: "Unapproved", Path: "example.denied", Platform: "android"}
	c.config.Profile.ApplicationRules = []model.ApplicationRule{{ID: a.ID, Platform: "android", Decision: "trusted"}}
	if err := c.SetInstalledApplications([]model.ApplicationInfo{a, b}); err != nil {
		t.Fatal(err)
	}
	if c.apps[a.ID].Decision != "trusted" || c.apps[b.ID].Decision != "pending" || len(c.observed) != 0 {
		t.Fatal("inventory did not restore consent without inventing traffic")
	}
	r := &scopeRecorder{}
	c.SetNetworkController(r)
	p := c.config.Profile
	p.ApplicationRules = []model.ApplicationRule{{ID: a.ID, Platform: "android", Decision: "denied"}, {ID: b.ID, Platform: "android", Decision: "addresses"}}
	// Even an incomplete/offline server profile must apply its saved native scope.
	_ = c.applyProfile(p, nil)
	if r.calls == 0 || len(r.apps) != 1 || r.apps[0].ID != b.ID {
		t.Fatal("server consent not applied to Android", r)
	}
	replacement := b
	replacement.ID = strings.Repeat("c", 64)
	if err := c.SetInstalledApplications([]model.ApplicationInfo{a, replacement}); err != nil {
		t.Fatal(err)
	}
	if len(r.apps) != 0 || c.apps[replacement.ID].Decision != "pending" {
		t.Fatal("different signer inherited package permission")
	}
	denied := c.apps[b.ID]
	denied.Decision, denied.SyncPending = "denied", true
	c.apps[b.ID] = denied
	if err := c.SetInstalledApplications([]model.ApplicationInfo{a, b}); err != nil {
		t.Fatal(err)
	}
	if c.apps[b.ID].Decision != "denied" || !c.apps[b.ID].SyncPending || len(r.apps) != 0 {
		t.Fatal("reinstall lost unsynced denial")
	}
	before := len(c.apps)
	if err := c.SetInstalledApplications([]model.ApplicationInfo{a, a}); err == nil || len(c.apps) != before {
		t.Fatal("invalid inventory partially applied")
	}
}

func TestNativeScopeFullModeFailureKeepsSelectiveIntent(t *testing.T) {
	c := testTrafficClient(t)
	r := &scopeRecorder{apply: func(all bool, apps []model.ApplicationInfo) error { return errors.New("native failure") }}
	c.SetNetworkController(r)
	if err := c.SetTrafficMode(TrafficAll); err == nil || c.trafficModeLocked() != TrafficSelective {
		t.Fatal("failed device-wide capture persisted full mode")
	}
}

func (*scopeRecorder) Check(bool) error { return nil }
func (*scopeRecorder) Apply(bool) error { return nil }
func (r *scopeRecorder) ApplyApplicationScope(all bool, apps []model.ApplicationInfo) error {
	r.calls++
	if r.apply != nil {
		if err := r.apply(all, apps); err != nil {
			return err
		}
	}
	r.all, r.apps = all, apps
	return nil
}

func TestNativeScopeGrantMustCaptureBeforeConsent(t *testing.T) {
	c := testTrafficClient(t)
	app := testApp("a")
	c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "pending"}
	r := &scopeRecorder{apply: func(all bool, apps []model.ApplicationInfo) error {
		if all || len(apps) != 1 || apps[0].ID != app.ID {
			t.Fatalf("wrong native scope: %v %+v", all, apps)
		}
		if c.apps[app.ID].Decision != "pending" {
			t.Fatal("grant persisted before Android captured the app")
		}
		return errors.New("native capture failed")
	}}
	c.SetNetworkController(r)
	_, err := c.applicationAction(context.Background(), map[string]any{"id": app.ID, "decision": "trusted"})
	if err == nil || r.calls == 0 || c.apps[app.ID].Decision != "pending" {
		t.Fatalf("native failure granted uncaptured app: calls=%d decision=%s err=%v", r.calls, c.apps[app.ID].Decision, err)
	}
}

func TestNativeScopeExcludesUnapprovedAppsAndUpdates(t *testing.T) {
	c := testTrafficClient(t)
	a, b := testApp("a"), testApp("b")
	c.apps[a.ID] = model.Application{ApplicationInfo: a, Decision: "pending"}
	c.apps[b.ID] = model.Application{ApplicationInfo: b, Decision: "denied"}
	r := &scopeRecorder{}
	c.SetNetworkController(r)
	if _, err := c.applicationAction(context.Background(), map[string]any{"id": a.ID, "decision": "addresses"}); err != nil {
		t.Fatal(err)
	}
	if r.calls == 0 || r.all || len(r.apps) != 1 || r.apps[0].ID != a.ID {
		t.Fatalf("unapproved app captured or no OS update: %+v", r)
	}
	if _, err := c.applicationAction(context.Background(), map[string]any{"id": a.ID, "decision": "denied"}); err != nil {
		t.Fatal(err)
	}
	if r.all || len(r.apps) != 0 {
		t.Fatal("revoked app still in native scope", r)
	}
	if err := c.SetTrafficMode(TrafficAll); err != nil {
		t.Fatal(err)
	}
	if !r.all {
		t.Fatal("full mode did not capture every app")
	}
	if err := c.SetTrafficMode(TrafficSelective); err != nil {
		t.Fatal(err)
	}
	if r.all || len(r.apps) != 0 {
		t.Fatal("return to selective retained global VPN")
	}
}

func TestNativeScopeFailedSaveNeverReleasesProtectedApps(t *testing.T) {
	c := testTrafficClient(t)
	a := testApp("a")
	c.apps[a.ID] = model.Application{ApplicationInfo: a, Decision: "trusted"}
	r := &scopeRecorder{apply: func(all bool, apps []model.ApplicationInfo) error {
		if !all && (len(apps) != 1 || apps[0].ID != a.ID) {
			t.Fatal("native exclusion before saved revocation")
		}
		return nil
	}}
	c.SetNetworkController(r)
	if err := os.Mkdir(filepath.Join(c.dir, "applications.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := c.applicationAction(context.Background(), map[string]any{"id": a.ID, "decision": "denied"}); err == nil {
		t.Fatal("expected save failure")
	}
	if c.apps[a.ID].Decision != "trusted" {
		t.Fatal("save failure changed consent")
	}
}

func androidScopeClient(t *testing.T, mode string) (*Client, *scopeRecorder, model.ApplicationInfo) {
	t.Helper()
	c := testTrafficClient(t)
	c.identity.Platform = "android"
	c.config.TrafficMode = mode
	c.config.Profile.AppUUID = "fixture"
	c.ready = true
	app := model.ApplicationInfo{ID: strings.Repeat("a", 64), Name: "Approved", Path: "example.allowed", Platform: "android", AndroidUID: 10001}
	c.config.Profile.ApplicationRules = []model.ApplicationRule{{ID: app.ID, Platform: app.Platform, Decision: "trusted"}}
	if err := c.SetInstalledApplications([]model.ApplicationInfo{app}); err != nil {
		t.Fatal(err)
	}
	r := &scopeRecorder{}
	c.SetNetworkController(r)
	return c, r, app
}

func TestAndroidPackageRefreshPreservesFlows(t *testing.T) {
	for _, mode := range []string{TrafficSelective, TrafficAll, TrafficDual} {
		t.Run(mode, func(t *testing.T) {
			c, r, app := androidScopeClient(t, mode)
			other := model.ApplicationInfo{ID: strings.Repeat("b", 64), Name: "Unrelated", Path: "example.pending", Platform: "android"}
			tcp, peer := halfCloseTCPPair(t)
			packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer packet.Close()
			udp, err := net.Dial("udp4", packet.LocalAddr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			for network, conn := range map[string]net.Conn{"tcp": tcp, "udp": udp} {
				c.active[conn] = activeFlow{Target: "media.example.org", AppID: app.ID, Network: network, Port: 443, Route: policy.AppVPN}
			}
			epoch := c.routeEpoch
			renamed := app
			renamed.Name = "New label"
			for i, list := range [][]model.ApplicationInfo{{app}, {other, app}, {renamed, other}, {renamed}} {
				err := c.RefreshAndroidApplications(func() ([]model.ApplicationInfo, error) { return list, nil },
					func(name string) (model.ApplicationInfo, error) {
						if name != other.Path {
							t.Fatal("unexpected package lookup")
						}
						return model.ApplicationInfo{}, nil
					})
				if err != nil {
					t.Fatal(err)
				}
				apps := c.State().(map[string]any)["applications"].([]model.Application)
				if len(apps) != len(list) || apps[0].ID != app.ID || apps[0].Decision != "trusted" || (i >= 2 && apps[0].Name != renamed.Name) ||
					(len(apps) == 2 && (apps[1].ID != other.ID || apps[1].Decision != "pending")) {
					t.Fatalf("step %d: stale catalogue", i)
				}
				if len(c.active) != 2 || c.routeEpoch != epoch {
					t.Fatalf("step %d: active=%d epoch delta=%d", i, len(c.active), c.routeEpoch-epoch)
				}
				deadline := time.Now().Add(2 * time.Second)
				peer.SetReadDeadline(deadline)
				packet.SetReadDeadline(deadline)
				buf := make([]byte, 1)
				if _, err := tcp.Write([]byte{byte(i)}); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(peer, buf); err != nil || buf[0] != byte(i) {
					t.Fatal("TCP flow lost", err)
				}
				if _, err := udp.Write([]byte{byte(i)}); err != nil {
					t.Fatal(err)
				}
				if n, _, err := packet.ReadFrom(buf); err != nil || n != 1 || buf[0] != byte(i) {
					t.Fatal("UDP flow lost", err)
				}
			}
			if r.calls != 0 {
				t.Fatalf("catalogue-only refresh reapplied TUN %d times", r.calls)
			}
		})
	}
}

func TestAndroidPackageRefreshInvalidatesProtectedIdentity(t *testing.T) {
	for _, mode := range []string{TrafficSelective, TrafficAll, TrafficDual} {
		for _, change := range []string{"signer", "shared-uid", "removed", "revoked"} {
			t.Run(mode+"/"+change, func(t *testing.T) {
				c, _, app := androidScopeClient(t, mode)
				epoch := c.routeEpoch
				var peers []net.Conn
				for _, network := range []string{"tcp", "udp"} {
					conn, peer := net.Pipe()
					defer peer.Close()
					peers = append(peers, peer)
					c.active[conn] = activeFlow{AppID: app.ID, Network: network, Route: policy.AppVPN}
				}
				if change == "revoked" {
					if _, err := c.applicationAction(t.Context(), map[string]any{"id": app.ID, "decision": "denied"}); err != nil {
						t.Fatal(err)
					}
				} else {
					var installed []model.ApplicationInfo
					if change == "signer" {
						replacement := app
						replacement.ID = strings.Repeat("c", 64)
						installed = append(installed, replacement)
					}
					// PackageManager omits both missing packages and non-unique UIDs.
					err := c.RefreshAndroidApplications(func() ([]model.ApplicationInfo, error) { return installed, nil },
						func(string) (model.ApplicationInfo, error) { return model.ApplicationInfo{}, nil })
					if err != nil {
						t.Fatal(err)
					}
					if change == "signer" && c.apps[installed[0].ID].Decision != "pending" {
						t.Fatal("new signer inherited consent")
					}
					if mode == TrafficSelective && c.routeLocked("media.example.org", app.ID) != policy.Block {
						t.Fatal("stale socket owner still authorized after package change")
					}
				}
				_, selected := c.ApplicationScope()
				if len(selected) != 0 || len(c.active) != 0 || c.routeEpoch == epoch {
					t.Fatal("protected identity retained its scope or flows")
				}
				for _, peer := range peers {
					peer.SetReadDeadline(time.Now().Add(time.Second))
					if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
						t.Fatal("revoked flow not closed", err)
					}
				}
			})
		}
	}
}

func TestAndroidPackageRefreshRebindsUID(t *testing.T) {
	c, r, app := androidScopeClient(t, TrafficSelective)
	next := app
	next.AndroidUID++
	conn, peer := net.Pipe()
	defer peer.Close()
	c.active[conn] = activeFlow{AppID: app.ID, Network: "tcp", Route: policy.AppVPN}
	r.apply = func(all bool, apps []model.ApplicationInfo) error {
		if all || len(apps) != 1 || apps[0].AndroidUID != next.AndroidUID || c.apps[app.ID].AndroidUID != app.AndroidUID {
			t.Fatal("wrong UID or published before capture")
		}
		return errors.New("TUN unavailable")
	}
	if err := c.SetInstalledApplications([]model.ApplicationInfo{next}); err == nil || c.apps[app.ID].AndroidUID != app.AndroidUID {
		t.Fatal("failed TUN replacement published new UID")
	}
	r.apply = nil
	if err := c.SetInstalledApplications([]model.ApplicationInfo{next}); err != nil {
		t.Fatal(err)
	}
	if len(c.active) != 0 || len(r.apps) != 1 || r.apps[0].AndroidUID != next.AndroidUID {
		t.Fatal("new installation reused old UID binding")
	}
	if _, err := c.dialApplication(t.Context(), "tcp", "127.0.0.1", 443, app); !errors.Is(err, ErrApplicationPermission) {
		t.Fatal("stale UID accepted after refresh", err)
	}
}

func TestAndroidPackageRefreshFailures(t *testing.T) {
	c, r, app := androidScopeClient(t, TrafficSelective)
	epoch := c.routeEpoch
	fail := errors.New("PackageManager offline")
	if err := c.RefreshAndroidApplications(func() ([]model.ApplicationInfo, error) { return nil, fail }, nil); !errors.Is(err, fail) {
		t.Fatal("failed scan accepted", err)
	}
	if err := c.RefreshAndroidApplications(func() ([]model.ApplicationInfo, error) { return nil, nil },
		func(string) (model.ApplicationInfo, error) { return model.ApplicationInfo{}, fail }); !errors.Is(err, fail) {
		t.Fatal("failed lookup accepted", err)
	}
	file := filepath.Join(c.dir, "applications.json")
	if err := os.Rename(file, file+".bak"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.SetInstalledApplications(nil); err == nil || !c.appInventory[app.ID] || r.calls != 0 || c.routeEpoch != epoch {
		t.Fatal("failed scan or write released protected app")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	r.apply = func(all bool, apps []model.ApplicationInfo) error {
		if all || len(apps) != 0 || c.appInventory[app.ID] {
			t.Fatal("scope narrowed before removal committed")
		}
		return errors.New("TUN unavailable")
	}
	if err := c.SetInstalledApplications(nil); err == nil || c.powerError == "" {
		t.Fatal("failed narrowing was hidden")
	}
	r.apply = nil
	if err := c.SetInstalledApplications(nil); err != nil || c.powerError != "" || r.calls != 2 {
		t.Fatal("identical refresh did not retry narrowing", err)
	}
}

func TestAndroidPackageRefreshMixedRestore(t *testing.T) {
	c, r, old := androidScopeClient(t, TrafficSelective)
	newApp := model.ApplicationInfo{ID: strings.Repeat("b", 64), Name: "Restored", Path: "example.restored", Platform: "android", AndroidUID: 10002}
	c.config.Profile.ApplicationRules = append(c.config.Profile.ApplicationRules,
		model.ApplicationRule{ID: newApp.ID, Platform: newApp.Platform, Decision: "addresses"})
	r.apply = func(all bool, apps []model.ApplicationInfo) error {
		if c.trafficModeLocked() != TrafficSelective {
			t.Fatal("temporary capture changed VPN permissions")
		}
		if r.calls == 1 {
			if !all || !c.appInventory[old.ID] || c.appInventory[newApp.ID] {
				t.Fatal("did not preserve previous capture before grant")
			}
		} else if all || len(apps) != 1 || apps[0].ID != newApp.ID || c.appInventory[old.ID] || !c.appInventory[newApp.ID] {
			t.Fatal("narrowed before commit or kept the wrong identity")
		}
		return nil
	}
	if err := c.SetInstalledApplications([]model.ApplicationInfo{newApp}); err != nil || r.calls != 2 {
		t.Fatal("mixed restore failed", err)
	}
}

func TestAndroidCatalogueRecoveryKeepsFullTraffic(t *testing.T) {
	c := testTrafficClient(t)
	c.SetNetworkController(&scopeRecorder{})
	c.config.TrafficMode = TrafficAll
	c.config.Profile.AppUUID = "fixture"
	c.ready, c.tunnel = true, true
	left, right := net.Pipe()
	defer right.Close()
	c.active[left] = activeFlow{Target: "media.example", Route: policy.AppVPN}
	epoch := c.routeEpoch
	scanErr := errors.New("temporary inventory failure")
	app := model.ApplicationInfo{ID: strings.Repeat("a", 64), Name: "App", Path: "test.app", Platform: "android"}
	for _, failure := range []error{scanErr, nil} {
		err := c.RefreshAndroidApplications(func() ([]model.ApplicationInfo, error) {
			return []model.ApplicationInfo{app}, failure
		}, nil)
		if !errors.Is(err, failure) {
			t.Fatal("wrong scan result", err)
		}
		if c.routeLocked("media.example", "") != policy.AppVPN || !c.ready || c.routeEpoch != epoch || len(c.active) != 1 {
			t.Fatal("catalogue failure or recovery interrupted protected traffic")
		}
	}
}

func TestAndroidIncompleteCatalogueDoesNotExpandTrust(t *testing.T) {
	c := testTrafficClient(t)
	p := &packagePicker{}
	c.SetNetworkController(p)
	app := model.ApplicationInfo{ID: strings.Repeat("a", 64), Name: "App", Path: "test.app", Platform: "android"}
	if err := c.SetInstalledApplications([]model.ApplicationInfo{app}); err != nil {
		t.Fatal(err)
	}
	err := c.RefreshAndroidApplications(func() ([]model.ApplicationInfo, error) {
		return nil, errors.New("inventory unavailable")
	}, nil)
	if err == nil {
		t.Fatal("missing scan error")
	}
	p.packageInfo = app
	p.packageInfo.ID = strings.Repeat("b", 64)
	_, err = c.applicationAction(t.Context(), map[string]any{"id": app.ID, "decision": "trusted"})
	if err == nil || c.apps[app.ID].Decision != "pending" {
		t.Fatal("stale package acquired trust with no identity confirmation")
	}
}

func TestManualReplacementWithoutInitialInventory(t *testing.T) {
	c, _, old := androidScopeClient(t, TrafficSelective)
	other := old
	other.ID, other.Path, other.AndroidUID = strings.Repeat("c", 64), "example.other", 10002
	c.apps[other.ID] = model.Application{ApplicationInfo: other, Decision: "trusted"}
	c.appInventory = nil // saved grants after a failed startup enumeration
	c.catalogueError = "PackageManager unavailable"
	replacement := old
	replacement.ID = strings.Repeat("b", 64)
	picker := &packagePicker{packageInfo: replacement}
	c.SetNetworkController(picker)
	added, err := c.addAndroidPackage(replacement.Path)
	if err != nil || added.Decision != "pending" {
		t.Fatal("unverified replacement", err)
	}
	if c.applicationAllowedLocked(old.ID) || c.applicationAllowedLocked(replacement.ID) || !c.applicationAllowedLocked(other.ID) {
		t.Fatal("manual replacement retained old trust or removed unrelated scope")
	}
	if len(picker.apps) != 1 || picker.apps[0].ID != other.ID {
		t.Fatal("stale allowlist after signer change")
	}
}

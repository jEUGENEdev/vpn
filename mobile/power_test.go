package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/client"
	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

type idleService struct {
	opens          int
	closes         int
	lockdown       bool
	all            bool
	applications   string
	catalogueError error
}

func (*idleService) Protect(int64) bool                                             { return true }
func (*idleService) DeviceName() string                                             { return "Test phone" }
func (*idleService) WaitTunnelReady(string) error                                   { return nil }
func (*idleService) ResolveApplication(string, string, int64, string, int64) string { return "{}" }
func (*idleService) InstalledApplication(string) (string, error) {
	return "", errors.New("package unavailable")
}
func (p *idleService) InstalledApplications() (string, error) { return "[]", p.catalogueError }
func (p *idleService) OpenTunnel(all bool, applications string) (int64, error) {
	p.opens++
	p.all, p.applications = all, applications
	return -1, nil // Android establish() returned null after revocation
}

func TestAndroidCatalogueFailureKeepsRecoveryUI(t *testing.T) {
	p := &idleService{catalogueError: errors.New("package inventory unavailable")}
	url, err := Start(t.TempDir(), p)
	if err != nil {
		t.Fatal("catalogue failure lost the recovery UI", err)
	}
	defer Stop()
	if url == "" || p.opens != 1 || !strings.Contains(Snapshot(), "package inventory unavailable") {
		t.Fatal(Snapshot(), p.opens)
	}
	if err := current.Load().c.SetVPNEnabled(false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(Snapshot(), `"status":"disabled"`) {
		t.Fatal(Snapshot())
	}
}

func TestAndroidScopeReplacementFailureRetainsOldTunnel(t *testing.T) {
	c, err := client.New(t.TempDir(), &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p := &idleService{}
	tunnel := &testTunnel{c: c}
	c.SetTunnel(true)
	c.SetNetworkController(&session{c: c, p: p, t: tunnel, scope: "false:[]"})
	if err := c.SetTrafficMode(client.TrafficAll); err == nil {
		t.Fatal("native failure hidden")
	}
	if p.opens != 1 || !p.all || p.closes != 0 || tunnel.closes != 0 || c.State().(map[string]any)["traffic_mode"] != client.TrafficSelective {
		t.Fatal("failed establish released previous protection", p, tunnel)
	}
}
func (p *idleService) CloseTunnel() error { p.closes++; return nil }
func (p *idleService) CheckDisable() error {
	if p.lockdown {
		return errors.New("Android lockdown")
	}
	return nil
}

func TestAndroidOffStartupKeepsUIWithoutOpeningVPN(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "core"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "core/profile.json"), []byte(`{"vpn_disabled":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	p := &idleService{}
	url, err := Start(dir, p)
	if err != nil {
		t.Fatal(err)
	}
	defer Stop()
	if p.opens != 0 || url == "" || !strings.Contains(Snapshot(), `"status":"disabled"`) {
		t.Fatal(Snapshot(), p.opens)
	}
	if err = current.Load().c.SetVPNEnabled(true); err == nil {
		t.Fatal("native enable failure hidden")
	}
	if !strings.Contains(Snapshot(), `"status":"network_error"`) || p.opens != 1 {
		t.Fatal(Snapshot(), p.opens)
	}
	// The local UI still exists and explicit off can recover from a failed enable.
	if err = current.Load().c.SetVPNEnabled(false); err != nil {
		t.Fatal(err)
	}
	if URL() != url || !strings.Contains(Snapshot(), `"status":"disabled"`) {
		t.Fatal(Snapshot())
	}
	Stop()
	p.lockdown = true
	if _, err = Start(dir, p); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(Snapshot(), `"status":"network_error"`) || p.opens != 2 {
		t.Fatal("lockdown falsely reported direct access", Snapshot())
	}
}

func TestAndroidStartupFailureLeavesControlUIAndNoTunnel(t *testing.T) {
	p := &idleService{}
	url, err := Start(t.TempDir(), p)
	if err != nil {
		t.Fatal("startup failure lost recovery UI", err)
	}
	defer Stop()
	if url == "" || p.opens != 1 || !strings.Contains(Snapshot(), `"status":"network_error"`) || !strings.Contains(Snapshot(), `"tunnel":false`) {
		t.Fatal("unexpected startup state", p.opens)
	}
	if err := current.Load().c.SetVPNEnabled(false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(Snapshot(), `"status":"disabled"`) {
		t.Fatal(Snapshot())
	}
	Stop()
	Stop()
	if URL() != "" || p.opens != 1 {
		t.Fatal("shutdown recreated a tunnel")
	}
}

func TestAndroidRestartRetriesFailedTunnelWithoutReplacingControlUI(t *testing.T) {
	p := &idleService{}
	dir := t.TempDir()
	url, err := Start(dir, p)
	if err != nil {
		t.Fatal(err)
	}
	defer Stop()
	// A running local HTTP server does not mean Android granted a TUN.
	// Retrying from the Activity after consent must retry the network too.
	retryURL, err := Start(dir, p)
	if err != nil || retryURL != url || p.opens != 2 || p.closes != 0 {
		t.Fatal("retry did not preserve the UI and retry Android", err, p.opens, p.closes)
	}
	if !strings.Contains(Snapshot(), `"status":"network_error"`) || !current.Load().c.VPNEnabled() {
		t.Fatal("failed retry changed enabled intent or hid the error", Snapshot())
	}
	if err := current.Load().c.SetVPNEnabled(false); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(dir, p); err != nil || p.opens != 2 || current.Load().c.VPNEnabled() {
		t.Fatal("opening the existing UI re-enabled a disabled VPN", err, Snapshot())
	}
}

type testTunnel struct {
	c      *client.Client
	closes int
}

func (t *testTunnel) Name() (string, error) { return "test-tun", nil }
func (t *testTunnel) Close()                { t.closes++; t.c.SetTunnel(false) }

func TestAndroidLockdownOffUsesDirectWithoutReleasingTunnel(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "profile.json"), []byte(`{"pending_protection":["127.0.0.1"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	dials := 0
	c, err := client.New(dir, &transport.Dialer{Control: func(string, string, syscall.RawConn) error { dials++; return errors.New("observed direct socket") }})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p := &idleService{lockdown: true}
	// Full-mode off/on can reuse the same device-wide local interface.
	if err := c.SetTrafficMode(client.TrafficAll); err != nil {
		t.Fatal(err)
	}
	tunnel := &testTunnel{c: c}
	c.SetTunnel(true)
	c.SetNetworkController(&session{c: c, p: p, t: tunnel, scope: "true:null"})
	if err = c.SetVPNEnabled(false); err != nil {
		t.Fatal(err)
	}
	state := c.State().(map[string]any)
	if state["status"] != "disabled" || state["tunnel"] != true || state["guard"] != true || tunnel.closes != 0 || p.opens != 0 || p.closes != 0 {
		t.Fatal(state, tunnel, p)
	}
	_, _ = c.Dial(context.Background(), "tcp", "127.0.0.1", 443)
	if dials != 1 {
		t.Fatal("off did not bypass VPN server")
	}
	if err = c.SetVPNEnabled(true); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Dial(context.Background(), "tcp", "127.0.0.1", 443); !errors.Is(err, client.ErrVPNUnavailable) || dials != 1 {
		t.Fatal("offline re-enable leaked", err, dials)
	}
	p.lockdown = false
	if err = c.SetVPNEnabled(false); err != nil {
		t.Fatal(err)
	}
	if tunnel.closes != 1 || p.closes != 1 || c.State().(map[string]any)["tunnel"] != false {
		t.Fatal("ordinary off retained interface")
	}
}

type omittedPackageService struct {
	idleService
	selected model.ApplicationInfo
}

func (p *omittedPackageService) InstalledApplication(name string) (string, error) {
	if p.catalogueError != nil {
		return "", p.catalogueError
	}
	if name != p.selected.Path {
		return "", nil
	}
	raw, err := json.Marshal(p.selected)
	return string(raw), err
}

func TestRefreshVerifiesKnownPackageOmittedByEnumeration(t *testing.T) {
	c, err := client.New(t.TempDir(), &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	app := model.ApplicationInfo{ID: strings.Repeat("a", 64), Name: "Manual", Path: "example.manual", Platform: "android"}
	p := &omittedPackageService{selected: app}
	if err = c.SetInstalledApplications([]model.ApplicationInfo{app}); err != nil {
		t.Fatal(err)
	}
	if err = updateApplications(c, p); err != nil {
		t.Fatal(err)
	}
	apps := c.State().(map[string]any)["applications"].([]model.Application)
	if len(apps) != 1 || apps[0].ID != app.ID {
		t.Fatal("verified application disappeared after refresh")
	}
	// The package still exists but its identity lookup, unlike the scan, failed.
	if err := c.RefreshAndroidApplications(func() ([]model.ApplicationInfo, error) { return []model.ApplicationInfo{}, nil },
		func(string) (model.ApplicationInfo, error) {
			return model.ApplicationInfo{}, errors.New("package manager offline")
		}); err == nil {
		t.Fatal("incomplete refresh accepted")
	}
	if len(c.State().(map[string]any)["applications"].([]model.Application)) != 1 {
		t.Fatal("lookup failure removed saved app")
	}
	p.selected = model.ApplicationInfo{}
	if err = updateApplications(c, p); err != nil {
		t.Fatal(err)
	}
	if apps := c.State().(map[string]any)["applications"].([]model.Application); len(apps) != 0 {
		t.Fatal("uninstalled application still selectable")
	}
}

func TestAndroidRenameDoesNotReopenTunnelOnReapply(t *testing.T) {
	c, err := client.New(t.TempDir(), &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	app := model.ApplicationInfo{ID: strings.Repeat("a", 64), Name: "Before", Path: "example.allowed", Platform: "android"}
	if err = c.SetInstalledApplications([]model.ApplicationInfo{app}); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Action(t.Context(), "applications", map[string]any{"id": app.ID, "decision": "addresses"}); err != nil {
		t.Fatal(err)
	}
	_, initial := c.ApplicationScope()
	raw, err := json.Marshal(initial)
	if err != nil {
		t.Fatal(err)
	}
	p := &idleService{}
	tun := &testTunnel{c: c}
	s := &session{c: c, p: p, t: tun, scope: "false:" + string(raw)}
	c.SetNetworkController(s)
	app.Name = "After"
	if err := c.SetInstalledApplications([]model.ApplicationInfo{app}); err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(true); err != nil || p.opens != 0 || p.closes != 0 || tun.closes != 0 {
		t.Fatalf("renaming reopened TUN: opens=%d err=%v", p.opens, err)
	}
}

type retryService struct {
	idleService
	calls   atomic.Int32
	retried chan struct{}
}

func (p *retryService) OpenTunnel(bool, string) (int64, error) {
	if p.calls.Add(1) == 2 {
		close(p.retried)
	}
	return 0, errors.New("temporary establish failure")
}

func TestAndroidStartupRetriesWithoutActivity(t *testing.T) {
	p := &retryService{retried: make(chan struct{})}
	url, err := Start(t.TempDir(), p)
	if err != nil || url == "" {
		t.Fatal("control UI unavailable", err)
	}
	defer Stop()
	select {
	case <-p.retried:
		if URL() != url {
			t.Fatal("retry replaced the control UI")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("control UI is alive but no second OpenTunnel after transient failure")
	}
}

func TestAndroidCatalogueAndTunnelFailuresAreIndependent(t *testing.T) {
	p := &idleService{catalogueError: errors.New("inventory unavailable")}
	if _, err := Start(t.TempDir(), p); err != nil {
		t.Fatal(err)
	}
	defer Stop()
	var state struct {
		Power     string `json:"power_error"`
		Catalogue string `json:"catalogue_error"`
	}
	if err := json.Unmarshal([]byte(Snapshot()), &state); err != nil {
		t.Fatal(err)
	}
	if state.Power != errConsentRequired.Error() || !strings.Contains(state.Catalogue, "inventory unavailable") {
		t.Fatalf("power_error=%q catalogue_error=%q", state.Power, state.Catalogue)
	}
}

package client

import (
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

func TestCompanionGatewayIsBoundToOneOwnerAndEndpoint(t *testing.T) {
	c := testTrafficClient(t)
	app, other := testApp("a"), testApp("b")
	fields := map[string]any{"confirm": true, "app_id": app.ID, "port": float64(1080), "endpoint": "[2606:4700:4700::1111]:8443"}
	if err := c.secondaryAction(fields); err == nil {
		t.Fatal("unobserved process approved")
	}
	for _, decision := range []string{"trusted", "pending"} {
		c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: decision}
		if err := c.secondaryAction(fields); (err == nil) != (decision == "pending") {
			t.Fatal("wrong eligibility", decision, err)
		}
	}
	key := flowKey{Target: "2606:4700:4700::1111", Port: 8443, Network: "tcp", AppID: app.ID}
	if c.routeFlowLocked(key) != policy.CompanionGateway {
		t.Fatal("companion cannot reach its gateway")
	}
	lost := make(chan struct{})
	close(lost)
	c.SetDesktopHealth(make(chan struct{}), lost)
	if c.routeFlowLocked(key) != policy.Block {
		t.Fatal("companion allowed during DNS loss")
	}
	c.SetDesktopHealth(lost, make(chan struct{}))
	if c.routeFlowLocked(key) != policy.Block {
		t.Fatal("companion allowed during owner loss")
	}
	c.SetDesktopHealth(nil, nil)
	var attempts int
	c.Direct.Control = func(network, address string, _ syscall.RawConn) error {
		attempts++
		if address != fields["endpoint"] {
			t.Fatalf("unapproved gateway dial %s", address)
		}
		return errors.New("stop before external connection")
	}
	for _, network := range []string{"tcp", "udp"} {
		if _, err := c.dialApplication(t.Context(), network, key.Target, key.Port, app); !errors.Is(err, ErrVPNUnavailable) {
			t.Fatal(err)
		}
		for _, blocked := range []struct {
			target string
			port   uint16
		}{
			{key.Target, 443}, {"1.1.1.1", 8443}, {"gateway.test", 8443},
		} {
			if _, err := c.dialApplication(t.Context(), network, blocked.target, blocked.port, app); !errors.Is(err, ErrVPNUnavailable) {
				t.Fatal("gateway exception too broad", err)
			}
		}
	}
	if attempts != 2 {
		t.Fatalf("expected one bound attempt per protocol, got %d", attempts)
	}
	key.AppID = other.ID
	if c.routeFlowLocked(key) != policy.Block {
		t.Fatal("other process could recurse through the gateway")
	}
	key.AppID = ""
	if c.routeFlowLocked(key) != policy.Block {
		t.Fatal("unattributed process bypassed policy")
	}
	key.AppID = app.ID
	c.config.Pinned = []string{key.Target}
	if c.routeFlowLocked(key) != policy.Block || c.routeLocked("ordinary.test", other.ID) != policy.Block {
		t.Fatal("pinned gateway leaked")
	}
	c.config.Pinned = nil
	c.appInventory = map[string]bool{}
	if c.routeFlowLocked(key) != policy.Block {
		t.Fatal("removed Android package retained gateway")
	}
	c.appInventory = nil
	if err := c.SetTrafficMode(TrafficAll); err != nil {
		t.Fatal(err)
	}
	if c.routeFlowLocked(key) == policy.CompanionGateway {
		t.Fatal("exception survived mode change")
	}
}

func TestCompanionCannotImportUnsafeGateway(t *testing.T) {
	for _, ep := range []string{"localhost:443", "127.0.0.1:8000", "169.254.169.254:443", "[fd00::1]:443", "1.1.1.1:53", "[::ffff:1.1.1.1]:443", "1.1.1.1", "1.1.1.1:0"} {
		if _, err := transport.ParseCompanion(map[string]any{"confirm": true, "app_id": testApp("a").ID, "endpoint": ep, "port": float64(1080)}); err == nil {
			t.Fatal("unsafe gateway accepted", ep)
		}
	}
}

func TestPrimaryRevocationKeepsIndependentSecondary(t *testing.T) {
	c := testTrafficClient(t)
	c.config.TrafficMode = TrafficDual
	c.config.Profile.Rules = []string{"primary.test"}
	c.secondary = new(transport.Runtime)
	c.ready = true
	primary, first := net.Pipe()
	defer first.Close()
	other, second := net.Pipe()
	defer second.Close()
	c.active[primary] = activeFlow{Target: "primary.test", Route: policy.VPN}
	c.active[other] = activeFlow{Target: "ordinary.test", Route: policy.Secondary}
	c.failVPNLocked(activeFlow{Target: "second.test", Route: policy.Secondary})
	if err := c.forgetAccessLocked(); err != nil {
		t.Fatal(err)
	}
	first.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := first.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("revocation left primary flow open")
	}
	if c.active[other].Route != policy.Secondary || !c.vpnFailed || c.routeLocked("primary.test", "") != policy.Block {
		t.Fatal("revocation changed independent routes")
	}
	if err := other.SetDeadline(time.Time{}); err != nil {
		t.Fatal("independent connection closed", err)
	}
}

func TestCompanionGatewayApprovalReleasesNoSecondaryFlows(t *testing.T) {
	c := testTrafficClient(t)
	app, other := testApp("a"), testApp("b")
	c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "pending"}
	if err := c.secondaryAction(map[string]any{"confirm": true, "app_id": app.ID, "port": float64(1080), "endpoint": "1.1.1.1:443"}); err != nil {
		t.Fatal(err)
	}
	for _, flow := range []activeFlow{{Target: "1.1.1.1", Port: 443, Network: "tcp", AppID: app.ID, Route: policy.CompanionGateway}, {Target: "ordinary.test", Port: 443, Network: "tcp", AppID: other.ID, Route: policy.Secondary}} {
		l, r := net.Pipe()
		defer r.Close()
		c.active[l] = flow
	}
	if _, err := c.Action(t.Context(), "rules", map[string]any{"action": "approve", "target": "1.1.1.1"}); err == nil {
		t.Fatal("unexpected sync")
	}
	if len(c.active) != 0 || c.secondaryAvailableLocked() {
		t.Fatal("blocked gateway left secondary flows open")
	}
}

func TestDualManualPackageReplacementClosesCompanion(t *testing.T) {
	c := testTrafficClient(t)
	c.identity.Platform = "android"
	app := testApp("a")
	app.Platform, app.Path = "android", "example.proxy"
	if err := c.SetInstalledApplications([]model.ApplicationInfo{app}); err != nil {
		t.Fatal(err)
	}
	if err := c.secondaryAction(map[string]any{"confirm": true, "app_id": app.ID, "port": float64(1080), "endpoint": "1.1.1.1:443"}); err != nil {
		t.Fatal(err)
	}
	for _, flow := range []activeFlow{
		{Target: "1.1.1.1", AppID: app.ID, Network: "tcp", Port: 443, Route: policy.CompanionGateway},
		{Target: "ordinary.test", AppID: testApp("b").ID, Network: "udp", Port: 443, Route: policy.Secondary},
	} {
		left, right := net.Pipe()
		defer right.Close()
		c.active[left] = flow
	}
	epoch := c.routeEpoch
	replacement := app
	replacement.ID = testApp("c").ID
	if err := c.updateInstalledApplications([]model.ApplicationInfo{replacement}, false); err != nil {
		t.Fatal(err)
	}
	if c.secondaryAvailableLocked() || len(c.active) != 0 || c.routeEpoch == epoch {
		t.Fatal("a different signer retained the old proxy sessions")
	}
}

func TestDualCatalogueRebindsCompanionUID(t *testing.T) {
	c := testTrafficClient(t)
	c.identity.Platform = "android"
	app := testApp("a")
	app.Platform, app.Path, app.AndroidUID = "android", "example.proxy", 10001
	if err := c.SetInstalledApplications([]model.ApplicationInfo{app}); err != nil {
		t.Fatal(err)
	}
	if err := c.secondaryAction(map[string]any{"confirm": true, "app_id": app.ID, "port": float64(1080), "endpoint": "1.1.1.1:443"}); err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer right.Close()
	c.active[left] = activeFlow{Target: "ordinary.test", AppID: testApp("b").ID, Network: "udp", Port: 443, Route: policy.Secondary}
	epoch := c.routeEpoch
	app.Name = "New label"
	if err := c.SetInstalledApplications([]model.ApplicationInfo{app}); err != nil || len(c.active) != 1 || c.routeEpoch != epoch {
		t.Fatal("proxy rename closed sessions", err)
	}
	app.AndroidUID++
	if err := c.SetInstalledApplications([]model.ApplicationInfo{app}); err != nil || len(c.active) != 0 || c.routeEpoch == epoch {
		t.Fatal("proxy UID change retained stale sessions", err)
	}
}

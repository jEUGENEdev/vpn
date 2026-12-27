package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

type testVPNAdapters struct {
	selected *transport.VPNAdapter
	list     []transport.VPNAdapter
	bind     func(transport.VPNAdapter, string, string, syscall.RawConn) error
}

func (a *testVPNAdapters) Select(v *transport.VPNAdapter) {
	a.selected = v
}

func (a *testVPNAdapters) List() []transport.VPNAdapter { return a.list }
func (a *testVPNAdapters) Bind(v transport.VPNAdapter, network, address string, raw syscall.RawConn) error {
	return a.bind(v, network, address, raw)
}

func TestIndependentVPNAdapter(t *testing.T) {
	c := testTrafficClient(t)
	vpn, browser, trusted := testApp("a"), testApp("b"), testApp("c")
	c.apps[vpn.ID] = model.Application{ApplicationInfo: vpn, Decision: "pending"}
	c.apps[browser.ID] = model.Application{ApplicationInfo: browser, Decision: "addresses"}
	c.apps[trusted.ID] = model.Application{ApplicationInfo: trusted, Decision: "trusted"}
	c.config.Profile.Rules = []string{"protected.test", "8.8.8.8"}
	c.config.Pinned = []string{"pending.test"}
	c.config.Profile.AppUUID = "fixture"
	c.ready = true
	c.SetOwnerLookup(func(context.Context, string, netip.AddrPort, netip.AddrPort) (model.ApplicationInfo, error) {
		return model.ApplicationInfo{}, errors.New("no loopback proxy")
	})
	adapter := transport.VPNAdapter{Name: "utun7", ID: strings.Repeat("a", 64)}
	fields := map[string]any{
		"app_id":   vpn.ID,
		"endpoint": "9.9.9.9:443",
		"confirm":  true,
		"adapter":  map[string]any{"name": adapter.Name, "id": adapter.ID},
	}
	if err := c.secondaryAction(fields); err == nil {
		t.Fatal("accepted a non-existent adapter")
	}
	var dns, tcp, udp atomic.Int32
	a := &testVPNAdapters{list: []transport.VPNAdapter{adapter}}
	a.bind = func(v transport.VPNAdapter, network, address string, _ syscall.RawConn) error {
		if v != adapter {
			t.Error("selected another adapter")
		}
		dst, err := netip.ParseAddrPort(address)
		switch {
		case err != nil:
			t.Error(err)
		case dst.Port() == 53:
			dns.Add(1)
		case dst.Port() != 443 || dst.Addr().String() != "8.8.4.4" && dst.Addr().String() != "2001:4860:4860::8844":
			t.Error("unexpected secondary destination", address)
		case strings.HasPrefix(network, "tcp"):
			tcp.Add(1)
		default:
			udp.Add(1)
		}
		return errors.New("stop before connect")
	}
	c.SetVPNAdapters(a)
	c.Direct.Control = func(string, string, syscall.RawConn) error {
		t.Error("unexpected direct socket")
		return errors.New("direct")
	}
	c.Direct.Resolver = transport.DirectResolver(c.Direct.Control)
	if err := c.secondaryAction(fields); err != nil {
		t.Fatal(err)
	}
	if c.secondary != nil || c.config.Secondary != "" || c.config.External.Port != 0 || a.selected == nil || *a.selected != adapter {
		t.Fatal("adapter mode used a built-in profile or proxy")
	}
	for _, network := range []string{"tcp", "udp"} {
		for _, target := range []string{"protected.test", "sub.protected.test", "pending.test", "8.8.8.8", "9.9.9.9", "127.0.0.1"} {
			if conn, err := c.dialApplication(t.Context(), network, target, 443, browser); err == nil || conn != nil {
				t.Fatal("protected, gateway or private address escaped", target)
			}
		}
		for _, app := range []model.ApplicationInfo{trusted, {}, vpn} {
			if conn, err := c.dialApplication(t.Context(), network, "ordinary.test", 443, app); err == nil || conn != nil {
				t.Fatal("unapproved source escaped")
			}
		}
	}
	if dns.Load()+tcp.Load()+udp.Load() != 0 {
		t.Fatal("forbidden request reached secondary DNS or adapter")
	}
	for _, network := range []string{"tcp", "udp"} {
		for _, target := range []string{"8.8.4.4", "2001:4860:4860::8844", "ordinary.test"} {
			if conn, err := c.dialApplication(t.Context(), network, target, 443, browser); conn != nil || !errors.Is(err, ErrVPNUnavailable) {
				t.Fatal("failed bind did not block connection", err)
			}
		}
	}
	if tcp.Load() != 2 || udp.Load() != 2 || dns.Load() < 2 {
		t.Fatal("missing adapter binding", tcp.Load(), udp.Load(), dns.Load())
	}
	if c.routeFlowLocked(flowKey{Target: "9.9.9.9", Port: 443, Network: "udp", AppID: vpn.ID}) != policy.CompanionGateway {
		t.Fatal("expected pinned gateway exception")
	}

	primary, first := net.Pipe()
	defer first.Close()
	second, peer := net.Pipe()
	defer peer.Close()
	c.active[primary] = activeFlow{Target: "protected.test", AppID: browser.ID, Route: policy.VPN}
	c.active[second] = activeFlow{Target: "ordinary.test", AppID: browser.ID, Route: policy.Secondary}
	epoch := c.routeEpoch
	c.refreshVPNAdapters()
	if c.routeEpoch != epoch {
		t.Fatal("unchanged inventory interrupted traffic")
	}
	a.list = []transport.VPNAdapter{{Name: adapter.Name, ID: strings.Repeat("b", 64)}}
	c.refreshVPNAdapters()
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("adapter replacement left secondary flow alive", err)
	}
	if c.routeEpoch == epoch || c.active[primary].Route != policy.VPN || c.routeLocked("ordinary.test", browser.ID) != policy.Block ||
		c.routeLocked("protected.test", browser.ID) != policy.VPN || c.State().(map[string]any)["secondary_unavailable"] != true {
		t.Fatal("replaced adapter retained permission or interrupted primary")
	}
	bootstrap := flowKey{Target: "9.9.9.9", Port: 443, Network: "udp", AppID: vpn.ID}
	if c.routeFlowLocked(bootstrap) != policy.CompanionGateway {
		t.Fatal("gateway cannot reconnect before adapter creation")
	}
	bootstrap.AppID = browser.ID
	if c.routeFlowLocked(bootstrap) != policy.Block {
		t.Fatal("gateway exception escaped to another process")
	}
	gateway, remote := net.Pipe()
	defer remote.Close()
	c.active[gateway] = activeFlow{Target: "9.9.9.9", Port: 443, Network: "udp", AppID: vpn.ID, Route: policy.CompanionGateway}
	if err := c.secondaryAction(fields); err == nil {
		t.Fatal("accepted stale adapter selection")
	}
	a.list = []transport.VPNAdapter{adapter}
	c.refreshVPNAdapters()
	if c.routeLocked("ordinary.test", browser.ID) != policy.Secondary || c.active[gateway].Route != policy.CompanionGateway {
		t.Fatal("original adapter did not recover or severed its own gateway")
	}
	if err := c.SetTrafficMode(TrafficSelective); err != nil || a.selected != nil {
		t.Fatal("adapter remained selected outside dual mode", err)
	}
}

func TestVPNAdapterRestoredWithoutPlatform(t *testing.T) {
	c := testTrafficClient(t)
	app, browser := testApp("a"), testApp("b")
	c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "pending"}
	c.apps[browser.ID] = model.Application{ApplicationInfo: browser, Decision: "addresses"}
	if err := c.saveApplications(c.apps); err != nil {
		t.Fatal(err)
	}
	v := transport.VPNAdapter{Name: "utun3", ID: strings.Repeat("c", 64)}
	c.SetVPNAdapters(&testVPNAdapters{list: []transport.VPNAdapter{v}})
	if err := c.secondaryAction(map[string]any{
		"app_id":   app.ID,
		"endpoint": "9.9.9.9:444",
		"confirm":  true,
		"adapter":  map[string]any{"name": v.Name, "id": v.ID},
	}); err != nil {
		t.Fatal(err)
	}
	dir := c.dir
	c.Close()
	reopened, err := New(dir, &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	gateway := flowKey{Target: "9.9.9.9", Port: 444, Network: "tcp", AppID: app.ID}
	state := reopened.State().(map[string]any)
	if _, advertised := state["secondary_adapters"]; advertised || state["secondary_unavailable"] != true ||
		reopened.routeFlowLocked(gateway) != policy.Block || reopened.routeLocked("ordinary.test", browser.ID) != policy.Block {
		t.Fatal("restored adapter became active without desktop support")
	}
	source := &testVPNAdapters{}
	reopened.SetVPNAdapters(source)
	if source.selected == nil || *source.selected != v || reopened.routeFlowLocked(gateway) != policy.CompanionGateway ||
		reopened.routeLocked("ordinary.test", browser.ID) != policy.Block {
		t.Fatal("expected pinned gateway only while waiting for the adapter")
	}
	source.list = []transport.VPNAdapter{v}
	reopened.refreshVPNAdapters()
	if reopened.routeLocked("ordinary.test", browser.ID) != policy.Secondary {
		t.Fatal("saved adapter not restored")
	}
}

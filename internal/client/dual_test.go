package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/transport"
	"github.com/miekg/dns"
)

func secondaryLink() string {
	return "vless://" + secure.UUID() + "@1.1.1.1:443?security=reality&type=xhttp&pbk=" + secure.Token() + "&sni=example.com&sid=12ab&path=%2Ftest"
}

func TestDualProfileLocalLifecycle(t *testing.T) {
	c := testTrafficClient(t)
	r := &scopeRecorder{}
	c.SetNetworkController(r)
	link := secondaryLink()
	post := func(fields map[string]any, want int) {
		t.Helper()
		raw, _ := json.Marshal(fields)
		req := httptest.NewRequest("POST", "/local/secondary-vpn", strings.NewReader(string(raw)))
		req.Header.Set("Authorization", "Bearer local")
		w := httptest.NewRecorder()
		c.Handler("local", http.NotFoundHandler()).ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("unexpected secondary-vpn status %d, want %d", w.Code, want)
		}
		if strings.Contains(w.Body.String(), "vless://") || strings.Contains(w.Body.String(), "1.1.1.1") {
			t.Fatal("secret profile returned via local API")
		}
	}
	if err := c.SetTrafficMode("dual"); err == nil {
		t.Fatal("enabled dual mode without a profile")
	}
	post(map[string]any{"uri": link}, 400)
	post(map[string]any{"uri": link, "confirm": true}, 200)
	if !r.all || c.State().(map[string]any)["traffic_mode"] != "dual" || c.State().(map[string]any)["secondary_configured"] != true {
		t.Fatal("new profile did not enable device-wide capture")
	}
	post(map[string]any{"remove": true, "confirm": true}, 400)
	post(map[string]any{"uri": "vless://bad", "confirm": true}, 400)
	dir := c.dir
	c.Close()
	reopened, err := New(dir, &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	c = reopened
	if c.trafficModeLocked() != "dual" || c.routeLocked("elsewhere.test", "") != policy.Secondary {
		t.Fatal("lost secondary route at restart")
	}
	if err := c.SetTrafficMode(TrafficSelective); err != nil {
		t.Fatal(err)
	}
	if err := c.SetTrafficMode("dual"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetTrafficMode(TrafficAll); err != nil {
		t.Fatal(err)
	}
	post(map[string]any{"remove": true, "confirm": true}, 200)
	raw, err := os.ReadFile(filepath.Join(dir, "profile.json"))
	if err != nil || strings.Contains(string(raw), "vless") || c.State().(map[string]any)["secondary_configured"] != false {
		t.Fatal("profile left behind by delete")
	}
}

func TestDualMissingTransportCannotFallThrough(t *testing.T) {
	c := testTrafficClient(t)
	c.config.TrafficMode = TrafficDual
	attempted := false
	c.Direct.Control = func(string, string, syscall.RawConn) error { attempted = true; return errors.New("direct socket") }
	for _, network := range []string{"tcp", "udp"} {
		for _, target := range []string{"127.0.0.1", "::1"} {
			if conn, err := c.Dial(context.Background(), network, target, 443); conn != nil || !errors.Is(err, ErrVPNUnavailable) || attempted {
				t.Fatalf("%s %s bypassed missing second VPN: %v", network, target, err)
			}
		}
	}
}

func TestDualProtectedRulesWinOverSecondary(t *testing.T) {
	c := testTrafficClient(t)
	c.config.TrafficMode = TrafficDual
	c.secondary = new(transport.Runtime)
	c.config.Profile.Rules = []string{"example.org", "1.1.1.1", "2606:4700:4700::1111"}
	c.config.Pinned = []string{"pending.test"}
	c.config.Profile.AppUUID = "granted"
	app := testApp("a")
	for _, ready := range []bool{false, true} {
		c.ready = ready
		for _, decision := range []string{"addresses", "trusted", "pending", "denied", "unknown"} {
			id := app.ID
			if decision == "unknown" {
				id = ""
			} else {
				c.apps[id] = model.Application{ApplicationInfo: app, Decision: decision}
			}
			for _, target := range []string{"sub.example.org", "pending.test", "1.1.1.1", "2606:4700:4700::1111"} {
				want := policy.Block
				if ready && (decision == "trusted" || decision == "addresses") {
					want = policy.VPN
				}
				if got := c.routeLocked(target, id); got != want {
					t.Fatalf("%s %s ready=%v: %s, expected %s", decision, target, ready, got, want)
				}
			}
			want := policy.Secondary
			if decision == "trusted" {
				want = policy.Block
				if ready {
					want = policy.AppVPN
				}
			}
			if got := c.routeLocked("other.test", id); got != want {
				t.Fatalf("%s: ordinary destination got %s, expected %s", decision, got, want)
			}
		}
	}
	c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "trusted"}
	c.config.Profile.AppUUID = ""
	if c.routeLocked("other.test", app.ID) != policy.Block {
		t.Fatal("missing primary credential routed to second provider")
	}
	c.powerPending = true
	if c.routeLocked("other.test", "") != policy.Block {
		t.Fatal("traffic escaped while switching")
	}
}

func TestDualProfileReplacementPowerAndFailedSave(t *testing.T) {
	c := testTrafficClient(t)
	add := func() error { return c.secondaryAction(map[string]any{"confirm": true, "uri": secondaryLink()}) }
	if err := add(); err != nil {
		t.Fatal(err)
	}
	old, epoch := c.secondary, c.routeEpoch
	left, right := net.Pipe()
	defer right.Close()
	c.active[left] = activeFlow{Route: policy.Secondary, Target: "origin.test"}
	if err := add(); err != nil {
		t.Fatal(err)
	}
	if c.secondary == old || c.routeEpoch <= epoch || len(c.active) != 0 {
		t.Fatal("credentials changed without invalidating old flows")
	}
	right.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := right.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("old connection survived", err)
	}
	if err := c.SetVPNEnabled(false); err != nil {
		t.Fatal(err)
	}
	if c.secondary != nil || c.routeLocked("origin.test", "") != policy.Direct {
		t.Fatal("off retained second tunnel")
	}
	if err := c.SetVPNEnabled(true); err != nil {
		t.Fatal(err)
	}
	if c.routeLocked("origin.test", "") != policy.Secondary {
		t.Fatal("on lost saved profile")
	}
	old, epoch = c.secondary, c.routeEpoch
	path := filepath.Join(c.dir, "profile.json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := add(); err == nil || c.secondary != old || c.routeEpoch != epoch {
		t.Fatal("failed save replaced the running tunnel")
	}
	if err := c.SetTrafficMode(TrafficSelective); err == nil || c.routeLocked("origin.test", "") != policy.Secondary {
		t.Fatal("failed mode switch allowed direct")
	}
}

func TestDualDNSKeepsNameUntilRouting(t *testing.T) {
	for name, used := range map[string]uint64{"original": 0, "reserve": dnsWindow} {
		t.Run(name, func(t *testing.T) {
			c := testTrafficClient(t)
			advancePool(t, c.DNS, used)
			c.config.TrafficMode = TrafficDual
			c.secondary = new(transport.Runtime)
			c.config.Pinned = []string{"primary.test"}
			app := testApp("a")
			c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "addresses"}
			c.ready = true
			for host, want := range map[string]policy.Route{"sub.primary.test": policy.VPN, "secondary.test": policy.Secondary} {
				for _, kind := range []uint16{dns.TypeA, dns.TypeAAAA} {
					q := new(dns.Msg).SetQuestion(host+".", kind)
					raw, _ := q.Pack()
					reply, err := c.answerDNS(t.Context(), raw, netip.MustParseAddr("172.29.255.2"), false)
					var msg dns.Msg
					if err != nil || msg.Unpack(reply) != nil || len(msg.Answer) != 1 || msg.Answer[0].Header().Ttl != 0 {
						t.Fatal("expected local synthetic DNS answer", err)
					}
					var ip netip.Addr
					switch rr := msg.Answer[0].(type) {
					case *dns.A:
						ip, _ = netip.AddrFromSlice(rr.A)
					case *dns.AAAA:
						ip, _ = netip.AddrFromSlice(rr.AAAA)
					}
					if kind == dns.TypeA && netip.MustParsePrefix("240.0.0.0/8").Contains(ip.Unmap()) != (used == dnsWindow) {
						t.Fatalf("unexpected address for %s pool: %v", name, ip)
					}
					target, err := c.target(ip)
					if err != nil || !IsFake(ip) || target != host || c.routeLocked(target, app.ID) != want {
						t.Fatal("domain route lost", host, err)
					}
				}
			}
		})
	}
}

func TestDualFailureKeepsOriginalRoute(t *testing.T) {
	c := testTrafficClient(t)
	c.config.TrafficMode = TrafficDual
	c.secondary = new(transport.Runtime)
	c.ready = true
	key := flowKey{Target: "origin.test", Network: "tcp", Port: 443}
	if _, err := c.Dial(t.Context(), key.Network, key.Target, key.Port); !errors.Is(err, ErrVPNUnavailable) {
		t.Fatal(err)
	}
	c.config.Pinned = []string{key.Target}
	if issues := c.vpnIssuesLocked(); len(issues) != 1 || issues[0].Route != policy.Secondary {
		t.Fatal("a policy change rewrote the origin of a recorded failure")
	}
}

func TestDualUnknownSourceCannotSwitchTrustedProvider(t *testing.T) {
	c := testTrafficClient(t)
	c.config.TrafficMode = TrafficDual
	c.secondary = new(transport.Runtime)
	c.ready = true
	app := testApp("a")
	c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "trusted"}
	c.SetOwnerLookup(func(context.Context, string, netip.AddrPort, netip.AddrPort) (model.ApplicationInfo, error) {
		return model.ApplicationInfo{}, errors.New("owner unavailable")
	})
	for _, network := range []string{"tcp", "udp"} {
		source := c.lookupApplication(t.Context(), network, netip.MustParseAddrPort("127.0.0.1:49152"), netip.MustParseAddrPort("127.0.0.1:443"))
		if got := c.routeFlowLocked(flowKey{Target: "ordinary.test", AppID: source.ID, Network: network, Port: 443}); got != policy.Block {
			t.Errorf("%s unidentified trusted source could use %s", network, got)
		}
	}
	if got := c.routeLocked("ordinary.test", testApp("b").ID); got != policy.Secondary {
		t.Fatal("identified unrelated app lost its route")
	}
	c.appInventory = map[string]bool{}
	if got := c.routeLocked("ordinary.test", ""); got != policy.Secondary {
		t.Fatal("an uninstalled trusted package restricted unrelated traffic")
	}
}

func TestDualTrustGrantEndsUnknownSecondaryFlow(t *testing.T) {
	c := testTrafficClient(t)
	c.config.TrafficMode = TrafficDual
	c.secondary = new(transport.Runtime)
	app := testApp("a")
	c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "pending"}
	left, right := net.Pipe()
	defer right.Close()
	c.active[left] = activeFlow{Target: "ordinary.test", Route: policy.Secondary}
	if _, err := c.applicationAction(t.Context(), map[string]any{"id": app.ID, "decision": "trusted"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.active[left]; ok {
		t.Fatal("unidentified connection survived new trust")
	}
}

func TestDualRecoveryRequiresSameProvider(t *testing.T) {
	c := testTrafficClient(t)
	c.config.TrafficMode = TrafficDual
	c.secondary = new(transport.Runtime)
	c.ready = true
	app := testApp("a")
	c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "addresses"}
	const target = "ordinary.test"
	fail := func() {
		t.Helper()
		if _, err := c.dialApplication(t.Context(), "tcp", target, 443, app); !errors.Is(err, ErrVPNUnavailable) {
			t.Fatal("expected unavailable runtime", err)
		}
	}
	reply := func() {
		t.Helper()
		left, right := net.Pipe()
		defer right.Close()
		left.SetDeadline(time.Now().Add(time.Second))
		c.active[left] = activeFlow{Target: target, AppID: app.ID, Network: "tcp", Port: 443, Route: c.routeLocked(target, app.ID)}
		flow := &tracked{Conn: left, c: c, source: app}
		defer flow.Close()
		go right.Write([]byte{1})
		if _, err := flow.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	fail()
	c.config.Pinned = []string{target}
	reply()
	if !c.vpnFailed {
		t.Error("primary reply obscured secondary failure")
	}
	fail()
	reply()
	if issues := c.vpnIssuesLocked(); len(issues) != 1 || issues[0].Route != policy.Secondary {
		t.Error("primary failure or recovery overwrote secondary failure")
	}
	c.config.Pinned = nil
	reply()
	if c.vpnFailed {
		t.Fatal("secondary reply did not clear its failure")
	}
}

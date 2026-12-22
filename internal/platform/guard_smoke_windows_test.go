package platform

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

func requireDisposableWindows(t *testing.T) {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("LINEVPN_NATIVE_RECOVERY_TEST") != "1" {
		t.Skip("disposable Windows runner required")
	}
}

// A separate process opens a fresh, read-only view after each service transition.
// Never call Guard here: a repair could mask a missing persistent filter.
func TestNativeWFPState(t *testing.T) {
	requireDisposableWindows(t)
	phase := os.Getenv("LINEVPN_WFP_EXPECT")
	if phase != "active" && phase != "crashed" && phase != "removed" {
		t.Fatal("expected WFP lifecycle phase missing")
	}
	s, err := wf.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	providers, err := s.Providers()
	if err != nil {
		t.Fatal(err)
	}
	subs, err := s.Sublayers()
	if err != nil {
		t.Fatal(err)
	}
	rules, err := s.Rules()
	if err != nil {
		t.Fatal(err)
	}
	present := phase != "removed"
	foundProvider, foundSub := false, false
	for _, p := range providers {
		if p.ID == provider {
			foundProvider = true
			if !p.Persistent || p.Disabled || p.ServiceName != "" {
				t.Fatal("guard provider depends on a running service or is not persistent")
			}
		}
	}
	for _, sub := range subs {
		if sub.ID == sublayer {
			foundSub = true
			if !sub.Persistent || sub.Provider != provider || sub.Weight != 65535 {
				t.Fatal("incorrect guard sublayer")
			}
		}
	}
	if foundProvider != present || foundSub != present {
		t.Fatalf("unexpected guard provider or sublayer in phase %s", phase)
	}
	owned := make(map[wf.RuleID]*wf.Rule)
	for _, rule := range rules {
		if rule.Provider == provider {
			owned[rule.ID] = rule
		}
	}
	if !present {
		if len(owned) != 0 {
			t.Fatal("guard filters survived removal")
		}
		return
	}

	agent, err := wf.AppID(filepath.Join(os.Getenv("ProgramFiles"), "LineVPN", "resources", "agent", "set-agent.exe"))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := wf.AppID(filepath.Join(os.Getenv("SystemRoot"), "System32", "svchost.exe"))
	if err != nil {
		t.Fatal(err)
	}
	// The adapter can disappear with the worker. Its two persistent permits
	// must still agree. While running, also compare to the actual TUN index.
	tunnel := owned[wf.RuleID(guid("tunnel"+wf.LayerALEAuthConnectV4.String()))]
	if tunnel == nil || len(tunnel.Conditions) != 1 {
		t.Fatal("missing or malformed tunnel permit")
	}
	luid, _ := tunnel.Conditions[0].Value.(uint64)
	if luid == 0 {
		t.Fatal("invalid tunnel LUID")
	}
	if phase == "active" {
		row := windows.MibIfRow2{InterfaceLuid: luid}
		if err := windows.GetIfEntry2Ex(0, &row); err != nil || strconv.FormatUint(uint64(row.InterfaceIndex), 10) != os.Getenv("LINEVPN_WFP_TUN_INDEX") {
			t.Fatal("WFP permits do not select the active tunnel")
		}
	}

	check := func(layer wf.LayerID, key string, action wf.Action, matches ...wf.Match) {
		t.Helper()
		id := wf.RuleID(guid(key + layer.String()))
		r := owned[id]
		if r == nil || r.Layer != layer || r.Sublayer != sublayer || !r.Persistent || r.BootTime || r.Disabled ||
			r.Action != action || r.HardAction != (action == wf.ActionPermit) || len(r.Conditions) != len(matches) {
			t.Fatalf("missing or incorrect %s on %s", key, layer)
		}
		for _, want := range matches {
			if !slices.ContainsFunc(r.Conditions, func(m *wf.Match) bool { return reflect.DeepEqual(*m, want) }) {
				t.Fatalf("incorrect %s condition on %s", key, layer)
			}
		}
		delete(owned, id)
	}
	for _, layer := range []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6} {
		check(layer, "deny", wf.ActionBlock)
		check(layer, "agent", wf.ActionPermit, wf.Match{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: agent})
		check(layer, "loopback", wf.ActionPermit, wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: uint32(wf.ConditionFlagIsLoopback)})
		check(layer, "tunnel", wf.ActionPermit, wf.Match{Field: wf.FieldIPLocalInterface, Op: wf.MatchTypeEqual, Value: luid})
		key, client, server := "dhcp4", uint16(68), uint16(67)
		if layer == wf.LayerALEAuthConnectV6 {
			key, client, server = "dhcp6", 546, 547
		}
		check(layer, key, wf.ActionPermit,
			wf.Match{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: svc},
			wf.Match{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: uint8(wf.IPProtoUDP)},
			wf.Match{Field: wf.FieldIPLocalPort, Op: wf.MatchTypeEqual, Value: client},
			wf.Match{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: server})
	}
	if len(owned) != 0 {
		t.Fatal("unexpected extra guard filters")
	}
}

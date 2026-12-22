package platform

import (
	"errors"
	"syscall"
	"testing"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// On the disposable port-9 fixture force a real WFP failure after a
// successful delete. A new enumeration must still see both original rules.
type doubleDeleteWFP struct{ nativeWFP }

func (s doubleDeleteWFP) remove(k wfpKey) error {
	if err := s.nativeWFP.remove(k); err != nil {
		return err
	}
	return s.nativeWFP.remove(k)
}

func checkWFPAbort(t *testing.T, reader *wf.Session) {
	t.Helper()
	engine, err := openWFP()
	if err != nil {
		t.Fatal(err)
	}
	defer engine.close()
	err = applyWFP(doubleDeleteWFP{engine}, nil)
	if !errors.Is(err, syscall.Errno(windows.FWP_E_FILTER_NOT_FOUND)) {
		t.Fatalf("expected failure on repeated deletion, got %v", err)
	}
	rules, err := reader.Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, layer := range []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6} {
		found := false
		for _, r := range rules {
			if r.ID == wf.RuleID(guid("deny"+layer.String())) && r.Provider == provider && r.Action == wf.ActionBlock {
				found = true
			}
		}
		if !found {
			t.Fatalf("failed cleanup lost %s filter", layer)
		}
	}
}

// Only a disposable elevated Windows host may install the legacy test objects.
// Match port 9 instead of all traffic, so the test cannot cut off CI control.
func TestLegacyUninstallCleanup(t *testing.T) {
	requireDisposableWindows(t)
	s, err := wf.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	other := wf.ProviderID(guid("linevpn-ci-unrelated-provider"))
	if err := s.AddProvider(&wf.Provider{ID: other, Name: "Unrelated recovery test provider"}); err != nil {
		t.Fatal(err)
	}
	defer s.DeleteProvider(other)
	otherSub := wf.SublayerID(guid("linevpn-ci-unrelated-sublayer"))
	if err := s.AddSublayer(&wf.Sublayer{ID: otherSub, Provider: other, Name: "Unrelated test sublayer", Weight: 1}); err != nil {
		t.Fatal(err)
	}
	defer s.DeleteSublayer(otherSub)
	// A matching display name must not transfer ownership to the installer.
	foreign := wf.RuleID(guid("linevpn-ci-unrelated-rule"))
	if err := s.AddRule(&wf.Rule{ID: foreign, Name: "Сеть tunnel", Provider: other, Sublayer: otherSub,
		Layer: wf.LayerALEAuthConnectV6, Action: wf.ActionBlock, Weight: 1,
		Conditions: []*wf.Match{{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: uint16(9)}}}); err != nil {
		t.Fatal(err)
	}
	defer s.DeleteRule(foreign)
	defer Recover(DefaultDir())
	for cycle := 0; cycle < 2; cycle++ {
		if err := s.AddProvider(&wf.Provider{ID: provider, Name: "LineVPN legacy fixture", Persistent: true}); err != nil {
			t.Fatal(err)
		}
		if err := s.AddSublayer(&wf.Sublayer{ID: sublayer, Name: "LineVPN legacy test sublayer", Provider: provider, Persistent: true, Weight: 65535}); err != nil {
			t.Fatal(err)
		}
		for _, layer := range []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6} {
			if err := s.AddRule(&wf.Rule{ID: wf.RuleID(guid("deny" + layer.String())), Name: "LineVPN legacy test", Provider: provider, Sublayer: sublayer, Layer: layer, Persistent: true, Weight: 1, Action: wf.ActionBlock, Conditions: []*wf.Match{{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: uint16(9)}}}); err != nil {
				t.Fatal(err)
			}
		}
		checkWFPAbort(t, s)
		for repeat := 0; repeat < 2; repeat++ {
			if err := Recover(DefaultDir()); err != nil {
				t.Fatal(err)
			}
		}
		providers, err := s.Providers()
		if err != nil {
			t.Fatal(err)
		}
		foundOther := false
		for _, p := range providers {
			if p.ID == provider {
				t.Fatal("legacy provider survived recovery")
			}
			foundOther = foundOther || p.ID == other
		}
		if !foundOther {
			t.Fatal("unrelated provider removed")
		}
		rules, err := s.Rules()
		if err != nil {
			t.Fatal(err)
		}
		foundRule := false
		for _, r := range rules {
			if r.ID == foreign && r.Provider == other && r.Sublayer == otherSub && r.Action == wf.ActionBlock {
				foundRule = true
			}
		}
		if !foundRule {
			t.Fatal("unrelated filter removed or replaced")
		}
	}
}

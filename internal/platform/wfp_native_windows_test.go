package platform

import (
	"runtime"
	"slices"
	"testing"
	"unsafe"

	"github.com/tailscale/wf"
)

func TestWFPWindowsLayout(t *testing.T) {
	var f nativeFilter
	var c nativeCondition
	if unsafe.Sizeof(nativeProvider{}) != 64 || unsafe.Sizeof(nativeSublayer{}) != 72 ||
		unsafe.Sizeof(f) != 200 || unsafe.Offsetof(f.weight) != 96 || unsafe.Offsetof(f.action) != 128 ||
		unsafe.Offsetof(f.filterID) != 176 || unsafe.Offsetof(f.effectiveWeight) != 184 ||
		unsafe.Sizeof(c) != 40 || unsafe.Offsetof(c.typ) != 24 || unsafe.Offsetof(c.value) != 32 {
		t.Fatal("incorrect 64-bit WFP layout")
	}
}

func TestWFPReadback(t *testing.T) {
	var pins runtime.Pinner
	defer pins.Unpin()
	policy := wfpPolicy("agent", "system", 10)
	for _, r := range policy[2:] {
		f := makeFilter(r, &pins)
		if f.id != wf.RuleID(guid(r.kind+f.layer.String())) {
			t.Fatal("changed legacy rule key")
		}
		slices.Reverse(unsafe.Slice(f.conditions, f.count))
		if !f.matches(r) {
			t.Fatal("condition order affected matching", r.kind)
		}
		// Native readback returned 0x49 for both AppID and DHCP permits
		// submitted as 0x09 on Windows Server 2025.
		f.flags |= 0x40
		if !f.matches(r) {
			t.Fatal("indexing changed the effective policy", r.kind)
		}
		for _, change := range []func(*nativeFilter){
			func(f *nativeFilter) { f.flags ^= persistent },
			func(f *nativeFilter) { f.flags |= 0x20 },       // FWPM_FILTER_FLAG_DISABLED
			func(f *nativeFilter) { f.flags |= 0x80000000 }, // unrecognized flag
			func(f *nativeFilter) { f.flags ^= clearActionRight },
			func(f *nativeFilter) { f.action = 0 },
			func(f *nativeFilter) { f.weight.value = new(uint64) },
			func(f *nativeFilter) { f.count++ },
			func(f *nativeFilter) { f.provider = nil },
			func(f *nativeFilter) { f.sublayer = wf.SublayerID{} },
			func(f *nativeFilter) { f.layer = wf.LayerID{} },
		} {
			altered := *f
			change(&altered)
			if altered.matches(r) {
				t.Fatal("accepted incorrect rule", r.kind)
			}
		}
		if r.kind == "tunnel" {
			stale := r
			stale.luid++
			if f.matches(stale) {
				t.Fatal("accepted stale tunnel LUID")
			}
		}
		if r.app != "" {
			other := r
			other.app = "changed"
			if f.matches(other) {
				t.Fatal("accepted different executable")
			}
		}
		if r.local != 0 {
			if f.count != 4 || r.app != "system" {
				t.Fatal("unscoped DHCP permit")
			}
			f.conditions.op = wf.MatchTypeNotEqual
			if f.matches(r) {
				t.Fatal("accepted changed DHCP match operator")
			}
		}
		// Foreign filters never become candidates for deletion, including on OFF.
		seen := map[wfpKey]bool{}
		other := wf.ProviderID(guid("other"))
		f.provider = &other
		f.sublayer = wf.SublayerID(guid("other-sub"))
		if inspectFilter(f, policy, seen) == nil || len(seen) != 0 {
			t.Fatal("foreign rule GUID claimed")
		}
		if err := inspectFilter(f, nil, seen); err != nil || len(seen) != 0 {
			t.Fatal("cleanup claimed unrelated filter")
		}
		f.sublayer = sublayer
		if inspectFilter(f, nil, seen) == nil || len(seen) != 0 {
			t.Fatal("foreign filter in guard sublayer claimed")
		}
	}
}

package platform

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// Before MSI, exercise the same native add/readback path as Guard. No test
// policy is ever committed. The real TUN is checked later by TestNativeWFPState.
func TestWFPPolicyTransaction(t *testing.T) {
	requireDisposableWindows(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	agent, err := wf.AppID(exe)
	if err != nil || agent == "" {
		t.Fatalf("test executable AppID unavailable: %v", err)
	}
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	system, err := wf.AppID(filepath.Join(dir, "svchost.exe"))
	if err != nil || system == "" {
		t.Fatalf("service host AppID unavailable: %v", err)
	}
	// Use a real local LUID without creating an adapter or permitting a
	// physical interface, even in the uncommitted policy.
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(interfaces, func(n net.Interface) bool { return n.Flags&net.FlagLoopback != 0 })
	if i < 0 {
		t.Fatal("no loopback interface")
	}
	luid, err := tunnelLUID(interfaces[i].Name)
	if err != nil {
		t.Fatalf("interface LUID lookup: %v", err)
	}
	for _, phase := range []struct {
		name string
		luid uint64
	}{{"bootstrap", 0}, {"attached", luid}} {
		t.Run(phase.name, func(t *testing.T) {
			s, err := openWFP()
			if err != nil {
				t.Fatal(err)
			}
			defer s.close()
			if err := s.begin(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := s.abort(); err != nil {
					t.Errorf("abort: %v", err)
				} else if err := verifyWFP(s, nil); err != nil {
					t.Errorf("unexpected policy after abort: %v", err)
				}
			}()
			if err := verifyWFP(s, nil); err != nil {
				t.Fatalf("expected clean runner before MSI: %v", err)
			}
			want := wfpPolicy(agent, system, phase.luid)
			for _, r := range want {
				if err := s.add(r); err != nil {
					t.Fatalf("add %s %s (IPv6=%t): %v", r.key.class, r.kind, r.v6, err)
				}
			}
			if err := verifyWFP(s, want); err != nil {
				logWFPReadback(t, s, want)
				t.Fatal(err)
			}
		})
	}
}

// Limit diagnostics to our own rule metadata. Never print executable paths,
// AppID blobs, interface identifiers or the contents of other providers.
func logWFPReadback(t *testing.T, s nativeWFP, want []wfpObject) {
	seen, err := s.inspect(want)
	if err != nil {
		t.Logf("repeat enumeration: %v", err)
		return
	}
	for _, r := range want {
		match, found := seen[r.key]
		if match {
			continue
		}
		t.Logf("%s %s (IPv6=%t) present=%t", r.key.class, r.kind, r.v6, found)
		if r.key.class != "filter" {
			continue
		}
		var f *nativeFilter
		if err := wfpCall("FwpmFilterGetByKey0", uintptr(s), uintptr(unsafe.Pointer(&r.key.ID)), uintptr(unsafe.Pointer(&f))); err != nil {
			t.Log(err)
			continue
		}
		if f == nil {
			continue
		}
		defer fwpuclnt.NewProc("FwpmFreeMemory0").Call(uintptr(unsafe.Pointer(&f)))
		var pins runtime.Pinner
		defer pins.Unpin()
		expected := makeFilter(r, &pins)
		t.Logf("flags=%#x want=%#x layerMatch=%t actionMatch=%t weightType=%d weightMatch=%t conditions=%d want=%d",
			f.flags, expected.flags, f.layer == expected.layer, f.action == expected.action, f.weight.typ,
			f.weight.typ == fwpUint64 && f.weight.value != nil && *f.weight.value == r.weight, f.count, expected.count)
		if f.count != expected.count || f.conditions == nil {
			continue
		}
		for _, wc := range unsafe.Slice(expected.conditions, expected.count) {
			if !slices.ContainsFunc(unsafe.Slice(f.conditions, f.count), func(c nativeCondition) bool { return c.matches(wc) }) {
				t.Logf("mismatched condition %s (expected type=%d, operator=%d)", wc.field, wc.typ, wc.op)
			}
		}
	}
}

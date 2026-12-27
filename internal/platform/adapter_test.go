//go:build !android

package platform

import (
	"net"
	"testing"
)

func TestAdapterIdentity(t *testing.T) {
	address := func(s string) net.Addr {
		t.Helper()
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	i := &net.Interface{Name: "utun7", Index: 42, Flags: net.FlagUp | net.FlagPointToPoint}
	v4, v6 := address("10.2.0.7/24"), address("fd00:1::7/64")
	link := address("fe80::1/64")
	want, ok := adapterIdentity(i, "device", []net.Addr{v4, v6})
	if !ok {
		t.Fatal("expected a selectable interface")
	}
	if got, ok := adapterIdentity(i, "device", []net.Addr{v6, link, v4}); !ok || got != want {
		t.Fatal("address order or link-local address changed identity")
	}
	for _, addresses := range [][]net.Addr{nil, {link}, {v4, address("172.29.255.1/30")}, {address("fd04:6c69:6e65:ffff::1/126")}} {
		if _, ok := adapterIdentity(i, "device", addresses); ok {
			t.Fatal("accepted own TUN or unconfigured interface")
		}
	}
	changed := *i
	changed.Index++
	other, _ := adapterIdentity(&changed, "device", []net.Addr{v4, v6})
	replaced, _ := adapterIdentity(i, "another", []net.Addr{v4, v6})
	renumbered, _ := adapterIdentity(i, "device", []net.Addr{address("10.2.0.8/24"), v6})
	if other == want || replaced == want || renumbered == want {
		t.Fatal("adapter identity survived replacement")
	}
	own := systemVPNAdapters{own: i.Name}
	if _, ok := own.identify(i); ok {
		t.Fatal("own interface appeared in adapter picker")
	}
}

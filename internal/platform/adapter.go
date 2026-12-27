//go:build !android

package platform

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/jEUGENEdev/vpn/internal/transport"
	"github.com/sagernet/sing/common/control"
)

type systemVPNAdapters struct {
	own      string
	selected *atomic.Pointer[transport.VPNAdapter]
}

func (s systemVPNAdapters) Select(adapter *transport.VPNAdapter) {
	s.selected.Store(adapter)
}

func (s systemVPNAdapters) List() []transport.VPNAdapter {
	var list []transport.VPNAdapter
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for i := range interfaces {
		if a, ok := s.identify(&interfaces[i]); ok {
			list = append(list, a)
		}
	}
	return list
}

func (s systemVPNAdapters) identify(i *net.Interface) (transport.VPNAdapter, bool) {
	if i == nil || i.Index <= 0 || i.Name == s.own || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
		return transport.VPNAdapter{}, false
	}
	device := nativeVPNDevice(i)
	if device == "" {
		return transport.VPNAdapter{}, false
	}
	addresses, err := i.Addrs()
	if err != nil {
		return transport.VPNAdapter{}, false
	}
	return adapterIdentity(i, device, addresses)
}

// Neither utun names nor interface indices are stable identities. Include the
// native device discriminator and local unicast addresses, but do not expose
// the raw addresses in the UI or in the profile.
func adapterIdentity(i *net.Interface, device string, addresses []net.Addr) (transport.VPNAdapter, bool) {
	var ips []string
	for _, addr := range addresses {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil || !prefix.Addr().IsGlobalUnicast() {
			continue
		}
		ip := prefix.Addr().Unmap().String()
		if ip == "172.29.255.1" || ip == "fd04:6c69:6e65:ffff::1" {
			return transport.VPNAdapter{}, false
		}
		ips = append(ips, ip)
	}
	if len(ips) == 0 {
		return transport.VPNAdapter{}, false
	}
	slices.Sort(ips)
	material := fmt.Sprintf("%s\x00%d\x00%s\x00%s", i.Name, i.Index, device, strings.Join(ips, ","))
	a := transport.VPNAdapter{Name: i.Name, ID: fmt.Sprintf("%x", sha256.Sum256([]byte(material)))}
	return a, a.Valid()
}

func (s systemVPNAdapters) Bind(want transport.VPNAdapter, network, address string, raw syscall.RawConn) error {
	// Never use a default interface if the VPN closes, changes address or is
	// replaced between discovery and connect. Check again after setsockopt.
	unavailable := errors.New("адаптер второго VPN отключён или изменился")
	i, err := net.InterfaceByName(want.Name)
	if err != nil {
		return unavailable
	}
	if got, ok := s.identify(i); !ok || got != want {
		return unavailable
	}
	switch network {
	case "tcp4", "tcp6", "udp4", "udp6":
	default:
		return net.UnknownNetworkError(network)
	}
	if err := control.BindToInterface(nil, i.Name, i.Index)(network, address, raw); err != nil {
		return err
	}
	after, err := net.InterfaceByIndex(i.Index)
	if err != nil {
		return unavailable
	}
	if got, ok := s.identify(after); !ok || got != want {
		return unavailable
	}
	return nil
}

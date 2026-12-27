//go:build !android

package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/jEUGENEdev/vpn/internal/client"
	"github.com/jEUGENEdev/vpn/internal/owner"
	"github.com/jEUGENEdev/vpn/internal/transport"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
)

type desktopTunnel interface {
	Name() (string, error)
	Close()
}

type Desktop struct {
	Client      *client.Client
	Tunnel      desktopTunnel
	owner       *owner.Desktop
	dns         *dnsSession
	cancelWatch context.CancelFunc
	watchDone   <-chan struct{}
	network     tun.NetworkUpdateMonitor
	monitor     tun.DefaultInterfaceMonitor
}

func Start(ctx context.Context, dir string) (*Desktop, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// A worker restart is not a request to turn protection off.
	networkError := prepareNetwork(dir, Guard, Recover)
	finder := control.NewDefaultInterfaceFinder()
	network, e := tun.NewNetworkUpdateMonitor(logger.NOP())
	if e != nil {
		return nil, e
	}
	if e = network.Start(); e != nil {
		return nil, e
	}
	monitor, e := tun.NewDefaultInterfaceMonitor(network, logger.NOP(), tun.DefaultInterfaceMonitorOptions{InterfaceFinder: finder})
	if e != nil {
		network.Close()
		return nil, e
	}
	if e = monitor.Start(); e != nil {
		network.Close()
		return nil, e
	}
	var selected atomic.Pointer[transport.VPNAdapter]
	dialer := &transport.Dialer{Control: control.BindToInterfaceFunc(finder, func(network, address string) (string, int, error) {
		i := monitor.DefaultInterface()
		if i == nil {
			return "", 0, errors.New("нет сетевого подключения")
		}
		// A second tunnel cannot carry the physical connections of either VPN.
		if a := selected.Load(); a != nil && a.Name == i.Name {
			return "", 0, errors.New("недоступен основной сетевой интерфейс")
		}
		return i.Name, i.Index, nil
	})}
	dialer.Resolver = transport.DirectResolver(dialer.Control)
	transport.InstallDialer(dialer)
	c, e := client.New(dir, dialer)
	if e != nil {
		monitor.Close()
		network.Close()
		return nil, e
	}
	d := &Desktop{Client: c, network: network, monitor: monitor}
	// Do not open a privileged owner pipe for a disabled macOS service.
	supervised := runtime.GOOS == "darwin" && c.VPNEnabled() && networkError == nil
	if runtime.GOOS != "darwin" || supervised {
		if resolver, err := owner.NewDesktop(); err == nil {
			d.owner = resolver
			c.SetOwnerLookup(resolver.Lookup)
		}
	}
	// StartTunnel can deliver packets before DNS registration and setuid.
	// Keep this window closed even if opening a privileged helper fails.
	var ownerDone <-chan struct{}
	if supervised {
		if d.owner != nil {
			ownerDone = d.owner.Done()
		}
		if ownerDone == nil {
			ownerDone = unavailable()
		}
		c.SetDesktopHealth(ownerDone, unavailable())
	}
	if supervised && d.owner == nil {
		c.SetGuard(true)
		c.SetNetworkError(errors.New("Не удалось запустить определение приложений. Служба перезапускается."))
	} else {
		d.startNetwork(ctx, networkError, func() (desktopTunnel, error) {
			name := tun.CalculateInterfaceName("linevpn")
			monitor.RegisterMyInterface(name)
			return c.StartTunnel(ctx, tun.Options{Name: name, AutoRoute: true, StrictRoute: false, InterfaceFinder: finder, InterfaceMonitor: monitor})
		}, Guard, startTunnelDNS)
	}
	if err := ctx.Err(); err != nil {
		d.Close()
		return nil, err
	}
	if e = DropPrivileges(dir); e != nil {
		d.Close()
		return nil, e
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		var own string
		if d.Tunnel != nil {
			own, _ = d.Tunnel.Name()
		}
		c.SetVPNAdapters(systemVPNAdapters{own: own, selected: &selected})
	}
	if supervised && d.dns != nil {
		d.supervise(ctx, ownerDone)
	}
	return d, nil
}

// Each attempt runs in a fresh privileged worker. Close a partial TUN, never
// the persistent deny rules. Guard denotes the last confirmed filter update.
func (d *Desktop) startNetwork(ctx context.Context, prepared error, open func() (desktopTunnel, error), guard func(string) error, startDNS func(context.Context) (*dnsSession, error)) {
	c := d.Client
	if prepared != nil {
		c.SetNetworkError(fmt.Errorf("системная защита: %w", prepared))
		return
	}
	if !c.VPNEnabled() || ctx.Err() != nil {
		return
	}
	c.SetGuard(true)
	t, err := open()
	if err != nil {
		c.SetNetworkError(fmt.Errorf("TUN: %w", err))
		return
	}
	if ctx.Err() != nil {
		t.Close()
		return
	}
	name, err := t.Name()
	if err == nil && name == "" {
		err = errors.New("пустое имя интерфейса")
	}
	if err == nil {
		err = guard(name)
	}
	if err != nil {
		c.SetGuard(false)
		t.Close()
		c.SetNetworkError(fmt.Errorf("фильтр TUN: %w", err))
		return
	}
	dns, err := startDNS(ctx)
	if err != nil {
		t.Close()
		c.SetNetworkError(fmt.Errorf("DNS: %w", err))
		return
	}
	d.Tunnel, d.dns = t, dns
}

func unavailable() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}

// The existing client retry loop handles both startup and runtime failures.
// The watcher only observes SystemConfiguration. It cannot change privileges.
func (d *Desktop) supervise(ctx context.Context, ownerDone <-chan struct{}) {
	ctx, d.cancelWatch = context.WithCancel(ctx)
	d.Client.SetDesktopHealth(ownerDone, d.dns.lost)
	done := make(chan struct{})
	d.watchDone = done
	changes := make(chan struct{}, 1)
	cb := d.monitor.RegisterCallback(func(*control.Interface, int) {
		select {
		case changes <- struct{}{}:
		default:
		}
	})
	go func() {
		defer close(done)
		defer d.monitor.UnregisterCallback(cb)
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		d.dns.watch(ctx, changes, ticker.C)
	}()
}

func (d *Desktop) Close() {
	if d.cancelWatch != nil {
		d.cancelWatch()
		<-d.watchDone
	}
	if d.dns != nil {
		d.dns.Close()
	}
	if d.owner != nil {
		d.owner.Close()
	}
	if d.Client != nil {
		d.Client.Close()
	}
	if d.Tunnel != nil {
		d.Tunnel.Close()
	}
	if d.monitor != nil {
		d.monitor.Close()
	}
	if d.network != nil {
		d.network.Close()
	}
}
func DefaultDir() string {
	if p := os.Getenv("PROGRAMDATA"); p != "" {
		return filepath.Join(p, "LineVPN")
	}
	return "/var/lib/linevpn"
}

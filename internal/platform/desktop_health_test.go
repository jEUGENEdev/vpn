//go:build !android

package platform

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jEUGENEdev/vpn/internal/client"
	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/transport"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/x/list"
)

type testMonitor struct {
	tun.DefaultInterfaceMonitor
	callback tun.DefaultInterfaceUpdateCallback
}

func (m *testMonitor) RegisterCallback(cb tun.DefaultInterfaceUpdateCallback) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	m.callback = cb
	return nil
}
func (m *testMonitor) UnregisterCallback(*list.Element[tun.DefaultInterfaceUpdateCallback]) {}
func (m *testMonitor) Close() error                                                         { return nil }

type recoveryController chan struct{}

func (p recoveryController) Check(bool) error { return nil }
func (p recoveryController) Apply(enabled bool) error {
	if enabled {
		close(p)
		return client.ErrNetworkRestart
	}
	return nil
}

func TestDesktopHelperRecovery(t *testing.T) {
	for _, fault := range []string{"owner", "scutil", "wake", "interface", "off", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dir := t.TempDir()
				direct := 0
				dialer := &transport.Dialer{Control: func(string, string, syscall.RawConn) error { direct++; return errors.New("stop before connect") }}
				start := func() (*Desktop, chan struct{}, *testMonitor) {
					c, err := client.New(dir, dialer)
					if err != nil {
						t.Fatal(err)
					}
					c.SetOwnerLookup(func(context.Context, string, netip.AddrPort, netip.AddrPort) (model.ApplicationInfo, error) {
						return model.ApplicationInfo{}, errors.New("no tuple")
					})
					c.SetGuard(true)
					c.SetTunnel(true)
					r, w := io.Pipe()
					m := &testMonitor{}
					s := newDNSSession(w, func() error { defer r.Close(); _, err := io.Copy(io.Discard, r); return err }, func(context.Context) ([]byte, error) { return []byte("No such key"), nil })
					d := &Desktop{Client: c, dns: s, monitor: m}
					owner := make(chan struct{})
					d.supervise(t.Context(), owner)
					v := c.State().(map[string]any)
					if v["attribution_available"] != true || v["dns_available"] != true || v["power_error"] != "" || v["guard"] != true {
						t.Fatal("healthy worker not ready")
					}
					return d, owner, m
				}
				d, owner, m := start()
				// Stagger worker and DNS timers so the wake test observes the error before the next retry.
				time.Sleep(2 * time.Second)
				restart := make(recoveryController)
				d.Client.SetNetworkController(restart)
				workerCtx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan struct{})
				go func() { defer close(done); d.Client.Run(workerCtx) }()
				synctest.Wait()
				switch fault {
				case "owner":
					close(owner)
				case "scutil":
					d.dns.input.Close()
					synctest.Wait()
				case "wake":
					time.Sleep(14 * time.Second)
					synctest.Wait()
				case "interface":
					m.callback(nil, 0)
					synctest.Wait()
				case "cancel", "off":
					if fault == "off" {
						close(owner)
						if err := d.Client.SetVPNEnabled(false); err != nil {
							t.Fatal(err)
						}
					} else {
						cancel()
						d.cancelWatch()
						close(owner)
					}
					time.Sleep(20 * time.Second)
					select {
					case <-restart:
						t.Fatal("recovery outlived OFF or cancellation")
					default:
					}
					cancel()
					<-done
					d.Close()
					if fault == "off" {
						err := prepareNetwork(dir, func(string) error { t.Fatal("stale recovery turned protection on"); return nil }, func(string) error { return nil })
						if err != nil {
							t.Fatal(err)
						}
					}
					return
				}
				// A public readiness check must fail without exposing helper details.
				if v := d.Client.DesktopHealth(); v["power_error"] != "network_error" || len(v) != 5 {
					t.Fatal("incorrect public health during helper outage")
				}
				// Check immediately, including before the asynchronous service restart.
				v := d.Client.State().(map[string]any)
				if v["dns_available"] != (fault == "owner") || v["attribution_available"] != (fault != "owner") || v["status"] != "network_error" || v["power_error"] == "" || v["guard"] != true {
					t.Fatal("incorrect live status")
				}
				for _, network := range []string{"tcp", "udp"} {
					for _, target := range []string{"127.0.0.1", "::1"} {
						if conn, err := d.Client.Dial(t.Context(), network, target, 443); err == nil {
							conn.Close()
							t.Fatal("unexpected connection")
						}
					}
				}
				if direct != 0 {
					t.Fatal("direct socket during helper outage")
				}
				select {
				case <-restart:
				case <-time.After(6 * time.Second):
					t.Fatal("no restart requested")
				}
				cancel()
				<-done
				d.Close()
				if err := prepareNetwork(dir, func(string) error { return nil }, func(string) error { t.Fatal("recovery removed protection"); return nil }); err != nil {
					t.Fatal(err)
				}
				next, _, _ := start()
				defer next.Close()
				if conn, err := next.Client.Dial(t.Context(), "tcp", "127.0.0.1", 443); err == nil {
					conn.Close()
				}
				if direct != 1 {
					t.Fatal("ordinary traffic still blocked after recovery")
				}
			})
		})
	}
}

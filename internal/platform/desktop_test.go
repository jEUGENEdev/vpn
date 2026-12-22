//go:build !android

package platform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jEUGENEdev/vpn/internal/client"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

type testDesktopTunnel struct{ c *client.Client }

func (testDesktopTunnel) Name() (string, error) { return "utun8", nil }
func (t testDesktopTunnel) Close()              { t.c.SetTunnel(false) }

type restartRequest struct{ calls []bool }

func (*restartRequest) Check(bool) error { return nil }
func (r *restartRequest) Apply(enabled bool) error {
	r.calls = append(r.calls, enabled)
	return client.ErrNetworkRestart
}

// Only the native OS operations are fakes. A second privileged worker must
// read the same profile, without ever issuing a cleanup or a direct dial.
func TestDesktopNetworkRecoversOnce(t *testing.T) {
	for _, fault := range []string{"guard", "tun", "bind", "dns"} {
		t.Run(fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, "profile.json")
				const profile = `{"traffic_mode":"all","vpn_disabled":false}`
				if err := os.WriteFile(path, []byte(profile), 0600); err != nil {
					t.Fatal(err)
				}
				var restart restartRequest
				var direct, filters int
				for attempt := 0; attempt < 2; attempt++ {
					fail := func(stage string) error {
						if attempt == 0 && fault == stage {
							return errors.New("temporary failure")
						}
						return nil
					}
					guard := func(name string) error {
						if name == "" {
							filters++
							return fail("guard")
						}
						if name != "utun8" {
							t.Fatal("wrong TUN")
						}
						return fail("bind")
					}
					prepared := prepareNetwork(dir, guard, func(string) error { t.Fatal("removed guard"); return nil })
					c, err := client.New(dir, &transport.Dialer{Control: func(string, string, syscall.RawConn) error {
						direct++
						return errors.New("stop before connect")
					}})
					if err != nil {
						t.Fatal(err)
					}
					d := &Desktop{Client: c}
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					d.startNetwork(ctx, prepared, func() (desktopTunnel, error) {
						if err := fail("tun"); err != nil {
							return nil, err
						}
						c.SetTunnel(true)
						return testDesktopTunnel{c}, nil
					}, guard, func(context.Context) (*dnsSession, error) { return nil, fail("dns") })
					c.SetNetworkController(&restart)
					go c.Run(ctx)
					synctest.Wait()
					s := c.State().(map[string]any)
					ready := attempt == 1
					if s["tunnel"] != ready || s["guard"] != (ready || fault == "dns" || fault == "tun") || (s["power_error"] == "") != ready || s["vpn_enabled"] != true || s["traffic_mode"] != "all" {
						t.Fatalf("attempt %d: tunnel=%v guard=%v status=%v", attempt, s["tunnel"], s["guard"], s["status"])
					}
					time.Sleep(15 * time.Second)
					synctest.Wait()
					if len(restart.calls) != 1 || !restart.calls[0] || !c.VPNEnabled() {
						t.Fatalf("restart requests %v", restart.calls)
					}
					for _, host := range []string{"127.0.0.1", "::1"} {
						for _, network := range []string{"tcp", "udp"} {
							if conn, err := c.Dial(ctx, network, host, 443); err == nil {
								conn.Close()
								t.Fatal("protected dial escaped")
							}
						}
					}
					cancel()
					synctest.Wait()
					d.Close()
				}
				if got, err := os.ReadFile(path); err != nil || string(got) != profile || filters != 2 || direct != 0 {
					t.Fatalf("profile changed or unexpected calls: filters=%d direct=%d", filters, direct)
				}
			})
		})
	}
}

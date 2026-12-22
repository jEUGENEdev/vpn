package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
)

// Drive both TUN handlers without a device. No upstream is running and
// Direct.Control must stop even the positive controls before connect.
func tryOwnerFlow(t *testing.T, c *Client, network, host string) error {
	t.Helper()
	ip := netip.MustParseAddr(host)
	src, dst := M.SocksaddrFrom(ip, 40000), M.SocksaddrFrom(ip, 443)
	left, right := net.Pipe()
	defer right.Close()
	done := make(chan error, 1)
	finish := func(err error) { done <- err }
	if network == "tcp" {
		c.NewConnectionEx(t.Context(), left, src, dst, finish)
	} else {
		c.NewPacketConnectionEx(t.Context(), bufio.NewUnbindPacketConnWithAddr(left, dst), src, dst, finish)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("unexpected connection")
		}
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not finish")
		return nil
	}
}

func TestLostSocketOwner(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		for _, host := range []string{"127.0.0.1", "::1"} {
			t.Run(network+"/"+host, func(t *testing.T) {
				c := testTrafficClient(t)
				c.ready = true
				c.config.Profile.AppUUID = "fixture"
				trusted, other := testApp("a"), testApp("b")
				c.apps[trusted.ID] = model.Application{ApplicationInfo: trusted, Decision: "trusted"}
				c.apps[other.ID] = model.Application{ApplicationInfo: other, Decision: "addresses"}
				var calls atomic.Int32
				stop := errors.New("stop before connect")
				c.Direct.Control = func(string, string, syscall.RawConn) error {
					calls.Add(1)
					return stop
				}
				var owner model.ApplicationInfo
				var lookupErr error
				c.SetOwnerLookup(func(context.Context, string, netip.AddrPort, netip.AddrPort) (model.ApplicationInfo, error) {
					return owner, lookupErr
				})
				check := func(t *testing.T, wantCalls int32, wantErr error) {
					t.Helper()
					calls.Store(0)
					err := tryOwnerFlow(t, c, network, host)
					if got := calls.Load(); got != wantCalls {
						t.Errorf("direct attempts = %d, want %d", got, wantCalls)
					}
					if !errors.Is(err, wantErr) {
						t.Errorf("got %v, want %v", err, wantErr)
					}
				}
				for _, tc := range []struct {
					name string
					err  error
				}{
					{"error", errors.New("owner unavailable")},
					{"timeout", context.DeadlineExceeded},
					{"empty", nil},
				} {
					t.Run(tc.name, func(t *testing.T) {
						lookupErr = tc.err
						check(t, 0, errOwnerUnavailable)
						if c.routeLocked(host, "") != policy.Block || c.vpnFailed {
							t.Error("unidentified flow was not blocked before dialing")
						}
					})
				}
				lookupErr = nil
				c.config.Pinned = []string{host}
				check(t, 0, ErrApplicationPermission)
				c.config.Pinned = nil

				// The same client must retry attribution, without borrowing
				// the last successful lookup for later failures.
				owner = trusted
				check(t, 0, ErrVPNUnavailable)
				if !c.vpnFailed || c.routeLocked(host, trusted.ID) != policy.AppVPN {
					t.Error("recovered owner did not reach the application tunnel")
				}
				owner = other
				check(t, 1, stop)
				owner = model.ApplicationInfo{}
				check(t, 0, errOwnerUnavailable)
				c.config.TrafficMode = TrafficAll
				check(t, 0, ErrVPNUnavailable)
				if err := c.SetVPNEnabled(false); err != nil {
					t.Fatal(err)
				}
				check(t, 1, stop)
			})
		}
	}
}

func TestOwnerResultAfterDeadlineIsUnknown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := new(Client)
		c.SetOwnerLookup(func(ctx context.Context, _ string, _, _ netip.AddrPort) (model.ApplicationInfo, error) {
			<-ctx.Done()
			return testApp("a"), nil // A native call can ignore its deadline.
		})
		addr := netip.MustParseAddrPort("127.0.0.1:443")
		if got := c.lookupApplication(t.Context(), "tcp", addr, addr); got.ID != "" {
			t.Fatal("accepted late identity")
		}
	})
}

func TestPendingTrustClosesUnknownDirect(t *testing.T) {
	c := testTrafficClient(t)
	a, b := policyApp(c, "a"), policyApp(c, "b")
	observe(t, c, "example.org", a, time.Now())
	observe(t, c, "example.org", b, time.Now())
	unknown, peer := net.Pipe()
	defer peer.Close()
	known, other := net.Pipe()
	defer other.Close()
	c.active[unknown] = activeFlow{Target: "example.org", Route: policy.Direct}
	c.active[known] = activeFlow{Target: "example.org", AppID: b.ID, Route: policy.Direct}
	if _, err := c.Action(t.Context(), "applications", map[string]any{"id": a.ID, "decision": "trusted"}); err != nil {
		t.Fatal(err)
	}
	if !c.apps[a.ID].SyncPending || c.routeLocked("example.org", "") != policy.Block {
		t.Error("offline trust failed to protect an unidentified source")
	}
	if _, ok := c.active[known]; !ok || len(c.active) != 1 {
		t.Fatal("expected only the identified unrelated direct flow to survive")
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("unidentified direct flow not closed", err)
	}
}

func TestTrustBeforeFirstLocalObservation(t *testing.T) {
	c := testTrafficClient(t)
	a := policyApp(c, "a")
	c.config.Profile.ApplicationRules = []model.ApplicationRule{{Platform: a.Platform, ID: a.ID, Decision: "trusted"}}
	for _, id := range []string{"", a.ID} {
		if c.routeLocked("example.org", id) != policy.Block {
			t.Error("restored trust bypassed while missing from local catalogue")
		}
	}
	if c.routeLocked("example.org", testApp("b").ID) != policy.Direct {
		t.Error("unrelated owner blocked by restored trust")
	}
	c.appInventory = map[string]bool{}
	if c.routeLocked("example.org", "") != policy.Direct {
		t.Error("absent package blocked unrelated captured flows")
	}
	c.appInventory = nil
	c.apps[a.ID] = model.Application{ApplicationInfo: a, Decision: "denied", SyncPending: true}
	if c.routeLocked("example.org", "") != policy.Direct {
		t.Error("stale server trust overrode local revocation")
	}
}

func TestPolicyChangeDuringOwnerLookup(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			c := testTrafficClient(t)
			app := testApp("a")
			c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "trusted"}
			c.Direct.Control = func(string, string, syscall.RawConn) error {
				t.Error("stale flow reached direct dialer")
				return errors.New("stop before connect")
			}
			c.SetOwnerLookup(func(ctx context.Context, _ string, _, _ netip.AddrPort) (model.ApplicationInfo, error) {
				if _, err := c.Action(ctx, "applications", map[string]any{"id": app.ID, "decision": "addresses"}); err != nil {
					t.Error(err)
				}
				return app, nil
			})
			tryOwnerFlow(t, c, network, "127.0.0.1")
			if c.apps[app.ID].Decision != "addresses" || len(c.active) != 0 {
				t.Fatal("lookup did not overlap rule change or installed stale flow")
			}
		})
	}
}

func TestOwnerTrustChangeDuringDirectDial(t *testing.T) {
	for _, fail := range []bool{false, true} {
		c := testTrafficClient(t)
		app := policyApp(c, "a")
		observe(t, c, "127.0.0.1", app, time.Now())
		// Change the policy and back, so comparing only the final route
		// would accept an outdated result. UDP connect sends no data.
		c.Direct.Control = func(string, string, syscall.RawConn) error {
			for _, decision := range []string{"trusted", "addresses"} {
				if _, err := c.Action(t.Context(), "applications", map[string]any{"id": app.ID, "decision": decision}); err != nil {
					t.Error(err)
					return err
				}
			}
			if fail {
				return errors.New("obsolete direct failure")
			}
			return nil
		}
		conn, err := c.Dial(t.Context(), "udp", "127.0.0.1", 443)
		if conn != nil {
			conn.Close()
			t.Fatal("returned stale socket")
		}
		if err == nil || c.routeEpoch == 0 || len(c.active) != 0 || len(c.observed["127.0.0.1"].Failures) != 0 {
			t.Fatalf("stale dial affected new policy (fail=%t)", fail)
		}
	}
}

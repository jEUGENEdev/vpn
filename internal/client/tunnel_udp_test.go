package client

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type udpReply struct {
	destination M.Socksaddr
	payload     string
}
type udpReplies chan udpReply

func (r udpReplies) WritePacket(b *buf.Buffer, destination M.Socksaddr) error {
	defer b.Release()
	r <- udpReply{destination, string(b.Bytes())}
	return nil
}

// Exercise the real NAT service with the production stack options and client
// handler: one local UDP socket, three peers, mixed direct and approved routes.
func TestUDPSocketRoutesAndObservesEveryDestination(t *testing.T) {
	c := testTrafficClient(t)
	c.ready = true
	c.config.Profile.Rules = []string{"127.0.0.2"}
	if err := c.vpn.Apply(map[string]any{"outbounds": []map[string]any{{"protocol": "freedom", "settings": map[string]any{"finalRules": []map[string]any{{"action": "allow", "ip": []string{"127.0.0.2/32"}}}}}}}); err != nil {
		t.Fatal(err)
	}
	c.Direct.Control = func(network, address string, raw syscall.RawConn) error {
		host, _, _ := net.SplitHostPort(address)
		if host == "127.0.0.2" {
			return errors.New("approved peer must never use direct dialer")
		}
		return nil
	}
	lookups := make(chan netip.AddrPort, 8)
	app := testApp("a")
	c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "addresses"}
	c.SetOwnerLookup(func(ctx context.Context, network string, source, dest netip.AddrPort) (model.ApplicationInfo, error) {
		lookups <- dest
		return app, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	options := c.stackOptions(ctx, nil, tun.Options{})
	replies := make(udpReplies, 8)
	closed := make(chan M.Socksaddr, 3)
	nat := tun.NewUDPNat(tun.UDPNatOptions{Handler: c, Timeout: options.UDPTimeout, Mapping: options.UDPMapping, Filtering: options.UDPFiltering,
		Prepare: func(source, dest M.Socksaddr, data any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			return true, ctx, replies, func(error) { closed <- dest }
		},
	})
	if err := nat.Start(); err != nil {
		t.Fatal(err)
	}
	defer nat.Close()
	source := M.SocksaddrFrom(netip.MustParseAddr("172.29.255.1"), 40000)
	pending := make(map[M.Socksaddr]bool)
	for _, host := range []string{"127.0.0.1", "127.0.0.1", "127.0.0.2"} {
		echo, err := net.ListenPacket("udp", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Fatal(err)
		}
		defer echo.Close()
		go func() {
			b := make([]byte, 2048)
			for {
				n, peer, err := echo.ReadFrom(b)
				if err != nil {
					return
				}
				echo.WriteTo(b[:n], peer)
			}
		}()
		dest := M.SocksaddrFromNet(echo.LocalAddr())
		pending[dest] = true
		nat.NewPacket([][]byte{[]byte("media")}, source, dest, nil)
		select {
		case reply := <-replies:
			if reply.destination != dest || reply.payload != "media" {
				t.Fatal(reply)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("UDP peer %s was dropped before routing", dest)
		}
		select {
		case looked := <-lookups:
			if looked != dest.AddrPort() {
				t.Fatal("wrong socket owner tuple", looked)
			}
		case <-time.After(time.Second):
			t.Fatal("destination bypassed application attribution")
		}
	}
	c.mu.RLock()
	active, observed := maps.Clone(c.active), len(c.observed)
	c.mu.RUnlock()
	if len(active) != 3 || observed != 2 {
		t.Fatal("missing UDP flows or observations", len(active), observed)
	}
	for _, flow := range active {
		want := policy.Direct
		if flow.Target == "127.0.0.2" {
			want = policy.VPN
		}
		if flow.Route != want || flow.AppID != app.ID {
			t.Fatal("wrong peer policy", flow)
		}
	}
	if err := c.SetTrafficMode(TrafficAll); err != nil {
		t.Fatal(err)
	}
	timeout := time.After(time.Second)
	for len(pending) > 0 {
		select {
		case dest := <-closed:
			if !pending[dest] {
				t.Fatal("unexpected UDP close", dest)
			}
			delete(pending, dest)
		case <-timeout:
			t.Fatal("policy change retained UDP flows", pending)
		}
	}
}

// Capture a real sing-tun mapping so the relay and NAT can share synctest's
// clock. A net.Pipe stands in for the connected upstream, one datagram at a time.
type udpMappings chan N.PacketConn

func (m udpMappings) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	m <- conn
}

func TestUDPRelayLifetime(t *testing.T) {
	for _, scenario := range []string{"download", "upload", "blocked", "cancel"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				opts := new(Client).stackOptions(ctx, nil, tun.Options{})
				mappings := make(udpMappings, 2)
				replies := make(udpReplies, 1)
				nat := tun.NewUDPNat(tun.UDPNatOptions{
					Handler: mappings, Timeout: opts.UDPTimeout, Mapping: opts.UDPMapping, Filtering: opts.UDPFiltering,
					Prepare: func(_, _ M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
						return true, ctx, replies, nil
					},
				})
				if err := nat.Start(); err != nil {
					t.Fatal(err)
				}
				defer nat.Close()
				src := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 40000)
				dst := M.SocksaddrFrom(src.Addr, 50000)
				send := func(n byte) { nat.NewPacket([][]byte{{n}}, src, dst, nil) }
				send(0)
				conn := <-mappings
				up, peer := net.Pipe()
				defer peer.Close()
				done := make(chan error, 1)
				go func() { done <- relayUDP(ctx, conn, up, dst) }()
				read := func(want byte) {
					t.Helper()
					peer.SetReadDeadline(time.Now().Add(time.Second))
					var b [1]byte
					if _, err := peer.Read(b[:]); err != nil || b[0] != want {
						t.Fatalf("lost upstream datagram %d on original connection: %v", want, err)
					}
				}
				reply := func(n byte) {
					t.Helper()
					if _, err := peer.Write([]byte{n}); err != nil {
						t.Fatalf("reply %d lost its original peer: %v", n, err)
					}
					select {
					case r := <-replies:
						if r.destination != dst || r.payload != string([]byte{n}) {
							t.Fatalf("wrong reply for datagram %d", n)
						}
					case <-time.After(time.Second):
						t.Fatalf("reply %d did not reach the client", n)
					}
				}
				if scenario == "blocked" || scenario == "cancel" {
					// Leave the first upstream write blocked. NAT expiration alone
					// cannot interrupt it while both relay loops are inside the upstream.
					synctest.Wait()
					if scenario == "cancel" {
						cancel()
					} else {
						time.Sleep(61 * time.Second)
					}
					synctest.Wait()
					select {
					case <-done:
					default:
						t.Fatal("blocked write retained the relay")
					}
					return
				}
				read(0)
				for i := byte(1); i <= 60; i++ {
					time.Sleep(2 * time.Second)
					if scenario == "download" {
						reply(i)
					} else {
						send(i)
						read(i)
					}
				}
				if scenario == "upload" {
					reply(61)
				}
				time.Sleep(59 * time.Second)
				synctest.Wait()
				select {
				case err := <-done:
					t.Fatalf("flow closed before a minute of inactivity: %v", err)
				default:
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Fatal("idle relay still running")
				}
				if _, err := peer.Write([]byte{1}); err == nil {
					t.Fatal("idle upstream still open")
				}
				send(0)
				synctest.Wait()
				select {
				case fresh := <-mappings:
					fresh.Close()
				default:
					t.Fatal("idle NAT mapping was reused")
				}
			})
		})
	}
}

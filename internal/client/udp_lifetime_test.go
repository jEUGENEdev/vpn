package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/transport"
	tun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Loopback only. Reuses the local REALITY fixture in tunnel_half_close_test.go.
// Drive four concurrent sessions for longer than the 60-second read deadlines.
// Outbound: keep sending without a response, then reply to the initial peer.
// Inbound: send one initial packet, then push data from the peer without requests.
func TestAuditUDPLifetime(t *testing.T) {
	if os.Getenv("LINEVPN_LONG_UDP") != "1" {
		t.Skip("set LINEVPN_LONG_UDP=1 for the two-minute loopback run per family")
	}
	t.Run("vpn6", func(t *testing.T) { exerciseUDPLifetime(t, "::1", "127.0.0.1") })
	t.Run("vpn4", func(t *testing.T) { exerciseUDPLifetime(t, "127.0.0.1", "::1") })
}
func exerciseUDPLifetime(t *testing.T, protected, direct string) {
	c := testTrafficClient(t)
	localControl := func(_ string, address string, _ syscall.RawConn) error {
		addr, err := netip.ParseAddrPort(address)
		if err != nil || !addr.Addr().IsLoopback() {
			return errors.New("loopback only")
		}
		return nil
	}
	transport.InstallDialer(&transport.Dialer{Control: localControl})
	t.Cleanup(func() { transport.InstallDialer(&transport.Dialer{}) })
	c.Direct.Control = func(network, address string, raw syscall.RawConn) error {
		if err := localControl(network, address, raw); err != nil {
			return err
		}
		if netip.MustParseAddrPort(address).Addr() == netip.MustParseAddr(protected) {
			return errors.New("protected traffic on direct socket")
		}
		return nil
	}
	configureLoopbackXHTTP(t, c, protected)
	app := testApp("a")
	c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "addresses"}
	c.SetOwnerLookup(func(context.Context, string, netip.AddrPort, netip.AddrPort) (model.ApplicationInfo, error) {
		return app, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opts := c.stackOptions(ctx, nil, tun.Options{})
	replies := make(udpReplies, 128)
	nat := tun.NewUDPNat(tun.UDPNatOptions{Handler: c, Timeout: opts.UDPTimeout, Mapping: opts.UDPMapping, Filtering: opts.UDPFiltering,
		Prepare: func(src, dst M.Socksaddr, _ any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
			return true, ctx, replies, nil
		}})
	if err := nat.Start(); err != nil {
		t.Fatal(err)
	}
	defer nat.Close()
	type session struct {
		name           string
		src, dst       M.Socksaddr
		conn           net.PacketConn
		first, last    net.Addr
		incoming       bool
		sent, received int
	}
	var sessions []*session
	for _, route := range []struct{ name, host string }{{"direct", direct}, {"VLESS-XHTTP-REALITY", protected}} {
		for _, direction := range []string{"out", "in"} {
			pc, err := net.ListenPacket("udp", net.JoinHostPort(route.host, "0"))
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			s := &session{name: route.name + "/" + direction, conn: pc, dst: M.SocksaddrFromNet(pc.LocalAddr()), src: M.SocksaddrFrom(netip.MustParseAddr(route.host), uint16(40100+len(sessions))), incoming: direction == "in"}
			sessions = append(sessions, s)
		}
	}
	send := func(s *session, msg string) {
		nat.NewPacket([][]byte{[]byte(msg)}, s.src, s.dst, nil)
		s.sent++
		var b [100]byte
		s.conn.SetReadDeadline(time.Now().Add(18 * time.Second))
		n, from, err := s.conn.ReadFrom(b[:])
		if err != nil || string(b[:n]) != msg {
			t.Fatalf("%s missed outbound #%d %v", s.name, s.sent, err)
		}
		if s.first == nil {
			s.first = from
		}
		if s.last != nil && from.String() != s.last.String() {
			t.Errorf("%s origin saw a new peer on packet %d", s.name, s.sent)
		}
		s.last = from
	}
	for _, s := range sessions {
		send(s, "start")
	}
	start := time.Now()
	for k := 1; k <= 60; k++ {
		time.Sleep(time.Until(start.Add(time.Duration(2*k) * time.Second)))
		for _, s := range sessions {
			if s.incoming {
				s.sent++
				if _, err := s.conn.WriteTo([]byte(fmt.Sprint(k)), s.first); err != nil {
					t.Fatal(err)
				}
			} else {
				send(s, fmt.Sprint(k))
			}
		}
	}
	for _, s := range sessions {
		if !s.incoming {
			if _, err := s.conn.WriteTo([]byte("late"), s.first); err != nil {
				t.Fatal(err)
			}
		}
	}
	time.Sleep(time.Second)
	for len(replies) > 0 {
		rep := <-replies
		for _, s := range sessions {
			if rep.destination == s.dst {
				s.received++
				want := "late"
				if s.incoming {
					want = fmt.Sprint(s.received)
				}
				if rep.payload != want {
					t.Errorf("%s wrong payload at packet %d", s.name, s.received)
				}
			}
		}
	}
	for _, s := range sessions {
		if s.incoming {
			t.Logf("%s delivered %d of %d unsolicited replies", s.name, s.received, s.sent-1)
			if s.received != s.sent-1 {
				t.Errorf("%s active download interrupted", s.name)
			}
		} else {
			t.Logf("%s delivered all %d requests, original peer retained=%t, delayed reply delivered=%t", s.name, s.sent, s.first.String() == s.last.String(), s.received == 1)
			if s.received != 1 || s.first.String() != s.last.String() {
				t.Errorf("%s active upload lost its initial association", s.name)
			}
		}
	}
}

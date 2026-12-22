package client

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/miekg/dns"
)

// The synthetic Xray exit redirects only to a second loopback socket. It
// forwards the datagram to the same target as the direct client. Compare
// complete source tuples at the target, but never log ephemeral ports.
func TestPrivacyAuditSources(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		for _, mode := range []string{TrafficSelective, TrafficAll} {
			t.Run(mode+"/"+host, func(t *testing.T) {
				listen := func() *net.UDPConn {
					s, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(host), 0)))
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { s.Close() })
					return s
				}
				target, exit := listen(), listen()
				addr := target.LocalAddr().(*net.UDPAddr).AddrPort()
				relay := exit.LocalAddr().(*net.UDPAddr).AddrPort()
				c := testTrafficClient(t)
				app := testApp("a")
				c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "addresses"}
				c.config.TrafficMode = mode
				c.config.Profile = model.Profile{AccountID: "fixture", Token: "fixture", AppUUID: "fixture"}
				c.ready = true
				runtime := &c.vpn
				if mode == TrafficAll {
					runtime = &c.appVPN
				}
				config := map[string]any{"outbounds": []map[string]any{{"protocol": "freedom", "settings": map[string]any{
					"redirect": relay.String(), "finalRules": []map[string]any{{"action": "allow", "ip": []string{"127.0.0.1/32", "::1/128"}}},
				}}}}
				if err := runtime.Apply(config); err != nil {
					t.Fatal(err)
				}
				var direct, requests, status atomic.Int32
				c.Direct.Control = func(string, string, syscall.RawConn) error { direct.Add(1); return nil }
				api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != "/api/sync" {
						t.Error("unexpected API request")
					}
					requests.Add(1)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(int(status.Load()))
					_, _ = w.Write([]byte(`{"error":"fixture"}`))
				}))
				defer api.Close()
				c.http, c.config.API = api.Client(), api.URL
				syncResponse := func(code int32) {
					before := requests.Load()
					status.Store(code)
					if c.Sync(t.Context()) == nil || requests.Load() != before+1 {
						t.Fatalf("expected one failed API request, HTTP %d", code)
					}
				}
				receive := func(s *net.UDPConn) (byte, netip.AddrPort) {
					t.Helper()
					if err := s.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
						t.Fatal(err)
					}
					var payload [2]byte
					n, src, err := s.ReadFromUDPAddrPort(payload[:])
					if err != nil || n != 1 {
						t.Fatalf("UDP read bytes=%d error=%v", n, err)
					}
					return payload[0], src
				}
				quiet := func(s *net.UDPConn) {
					t.Helper()
					if err := s.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
						t.Fatal(err)
					}
					if _, _, err := s.ReadFromUDPAddrPort(make([]byte, 2)); !errors.Is(err, os.ErrDeadlineExceeded) {
						t.Fatalf("unexpected additional datagram or read error: %v", err)
					}
				}
				var sequence byte
				probe := func(phase string, wantExit, blocked bool) {
					t.Helper()
					sequence++
					before := direct.Load()
					conn, err := c.dialApplication(t.Context(), "udp", host, addr.Port(), app)
					if conn != nil {
						defer conn.Close()
					}
					if blocked {
						if conn != nil || !errors.Is(err, ErrVPNUnavailable) || direct.Load() != before {
							t.Fatalf("%s: expected no socket, error=%v direct=%d", phase, err, direct.Load()-before)
						}
						quiet(target)
						quiet(exit)
						t.Logf("%s target=0 exit=0 direct=0", phase)
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if n, err := conn.Write([]byte{sequence}); err != nil || n != 1 {
						t.Fatalf("UDP write bytes=%d error=%v", n, err)
					}
					if wantExit {
						payload, source := receive(exit)
						if payload != sequence || !source.Addr().IsLoopback() || source == relay {
							t.Fatal("unexpected exit ingress")
						}
						if _, err := exit.WriteToUDPAddrPort([]byte{payload}, addr); err != nil {
							t.Fatal(err)
						}
					}
					payload, src := receive(target)
					if payload != sequence || !src.Addr().IsLoopback() || (src == relay) != wantExit {
						t.Fatalf("%s: incorrect target source or payload", phase)
					}
					expectedDirect := int32(0)
					if !wantExit {
						expectedDirect = 1
						if src.String() != conn.LocalAddr().String() {
							t.Fatal("unrecognized direct source")
						}
					}
					if direct.Load()-before != expectedDirect {
						t.Fatal("unexpected direct socket count")
					}
					quiet(target)
					quiet(exit)
					t.Logf("%s target=1 exit=%d direct=%d", phase, 1-expectedDirect, expectedDirect)
				}
				probe("ordinary", mode == TrafficAll, false)
				c.config.Profile.Rules = []string{host}
				probe("protected", true, false)
				syncResponse(http.StatusServiceUnavailable)
				probe("api-503", true, false)
				// No request reaches the API in this branch.
				c.http = &http.Client{Transport: syncRoundTripper(func(*http.Request) (*http.Response, error) {
					return nil, errors.New("fixture: control channel unavailable")
				})}
				if c.Sync(t.Context()) == nil || requests.Load() != 1 {
					t.Fatal("unexpected response while API offline")
				}
				probe("api-offline", true, false)
				c.http = api.Client()
				if err := runtime.Close(); err != nil {
					t.Fatal(err)
				}
				probe("tunnel-down", false, true)
				if err := runtime.Apply(config); err != nil {
					t.Fatal(err)
				}
				probe("restored", true, false)
				syncResponse(http.StatusUnauthorized)
				if c.status != "auth_required" {
					t.Fatal("revocation not processed")
				}
				probe("revoked", false, true)
				t.Logf("control HTTP requests=%d", requests.Load())
			})
		}
	}
}

// Count actual requests at a controlled DNS exit separately from application
// sockets. A selective Fake-IP answer says nothing about a later direct lookup.
func TestPrivacyAuditDNS(t *testing.T) {
	for _, mode := range []string{TrafficSelective, TrafficAll} {
		t.Run(mode, func(t *testing.T) {
			var direct, queries atomic.Int32
			c := fullDNSClient(t, func(w dns.ResponseWriter, q *dns.Msg) {
				queries.Add(1)
				if host, _, err := net.SplitHostPort(w.RemoteAddr().String()); err != nil || host != "127.0.0.1" {
					t.Error("non-loopback DNS origin")
				}
				data := "A 192.0.2.1"
				if q.Question[0].Qtype == dns.TypeAAAA {
					data = "AAAA 2001:db8::1"
				}
				rr, err := dns.NewRR("audit.example.org. 10 IN " + data)
				if err != nil {
					t.Error(err)
					return
				}
				reply := new(dns.Msg).SetReply(q)
				reply.Answer = []dns.RR{rr}
				if err := w.WriteMsg(reply); err != nil {
					t.Error(err)
				}
			})
			c.config.TrafficMode = mode
			c.Direct.Control = func(string, string, syscall.RawConn) error { direct.Add(1); return errors.New("direct DNS forbidden") }
			for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
				q := new(dns.Msg).SetQuestion("audit.example.org.", typ)
				raw, err := q.Pack()
				if err != nil {
					t.Fatal(err)
				}
				for _, tcp := range []bool{false, true} {
					result, err := c.answerDNS(t.Context(), raw, netip.MustParseAddr("172.29.255.2"), tcp)
					var r dns.Msg
					if err != nil || r.Unpack(result) != nil || len(r.Answer) != 1 || r.Answer[0].Header().Rrtype != typ {
						t.Fatalf("invalid DNS response %v", err)
					}
				}
			}
			want := int32(0)
			if mode == TrafficAll {
				want = 4
			}
			if queries.Load() != want || direct.Load() != 0 {
				t.Fatalf("unexpected DNS counts exit=%d direct=%d", queries.Load(), direct.Load())
			}
			t.Logf("DNS responses=4 exit=%d direct=%d", queries.Load(), direct.Load())
			if err := c.appVPN.Close(); err != nil {
				t.Fatal(err)
			}
			raw, err := new(dns.Msg).SetQuestion("offline.example.org.", dns.TypeA).Pack()
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.answerDNS(t.Context(), raw, netip.MustParseAddr("172.29.255.2"), false)
			if (err == nil) != (mode == TrafficSelective) || queries.Load() != want || direct.Load() != 0 {
				t.Fatal("incorrect DNS route while tunnel offline")
			}
			t.Logf("tunnel-down local-answer=%t exit=0 direct=0", err == nil)
		})
	}
}

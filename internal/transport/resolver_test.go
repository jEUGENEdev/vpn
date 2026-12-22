package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func directResolver(server string, control func(string, string, syscall.RawConn) error, backups ...string) *DirectDNS {
	r := DirectResolver(control)
	r.servers = []netip.AddrPort{netip.MustParseAddrPort(server)}
	for _, addr := range backups {
		r.servers = append(r.servers, netip.MustParseAddrPort(addr))
	}
	return r
}

// A real UDP truncation response must trigger a protected TCP DNS exchange.
// Everything listens on loopback; no public resolver or host DNS is changed.
func TestDirectResolverRetriesTruncatedDNSOverTCP(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close() })
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	var udpQueries, tcpQueries, udpControls, tcpControls atomic.Int32
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg)
		r.SetReply(q)
		r.RecursionAvailable = true
		if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
			udpQueries.Add(1)
			r.Truncated = true
		} else {
			tcpQueries.Add(1)
			r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(192, 0, 2, 7)}}
		}
		_ = w.WriteMsg(r)
	})
	for _, s := range []*dns.Server{{Listener: tcp, Handler: handler}, {PacketConn: udp, Handler: handler}} {
		started := make(chan struct{})
		s.NotifyStartedFunc = func() { close(started) }
		go func() { _ = s.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = s.Shutdown() })
	}
	resolver := directResolver(tcp.Addr().String(), func(network, address string, _ syscall.RawConn) error {
		if address != tcp.Addr().String() {
			return errors.New("resolver attempted an unexpected endpoint")
		}
		if strings.HasPrefix(network, "tcp") {
			tcpControls.Add(1)
		} else {
			udpControls.Add(1)
		}
		return nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, err := resolver.LookupNetIP(ctx, "ip4", "dns-fallback.example.")
	if err != nil {
		t.Fatalf("truncated UDP reply did not recover via TCP: %v (UDP=%d TCP=%d)", err, udpQueries.Load(), tcpQueries.Load())
	}
	if len(ips) != 1 || ips[0] != netip.MustParseAddr("192.0.2.7") {
		t.Fatalf("unexpected DNS answer: %v", ips)
	}
	if udpQueries.Load() == 0 || tcpQueries.Load() == 0 || udpControls.Load() == 0 || tcpControls.Load() == 0 {
		t.Fatal("DNS retry skipped UDP, TCP or socket protection")
	}
}

func TestDirectResolverNeverIgnoresSocketProtectionFailure(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			denied := errors.New("socket protection denied")
			var controls atomic.Int32
			resolver := directResolver("127.0.0.1:53", func(string, string, syscall.RawConn) error {
				controls.Add(1)
				return denied
			})
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			conn, err := resolver.dial(ctx, network, resolver.servers[0])
			if conn != nil {
				conn.Close()
				t.Fatal("DNS escaped socket protection")
			}
			if !errors.Is(err, denied) || controls.Load() != 1 {
				t.Fatalf("socket protection failure lost: %v", err)
			}
		})
	}
}

func localDirectDNS(t *testing.T, address string, handler dns.HandlerFunc) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	server := &dns.Server{PacketConn: conn, Handler: handler, NotifyStartedFunc: func() { close(started) }}
	go server.ActivateAndServe()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}

func TestDirectDNSBackupAfterRefusal(t *testing.T) {
	var first, second, controls atomic.Int32
	primary := localDirectDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		first.Add(1)
		_ = w.WriteMsg(new(dns.Msg).SetRcode(q, dns.RcodeRefused))
	})
	backup := localDirectDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
		second.Add(1)
		r := new(dns.Msg).SetReply(q)
		r.RecursionAvailable = true
		rr, _ := dns.NewRR("failover.example. 10 IN A 192.0.2.7")
		r.Answer = []dns.RR{rr}
		_ = w.WriteMsg(r)
	})
	r := directResolver(primary, func(network, address string, _ syscall.RawConn) error {
		controls.Add(1)
		if address != primary && address != backup {
			return errors.New("unexpected DNS socket")
		}
		return nil
	}, backup)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	ips, err := r.LookupNetIP(ctx, "ip4", "failover.example.")
	if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.7" || first.Load() != 1 || second.Load() != 1 || controls.Load() != 2 {
		t.Fatalf("primary=%d backup=%d controls=%d err=%v", first.Load(), second.Load(), controls.Load(), err)
	}
}

func TestDirectDNSAlternateFamilyUsesBoundSocket(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		failed, usable := "127.0.0.1:0", "[::1]:0"
		if ipv6 {
			failed, usable = usable, failed
		}
		t.Run(usable, func(t *testing.T) {
			var controls, packets atomic.Int32
			fail := func(dns.ResponseWriter, *dns.Msg) { t.Error("packet sent despite failed control") }
			primary, backup := localDirectDNS(t, failed, fail), localDirectDNS(t, failed, fail)
			alternate := localDirectDNS(t, usable, func(w dns.ResponseWriter, q *dns.Msg) {
				packets.Add(1)
				r := new(dns.Msg).SetReply(q)
				rr, _ := dns.NewRR("dual.example. 60 IN A 192.0.2.7")
				r.Answer = []dns.RR{rr}
				_ = w.WriteMsg(r)
			})
			r := directResolver(primary, func(_ string, address string, _ syscall.RawConn) error {
				controls.Add(1)
				if address == alternate {
					return nil
				}
				return syscall.ENETUNREACH
			}, backup, alternate)
			ips, err := r.LookupNetIP(t.Context(), "ip4", "dual.example.")
			if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.7" || controls.Load() != 3 || packets.Load() != 1 {
				t.Fatalf("resolution failed: %v controls=%d packets=%d", err, controls.Load(), packets.Load())
			}
		})
	}
}

func TestDirectDNSPolicyChangeStopsRetryAndDataSocket(t *testing.T) {
	for _, code := range []int{dns.RcodeSuccess, dns.RcodeRefused} {
		t.Run(dns.RcodeToString[code], func(t *testing.T) {
			var current atomic.Bool
			current.Store(true)
			var packets, other atomic.Int32
			primary := localDirectDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
				packets.Add(1)
				current.Store(false)
				r := new(dns.Msg).SetRcode(q, code)
				if code == dns.RcodeSuccess && q.Question[0].Qtype == dns.TypeA {
					rr, _ := dns.NewRR("change.example. 60 IN A 127.0.0.1")
					r.Answer = []dns.RR{rr}
				}
				_ = w.WriteMsg(r)
			})
			control := func(_ string, addr string, _ syscall.RawConn) error {
				if addr != primary {
					other.Add(1)
					return errors.New("stale socket")
				}
				return nil
			}
			d := Dialer{Control: control, Resolver: directResolver(primary, control, "127.0.0.1:53")}
			conn, err := d.DialWhile(t.Context(), "tcp", "change.example:443", current.Load)
			if conn != nil {
				conn.Close()
			}
			if err == nil || packets.Load() == 0 || other.Load() != 0 {
				t.Fatalf("changed route: error=%v primary=%d unexpected=%d", err, packets.Load(), other.Load())
			}
		})
	}
}

// A blackholed primary, backup and its other family must share one timer,
// even on a tunnel stream with no usable socket deadlines.
func TestDNSSharedDeadline(t *testing.T) {
	for _, budget := range []time.Duration{time.Second, 5 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			ctx := t.Context()
			if budget < 5*time.Second {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, budget)
				defer cancel()
			}
			start := time.Now()
			attempts := 0
			q := new(dns.Msg).SetQuestion("deadline.example.", dns.TypeTXT)
			_, err := ForwardDNS(ctx, q, netip.MustParseAddr("172.29.255.2"), func(ctx context.Context, network string, endpoint netip.AddrPort) (net.Conn, error) {
				attempts++
				client, server := net.Pipe()
				go func() {
					defer server.Close()
					_, _ = io.Copy(io.Discard, server)
				}()
				return client, nil
			})
			if err == nil || attempts != 3 || time.Since(start) != budget {
				t.Fatalf("error=%v attempts=%d elapsed=%v budget=%v", err, attempts, time.Since(start), budget)
			}
		})
	}
}

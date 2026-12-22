package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	M "github.com/sagernet/sing/common/metadata"
)

func countedDNSReply(hits *atomic.Int32, code int) dns.HandlerFunc {
	return func(w dns.ResponseWriter, q *dns.Msg) {
		hits.Add(1)
		_ = w.WriteMsg(new(dns.Msg).SetRcode(q, code))
	}
}

func TestFullDNSRetryFailures(t *testing.T) {
	for _, failure := range []string{"timeout", "closed", "wrong-id", "wrong-question", "servfail"} {
		t.Run(failure, func(t *testing.T) {
			var primary, backup atomic.Int32
			c := routedDNSClient(t, map[string]dns.HandlerFunc{
				"2606:4700:4700::1111": func(w dns.ResponseWriter, q *dns.Msg) {
					primary.Add(1)
					r := new(dns.Msg).SetReply(q)
					switch failure {
					case "timeout":
						return // Leave the TCP stream open without an answer.
					case "closed":
						_ = w.Close()
						return
					case "wrong-id":
						r.Id++
					case "wrong-question":
						r.Question[0].Name = "other.example."
					case "servfail":
						r.Rcode = dns.RcodeServerFailure
					}
					_ = w.WriteMsg(r)
				},
				"2606:4700:4700::1001": func(w dns.ResponseWriter, q *dns.Msg) {
					backup.Add(1)
					r := new(dns.Msg).SetReply(q)
					rr, _ := dns.NewRR("retry.example. 60 IN AAAA 2001:db8::7")
					r.Answer = []dns.RR{rr}
					_ = w.WriteMsg(r)
				},
			})
			q := new(dns.Msg).SetQuestion("retry.example.", dns.TypeAAAA)
			wire, _ := q.Pack()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			raw, err := c.answerDNS(ctx, wire, netip.MustParseAddr("fd00::53"), true)
			var r dns.Msg
			if err != nil || ctx.Err() != nil || r.Unpack(raw) != nil || r.Id != q.Id || r.Rcode != dns.RcodeSuccess ||
				len(r.Answer) != 1 || primary.Load() != 1 || backup.Load() != 1 {
				t.Fatalf("primary=%d backup=%d rcode=%d err=%v ctx=%v", primary.Load(), backup.Load(), r.Rcode, err, ctx.Err())
			}
			ip, _ := netip.AddrFromSlice(r.Answer[0].(*dns.AAAA).AAAA)
			if name, fake := c.DNS.Lookup(ip); !fake || name != "retry.example" || r.Answer[0].Header().Ttl != 0 {
				t.Fatal("backup bypassed Fake-IP mapping or zero TTL")
			}
		})
	}
}

func TestFullDNSNoRetryForNegativeAnswerOrPublicDestination(t *testing.T) {
	for _, tc := range []struct {
		destination, primary string
		code                 int
	}{
		{"172.29.255.2", "1.1.1.1", dns.RcodeNameError},
		{"172.29.255.2", "1.1.1.1", dns.RcodeSuccess}, // NODATA
		{"1.1.1.1", "1.1.1.1", dns.RcodeServerFailure},
		{"8.8.8.8", "8.8.8.8", dns.RcodeServerFailure},
		{"2001:4860:4860::8888", "2001:4860:4860::8888", dns.RcodeServerFailure},
	} {
		t.Run(tc.destination+"/"+dns.RcodeToString[tc.code], func(t *testing.T) {
			var expected, unexpected atomic.Int32
			servers := make(map[string]dns.HandlerFunc)
			for _, ip := range []string{"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"} {
				servers[ip] = countedDNSReply(&unexpected, dns.RcodeSuccess)
			}
			servers[tc.primary] = countedDNSReply(&expected, tc.code)
			c := routedDNSClient(t, servers)
			wire, _ := new(dns.Msg).SetQuestion("negative.example.", dns.TypeA).Pack()
			raw, err := c.answerDNS(t.Context(), wire, netip.MustParseAddr(tc.destination), false)
			var r dns.Msg
			if err != nil || r.Unpack(raw) != nil || r.Rcode != tc.code || len(r.Answer) != 0 ||
				expected.Load() != 1 || unexpected.Load() != 0 {
				t.Fatalf("expected=%d unexpected=%d rcode=%d err=%v", expected.Load(), unexpected.Load(), r.Rcode, err)
			}
		})
	}
}

func TestFullDNSBothResolversFailClosed(t *testing.T) {
	var primary, backup atomic.Int32
	c := routedDNSClient(t, map[string]dns.HandlerFunc{
		"1.1.1.1": countedDNSReply(&primary, dns.RcodeServerFailure),
		"1.0.0.1": countedDNSReply(&backup, dns.RcodeServerFailure),
	})
	var direct, system atomic.Int32
	c.Direct.Control = func(string, string, syscall.RawConn) error {
		direct.Add(1)
		return errors.New("direct DNS forbidden")
	}
	defaultResolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		system.Add(1)
		return nil, errors.New("system DNS forbidden")
	}}
	defer func() { net.DefaultResolver = defaultResolver }()
	q := new(dns.Msg).SetQuestion("offline.example.", dns.TypeHTTPS)
	wire, _ := q.Pack()
	replies := make(udpReplies, 1)
	c.NewDNSPacket(wire, M.SocksaddrFrom(netip.MustParseAddr("172.29.255.1"), 40000),
		M.SocksaddrFrom(netip.MustParseAddr("172.29.255.2"), 53), replies)
	select {
	case reply := <-replies:
		var r dns.Msg
		if r.Unpack([]byte(reply.payload)) != nil || r.Id != q.Id || r.Rcode != dns.RcodeServerFailure ||
			primary.Load() != 1 || backup.Load() != 1 {
			t.Fatalf("primary=%d backup=%d rcode=%d", primary.Load(), backup.Load(), r.Rcode)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no SERVFAIL after both DNS failures")
	}
	if direct.Load() != 0 || system.Load() != 0 {
		t.Fatal("protected DNS escaped the tunnel")
	}
}

func TestFullDNSRejectsLateBackup(t *testing.T) {
	var primary, backup atomic.Int32
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	c := routedDNSClient(t, map[string]dns.HandlerFunc{
		"1.1.1.1": countedDNSReply(&primary, dns.RcodeRefused),
		"1.0.0.1": func(w dns.ResponseWriter, q *dns.Msg) {
			started <- struct{}{}
			<-release
			countedDNSReply(&backup, dns.RcodeSuccess)(w, q)
		},
	})
	wire, _ := new(dns.Msg).SetQuestion("late.example.", dns.TypeTXT).Pack()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := c.answerDNS(ctx, wire, netip.MustParseAddr("172.29.255.2"), true)
		done <- err
	}()
	select {
	case <-started:
		// Isolate the epoch check from connection teardown on a mode switch.
		c.mu.Lock()
		c.routeEpoch++
		c.mu.Unlock()
		close(release)
	case <-ctx.Done():
		close(release)
		t.Fatal("backup never started")
	}
	if err := <-done; err == nil || ctx.Err() != nil || primary.Load() != 1 || backup.Load() != 1 {
		t.Fatalf("late backup escaped or timed out: %v", err)
	}
}

func TestFullDNSBackupSharesSlotAndEDNSLimit(t *testing.T) {
	var primary, backup atomic.Int32
	started, release := make(chan struct{}, 1), make(chan struct{})
	c := routedDNSClient(t, map[string]dns.HandlerFunc{
		"1.1.1.1": countedDNSReply(&primary, dns.RcodeRefused),
		"1.0.0.1": func(w dns.ResponseWriter, q *dns.Msg) {
			if opt := q.IsEdns0(); opt == nil || opt.UDPSize() != 900 || !opt.Do() {
				t.Error("lost EDNS on retry")
			}
			if backup.Add(1) == 1 {
				started <- struct{}{}
				<-release
			}
			r := new(dns.Msg).SetReply(q).SetEdns0(900, true)
			for i := 0; i < 12; i++ {
				r.Answer = append(r.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{strings.Repeat("x", 100)}})
			}
			_ = w.WriteMsg(r)
		},
	})
	if cap(c.dnsSlots) != 64 {
		t.Fatalf("DNS slot limit %d", cap(c.dnsSlots))
	}
	for i := 0; i < 63; i++ {
		if !c.reserveDNS() {
			t.Fatal("could not reserve fixture slot")
		}
	}
	src := M.SocksaddrFrom(netip.MustParseAddr("172.29.255.1"), 40000)
	dst := M.SocksaddrFrom(netip.MustParseAddr("172.29.255.2"), 53)
	wire, _ := new(dns.Msg).SetQuestion("large.example.", dns.TypeTXT).SetEdns0(900, true).Pack()
	replies := make(udpReplies, 2)
	c.NewDNSPacket(wire, src, dst, replies)
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("backup failed to reuse the 64th slot")
	}
	c.NewDNSPacket(wire, src, dst, replies)
	close(release)
	for _, want := range []int{dns.RcodeServerFailure, dns.RcodeSuccess} {
		select {
		case reply := <-replies:
			var r dns.Msg
			if r.Unpack([]byte(reply.payload)) != nil || r.Rcode != want || len(reply.payload) > 900 {
				t.Fatal("invalid reply or exceeded EDNS limit")
			}
			if want == dns.RcodeSuccess && (!r.Truncated || len(reply.payload) <= 512 || r.IsEdns0() == nil || !r.IsEdns0().Do()) {
				t.Fatal("response ignored EDNS or truncation")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no DNS reply")
		}
	}
	if primary.Load() != 1 || backup.Load() != 1 {
		t.Fatal("overflow query opened a socket")
	}
	raw, err := c.answerDNS(t.Context(), wire, dst.Addr, true)
	var r dns.Msg
	if err != nil || r.Unpack(raw) != nil || r.Truncated || len(r.Answer) != 12 || r.Answer[0].Header().Ttl != 0 {
		t.Fatal("TCP retry lost records or TTL handling", err)
	}
}

func TestFullDNSAlternateFamilyOnlyThroughVPN(t *testing.T) {
	var first, second, alternate atomic.Int32
	closed := func(hits *atomic.Int32) dns.HandlerFunc {
		return func(w dns.ResponseWriter, _ *dns.Msg) { hits.Add(1); _ = w.Close() }
	}
	c := routedDNSClient(t, map[string]dns.HandlerFunc{
		"1.1.1.1": closed(&first),
		"1.0.0.1": closed(&second),
		"2606:4700:4700::1001": func(w dns.ResponseWriter, q *dns.Msg) {
			alternate.Add(1)
			r := new(dns.Msg).SetReply(q)
			rr, _ := dns.NewRR("dual.example. 60 IN HTTPS 1 . alpn=\"h2,h3\" ech=AQID")
			r.Answer = []dns.RR{rr}
			_ = w.WriteMsg(r)
		},
	})
	wire, _ := new(dns.Msg).SetQuestion("dual.example.", dns.TypeHTTPS).Pack()
	raw, err := c.answerDNS(t.Context(), wire, netip.MustParseAddr("172.29.255.2"), true)
	var r dns.Msg
	if err != nil || r.Unpack(raw) != nil || len(r.Answer) != 1 || r.Answer[0].Header().Rrtype != dns.TypeHTTPS ||
		first.Load() != 1 || second.Load() != 1 || alternate.Load() != 1 {
		t.Fatalf("DNS over alternate family: %v counts %d/%d/%d", err, first.Load(), second.Load(), alternate.Load())
	}
}

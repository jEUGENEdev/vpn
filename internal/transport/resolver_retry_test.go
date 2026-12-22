package transport

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDirectDNSRetryOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name    string
		retries int32
		success bool
	}{
		{"timeout", 1, true},
		{"wrong-id", 1, true},
		{"wrong-question", 1, true},
		{"nodata", 0, false},
		{"nxdomain", 0, false},
		{"both-servfail", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var first, second, controls atomic.Int32
			primary := localDirectDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
				first.Add(1)
				r := new(dns.Msg).SetReply(q)
				r.RecursionAvailable = true
				switch tc.name {
				case "timeout":
					return
				case "wrong-id":
					r.Id++
				case "wrong-question":
					r.Question[0].Qtype = dns.TypeAAAA
				case "nxdomain":
					r.Rcode = dns.RcodeNameError
				case "both-servfail":
					r.Rcode = dns.RcodeServerFailure
				}
				_ = w.WriteMsg(r)
			})
			backup := localDirectDNS(t, "127.0.0.1:0", func(w dns.ResponseWriter, q *dns.Msg) {
				second.Add(1)
				r := new(dns.Msg).SetReply(q)
				if tc.name == "both-servfail" {
					r.Rcode = dns.RcodeServerFailure
				} else {
					rr, _ := dns.NewRR("retry.example. 30 IN A 192.0.2.7")
					r.Answer = []dns.RR{rr}
				}
				_ = w.WriteMsg(r)
			})
			r := directResolver(primary, func(_, address string, _ syscall.RawConn) error {
				controls.Add(1)
				if address != primary && address != backup {
					return errors.New("unexpected DNS socket")
				}
				return nil
			}, backup)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			ips, err := r.LookupNetIP(ctx, "ip4", "retry.example.")
			if ctx.Err() != nil || first.Load() != 1 || second.Load() != tc.retries || controls.Load() != 1+tc.retries {
				t.Fatalf("primary=%d backup=%d controls=%d context=%v", first.Load(), second.Load(), controls.Load(), ctx.Err())
			}
			if tc.success {
				if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.7" {
					t.Fatalf("missing backup answer: %v, %v", ips, err)
				}
			} else {
				var dnsErr *net.DNSError
				if len(ips) != 0 || !errors.As(err, &dnsErr) || dnsErr.IsNotFound != (tc.retries == 0) {
					t.Fatalf("incorrect negative result: %v, %v", ips, err)
				}
			}
		})
	}
}

func TestDirectDNSKeepsUsableFamilyThroughCNAME(t *testing.T) {
	var a, aaaa atomic.Int32
	handler := func(w dns.ResponseWriter, q *dns.Msg) {
		if opt := q.IsEdns0(); opt == nil || opt.UDPSize() != 1232 {
			t.Error("missing direct DNS EDNS size")
		}
		r := new(dns.Msg).SetReply(q)
		if q.Question[0].Qtype == dns.TypeA {
			a.Add(1)
			r.Rcode = dns.RcodeServerFailure
		} else {
			aaaa.Add(1)
			alias, _ := dns.NewRR("dual.example. 30 IN CNAME Host.example.")
			other, _ := dns.NewRR("other.example. 30 IN AAAA 2001:db8::8")
			address, _ := dns.NewRR("host.example. 30 IN AAAA 2001:db8::7")
			r.Answer = []dns.RR{other, alias, address}
		}
		_ = w.WriteMsg(r)
	}
	primary := localDirectDNS(t, "127.0.0.1:0", handler)
	backup := localDirectDNS(t, "127.0.0.1:0", handler)
	ips, err := directResolver(primary, nil, backup).LookupNetIP(t.Context(), "ip", "dual.example")
	if err != nil || len(ips) != 1 || ips[0].String() != "2001:db8::7" || a.Load() != 2 || aaaa.Load() != 1 {
		t.Fatalf("A=%d AAAA=%d addresses=%v err=%v", a.Load(), aaaa.Load(), ips, err)
	}
}

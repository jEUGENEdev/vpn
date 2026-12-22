package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/miekg/dns"
)

// DirectResolver is for intentionally direct connections only. Go's resolver
// chooses retry counts and search domains from the host, so perform each
// absolute A/AAAA query explicitly, including the same-server TCP retry.
func DirectResolver(control socketControl) *DirectDNS {
	return &DirectDNS{servers: dnsServers(netip.Addr{}), control: control, slots: make(chan struct{}, 64)}
}

type DirectDNS struct {
	servers []netip.AddrPort
	control socketControl
	slots   chan struct{}
}

func (r *DirectDNS) dial(ctx context.Context, network string, endpoint netip.AddrPort) (net.Conn, error) {
	return (&net.Dialer{Control: r.control}).DialContext(ctx, network, endpoint.String())
}

func (r *DirectDNS) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	types := []uint16{dns.TypeA, dns.TypeAAAA}
	switch network {
	case "ip4":
		types = types[:1]
	case "ip6":
		types = types[1:]
	case "ip":
	default:
		return nil, net.UnknownNetworkError(network)
	}

	// A negative answer or failed exchange for one family must not cause
	// the other to be replayed or discard its usable addresses.
	var ips [2][]netip.Addr
	var errs [2]error
	var wg sync.WaitGroup
	for i, typ := range types {
		wg.Go(func() {
			select {
			case r.slots <- struct{}{}:
				defer func() { <-r.slots }()
			case <-ctx.Done():
				errs[i] = ctx.Err()
				return
			}
			q := new(dns.Msg).SetQuestion(dns.Fqdn(host), typ).SetEdns0(1232, false)
			msg, err := queryDNS(ctx, q, r.servers, "udp", r.dial)
			if err != nil {
				errs[i] = err
				return
			}
			if msg.Rcode == dns.RcodeSuccess {
				ips[i] = dnsAddresses(msg)
			}
			if len(ips[i]) == 0 {
				negative := msg.Rcode == dns.RcodeNameError || msg.Rcode == dns.RcodeSuccess
				errs[i] = &net.DNSError{Err: "no usable DNS answer", Name: host, IsNotFound: negative, IsTemporary: !negative}
			}
		})
	}
	wg.Wait()
	if len(ips[0])+len(ips[1]) == 0 {
		return nil, errors.Join(errs[:]...)
	}
	return append(ips[0], ips[1]...), nil
}

func dnsAddresses(msg *dns.Msg) []netip.Addr {
	q := msg.Question[0]
	// Accept only addresses belonging to the requested name or its aliases.
	aliases := make(map[string]string)
	for _, rr := range msg.Answer {
		if cn, ok := rr.(*dns.CNAME); ok && cn.Hdr.Class == dns.ClassINET {
			aliases[strings.ToLower(cn.Hdr.Name)] = strings.ToLower(cn.Target)
		}
	}
	name := strings.ToLower(q.Name)
	for len(aliases) > 0 {
		next, ok := aliases[name]
		if !ok {
			break
		}
		delete(aliases, name)
		name = next
	}
	var ips []netip.Addr
	for _, rr := range msg.Answer {
		h := rr.Header()
		if h.Class != dns.ClassINET || h.Rrtype != q.Qtype || !strings.EqualFold(h.Name, name) {
			continue
		}
		var ip net.IP
		switch record := rr.(type) {
		case *dns.A:
			ip = record.A
		case *dns.AAAA:
			ip = record.AAAA
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			ips = append(ips, addr.Unmap())
		}
	}
	return ips
}

package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/miekg/dns"
)

// Use only Cloudflare's standard (unfiltered) service. The third address is
// the alternate family of the backup, used only if neither socket path worked.
// An explicitly addressed public server never joins this list.
func dnsServers(destination netip.Addr) []netip.AddrPort {
	if policy.Public(destination) {
		return []netip.AddrPort{netip.AddrPortFrom(destination.Unmap(), 53)}
	}
	if destination.Is6() && !destination.Is4In6() {
		return []netip.AddrPort{
			netip.MustParseAddrPort("[2606:4700:4700::1111]:53"),
			netip.MustParseAddrPort("[2606:4700:4700::1001]:53"),
			netip.MustParseAddrPort("1.0.0.1:53"),
		}
	}
	return []netip.AddrPort{
		netip.MustParseAddrPort("1.1.1.1:53"),
		netip.MustParseAddrPort("1.0.0.1:53"),
		netip.MustParseAddrPort("[2606:4700:4700::1001]:53"),
	}
}

type dnsDial func(context.Context, string, netip.AddrPort) (net.Conn, error)

// ForwardDNS never opens a socket itself. Each TCP attempt must go through
// the caller's original, epoch-bound VPN dial.
func ForwardDNS(ctx context.Context, q *dns.Msg, destination netip.Addr, dial dnsDial) (*dns.Msg, error) {
	return queryDNS(ctx, q, dnsServers(destination), "tcp", dial)
}

const dnsTimeout = 5 * time.Second

func queryDNS(ctx context.Context, q *dns.Msg, servers []netip.AddrPort, network string, dial dnsDial) (*dns.Msg, error) {
	if len(q.Question) != 1 || len(servers) == 0 {
		return nil, errors.New("invalid DNS question or missing server")
	}
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var last error
	for i := 0; i < len(servers); i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		end := deadline
		if i+1 < len(servers) {
			end = time.Now().Add(time.Until(deadline) / 2)
		}
		attempt, stop := context.WithDeadline(ctx, end)
		answer, err := exchangeDNS(attempt, q, network, servers[i], dial)
		if err == nil && answer.Truncated && network == "udp" {
			answer, err = exchangeDNS(attempt, q, "tcp", servers[i], dial)
		}
		stop()

		// Any reply proves this family is reachable. The alternate family
		// of the backup is only needed after two transport failures.
		if answer != nil && len(servers) > 2 {
			servers = servers[:2]
		}
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return nil, err
			}
			last = err
			continue
		}
		if answer.Truncated {
			last = errors.New("truncated TCP DNS reply")
			continue
		}
		if len(servers) > 1 && (answer.Rcode == dns.RcodeRefused || answer.Rcode == dns.RcodeServerFailure) {
			last = &net.DNSError{Err: dns.RcodeToString[answer.Rcode], IsTemporary: true}
			continue
		}
		return answer, nil
	}
	return nil, last
}

func exchangeDNS(ctx context.Context, q *dns.Msg, network string, server netip.AddrPort, dial dnsDial) (*dns.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := dial(ctx, network, server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	// Xray's stream does not implement native socket deadlines.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	wire := &dns.Conn{Conn: conn, UDPSize: 1232}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := wire.WriteMsg(q); err != nil {
		return nil, err
	}
	r, err := wire.ReadMsg()
	if err != nil {
		return r, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !r.Response || r.Id != q.Id || r.Opcode != q.Opcode || len(r.Question) != 1 || r.Question[0] != q.Question[0] {
		return r, errors.New("mismatched DNS response")
	}
	return r, nil
}

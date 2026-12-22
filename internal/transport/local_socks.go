package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks/socks5"
)

var (
	socksLoopback = netip.MustParseAddr("127.0.0.1")
	errSOCKSOwner = errors.New("не удалось подтвердить приложение второго VPN")
	errSOCKSReply = errors.New("неверный ответ локального SOCKS5")
)

// DialLocalSOCKS forwards one destination through a selected local app.
// The owner check uses the proxy side of each socket. Neither server nor
// destination goes through the agent's physical-interface dialer or resolver.
func DialLocalSOCKS(ctx context.Context, port uint16, network, address string, verify func(context.Context, string, netip.AddrPort, netip.AddrPort) bool, current func() bool) (result net.Conn, err error) {
	if port == 0 || verify == nil || current == nil || (network != "tcp" && network != "udp") {
		return nil, errors.New("неверные настройки локального SOCKS5")
	}
	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return nil, policy.ErrTarget
	}
	target, err := policy.NormalizeTarget(host)
	dstPort, portErr := strconv.ParseUint(service, 10, 16)
	if err != nil || portErr != nil || dstPort == 0 {
		return nil, policy.ErrTarget
	}
	dst := M.ParseSocksaddrHostPort(target, uint16(dstPort))

	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var dialer net.Dialer
	server := netip.AddrPortFrom(socksLoopback, port)
	control, err := dialer.DialContext(ctx, "tcp4", server.String())
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { control.Close() })
	defer func() {
		if !stop() || ctx.Err() != nil {
			if result != nil {
				result.Close()
				result = nil
			}
			err = ctx.Err()
		}
		if err != nil {
			control.Close()
		}
	}()
	if !verify(ctx, "tcp", server, control.LocalAddr().(*net.TCPAddr).AddrPort()) || ctx.Err() != nil {
		return nil, errSOCKSOwner
	}
	if err = socksRequestLocal(ctx, control, network, dst, current); err != nil {
		return nil, err
	}
	if network == "tcp" {
		// Consume exactly BND.ADDR and BND.PORT, leaving application bytes intact.
		bind, readErr := M.SocksaddrSerializer.ReadAddrPort(control)
		if readErr != nil || !bind.IsValid() {
			return nil, errSOCKSReply
		}
		return control, nil
	}

	// A proxy-provided UDP relay must never become an arbitrary dial target.
	// Only IPv4 loopback or the common wildcard reply is acceptable.
	var bind [7]byte
	if _, err = io.ReadFull(control, bind[:]); err != nil {
		return nil, err
	}
	ip := netip.AddrFrom4([4]byte(bind[1:5]))
	relay := netip.AddrPortFrom(socksLoopback, binary.BigEndian.Uint16(bind[5:]))
	if bind[0] != 1 || (ip != socksLoopback && !ip.IsUnspecified()) || relay.Port() == 0 {
		return nil, errSOCKSReply
	}
	data, err := dialer.DialContext(ctx, "udp4", relay.String())
	if err != nil {
		return nil, err
	}
	if !verify(ctx, "udp", relay, data.LocalAddr().(*net.UDPAddr).AddrPort()) || ctx.Err() != nil {
		data.Close()
		return nil, errSOCKSOwner
	}
	conn := &localSOCKSUDP{Conn: data, control: control, dst: dst}
	go func() {
		// EOF, an error or unexpected data all end the association.
		var b [1]byte
		control.Read(b[:])
		conn.Close()
	}()
	return conn, nil
}

func socksRequestLocal(ctx context.Context, c net.Conn, network string, dst M.Socksaddr, current func() bool) error {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	var method [2]byte
	if _, err := io.ReadFull(c, method[:]); err != nil {
		return err
	}
	if method != [2]byte{5, 0} {
		return errors.New("второй VPN должен поддерживать SOCKS5 без пароля")
	}
	req := socks5.Request{Command: socks5.CommandConnect, Destination: dst}
	if network == "udp" {
		req.Command = socks5.CommandUDPAssociate
		req.Destination = M.Socksaddr{Addr: netip.IPv4Unspecified()}
	}
	// Policy may have changed while waiting for the method reply.
	// Recheck before the first byte identifying the destination is sent.
	if ctx.Err() != nil || !current() {
		return errSOCKSOwner
	}
	if err := socks5.WriteRequest(c, req); err != nil {
		return err
	}
	var reply [3]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil {
		return err
	}
	if reply != [3]byte{5, 0, 0} {
		return errSOCKSReply
	}
	return nil
}

// SOCKS5 UDP carries the destination in every packet. Keep it immutable even
// when the proxy replies with a resolved address for a domain.
type localSOCKSUDP struct {
	net.Conn
	control net.Conn
	dst     M.Socksaddr
	once    sync.Once
}

func (c *localSOCKSUDP) Close() error {
	var err error
	c.once.Do(func() { err = errors.Join(c.Conn.Close(), c.control.Close()) })
	return err
}

func (c *localSOCKSUDP) Write(p []byte) (int, error) {
	header := 3 + M.SocksaddrSerializer.AddrPortLen(c.dst)
	if len(p) > 65507-header {
		return 0, io.ErrShortBuffer
	}
	frame := buf.NewSize(header + len(p))
	defer frame.Release()
	clear(frame.Extend(3))
	if err := M.SocksaddrSerializer.WriteAddrPort(frame, c.dst); err != nil {
		return 0, err
	}
	copy(frame.Extend(len(p)), p)
	n, err := c.Conn.Write(frame.Bytes())
	if err != nil {
		return 0, err
	}
	if n != frame.Len() {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}

func (c *localSOCKSUDP) Read(p []byte) (int, error) {
	frame := buf.NewSize(65535)
	defer frame.Release()
	n, err := frame.ReadOnceFrom(c.Conn)
	if err != nil {
		return 0, err
	}
	if n < 4 || frame.Byte(0) != 0 || frame.Byte(1) != 0 || frame.Byte(2) != 0 {
		return 0, errSOCKSReply
	}
	frame.Advance(3)
	from, err := M.SocksaddrSerializer.ReadAddrPort(frame)
	if err != nil || !from.IsValid() || from.Port != c.dst.Port || (c.dst.IsIP() && from.Addr != c.dst.Addr) || (from.IsDomain() && !strings.EqualFold(from.Fqdn, c.dst.Fqdn)) {
		return 0, errSOCKSReply
	}
	return copy(p, frame.Bytes()), nil
}

package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func testSOCKSServer(t *testing.T, run func(net.Conn) error) uint16 {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		done <- run(c)
	}()
	t.Cleanup(func() {
		ln.Close()
		if err := <-done; err != nil {
			t.Error("SOCKS server:", err)
		}
	})
	return ln.Addr().(*net.TCPAddr).AddrPort().Port()
}

func socksRead(c net.Conn, want []byte) error {
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errors.New("wrong SOCKS request")
	}
	return nil
}

func socksRequest(c net.Conn, want []byte) error {
	if err := socksRead(c, []byte{5, 1, 0}); err != nil {
		return err
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return err
	}
	return socksRead(c, want)
}

func currentPolicy() bool { return true }

func verifiedLoopback(_ context.Context, network string, remote, local netip.AddrPort) bool {
	addr := netip.MustParseAddr("127.0.0.1")
	return (network == "tcp" || network == "udp") && remote.Addr() == addr && local.Addr() == addr && remote.Port() != 0 && local.Port() != 0
}

func TestLocalSOCKSTCP(t *testing.T) {
	for _, tc := range []struct {
		target string
		wire   []byte
	}{
		{"site.invalid:443", append([]byte{3, 12}, "site.invalid"...)},
		{"8.8.8.8:443", []byte{1, 8, 8, 8, 8}},
		{"[2001:4860::1]:443", append([]byte{4}, netip.MustParseAddr("2001:4860::1").AsSlice()...)},
	} {
		t.Run(tc.target, func(t *testing.T) {
			request := append(append([]byte{5, 1, 0}, tc.wire...), 1, 187)
			port := testSOCKSServer(t, func(c net.Conn) error {
				if err := socksRequest(c, request); err != nil {
					return err
				}
				// Reply and data can be coalesced.
				if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0, 42}); err != nil {
					return err
				}
				return socksRead(c, []byte{13})
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c, err := DialLocalSOCKS(ctx, port, "tcp", tc.target, func(ctx context.Context, network string, remote, local netip.AddrPort) bool {
				return network == "tcp" && remote.Port() == port && verifiedLoopback(ctx, network, remote, local)
			}, currentPolicy)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			cancel() // dial context no longer owns a returned connection
			if err := socksRead(c, []byte{42}); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Write([]byte{13}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLocalSOCKSOwnerAndCancellation(t *testing.T) {
	port := testSOCKSServer(t, func(c net.Conn) error {
		if n, err := c.Read(make([]byte, 1)); n > 0 || err == nil {
			return errors.New("unverified client learned handshake bytes")
		}
		return nil
	})
	deny := func(context.Context, string, netip.AddrPort, netip.AddrPort) bool { return false }
	if c, err := DialLocalSOCKS(t.Context(), port, "tcp", "site.invalid:443", deny, currentPolicy); err == nil || c != nil {
		t.Fatal("unverified proxy accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	port = testSOCKSServer(t, func(c net.Conn) error {
		if err := socksRead(c, []byte{5, 1, 0}); err != nil {
			return err
		}
		cancel()
		if n, err := c.Read(make([]byte, 1)); n > 0 || err == nil {
			return errors.New("handshake cancellation ignored")
		}
		return nil
	})
	if c, err := DialLocalSOCKS(ctx, port, "tcp", "site.invalid:443", verifiedLoopback, currentPolicy); !errors.Is(err, context.Canceled) || c != nil {
		t.Fatal("missing cancellation", err)
	}
}

func TestLocalSOCKSRefusesOtherAuth(t *testing.T) {
	port := testSOCKSServer(t, func(c net.Conn) error {
		if err := socksRead(c, []byte{5, 1, 0}); err != nil {
			return err
		}
		if _, err := c.Write([]byte{5, 2}); err != nil {
			return err
		}
		if n, err := c.Read(make([]byte, 1)); n > 0 || !errors.Is(err, io.EOF) {
			return errors.New("unsupported auth disclosed data")
		}
		return nil
	})
	if c, err := DialLocalSOCKS(t.Context(), port, "tcp", "example.com:443", verifiedLoopback, currentPolicy); c != nil || err == nil {
		t.Fatal("unexpected auth scheme accepted")
	}
}

var udpAssociateRequest = []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}

func TestLocalSOCKSUnsafeRelay(t *testing.T) {
	for _, reply := range [][]byte{
		{5, 0, 0, 1, 8, 8, 8, 8, 1, 1},
		{5, 0, 0, 1, 127, 0, 0, 2, 1, 1},
		{5, 0, 0, 1, 127, 0, 0, 1, 0, 0},
		{5, 0, 0, 3, 3, 'a', '.', 'b', 1, 1},
		{5, 0, 1, 1, 127, 0, 0, 1, 1, 1},
		{5, 7, 0, 1, 127, 0, 0, 1, 1, 1},
		{5, 0, 0, 1, 127, 0, 0, 1, 1, 1}, // owner mismatch
	} {
		port := testSOCKSServer(t, func(c net.Conn) error {
			if err := socksRequest(c, udpAssociateRequest); err != nil {
				return err
			}
			_, err := c.Write(reply)
			return err
		})
		checkedUDP := false
		allowTCP := func(_ context.Context, n string, _, _ netip.AddrPort) bool {
			checkedUDP = n == "udp"
			return n == "tcp"
		}
		if c, err := DialLocalSOCKS(t.Context(), port, "udp", "site.invalid:443", allowTCP, currentPolicy); err == nil || c != nil {
			t.Fatal("unsafe UDP relay accepted")
		}
		if checkedUDP != bytes.Equal(reply, []byte{5, 0, 0, 1, 127, 0, 0, 1, 1, 1}) {
			t.Fatal("relay validation did not precede the owner check")
		}
	}
}

func TestLocalSOCKSUDP(t *testing.T) {
	relay, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	relay.SetDeadline(time.Now().Add(4 * time.Second))
	relayAddr := relay.LocalAddr().(*net.UDPAddr).AddrPort()
	stop := make(chan struct{})
	port := testSOCKSServer(t, func(c net.Conn) error {
		if err := socksRequest(c, udpAssociateRequest); err != nil {
			return err
		}
		if _, err := c.Write(binary.BigEndian.AppendUint16([]byte{5, 0, 0, 1, 0, 0, 0, 0}, relayAddr.Port())); err != nil {
			return err
		}
		select {
		case <-stop:
			return nil
		case <-t.Context().Done():
			return nil
		}
	})
	var udpVerified bool
	c, err := DialLocalSOCKS(t.Context(), port, "udp", "site.invalid:443", func(ctx context.Context, n string, remote, local netip.AddrPort) bool {
		if n == "udp" {
			udpVerified = remote == relayAddr
		}
		return verifiedLoopback(ctx, n, remote, local)
	}, currentPolicy)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !udpVerified {
		t.Fatal("relay owner not checked")
	}
	c.SetDeadline(time.Now().Add(4 * time.Second))
	want := append(append([]byte{0, 0, 0, 3, 12}, "site.invalid"...), 1, 187, 13)
	for i := range 2 {
		if n, err := c.Write([]byte{13}); n != 1 || err != nil {
			t.Fatal("UDP payload count", n, err)
		}
		frame := make([]byte, 1024)
		n, peer, err := relay.ReadFrom(frame)
		if err != nil || !bytes.Equal(want, frame[:n]) {
			t.Fatal("bad UDP destination or payload", err)
		}
		if i == 0 {
			for _, bad := range [][]byte{
				{0, 0, 1, 1, 8, 8, 8, 8, 1, 187, 1},       // fragment
				{0, 0, 0, 1, 8, 8, 8, 8, 0, 53, 1},        // unrelated source port
				{0, 0, 0, 3, 3, 'a', '.', 'b', 1, 187, 1}, // unrelated domain
			} {
				if _, err = relay.WriteTo(bad, peer); err != nil {
					t.Fatal(err)
				}
				if got, err := c.Read(frame); got != 0 || !errors.Is(err, errSOCKSReply) {
					t.Fatal("unrelated datagram accepted")
				}
			}
		}
		// A resolved-IP reply must not rewrite future datagrams' domain.
		if _, err = relay.WriteTo([]byte{0, 0, 0, 1, 8, 8, 8, 8, 1, 187, 42}, peer); err != nil {
			t.Fatal(err)
		}
		if err := socksRead(c, []byte{42}); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatal("UDP relay survived TCP control close", err)
	}
}

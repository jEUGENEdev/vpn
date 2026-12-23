package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	xtransport "github.com/xtls/xray-core/transport"
)

type testSessionUser struct {
	proxy.UserManager
	user *protocol.MemoryUser
}

func (u testSessionUser) GetUser(context.Context, string) *protocol.MemoryUser { return u.user }

type testSessionOutbound struct {
	routing.Dispatcher
	forward func(context.Context, xnet.Destination)
}

func (o testSessionOutbound) DispatchLink(ctx context.Context, dest xnet.Destination, _ *xtransport.Link) error {
	o.forward(ctx, dest)
	return nil
}

// Schedule the failed update before the outbound worker gets to its deferred
// Close. A canceled context alone cannot stop a write on an existing socket.
func TestFailedUpdateClosesEgressBeforeReturning(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	for _, addr := range []net.Addr{tcp.Addr(), udp.LocalAddr()} {
		t.Run(addr.Network(), func(t *testing.T) {
			user := &protocol.MemoryUser{Email: "fixture"}
			in := &session.Inbound{Tag: serverInboundTag, User: user}
			ctx := session.ContextWithInbound(context.Background(), in)
			d := &sessionDispatcher{users: testSessionUser{user: user}, active: make(map[string]map[*liveSession]struct{})}
			r := Runtime{sessions: d}
			d.Dispatcher = testSessionOutbound{forward: func(ctx context.Context, dest xnet.Destination) {
				conn, err := new(Dialer).Dial(ctx, nil, dest, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if err := r.Apply(obj{"inbounds": "invalid"}); err == nil {
					t.Fatal("invalid update succeeded")
				}
				if n, err := conn.Write([]byte("!")); n != 0 || !errors.Is(err, net.ErrClosed) {
					t.Fatalf("outbound usable after failed update: write = %d, %v", n, err)
				}
			}}
			if err := d.DispatchLink(ctx, xnet.DestinationFromAddr(addr), &xtransport.Link{}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRetiredSessionRejectsLateSocket(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := &liveSession{ctx: ctx, cancel: cancel}
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	stream.retire()
	if got, err := stream.attach(conn); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("retired session accepted a completed dial: %v", err)
	}
	if err := conn.SetDeadline(time.Now()); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("late socket still open: %v", err)
	}
}

package transport

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	xtransport "github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
	"google.golang.org/protobuf/proto"
)

// The generated VLESS inbound dispatches authenticated links synchronously.
// Serialize admission with policy replacement, never with forwarding.
type sessionDispatcher struct {
	routing.Dispatcher
	closed bool
	mu     sync.Mutex
	users  proxy.UserManager
	active map[string]map[*liveSession]struct{}
}

type liveSessionKey struct{}

type liveSession struct {
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	sockets []net.Conn
}

// Xray's copy workers can still write after cancellation, until the outbound
// handler runs its deferred Close. Revoke the actual sockets synchronously.
func (s *liveSession) retire() {
	s.cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, conn := range s.sockets {
		conn.Close()
	}
	s.sockets = nil
}

// A successful dial can race retirement. Either retirement sees the socket,
// or we close it here before handing it to the forwarding worker.
func (s *liveSession) attach(conn net.Conn) (net.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ctx.Err(); err != nil {
		conn.Close()
		return nil, err
	}
	s.sockets = append(s.sockets, conn)
	return conn, nil
}

// A failed update must also reject late work already waiting in the mux
// layer. Never wait for a dispatch goroutine while holding the admission lock.
func (d *sessionDispatcher) retireAll() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	for _, streams := range d.active {
		for stream := range streams {
			stream.retire()
		}
	}
}

func (d *sessionDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *xtransport.Link) error {
	in := session.InboundFromContext(ctx)
	if in == nil || in.Tag != serverInboundTag || in.User == nil {
		return errors.New("missing server identity")
	}
	email := in.User.Email
	d.mu.Lock()
	// Remove + add creates a new MemoryUser, even when only the rules
	// changed. A request authenticated before the cutover cannot enter late.
	if d.closed || ctx.Err() != nil || email == "" || d.users.GetUser(ctx, email) != in.User {
		d.mu.Unlock()
		return errors.New("retired server identity")
	}
	ctx, cancel := context.WithCancel(ctx)
	stream := &liveSession{ctx: ctx, cancel: cancel}
	if d.active[email] == nil {
		d.active[email] = make(map[*liveSession]struct{})
	}
	d.active[email][stream] = struct{}{}
	d.mu.Unlock()
	defer func() {
		stream.retire()
		d.mu.Lock()
		delete(d.active[email], stream)
		if len(d.active[email]) == 0 {
			delete(d.active, email)
		}
		d.mu.Unlock()
	}()
	return d.Dispatcher.DispatchLink(context.WithValue(ctx, liveSessionKey{}, stream), dest, link)
}

// Xray's mux worker dispatches UDP substreams asynchronously. Use native
// pipes (including the concrete reader required by XUDP) and the same
// authenticated admission path as TCP. An outbound must remain cancellable
// by the server even when XUDP would otherwise keep it until idle timeout.
func (d *sessionDispatcher) Dispatch(ctx context.Context, dest xnet.Destination) (*xtransport.Link, error) {
	opts := pipe.OptionsFromContext(ctx)
	upstream, write := pipe.New(opts...)
	read, downstream := pipe.New(opts...)
	ctx = session.ContextWithTimeoutOnly(ctx, false)
	go func() {
		defer upstream.Interrupt()
		defer downstream.Close()
		if err := d.DispatchLink(ctx, dest, &xtransport.Link{Reader: upstream, Writer: downstream}); err != nil {
			downstream.Interrupt()
		}
	}()
	return &xtransport.Link{Reader: read, Writer: write}, nil
}

// Use a dedicated protobuf type so registration never changes the default
// dispatcher used by clients. Xray resolves the router and dispatcher together.
func init() {
	common.Must(common.RegisterConfig((*SessionDispatcherConfig)(nil), func(ctx context.Context, config any) (any, error) {
		settings := new(dispatcher.Config)
		if err := proto.Unmarshal(config.(*SessionDispatcherConfig).Settings, settings); err != nil {
			return nil, err
		}
		feature, err := common.CreateObject(ctx, settings)
		if err != nil {
			return nil, err
		}
		stock, ok := feature.(routing.Dispatcher)
		if !ok {
			return nil, errors.New("unexpected server dispatcher")
		}
		return &sessionDispatcher{Dispatcher: stock, active: make(map[string]map[*liveSession]struct{})}, nil
	}))
}

func newInstance(ctx context.Context, cfg *core.Config) (*core.Instance, *sessionDispatcher, error) {
	if len(cfg.Inbound) != 1 || cfg.Inbound[0].Tag != serverInboundTag {
		v, err := core.NewWithContext(ctx, cfg)
		return v, nil, err
	}
	wrapped := proto.Clone(cfg).(*core.Config)
	for i, app := range wrapped.App {
		if app.Type == serial.GetMessageType(&dispatcher.Config{}) {
			wrapped.App[i] = serial.ToTypedMessage(&SessionDispatcherConfig{Settings: app.Value})
			break
		}
	}
	v, err := core.NewWithContext(ctx, wrapped)
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*core.Instance, *sessionDispatcher, error) { v.Close(); return nil, nil, err }
	d, ok := v.GetFeature(routing.DispatcherType()).(*sessionDispatcher)
	if !ok {
		return fail(errors.New("server dispatcher missing"))
	}
	manager, ok := v.GetFeature(inbound.ManagerType()).(inbound.Manager)
	if !ok {
		return fail(errors.New("missing inbound manager"))
	}
	handler, err := manager.GetHandler(ctx, serverInboundTag)
	if err != nil {
		return fail(err)
	}
	getter, ok := handler.(proxy.GetInbound)
	if !ok {
		return fail(errors.New("inbound unavailable"))
	}
	d.users, ok = getter.GetInbound().(proxy.UserManager)
	if !ok {
		return fail(errors.New("user manager unavailable"))
	}
	return v, d, nil
}

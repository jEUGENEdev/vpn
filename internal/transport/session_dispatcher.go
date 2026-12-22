package transport

import (
	"context"
	"errors"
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
	"google.golang.org/protobuf/proto"
)

// The generated VLESS inbound dispatches authenticated links synchronously.
// Serialize admission with policy replacement, never with forwarding.
type sessionDispatcher struct {
	routing.Dispatcher
	mu     sync.Mutex
	users  proxy.UserManager
	active map[string]map[*liveSession]struct{}
}

type liveSession struct{ cancel context.CancelFunc }

func (d *sessionDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *xtransport.Link) error {
	in := session.InboundFromContext(ctx)
	if in == nil || in.Tag != serverInboundTag || in.User == nil {
		return errors.New("missing server identity")
	}
	email := in.User.Email
	d.mu.Lock()
	// Remove + add creates a new MemoryUser, even when only the rules
	// changed. A request authenticated before the cutover cannot enter late.
	if ctx.Err() != nil || email == "" || d.users.GetUser(ctx, email) != in.User {
		d.mu.Unlock()
		return errors.New("retired server identity")
	}
	ctx, cancel := context.WithCancel(ctx)
	stream := &liveSession{cancel}
	if d.active[email] == nil {
		d.active[email] = make(map[*liveSession]struct{})
	}
	d.active[email][stream] = struct{}{}
	d.mu.Unlock()
	defer func() {
		cancel()
		d.mu.Lock()
		delete(d.active[email], stream)
		if len(d.active[email]) == 0 {
			delete(d.active, email)
		}
		d.mu.Unlock()
	}()
	return d.Dispatcher.DispatchLink(ctx, dest, link)
}

// VLESS in this server configuration has no asynchronous dispatch path.
// Do not silently admit an untracked stream after a dependency change.
func (d *sessionDispatcher) Dispatch(context.Context, xnet.Destination) (*xtransport.Link, error) {
	return nil, errors.New("untracked server dispatch")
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

// Package mobile is the small JNI boundary owned by Android's VpnService.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jEUGENEdev/vpn/internal/client"
	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/transport"
	"github.com/jEUGENEdev/vpn/internal/ui"
	tun "github.com/sagernet/sing-tun"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type Protector interface {
	Protect(fd int64) bool
	DeviceName() string
	ResolveApplication(network, source string, sourcePort int64, destination string, destinationPort int64) string
	OpenTunnel(all bool, applications string) (int64, error)
	WaitTunnelReady(name string) error
	InstalledApplications() (string, error)
	InstalledApplication(packageName string) (string, error)
	CheckDisable() error
	CloseTunnel() error
}

// Serialize changes to the native session. Readers only load an already
// published session; they never queue behind package scans or TUN callbacks.
var mu sync.Mutex
var current atomic.Pointer[session]
var starting *session // guarded by mu, unpublished until the control UI is ready

type packetStack interface {
	Name() (string, error)
	Close()
}

type stackStarter func(*client.Client, context.Context, tun.Options) (packetStack, error)

type session struct {
	cancel          context.CancelFunc
	c               *client.Client
	t               packetStack
	h               *http.Server
	url             string
	ctx             context.Context
	p               Protector
	scope           string
	startStack      stackStarter
	wake            chan struct{}
	consentRequired atomic.Bool
	attempts        atomic.Uint64
	protector       *atomic.Pointer[Protector]
}

func Start(dir string, p Protector) (string, error) {
	return start(dir, p, func(c *client.Client, ctx context.Context, options tun.Options) (packetStack, error) {
		return c.StartTunnel(ctx, options)
	})
}

func start(dir string, p Protector, stack stackStarter) (string, error) {
	mu.Lock()
	defer mu.Unlock()
	if p == nil {
		return "", errors.New("VPN service is required")
	}
	if current := current.Load(); current != nil {
		// A foreground launch after explicit consent can unblock the same UI.
		current.consentRequired.Store(false)
		if current.c != nil {
			current.retry()
		}
		return current.url, nil
	}
	if starting != nil {
		return "", errors.New("VPN service is starting")
	}
	ctx, cancelContext := context.WithCancel(context.Background())
	// The global dialer must not retain the JNI service after Stop.
	var protector atomic.Pointer[Protector]
	protector.Store(&p)
	cancel := func() { protector.Store(nil); cancelContext() }
	s := &session{ctx: ctx, cancel: cancel, p: p, protector: &protector, startStack: stack, wake: make(chan struct{}, 1)}
	starting = s
	err := s.open(dir)
	go s.recover(dir)
	if err != nil {
		s.schedule()
	}
	return s.url, err
}

// Called under mu until the control server is published. A failure before
// publication is retried by the same worker as a partial startup.
func (s *session) open(dir string) error {
	p := s.p
	protector := s.protector
	control := func(network, address string, raw syscall.RawConn) error {
		owner := protector.Load()
		if owner == nil {
			return errors.New("VPN service stopped")
		}
		ok := false
		if e := raw.Control(func(fd uintptr) { ok = (*owner).Protect(int64(fd)) }); e != nil {
			return e
		}
		if !ok {
			return errors.New("Android refused socket protection; connection blocked")
		}
		return nil
	}
	d := &transport.Dialer{Control: control}
	d.Resolver = transport.DirectResolver(control)
	transport.InstallDialer(d)
	c, e := client.New(filepath.Join(dir, "core"), d)
	if e != nil {
		return e
	}
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		c.Close()
		return e
	}
	s.c = c
	c.SetDeviceName(p.DeviceName())
	c.SetOwnerLookup(func(ctx context.Context, network string, source, dest netip.AddrPort) (model.ApplicationInfo, error) {
		raw := p.ResolveApplication(network, source.Addr().String(), int64(source.Port()), dest.Addr().String(), int64(dest.Port()))
		var app model.ApplicationInfo
		if len(raw) > 8192 || json.Unmarshal([]byte(raw), &app) != nil {
			return app, errors.New("application unavailable")
		}
		return app, nil
	})
	// An unavailable catalogue must not take away the recovery UI. Persisted
	// grants still scope the TUN and Android revalidates each package identity.
	_ = updateApplications(c, p)
	// The UI remains available even when native startup is incomplete.
	// applyScope records the failure and requests recovery.
	_ = s.Apply(c.VPNEnabled())
	c.SetNetworkController(s)
	token := secure.Token()
	h := &http.Server{Handler: c.Handler(token, ui.Handler("client")), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second}
	url := fmt.Sprintf("http://%s/#token=%s", ln.Addr(), token)
	s.h, s.url = h, url
	go h.Serve(ln)
	starting = nil
	current.Store(s)
	go c.Run(s.ctx)
	return nil
}

// Lockdown does not veto explicit off: keep the local packet interface and
// forward every flow directly through protected sockets, without a VPN server.
func (s *session) Check(enabled bool) error { return nil }

func (s *session) Apply(enabled bool) error {
	all, apps := s.c.ApplicationScope()
	err := s.applyScope(enabled, all, apps)
	// Disarm a pending timer on OFF, or resume a suspended catalogue
	// refresh when the user turns protection back on.
	s.schedule()
	return err
}

func (s *session) ApplyApplicationScope(all bool, apps []model.ApplicationInfo) error {
	return s.applyScope(s.c.VPNEnabled(), all, apps)
}

func (s *session) applyScope(enabled, all bool, apps []model.ApplicationInfo) (err error) {
	if s.ctx != nil && s.ctx.Err() != nil {
		return s.ctx.Err()
	}
	defer func() {
		if err != nil {
			s.c.SetNetworkError(err)
			s.schedule()
		}
	}()
	lockdown := s.p.CheckDisable() != nil
	s.c.SetGuard(lockdown)
	if !enabled && !lockdown {
		s.consentRequired.Store(false)
		if s.t != nil {
			s.t.Close()
			s.t = nil
		}
		return s.p.CloseTunnel()
	}
	// Explicit off under lockdown retains device-wide local forwarding.
	if !enabled {
		all = true
	}
	if all {
		apps = nil
	}
	raw, err := json.Marshal(apps)
	if err != nil {
		return err
	}
	key := fmt.Sprintf("%t:%s", all, raw)
	if s.t != nil && s.scope == key {
		return nil
	}
	if s.consentRequired.Load() {
		return errConsentRequired
	}
	// Android replaces the interface atomically; never release the old retained
	// descriptor before establish succeeds. Failed startup retains the new one.
	s.attempts.Add(1)
	fd, err := s.p.OpenTunnel(all, string(raw))
	if err != nil {
		// establish may have succeeded before duplicating its descriptor failed.
		// Do not reuse a possibly obsolete stack on the next policy retry.
		s.scope = ""
		s.c.SetTunnel(false)
		return err
	}
	if fd < 1 {
		// establish() returned null: never call prepare() in the background.
		s.consentRequired.Store(true)
		s.c.SetTunnel(false)
		s.scope = ""
		return errConsentRequired
	}
	s.c.NetworkScopeChanged()
	if s.t != nil {
		s.t.Close()
		s.t = nil
	}
	// Ownership transfers to StartTunnel (including its failure paths).
	t, err := s.startStack(s.c, s.ctx, tun.Options{Name: "linevpn", FileDescriptor: int(fd), AutoRoute: false, EXP_ExternalConfiguration: true})
	if err != nil {
		return err
	}
	s.t = t
	// establish() returns before Android has applied routes and UID ranges.
	// Start consuming packets first, then wait for this exact interface's OS
	// readiness callback before a new application grant may be committed.
	s.scope = ""
	name, err := t.Name()
	if err == nil {
		err = s.p.WaitTunnelReady(name)
	}
	if err != nil {
		return err // Retain the new tunnel with the previous, restrictive policy.
	}
	s.scope = key
	s.c.SetTunnel(true)
	return nil
}

func (s *session) InstalledPackage(name string) (model.ApplicationInfo, error) {
	return installedPackage(s.p, name)
}

func installedPackage(p Protector, name string) (model.ApplicationInfo, error) {
	raw, err := p.InstalledApplication(name)
	if err != nil {
		return model.ApplicationInfo{}, err
	}
	if raw == "" {
		// Android confirmed absence or ineligibility. A lookup error is distinct.
		return model.ApplicationInfo{}, nil
	}
	var info model.ApplicationInfo
	if len(raw) > 8192 || json.Unmarshal([]byte(raw), &info) != nil || info.Path != name || info.Platform != "android" {
		return model.ApplicationInfo{}, errors.New("не удалось проверить установленный пакет")
	}
	return info, nil
}

func updateApplications(c *client.Client, p Protector) error {
	return c.RefreshAndroidApplications(func() ([]model.ApplicationInfo, error) {
		raw, err := p.InstalledApplications()
		if err != nil {
			return nil, err
		}
		var apps []model.ApplicationInfo
		if len(raw) > 2*1024*1024 || json.Unmarshal([]byte(raw), &apps) != nil || apps == nil {
			return nil, errors.New("не удалось прочитать каталог приложений Android")
		}
		return apps, nil
	}, func(name string) (model.ApplicationInfo, error) { return installedPackage(p, name) })
}

// Called after package changes; serializes with power and permission changes.
func RefreshApplications() error {
	mu.Lock()
	defer mu.Unlock()
	current := current.Load()
	if current == nil {
		return nil
	}
	err := updateApplications(current.c, current.p)
	if err != nil {
		current.schedule()
	}
	return err
}

func URL() string {
	if s := current.Load(); s != nil {
		return s.url
	}
	return ""
}

func Status() string {
	current := current.Load()
	if current == nil {
		return "stopped"
	}
	if current.consentRequired.Load() {
		return "permission_required"
	}
	return "running"
}

func Stop() {
	mu.Lock()
	defer mu.Unlock()
	s := current.Swap(nil)
	if s == nil {
		if starting != nil {
			starting.cancel()
			starting = nil
		}
		return
	}
	s.cancel()
	s.h.Close()
	s.c.Close()
	if s.t != nil {
		s.t.Close()
	}
}

// Snapshot is for full diagnostics, never the foreground service monitor.
func Snapshot() string {
	s := current.Load()
	if s == nil {
		return `{"status":"stopped"}`
	}
	raw, _ := json.Marshal(s.c.State())
	return string(raw)
}

func SetGuard(enabled bool) {
	if s := current.Load(); s != nil {
		s.c.SetGuard(enabled)
	}
}

func NotificationSnapshot(guard bool, after int64) string {
	s := current.Load()
	if s == nil {
		return `{"status":"stopped"}`
	}
	snapshot := s.c.Notifications(guard, after)
	if s.consentRequired.Load() && snapshot.VPNEnabled {
		snapshot.Status = "permission_required"
	}
	raw, _ := json.Marshal(snapshot)
	return string(raw)
}

func NotificationsCurrent(version int64) bool {
	s := current.Load()
	return s != nil && s.c.NotificationsCurrent(version) && current.Load() == s
}

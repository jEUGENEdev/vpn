package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jEUGENEdev/vpn/internal/client"
	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/transport"
	tun "github.com/sagernet/sing-tun"
)

// Model the two owners of a descriptor with local files. Never open a VPN
// device or modify host routes. Inspect counters only after Stop has joined
// the last native operation.
type oneShotService struct {
	idleService
	fail                 string
	scans, starts, waits int
	retained, duplicate  *os.File
	files                []*os.File
}

func (p *oneShotService) InstalledApplications() (string, error) {
	p.scans++
	if p.fail == "catalogue" && p.scans == 1 {
		return "", errors.New("temporary catalogue failure")
	}
	return "[]", nil
}

func (p *oneShotService) file() (*os.File, error) {
	f, err := os.Open(os.DevNull)
	if err == nil {
		p.files = append(p.files, f)
	}
	return f, err
}

func (p *oneShotService) OpenTunnel(all bool, applications string) (int64, error) {
	p.opens++
	p.all, p.applications = all, applications
	if p.fail == "consent" {
		return -1, nil
	}
	if p.fail == "establish" && p.opens == 1 {
		return 0, errors.New("temporary establish failure")
	}
	f, err := p.file()
	if err != nil {
		return 0, err
	}
	if p.retained != nil {
		p.retained.Close()
	}
	p.retained = f
	if p.fail == "dup" && p.opens == 1 {
		return 0, errors.New("temporary dup failure")
	}
	p.duplicate, err = p.file()
	if err != nil {
		return 0, err
	}
	return int64(p.duplicate.Fd()), nil
}

func (p *oneShotService) CloseTunnel() error {
	p.closes++
	if p.retained != nil {
		err := p.retained.Close()
		p.retained = nil
		return err
	}
	return nil
}

type fixtureStack struct {
	*testTunnel
	file *os.File
}

func (s *fixtureStack) Close() {
	s.file.Close()
	s.testTunnel.Close()
}

func (p *oneShotService) start(c *client.Client, _ context.Context, options tun.Options) (packetStack, error) {
	p.starts++
	if int(p.duplicate.Fd()) != options.FileDescriptor || p.fail == "stack" && p.starts == 1 {
		p.duplicate.Close()
		return nil, errors.New("packet stack failed")
	}
	return &fixtureStack{&testTunnel{c: c}, p.duplicate}, nil
}

func (p *oneShotService) WaitTunnelReady(name string) error {
	p.waits++
	if name != "test-tun" || p.fail == "ready" && p.waits == 1 {
		return errors.New("missing Android readiness")
	}
	return nil
}

func (p *oneShotService) stop(t *testing.T) {
	t.Helper()
	Stop()
	// The Android service owns the retained descriptor and releases it on destroy.
	if err := p.CloseTunnel(); err != nil {
		t.Error(err)
	}
	for _, f := range p.files {
		if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Error("descriptor survived shutdown")
			f.Close()
		}
	}
}

type mobileState struct {
	Enabled   bool   `json:"vpn_enabled"`
	Tunnel    bool   `json:"tunnel"`
	Guard     bool   `json:"guard"`
	Power     string `json:"power_error"`
	Catalogue string `json:"catalogue_error"`
}

func readState(t *testing.T) (v mobileState) {
	t.Helper()
	if err := json.Unmarshal([]byte(Snapshot()), &v); err != nil {
		t.Fatal(err)
	}
	return
}

func TestAndroidTransientStartupRecovery(t *testing.T) {
	for _, fail := range []string{"establish", "dup", "stack", "ready", "catalogue"} {
		for _, lockdown := range []bool{false, true} {
			name := fail
			if lockdown {
				name += "/lockdown"
			}
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				if fail == "catalogue" {
					if err := os.Mkdir(filepath.Join(dir, "core"), 0700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, "core/profile.json"), []byte(`{"traffic_mode":"all"}`), 0600); err != nil {
						t.Fatal(err)
					}
				}
				p := &oneShotService{fail: fail}
				p.lockdown = lockdown
				url, err := start(dir, p, p.start)
				defer p.stop(t)
				if err != nil || url == "" {
					t.Fatal("missing recovery UI", err)
				}
				got := readState(t)
				if fail == "catalogue" {
					if !got.Tunnel || got.Power != "" || got.Catalogue == "" {
						t.Fatal("catalogue failure disabled full mode", got)
					}
				} else if got.Tunnel || got.Power == "" || got.Catalogue != "" {
					t.Fatal("unconfirmed tunnel reported as ready", got)
				}
				deadline := time.Now().Add(10 * time.Second)
				for !got.Tunnel || got.Power != "" || got.Catalogue != "" {
					if time.Now().After(deadline) {
						t.Fatal("recovery timed out", got)
					}
					time.Sleep(20 * time.Millisecond)
					got = readState(t)
				}
				if !got.Enabled || got.Guard != lockdown || URL() != url {
					t.Fatal("recovery changed intent, lockdown or UI")
				}
				Stop()
				if fail == "catalogue" {
					if p.opens != 1 || p.scans != 2 || !p.all {
						t.Fatal("catalogue retry recreated the tunnel", p.opens, p.scans)
					}
				} else if p.opens != 2 || p.scans != 1 || p.all || p.applications != "[]" {
					t.Fatal("retry changed scope or duplicated work", p.opens, p.scans)
				}
				if p.closes != 0 {
					t.Fatal("recovery released retained descriptor")
				}
			})
		}
	}
}

func TestAndroidRecoveryCancelled(t *testing.T) {
	for _, action := range []string{"off", "stop", "consent", "lockdown-off"} {
		t.Run(action, func(t *testing.T) {
			p := &oneShotService{fail: "dup"}
			if action == "consent" {
				p.fail = "consent"
			}
			p.lockdown = action == "lockdown-off"
			dir := t.TempDir()
			if _, err := start(dir, p, p.start); err != nil {
				t.Fatal(err)
			}
			defer p.stop(t)
			wantOpens := 1
			switch action {
			case "off", "lockdown-off":
				if err := current.Load().c.SetVPNEnabled(false); err != nil {
					t.Fatal(err)
				}
				if p.lockdown {
					wantOpens++
				}
			case "stop":
				Stop()
			case "consent":
				if Status() != "permission_required" {
					t.Fatal("missing consent not reported")
				}
			}
			time.Sleep(1300 * time.Millisecond)
			if action == "off" || action == "lockdown-off" {
				got := readState(t)
				if got.Enabled || got.Tunnel != p.lockdown || got.Power != "" {
					t.Fatal("OFF lost", got)
				}
			}
			Stop()
			if p.opens != wantOpens || p.lockdown && !p.all {
				t.Fatal("stale retry recaptured traffic", p.opens)
			}
		})
	}
}

func TestAndroidRetryBackoffAndCoalescing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := client.New(t.TempDir(), &transport.Dialer{})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		p := &retryService{retried: make(chan struct{})}
		s := &session{ctx: ctx, c: c, p: p, wake: make(chan struct{}, 1)}
		c.SetNetworkController(s)
		if s.Apply(true) == nil {
			t.Fatal("expected transient failure")
		}
		go s.recover("")
		for i, seconds := range []int{1, 2, 4, 8, 16, 30, 30} {
			for range 20 {
				s.schedule()
			}
			synctest.Wait()
			time.Sleep(time.Duration(seconds)*time.Second - time.Millisecond)
			synctest.Wait()
			if opens := int(p.calls.Load()); opens != i+1 {
				t.Fatalf("early or duplicate attempt before %ds: %d", seconds, opens)
			}
			time.Sleep(time.Millisecond)
			synctest.Wait()
			if opens := int(p.calls.Load()); opens != i+2 {
				t.Fatalf("wrong number of attempts after %ds: %d", seconds, opens)
			}
		}
		if err := c.SetVPNEnabled(false); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if p.calls.Load() != 8 || c.VPNEnabled() {
			t.Fatal("timer overrode OFF")
		}
	})
}

// An obsolete selective allowlist can itself cause establish to fail.
// Restoring the device catalogue must not depend on first restoring that TUN.
type vanishedService struct{ oneShotService }

func (p *vanishedService) InstalledApplication(string) (string, error) { return "", nil }
func (p *vanishedService) OpenTunnel(all bool, applications string) (int64, error) {
	if applications != "[]" || all {
		p.opens++
		return 0, errors.New("saved package no longer installed")
	}
	return p.oneShotService.OpenTunnel(all, applications)
}
func TestAndroidCatalogueAndNetworkCanRecoverTogether(t *testing.T) {
	dir := t.TempDir()
	c, err := client.New(filepath.Join(dir, "core"), &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	app := model.ApplicationInfo{ID: strings.Repeat("a", 64), Name: "Old", Path: "example.old", Platform: "android", AndroidUID: 10003}
	if err := c.SetInstalledApplications([]model.ApplicationInfo{app}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Action(t.Context(), "applications", map[string]any{"id": app.ID, "decision": "addresses"}); err != nil {
		t.Fatal(err)
	}
	c.Close()
	p := &vanishedService{}
	p.fail = "catalogue"
	defer p.stop(t)
	if _, err := start(dir, p, p.start); err != nil {
		t.Fatal(err)
	}
	if state := readState(t); state.Power == "" || state.Catalogue == "" || state.Tunnel {
		t.Fatal("initial combined failure missing", state)
	}
	deadline := time.Now().Add(10 * time.Second)
	state := readState(t)
	for (!state.Tunnel || state.Power != "" || state.Catalogue != "") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		state = readState(t)
	}
	Stop()
	if !state.Tunnel || state.Power != "" || state.Catalogue != "" || p.opens != 2 || p.scans != 2 {
		t.Fatal("stale allowlist prevented recovery or the same retry opened multiple tunnels", state, p.opens, p.scans)
	}
}

func TestAndroidControlServerRecoveryBeforePublication(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "core")
	if err := os.WriteFile(file, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	p := &oneShotService{}
	defer p.stop(t)
	if url, err := start(dir, p, p.start); err == nil || url != "" || URL() != "" {
		t.Fatal("published failed startup")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for URL() == "" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if URL() == "" || !readState(t).Tunnel {
		t.Fatal("worker never published a working control server")
	}
	Stop()
	if p.opens != 1 || URL() != "" {
		t.Fatal("unexpected startup attempts", p.opens)
	}
}

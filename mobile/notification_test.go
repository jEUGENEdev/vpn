package mobile

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
)

type slowService struct {
	idleService
	first   sync.Once
	entered chan struct{}
	release chan struct{}
}

func (p *slowService) InstalledApplications() (string, error) {
	apps := make([]model.ApplicationInfo, 512)
	for i := range apps {
		apps[i] = model.ApplicationInfo{ID: fmt.Sprintf("%064x", i+1), Platform: "android", Name: "Test", Path: fmt.Sprintf("example.app%d", i)}
	}
	raw, err := json.Marshal(apps)
	return string(raw), err
}

func (p *slowService) OpenTunnel(bool, string) (int64, error) {
	// Hold the real Start critical section at the JNI boundary, without a
	// kernel TUN or a network change on the Go test host.
	return 0, p.WaitTunnelReady("fixture")
}

func (p *slowService) WaitTunnelReady(string) error {
	p.first.Do(func() { close(p.entered) })
	<-p.release
	return errors.New("test interface unavailable")
}

func TestAndroidControlURLDuringStartup(t *testing.T) {
	dir := t.TempDir()
	p := &slowService{entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() { _, err := Start(dir, p); done <- err }()
	defer Stop()
	select {
	case <-p.entered:
	case err := <-done:
		t.Fatalf("did not reach TUN wait: %v", err)
	case <-time.After(5 * time.Second):
		close(p.release)
		t.Fatal("startup stalled before TUN")
	}
	read := make(chan string, 1)
	go func() { read <- URL() }()
	select {
	case url := <-read:
		if url != "" {
			t.Error("published URL before startup completed")
		}
	case <-time.After(250 * time.Millisecond):
		t.Error("control URL blocked behind TUN startup")
	}
	close(p.release)
	if err := <-done; err != nil || URL() == "" {
		t.Fatal("recovery UI unavailable")
	}
	Stop()
	if URL() != "" {
		t.Fatal("stale URL after stop")
	}
}

func TestAndroidNotificationPayload(t *testing.T) {
	p := &slowService{entered: make(chan struct{}), release: make(chan struct{})}
	close(p.release)
	if _, err := Start(t.TempDir(), p); err != nil {
		t.Fatal(err)
	}
	defer Stop()
	current.Load().c.Events.Outage(time.Now(), "test outage")
	current.Load().c.Events.Recovered(time.Now())
	raw := NotificationSnapshot(false, 0)
	var data map[string]any
	if err := json.Unmarshal([]byte(raw), &data); err != nil {
		t.Fatal(err)
	}
	events, _ := data["events"].([]any)
	if data["status"] != "network_error" || len(events) != 2 {
		t.Fatal("missing status or events")
	}
	full := Snapshot()
	var diagnostic struct {
		Applications []model.Application `json:"applications"`
	}
	if err := json.Unmarshal([]byte(full), &diagnostic); err != nil || len(diagnostic.Applications) != 512 {
		t.Fatal("large catalogue fixture missing")
	}
	t.Logf("512 apps, 2 events: full %d B, notification %d B", len(full), len(raw))
	for _, key := range []string{"applications", "requests", "login", "vpn_issues", "rules", "server", "power_error", "devices"} {
		if _, found := data[key]; found {
			t.Errorf("unexpected notification key %s", key)
		}
	}
	if len(raw) > 2048 {
		t.Errorf("notification included full client state (%d bytes)", len(raw))
	}
}

func TestAndroidStopInvalidatesCallbacks(t *testing.T) {
	dir := t.TempDir()
	if _, err := Start(dir, &idleService{}); err != nil {
		t.Fatal(err)
	}
	defer Stop()
	s := current.Load()
	version := s.c.Notifications(false, 0).Version
	control := s.c.Direct.Control
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			_ = NotificationSnapshot(false, 0)
			_ = NotificationsCurrent(version)
			_ = URL()
		}
	}()
	Stop()
	if NotificationsCurrent(version) || URL() != "" || Status() != "stopped" {
		t.Fatal("session survived stop")
	}
	if err := control("tcp", "", fakeSocket{}); err == nil {
		t.Fatal("retained dialer still had a live protector")
	}
	if _, err := Start(dir, &idleService{}); err != nil {
		t.Fatal(err)
	}
	if NotificationsCurrent(version) {
		t.Fatal("new session accepted old work")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reader stuck during stop/restart")
	}
}

type fakeSocket struct{}

func (fakeSocket) Control(f func(uintptr)) error  { f(0); return nil }
func (fakeSocket) Read(func(uintptr) bool) error  { return nil }
func (fakeSocket) Write(func(uintptr) bool) error { return nil }

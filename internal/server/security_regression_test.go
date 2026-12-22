package server

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/store"
)

func TestDeviceTokenCannotReplaceMasterKey(t *testing.T) {
	f := newAuthFixture(t)
	id, key, cred := f.account()
	token := f.call("/api/login", "", cred, 200)["token"].(string)
	f.call("/api/access-key/rotate", token, map[string]any{"confirm": true}, 403)
	f.s.Store.View(func(st store.State) error {
		if st.Accounts[id].KeyHash != secure.Hash(key) {
			t.Fatal("master key changed without knowledge of current key")
		}
		return nil
	})
	f.call("/api/sync", token, nil, 200)
}

func TestStorageFailureNeverLooksLikeAuthenticationFailureOrLeaksDetails(t *testing.T) {
	w := httptest.NewRecorder()
	fail(w, 401, fmt.Errorf("%w: /private/database/path", store.ErrStorage))
	if w.Code != 503 || strings.Contains(w.Body.String(), "/private") {
		t.Fatalf("unsafe storage response: %d %s", w.Code, w.Body.String())
	}
}

func TestRateLimitSharesIPv6PrefixAndHasHardBound(t *testing.T) {
	s := &Server{attempts: map[string]bucket{}}
	for i := 0; i < 12; i++ {
		r := httptest.NewRequest("POST", "/api/login", nil)
		r.RemoteAddr = fmt.Sprintf("[2606:4700:1:2::%x]:1234", i)
		got := s.limited(r, "login", 10, time.Minute)
		if got != (i >= 10) {
			t.Fatalf("IPv6 rotation bypassed limit on attempt %d", i+1)
		}
	}
	for i := 0; i < 10000; i++ {
		r := httptest.NewRequest("POST", "/api/login", nil)
		r.RemoteAddr = fmt.Sprintf("[2606:4700:%x::1]:1234", i)
		s.limited(r, "login", 10, time.Minute)
	}
	if len(s.attempts) > 8192 {
		t.Fatalf("unbounded rate limit table: %d", len(s.attempts))
	}
}

func TestCommittedKeySurvivesApplyFailureAndRetry(t *testing.T) {
	f := newAuthFixture(t)
	f.s.TransportReady = func() bool { return true }
	id, _, cred := f.account()
	token := f.call("/api/login", "", cred, 200)["token"].(string)
	checkVPNProbes(t, f.s, true)
	calls := 0
	f.s.Apply = func(store.State) error { calls++; return errors.New("synthetic transport failure") }
	out := f.call("/api/admin/access-key", "admin", map[string]any{"id": id, "confirm": true}, 200)
	next, ok := out["access_key"].(string)
	if !ok || !validAccessKey(next) {
		t.Fatal("committed one-time key was lost")
	}
	f.call("/api/sync", token, nil, 401)
	checkVPNProbes(t, f.s, false)
	f.s.Apply = func(st store.State) error {
		calls++
		if st.Accounts[id].KeyHash != secure.Hash(next) {
			t.Fatal("retry restored old credentials")
		}
		return nil
	}
	if err := f.s.Expire(time.Now()); err != nil {
		t.Fatal(err)
	}
	checkVPNProbes(t, f.s, true)
	if calls != 2 {
		t.Fatalf("pending configuration was not retried: %d", calls)
	}
}

func TestInvalidGeneratedConfigurationDoesNotCommitOrStopTransport(t *testing.T) {
	f := newAuthFixture(t)
	id, key, cred := f.account()
	token := f.call("/api/login", "", cred, 200)["token"].(string)
	f.s.ValidateApply = func(store.State) error { return ErrInvalidConfiguration }
	f.s.Apply = func(store.State) error { t.Fatal("invalid candidate reached live transport"); return nil }
	err := f.s.mutation(func(st *store.State) error {
		a := st.Accounts[id]
		a.KeyHash = "invalid-candidate"
		st.Accounts[id] = a
		return nil
	})
	if !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("unexpected error: %v", err)
	}
	f.s.Store.View(func(st store.State) error {
		if st.Accounts[id].KeyHash != secure.Hash(key) {
			t.Fatal("invalid candidate committed")
		}
		return nil
	})
	f.call("/api/sync", token, nil, 200)
}

func checkVPNProbes(t *testing.T, s *Server, ready bool) {
	t.Helper()
	h := s.Handler(nil)
	code := 503
	if ready {
		code = 200
	}
	for _, probe := range []struct {
		path string
		code int
		body string
	}{
		{"/healthz", 200, `{"status":"ok"}`},
		{"/readyz", code, fmt.Sprintf(`{"ok":%t}`, ready)},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", probe.path, nil))
		if w.Code != probe.code || strings.TrimSpace(w.Body.String()) != probe.body || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: got HTTP %d, want HTTP %d with only the expected status and no-store", probe.path, w.Code, probe.code)
		}
	}
}

func TestReadinessRequiresLiveStoreAndTransportWithoutSideEffects(t *testing.T) {
	f := newAuthFixture(t)
	s := f.s
	up := true
	s.TransportReady = func() bool { return up }
	checkVPNProbes(t, s, false) // no snapshot has been applied yet
	if err := s.Refresh(); err != nil {
		t.Fatal(err)
	}
	var before store.State
	if err := s.Store.View(func(st store.State) error { before = st; return nil }); err != nil {
		t.Fatal(err)
	}
	checkVPNProbes(t, s, true)
	up = false
	checkVPNProbes(t, s, false)
	up = true
	checkVPNProbes(t, s, true)
	if err := s.Store.View(func(st store.State) error {
		if !reflect.DeepEqual(st, before) || f.applied != 1 {
			t.Fatal("anonymous probes changed state or reconfigured the transport")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.DB.Close(); err != nil {
		t.Fatal(err)
	}
	checkVPNProbes(t, s, false)
	f.call("/api/sync", "unavailable", nil, 503)
	up = false
	if err := s.Expire(time.Now()); !errors.Is(err, store.ErrStorage) || f.applied != 1 {
		t.Fatal("maintenance reused cached credentials without a live database")
	}
}

func TestMaintenanceRetriesLatestStateAndStops(t *testing.T) {
	f := newAuthFixture(t)
	s := f.s
	_, _, creds := f.account()
	token := f.call("/api/login", "", creds, 200)["token"].(string)
	f.call("/api/app-vpn", token, map[string]bool{"enabled": true}, 200)
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var up atomic.Bool
		var attempts atomic.Int32
		s.TransportReady = up.Load
		s.Apply = func(st store.State) error {
			if attempts.Add(1) <= 2 {
				return errors.New("temporary failure")
			}
			if len(st.Devices) != 0 {
				t.Error("retry restored revoked credentials")
			}
			up.Store(true)
			return nil
		}
		go s.RunMaintenance(ctx)
		synctest.Wait()
		checkVPNProbes(t, s, false)
		if attempts.Load() != 1 {
			t.Fatal("stopped transport was not detected")
		}
		// Commit a revocation while the first failed configuration awaits retry.
		if err := s.mutation(func(st *store.State) error {
			for _, d := range st.Devices {
				deleteDevice(st, d)
			}
			return nil
		}); !errors.Is(err, errApplyPending) {
			t.Fatal("expected a pending revocation")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if attempts.Load() != 2 {
			t.Fatal("retry loop ignored the delay")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		checkVPNProbes(t, s, true)
		time.Sleep(time.Minute)
		synctest.Wait()
		if attempts.Load() != 3 {
			t.Fatal("healthy transport was reapplied")
		}
		cancel()
		synctest.Wait()
		up.Store(false)
		time.Sleep(time.Minute)
		synctest.Wait()
		if attempts.Load() != 3 {
			t.Fatal("worker retried after cancellation")
		}
	})
	f.call("/api/sync", token, nil, 401)
}

func TestReadinessDuringConcurrentApply(t *testing.T) {
	f := newAuthFixture(t)
	s := f.s
	s.TransportReady = func() bool { return true }
	if err := s.Refresh(); err != nil {
		t.Fatal(err)
	}
	checkVPNProbes(t, s, true)
	started, release := make(chan struct{}), make(chan struct{})
	s.Apply = func(store.State) error {
		close(started)
		<-release
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- s.Refresh() }()
	<-started
	// A readiness implementation waiting for Apply would otherwise hang.
	timer := time.AfterFunc(5*time.Second, func() { close(release) })
	checkVPNProbes(t, s, false)
	if timer.Stop() {
		close(release)
	} else {
		t.Error("probe blocked behind Apply")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	checkVPNProbes(t, s, true)
}

package server

import (
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/store"
)

func TestDiscoveryRetention(t *testing.T) {
	s, call := deviceTestServer(t)
	d, err := s.enroll("a", "One", "android")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.enroll("a", "Two", "darwin")
	if err != nil {
		t.Fatal(err)
	}
	call("/api/discover", d.Token, map[string]any{"failed_targets": []string{"choice.example", "fixed.example"}}, 200)
	call("/api/discover", d.Token, map[string]any{"resolved_targets": []string{"fixed.example"}}, 200)
	call("/api/dismiss", d.Token, map[string]string{"target": "choice.example"}, 200)
	now := time.Now().UTC()
	old, recent := now.Add(-30*time.Minute), now.Add(-time.Minute)
	if err := s.Store.Update(func(st *store.State) error {
		if _, ok := st.Requests["a:fixed.example"]; ok {
			t.Error("resolved target retained")
		}
		q := st.Requests["a:choice.example"]
		if !q.Dismissed || !q.FirstSeen.IsZero() || !q.LastSeen.IsZero() || q.Count != 0 {
			t.Error("dismissal retained traffic metadata")
		}
		st.Requests["a:expired.example"] = model.Request{AccountID: "a", Target: "expired.example", FirstSeen: old, LastSeen: old}
		st.Requests["a:recent.example"] = model.Request{AccountID: "a", Target: "recent.example", FirstSeen: old, LastSeen: recent, Count: 7, DirectFailed: true, FailedDevices: map[string]time.Time{d.DeviceID: old, other.DeviceID: recent}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(call("/api/sync", d.Token, nil, 200)["requests"].([]any)) != 0 {
		t.Error("sync exposed expired or other-device reports before cleanup")
	}
	if len(call("/api/sync", other.Token, nil, 200)["requests"].([]any)) != 1 {
		t.Error("expected only the current device failure")
	}
	s.Apply = func(store.State) error { t.Fatal("diagnostics reconfigured transport"); return nil }
	if err := s.Expire(now); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.View(func(st store.State) error {
		q := st.Requests["a:recent.example"]
		if len(st.Requests) != 2 || len(q.FailedDevices) != 1 || !q.FailedDevices[other.DeviceID].Equal(recent) || q.FirstSeen.Before(recent) || q.Count != 1 {
			t.Error("expiry did not isolate device histories")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Expire(recent.Add(30 * time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.View(func(st store.State) error {
		if len(st.Requests) != 1 || !st.Requests["a:choice.example"].Dismissed || len(st.Accounts["a"].Rules) != 1 || st.Accounts["a"].Revision != 1 {
			t.Error("expiry retained diagnostics or changed policy")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoveryIsolationAndRelogin(t *testing.T) {
	s, call := deviceTestServer(t)
	d, err := s.enroll("a", "One", "android")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.enroll("a", "Two", "darwin")
	if err != nil {
		t.Fatal(err)
	}
	call("/api/discover", d.Token, map[string]any{"targets": []string{"old.example"}, "failed_targets": []string{"shared.example"}}, 200)
	if len(call("/api/sync", other.Token, nil, 200)["requests"].([]any)) != 0 {
		t.Error("other device saw private discovery")
	}
	call("/api/discover", other.Token, map[string]any{"failed_targets": []string{"shared.example"}}, 200)
	own := time.Now().Add(-time.Minute).UTC()
	if err := s.Store.Update(func(st *store.State) error {
		q := st.Requests["a:shared.example"]
		q.FailedDevices[other.DeviceID] = own
		q.Count = 10
		st.Requests["a:shared.example"] = q
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	items := call("/api/sync", other.Token, nil, 200)["requests"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["last_seen"] != own.Format(time.RFC3339Nano) || items[0].(map[string]any)["count"] != float64(1) {
		t.Error("wrong time or shared counter in sync")
	}
	out, err := s.enrollChoice("a", deviceChoice{DeviceID: d.DeviceID, Name: "One", Platform: "android"}, "")
	if err != nil {
		t.Fatal(err)
	}
	fresh := out.(model.Profile)
	if len(call("/api/sync", fresh.Token, nil, 200)["requests"].([]any)) != 0 || len(call("/api/sync", other.Token, nil, 200)["requests"].([]any)) != 1 {
		t.Error("relogin failed to clear just this session")
	}
	call("/api/revoke", other.Token, map[string]string{"id": other.DeviceID}, 200)
	if err := s.Store.View(func(st store.State) error {
		if len(st.Requests) != 0 {
			t.Error("deleted device left an orphaned target")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

package server

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/store"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

func TestRecoveryAfterRevocation(t *testing.T) {
	f := newAuthFixture(t)
	id, _, cred := f.account()
	login := f.call("/api/login", "", cred, 200)
	token := login["token"].(string)
	profile := f.call("/api/app-vpn", token, map[string]bool{"enabled": true}, 200)
	code := f.call("/api/pair", token, map[string]any{}, 200)["code"].(string)
	claim := map[string]string{"code": code, "name": "Phone", "platform": "android"}

	// Pause a writer before commit. The backup must see the previous revision.
	entered, resume := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- f.s.Store.Update(func(st *store.State) error {
			a := st.Accounts[id]
			a.Login = "after-snapshot"
			st.Accounts[id] = a
			close(entered)
			<-resume
			return nil
		})
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("writer stopped before callback: %v", err)
	case <-time.After(10 * time.Second):
		close(resume)
		t.Fatal("writer did not reach callback")
	}
	key, identity := make([]byte, 32), secure.Token()
	rand.Read(key)
	archive := f.s.Store.DB.Path() + ".lvb"
	saved := make(chan error, 1)
	go func() { saved <- f.s.Store.Backup(archive, key, identity) }()
	var err error
	select {
	case err = <-saved:
	case <-time.After(10 * time.Second):
		close(resume)
		t.Fatal("backup blocked behind uncommitted callback")
	}
	close(resume)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if err != nil {
		t.Fatal(err)
	}
	f.call("/api/admin/revoke", "admin", map[string]any{"id": login["device_id"]}, 200)
	f.call("/api/admin/access-key", "admin", map[string]any{"id": id, "confirm": true}, 200)
	f.call("/api/sync", token, nil, 401)
	f.call("/api/login", "", cred, 401)

	dst := filepath.Join(t.TempDir(), "server.db")
	if err := store.Restore(archive, dst, key, identity); err != nil {
		t.Fatal(err)
	}
	recovered, err := store.OpenRecovered(dst, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	s, err := New(recovered, f.s.Config, secure.Token(), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := &authFixture{t: t, s: s, key: f.key}
	r.call("/api/admin/accounts", "admin", nil, 401)
	r.call("/api/register", "", map[string]string{"login": "old-profile"}, 401)
	if err = recovered.View(func(st store.State) error {
		a := st.Accounts[id]
		if a.Login != "alice" || a.Status != "blocked" || a.KeyHash != "" || st.BootstrapKey == f.key {
			t.Fatal("account or enrollment quarantine failed")
		}
		r.key = st.BootstrapKey
		config, err := json.Marshal(transport.ServerConfig(st, s.Config.Transport, time.Now()))
		if err != nil {
			return err
		}
		for _, field := range []string{"uuid", "app_uuid"} {
			if bytes.Contains(config, []byte(profile[field].(string))) {
				t.Errorf("restored transport accepts old %s", field)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	checkRevoked := func() {
		t.Helper()
		r.call("/api/sync", token, nil, 401)
		r.call("/api/login", "", cred, 401)
		r.call("/api/pair/claim", "", claim, 401)
	}
	checkRevoked()

	// Neither reactivation alone nor a new account key alone restores access.
	admin := secure.Token()
	s.admins[secure.Hash(admin)] = session{time.Now().Add(time.Hour)}
	status := func(value string) {
		r.call("/api/admin/account", admin, map[string]string{"id": id, "status": value}, 200)
	}
	status("active")
	checkRevoked()
	status("blocked")
	fresh := r.call("/api/admin/access-key", admin, map[string]any{"id": id, "confirm": true}, 200)
	newCred := map[string]any{"access_key": fresh["access_key"], "name": "New", "platform": "windows"}
	r.call("/api/login", "", newCred, 403)
	status("active")
	checkRevoked()
	freshProfile := r.key
	r.key = f.key
	r.call("/api/login", "", newCred, 401)
	r.key = freshProfile
	got := r.call("/api/login", "", newCred, 200)
	if got["account_id"] != id || got["device_id"] == login["device_id"] || got["uuid"] == profile["uuid"] {
		t.Fatal("re-enrollment must retain the account but issue a fresh device")
	}
	r.call("/api/sync", got["token"].(string), nil, 200)
}

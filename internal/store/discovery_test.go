package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"go.etcd.io/bbolt"
)

func TestDiscoverySnapshotMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.db")
	legacy := Empty()
	legacy.BootstrapKey = secure.Token()
	legacy.Accounts["a"] = Account{Account: model.Account{ID: "a", Rules: []string{"protected.example"}, Revision: 9}, KeyHash: secure.Hash(secure.Token()),
		ApplicationRules: map[string]model.ApplicationRule{"test": {Decision: "denied"}}}
	legacy.Devices["d"] = Device{Device: model.Device{ID: "d", AccountID: "a"}, Hash: secure.Hash(secure.Token()), Secret: secure.UUID(), AppSecret: secure.UUID()}
	now := time.Now().UTC()
	q := model.Request{AccountID: "a", Target: "temporary.example", FirstSeen: now, LastSeen: now, Count: 3, DirectFailed: true, FailedDevices: map[string]time.Time{"d": now}}
	legacy.Requests["a:"+q.Target] = q
	q.Target, q.Dismissed = "choice.example", true
	legacy.Requests["a:"+q.Target] = q
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	db, err := bbolt.Open(path, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucket([]byte("state"))
		if err != nil {
			return err
		}
		return b.Put([]byte("v1"), raw)
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	check := func(st *Store) {
		t.Helper()
		if err := st.DB.View(func(tx *bbolt.Tx) error {
			current := tx.Bucket([]byte("state")).Get([]byte("v1"))
			for _, field := range []string{"temporary.example", "new.example", "failed_devices", "first_seen", "last_seen", "direct_failed", `"count"`} {
				if bytes.Contains(current, []byte(field)) {
					t.Errorf("diagnostic data in live JSON (%s)", field)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := st.View(func(s State) error {
			if s.BootstrapKey != legacy.BootstrapKey || !reflect.DeepEqual(s.Devices, legacy.Devices) || !reflect.DeepEqual(s.Accounts, legacy.Accounts) {
				t.Fatal("account policy or credentials changed")
			}
			want := model.Request{AccountID: "a", Target: "choice.example", Dismissed: true}
			if !reflect.DeepEqual(s.Requests["a:choice.example"], want) {
				t.Error("choice missing or contains old traffic metadata")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	check(st)
	if err := st.Update(func(s *State) error {
		s.Requests["a:new.example"] = model.Request{AccountID: "a", Target: "new.example", LastSeen: now}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	check(st)
	a := legacy.Accounts["a"]
	a.Rules = append(a.Rules, "second.example")
	legacy.Accounts["a"] = a
	if err := st.Update(func(s *State) error { s.Accounts["a"] = a; return nil }); err != nil {
		t.Fatal(err)
	}
	check(st)
	if err := st.DB.Close(); err != nil {
		t.Fatal(err)
	}
	err = st.Update(func(s *State) error {
		delete(s.Requests, "a:new.example")
		delete(s.Requests, "a:choice.example")
		return nil
	})
	if !errors.Is(err, ErrStorage) {
		t.Fatal("missing failed commit")
	}
	if err := st.View(func(s State) error {
		if !s.Requests["a:choice.example"].Dismissed || s.Requests["a:new.example"].Target == "" {
			t.Fatal("failed commit published a partial snapshot")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	check(reopened)
	if err := reopened.View(func(s State) error {
		if len(s.Requests) != 1 {
			t.Error("diagnostics survived restart")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

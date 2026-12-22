package store

import (
	"encoding/json"
	"go.etcd.io/bbolt"
	"os"
	"path/filepath"
	"testing"
)

func TestStartupNeverCreatesMissingState(t *testing.T) {
	for _, name := range []string{"missing", "wrong-directory", "zero", "damaged"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.db")
			if name == "wrong-directory" {
				path = filepath.Join(path, "wrong.db")
			}
			if name == "zero" || name == "damaged" {
				var data []byte
				if name == "damaged" {
					data = []byte("bad database")
				}
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if st, err := Open(path); err == nil {
				st.Close()
				t.Fatalf("%s database was silently initialized", name)
			}
			if name == "missing" || name == "wrong-directory" {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("created database on normal startup")
				}
			}
		})
	}
}

func TestOnlyInitializeCreatesState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	s, err := Initialize(path)
	if err != nil {
		t.Fatal(err)
	}
	key := s.cache.BootstrapKey
	if key == "" || !s.Ready() {
		t.Fatal("new database lacks initialized state")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	if duplicate, err := Initialize(path); err == nil {
		duplicate.Close()
		t.Fatal("replaced existing database")
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.cache.BootstrapKey != key || len(reopened.cache.Accounts) != 0 {
		t.Fatal("empty installation was reset")
	}
	if err = reopened.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(path, 0600) })
	if st, err := Open(path); err == nil {
		st.Close()
		t.Fatal("accepted read-only database")
	}
}

func TestRejectMissingBoltState(t *testing.T) {
	for _, name := range []string{"no-bucket", "no-key", "empty", "null", "{}", "invalid", "legacy-empty"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.db")
			db, err := bbolt.Open(path, 0600, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = db.Update(func(tx *bbolt.Tx) error {
				if name == "no-bucket" {
					return nil
				}
				b, err := tx.CreateBucket([]byte("state"))
				if err != nil || name == "no-key" {
					return err
				}
				raw := []byte(name)
				if name == "empty" {
					raw = nil
				}
				if name == "legacy-empty" {
					raw, err = json.Marshal(Empty())
					if err != nil {
						return err
					}
				}
				return b.Put([]byte("v1"), raw)
			})
			if err != nil {
				t.Fatal(err)
			}
			if err = db.Close(); err != nil {
				t.Fatal(err)
			}
			st, err := Open(path)
			if st != nil {
				defer st.Close()
			}
			if (err == nil) != (name == "legacy-empty") {
				t.Fatalf("unexpected startup result for %s", name)
			}
		})
	}
}

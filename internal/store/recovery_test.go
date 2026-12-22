//go:build linux

package store

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"go.etcd.io/bbolt"
)

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected recovery failure (%T)", err)
	}
}

func readFixture(t *testing.T, path string) []byte {
	t.Helper()
	v, err := os.ReadFile(path)
	requireOK(t, err)
	return v
}

func TestSnapshotDuringBoltWrite(t *testing.T) {
	db := filepath.Join(t.TempDir(), "server.db")
	s, err := Initialize(db)
	requireOK(t, err)
	defer s.Close()
	profile, secret, application := secure.Token(), secure.Token(), secure.Hash(secure.Token())
	rule := model.ApplicationRule{ID: application, Platform: "android", Decision: "trusted"}
	requireOK(t, s.Update(func(v *State) error {
		v.BootstrapKey = profile
		v.Requests["diagnostic"] = model.Request{AccountID: "a", Target: "observed.invalid"}
		v.Devices["device"] = Device{Secret: secret}
		v.Pairs["code"] = Pair{DeviceID: "device"}
		v.Accounts["a"] = Account{
			Account: model.Account{ID: "a", Login: "alice", Status: "active", Revision: 2, Rules: []string{"example.org"}},
			KeyHash: secret, ApplicationRules: map[string]model.ApplicationRule{"android:" + application: rule},
		}
		return nil
	}))
	// Hold an actual bbolt write transaction with an uncommitted replacement.
	// Use a separate goroutine to avoid nesting transactions.
	writing := make(chan struct{})
	resume := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.DB.Update(func(tx *bbolt.Tx) error {
			if err := tx.Bucket([]byte("state")).Put([]byte("v1"), []byte("uncommitted")); err != nil {
				return err
			}
			close(writing)
			<-resume
			return bbolt.ErrTxNotWritable // roll back
		})
	}()
	select {
	case <-writing:
	case <-done:
		t.Fatal("writer failed")
	case <-time.After(10 * time.Second):
		t.Fatal("writer timed out")
	}
	archive := db + ".lvb"
	key := make([]byte, 32)
	rand.Read(key)
	id := secure.Token()
	err = s.Backup(archive, key, id)
	close(resume)
	if !errors.Is(<-done, bbolt.ErrTxNotWritable) {
		t.Fatal("rollback failed")
	}
	requireOK(t, err)
	data := readFixture(t, archive)
	if bytes.Contains(data, []byte(secret)) || bytes.Contains(data, []byte(profile)) {
		t.Fatal("unsealed archive")
	}
	cipher, err := archiveCipher(key, id)
	requireOK(t, err)
	plaintext, err := cipher.Open(nil, nil, data[len(archiveHeader):], []byte(archiveHeader+id))
	requireOK(t, err)
	saved, err := snapshotState(plaintext)
	requireOK(t, err)
	if len(saved.Devices)+len(saved.Pairs)+len(saved.Requests) != 0 || saved.BootstrapKey == profile || saved.Accounts["a"].KeyHash != "" {
		t.Fatal("archive retained account credentials or reports")
	}
	if s.Backup(archive, key, id) == nil || !bytes.Equal(data, readFixture(t, archive)) {
		t.Fatal("previous backup replaced")
	}
	target := filepath.Join(t.TempDir(), "server.db")
	requireOK(t, Restore(archive, target, key, id))
	for _, path := range []string{archive, target} {
		info, err := os.Lstat(path)
		requireOK(t, err)
		if info.Mode().Perm() != 0600 {
			t.Fatal("non-private file")
		}
	}
	raw := readFixture(t, target)
	if bytes.Contains(raw, []byte(secret)) || bytes.Contains(raw, []byte(profile)) {
		t.Fatal("stale secret on recovered pages")
	}
	if _, err := OpenRecovered(target, secure.Token()); err == nil {
		t.Fatal("wrong server opened recovered file")
	}
	if _, err := Open(target); err == nil {
		t.Fatal("ordinary open bypassed recovery verification")
	}
	recovered, err := OpenRecovered(target, id)
	requireOK(t, err)
	requireOK(t, recovered.View(func(v State) error {
		a := v.Accounts["a"]
		if a.Revision != 3 || a.Status != "blocked" || a.KeyHash != "" || len(a.Rules) != 1 || a.Rules[0] != "example.org" ||
			a.ApplicationRules["android:"+application].Decision != "denied" {
			t.Fatal("snapshot mixed revisions or restored authority")
		}
		return nil
	}))
	// Normal commits maintain the integrity check across restarts.
	requireOK(t, recovered.Update(func(v *State) error { v.BootstrapKey = secure.Token(); return nil }))
	requireOK(t, recovered.Close())
	recovered, err = OpenRecovered(target, id)
	requireOK(t, err)
	requireOK(t, recovered.DB.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte("state")).Put([]byte("v1"), []byte("{}"))
	}))
	requireOK(t, recovered.Close())
	if _, err := OpenRecovered(target, id); err == nil {
		t.Fatal("corrupt recovered database accepted")
	}
}

func TestRecoveryRejectsInvalidInput(t *testing.T) {
	db := filepath.Join(t.TempDir(), "server.db")
	s, err := Initialize(db)
	requireOK(t, err)
	key := make([]byte, 32)
	rand.Read(key)
	id := secure.Token()
	requireOK(t, s.Update(func(st *State) error { st.BootstrapKey = secure.Token(); return nil }))
	requireOK(t, s.Backup(db+".lvb", key, id))
	requireOK(t, s.Close())
	before := readFixture(t, db)
	original := readFixture(t, db+".lvb")
	target := filepath.Join(t.TempDir(), "server.db")
	archive := target + ".lvb"
	bad := bytes.Clone(original)
	bad[len(bad)-1] ^= 1
	version := bytes.Clone(original)
	version[len(archiveHeader)-2] = '2'
	cipher, err := archiveCipher(key, id)
	requireOK(t, err)
	wrongSchema := cipher.Seal([]byte(archiveHeader), nil, []byte(`{"v2":{}}`), []byte(archiveHeader+id))
	for _, tc := range []struct {
		name      string
		data, key []byte
		id        string
		mode      os.FileMode
	}{
		{"corrupt", bad, key, id, 0600},
		{"truncated", original[:len(original)/2], key, id, 0600},
		{"version", version, key, id, 0600},
		{"schema", wrongSchema, key, id, 0600},
		{"foreign", original, key, secure.Token(), 0600},
		{"wrong-key", original, make([]byte, 32), id, 0600},
		{"insecure", original, key, id, 0644},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireOK(t, os.WriteFile(archive, tc.data, 0600))
			requireOK(t, os.Chmod(archive, tc.mode))
			if Restore(archive, target, tc.key, tc.id) == nil {
				t.Fatal("invalid input accepted")
			}
			if _, err := os.Lstat(target); !os.IsNotExist(err) {
				t.Fatal("partial result published")
			}
			if _, err := OpenRecovered(target, id); err == nil {
				t.Fatal("missing database passed startup")
			}
		})
	}
	if Restore(db+".lvb", db, key, id) == nil {
		t.Fatal("original database replaced")
	}
	requireOK(t, os.Symlink(db, target))
	if Restore(db+".lvb", target, key, id) == nil {
		t.Fatal("symlink accepted")
	}
	if !bytes.Equal(readFixture(t, db), before) || !bytes.Equal(readFixture(t, db+".lvb"), original) {
		t.Fatal("source changed")
	}
}

func TestInterruptedRecovery(t *testing.T) {
	// Exit mid-write without running any cleanup, as on a killed process.
	if path := os.Getenv("LINEVPN_TEST_RECOVERY_TARGET"); path != "" {
		_ = publishNew(path, func(tmp string) error {
			requireOK(t, os.WriteFile(tmp, []byte("partial"), 0600))
			os.Exit(23)
			return nil
		})
		t.Fatal("expected interruption")
	}
	dst := filepath.Join(t.TempDir(), "server.db")
	err := publishNew(dst, func(tmp string) error {
		requireOK(t, os.WriteFile(tmp, []byte("partial"), 0600))
		return syscall.ENOSPC
	})
	if !errors.Is(err, syscall.ENOSPC) {
		t.Fatal("lost disk-full error")
	}
	files, err := os.ReadDir(filepath.Dir(dst))
	requireOK(t, err)
	if len(files) != 0 {
		t.Fatal("partial output after ENOSPC")
	}
	child := exec.Command(os.Args[0], "-test.run=^TestInterruptedRecovery$")
	child.Env = append(os.Environ(), "LINEVPN_TEST_RECOVERY_TARGET="+dst)
	var exit *exec.ExitError
	if !errors.As(child.Run(), &exit) || exit.ExitCode() != 23 {
		t.Fatal("fixture did not exit mid-write")
	}
	if _, err := OpenRecovered(dst, secure.Token()); err == nil {
		t.Fatal("interrupted restore was ready")
	}
	if _, err := os.Lstat(dst); !os.IsNotExist(err) {
		t.Fatal("interrupted database published")
	}
	files, err = os.ReadDir(filepath.Dir(dst))
	requireOK(t, err)
	if len(files) != 1 {
		t.Fatal("expected one abandoned staging file")
	}
	info, err := files[0].Info()
	requireOK(t, err)
	if info.Mode().Perm() != 0600 {
		t.Fatal("insecure staging file")
	}
	// A racing creator must win even after our initial existence check.
	err = publishNew(dst, func(tmp string) error {
		return os.WriteFile(dst, []byte("existing"), 0600)
	})
	if !errors.Is(err, os.ErrExist) || string(readFixture(t, dst)) != "existing" {
		t.Fatal("replaced concurrent destination")
	}
}

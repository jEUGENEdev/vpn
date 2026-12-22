package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"go.etcd.io/bbolt"
)

// The entire logical database is one value. Copying physical pages would also
// include obsolete credentials from the freelist. Never open an archive as bbolt.
const (
	archiveHeader = "LineVPN/state/v1\n"
	maxSnapshot   = 64 << 20
	recoveryKey   = "recovered-v1"
)

var errRecovery = errors.New("invalid or unverified recovery data")

func archiveCipher(key []byte, serverID string) (cipher.AEAD, error) {
	if len(key) != 32 || serverID == "" {
		return nil, errRecovery
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Backup captures one committed revision without holding a read transaction
// during validation, encryption, or disk I/O. One slot, no replacement.
func (s *Store) Backup(path string, key []byte, serverID string) error {
	aead, err := archiveCipher(key, serverID)
	if err != nil {
		return err
	}
	if !s.Ready() {
		return ErrStorage
	}
	var raw []byte
	err = s.DB.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("state"))
		if b == nil || (s.recoveredFor != "" && s.recoveredFor != serverID) {
			return errRecovery
		}
		v := b.Get([]byte("v1"))
		if len(v) == 0 || len(v) > maxSnapshot {
			return errRecovery
		}
		raw = bytes.Clone(v)
		return nil
	})
	if err != nil {
		return err
	}
	// Exclude discovery reports, devices, pairing codes and authentication
	// material even when backing up an existing installation. Restore only
	// needs the account-policy allowlist, never the source credentials.
	state, err := snapshotState(raw)
	if err != nil {
		return err
	}
	archive := Empty()
	archive.BootstrapKey = secure.Token()
	for id, a := range state.Accounts {
		a.PasswordHash, a.Hash, a.KeyHash = "", "", ""
		archive.Accounts[id] = a
	}
	raw, err = json.Marshal(archive)
	if err != nil || len(raw) > maxSnapshot {
		return errRecovery
	}
	data := aead.Seal([]byte(archiveHeader), nil, raw, []byte(archiveHeader+serverID))
	return publishNew(path, func(tmp string) error {
		return os.WriteFile(tmp, data, 0600)
	})
}

func snapshotState(raw []byte) (State, error) {
	var st State
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&st) != nil || d.Decode(new(any)) != io.EOF ||
		st.Accounts == nil || st.Devices == nil || st.Requests == nil || st.Pairs == nil || st.BootstrapKey == "" {
		return State{}, errRecovery
	}
	for id, a := range st.Accounts {
		if id == "" || a.ID != id || a.Login == "" || a.Revision == ^uint64(0) || len(a.Rules) > 1000 {
			return State{}, errRecovery
		}
		for _, rule := range a.Rules {
			if normalized, err := policy.NormalizeRule(rule); err != nil || normalized != rule {
				return State{}, errRecovery
			}
			if ip, err := netip.ParseAddr(rule); err == nil && !policy.Public(ip) {
				return State{}, errRecovery
			}
		}
		for k, rule := range a.ApplicationRules {
			if !rule.Valid() || k != rule.Platform+":"+rule.ID {
				return State{}, errRecovery
			}
		}
	}
	return st, nil
}

// Restore has no trusted revocation log. Build a new database from an allowlist
// of recoverable data. Old bearer, VLESS, pairing and account credentials must
// never reach the new file, even as historical pages or after reactivation.
func Restore(archive, target string, key []byte, serverID string) error {
	aead, err := archiveCipher(key, serverID)
	if err != nil {
		return err
	}
	limit := int64(len(archiveHeader) + maxSnapshot + aead.Overhead())
	f, err := openExisting(archive, os.O_RDONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit || !bytes.HasPrefix(data, []byte(archiveHeader)) {
		return errRecovery
	}
	raw, err := aead.Open(nil, nil, data[len(archiveHeader):], []byte(archiveHeader+serverID))
	if err != nil {
		return errRecovery
	}
	old, err := snapshotState(raw)
	if err != nil {
		return err
	}
	next := Empty()
	next.BootstrapKey = secure.Token()
	for id, a := range old.Accounts {
		a.Status = "blocked"
		a.Revision++
		a.PasswordHash, a.Hash, a.KeyHash = "", "", ""
		for k, rule := range a.ApplicationRules {
			rule.Decision = "denied"
			a.ApplicationRules[k] = rule
		}
		next.Accounts[id] = a
	}
	clean, err := json.Marshal(next)
	if err != nil {
		return errRecovery
	}
	return publishNew(target, func(tmp string) error {
		db, err := bbolt.Open(tmp, 0600, nil)
		if err != nil {
			return err
		}
		err = db.Update(func(tx *bbolt.Tx) error {
			b, err := tx.CreateBucket([]byte("state"))
			if err != nil {
				return err
			}
			return putState(b, clean, serverID)
		})
		closeErr := db.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		// Read back from disk through the same gate used before startup.
		st, err := OpenRecovered(tmp, serverID)
		if err != nil {
			return err
		}
		if !bytes.Equal(st.raw, clean) {
			st.Close()
			return errRecovery
		}
		return st.Close()
	})
}

// OpenRecovered never creates an empty database if restore was interrupted.
func OpenRecovered(path, serverID string) (*Store, error) {
	if serverID == "" {
		return nil, errRecovery
	}
	return open(path, serverID)
}

// Bind the recovered database to this installation. This detects accidental
// corruption/substitution, not rollback by a privileged host administrator.
func recoveryChecksum(raw []byte, serverID string) []byte {
	h := sha256.New()
	h.Write([]byte(serverID))
	h.Write(raw)
	return h.Sum(nil)
}

func putState(b *bbolt.Bucket, raw []byte, serverID string) error {
	if serverID != "" {
		if err := b.Put([]byte(recoveryKey), recoveryChecksum(raw, serverID)); err != nil {
			return err
		}
	}
	return b.Put([]byte("v1"), raw)
}

func verifyRecovery(tx *bbolt.Tx, serverID string) error {
	// No concurrent writers during open. Drain all bbolt diagnostics locally.
	valid := true
	for range tx.Check() {
		valid = false
	}
	b := tx.Bucket([]byte("state"))
	if !valid || b == nil {
		return errRecovery
	}
	raw := b.Get([]byte("v1"))
	if len(raw) == 0 || !bytes.Equal(b.Get([]byte(recoveryKey)), recoveryChecksum(raw, serverID)) {
		return errRecovery
	}
	return nil
}

func openExisting(path string, flags int, mode os.FileMode) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Mode().Perm()&0077 != 0 {
		return nil, errRecovery
	}
	f, err := os.OpenFile(path, flags&^os.O_CREATE, mode)
	if err != nil {
		return nil, err
	}
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) || current.Size() == 0 || current.Mode().Perm()&0077 != 0 {
		f.Close()
		return nil, errRecovery
	}
	return f, nil
}

// Stage in a trusted directory on the destination filesystem. Link is atomic
// and, unlike Rename, never replaces an existing DB, backup or symlink.
func publishNew(path string, write func(string) error) error {
	dir := filepath.Dir(path)
	if err := secure.PrepareDirectory(dir); err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		return os.ErrExist
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(dir, ".recovery-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Close(); err != nil {
		return err
	}
	if err := write(tmp); err != nil {
		return err
	}
	if err := syncPath(tmp); err != nil {
		return err
	}
	if err := os.Link(tmp, path); err != nil {
		return err
	}
	return syncPath(dir)
}

func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

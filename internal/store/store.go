package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"go.etcd.io/bbolt"
	"maps"
	"os"
	"slices"
	"sync"
	"time"
)

// Persisted representations keep secret fields out of the public JSON models.
type Account struct {
	model.Account
	Hash    string `json:"password_hash,omitempty"` // Legacy only; password authentication is disabled.
	KeyHash string `json:"access_key_hash,omitempty"`

	ApplicationRules map[string]model.ApplicationRule `json:"application_rules,omitempty"`
}
type Device struct {
	RevokedAt time.Time `json:"revoked_at,omitempty"`
	model.Device
	Secret    string `json:"vless"`
	AppSecret string `json:"app_vless,omitempty"`
	Hash      string `json:"token_hash"`
}
type Pair struct {
	DeviceID  string
	AccountID string
	Expires   time.Time
}
type State struct {
	BootstrapKey string `json:"bootstrap_key"`
	Accounts     map[string]Account
	Devices      map[string]Device
	Requests     map[string]model.Request
	Pairs        map[string]Pair
}

func Empty() State {
	return State{Accounts: map[string]Account{}, Devices: map[string]Device{}, Requests: map[string]model.Request{}, Pairs: map[string]Pair{}}
}

type Store struct {
	DB   *bbolt.DB
	file os.FileInfo
	path string
	mu   sync.RWMutex
	// Writers take mu before commitMu. Backups only take commitMu, so a
	// callback preparing the next revision cannot block the last committed one.
	commitMu     sync.RWMutex
	cache        State
	raw          []byte
	deviceByHash map[string]string
	closed       bool
	writeFailed  bool
	recoveredFor string
}

// ErrStorage distinguishes persistence failures from callback validation errors.
// HTTP callers must not expose the wrapped implementation detail to clients.
var ErrStorage = errors.New("storage unavailable")

func storageError(err error) error { return fmt.Errorf("%w: %w", ErrStorage, err) }

func cloneAccount(a Account) Account {
	a.Rules = slices.Clone(a.Rules)
	a.ApplicationRules = maps.Clone(a.ApplicationRules)
	return a
}

// Requests mixes durable user choices and transient discovery reports. Never
// copy traffic metadata onto a dismissal, including during legacy migration.
func cloneRequests(src map[string]model.Request, choicesOnly bool) map[string]model.Request {
	out := make(map[string]model.Request)
	for id, r := range src {
		if r.Dismissed {
			out[id] = model.Request{AccountID: r.AccountID, Target: r.Target, Dismissed: true}
		} else if !choicesOnly {
			r.FailedDevices = maps.Clone(r.FailedDevices)
			r.Sources = slices.Clone(r.Sources)
			out[id] = r
		}
	}
	return out
}

func (v State) Clone() State {
	out := v
	out.Accounts = make(map[string]Account, len(v.Accounts))
	for id, a := range v.Accounts {
		out.Accounts[id] = cloneAccount(a)
	}
	out.Devices = maps.Clone(v.Devices)
	out.Requests = cloneRequests(v.Requests, false)
	out.Pairs = maps.Clone(v.Pairs)
	return out
}

func (s *Store) reindex() {
	s.deviceByHash = make(map[string]string, len(s.cache.Devices))
	for id, d := range s.cache.Devices {
		if d.Hash != "" {
			s.deviceByHash[d.Hash] = id
		}
	}
}

// LookupDevice avoids decoding or copying the complete database for each bearer
// check. Authentication is still rechecked inside each mutating transaction.
func (s *Store) LookupDevice(hash string) (Device, Account, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || !s.sameDatabase() {
		return Device{}, Account{}, false, storageError(bbolt.ErrDatabaseNotOpen)
	}
	id, ok := s.deviceByHash[hash]
	if !ok {
		return Device{}, Account{}, false, nil
	}
	d := s.cache.Devices[id]
	return d, cloneAccount(s.cache.Accounts[d.AccountID]), true, nil
}

// Initialize explicitly creates the first committed snapshot in a private
// temporary file. The atomic link refuses to replace even an empty database.
func Initialize(path string) (*Store, error) {
	err := publishNew(path, func(tmp string) error {
		db, err := bbolt.Open(tmp, 0600, &bbolt.Options{OpenFile: secure.OpenPrivateFile})
		if err != nil {
			return err
		}
		state := Empty()
		state.BootstrapKey = secure.Token()
		err = db.Update(func(tx *bbolt.Tx) error {
			b, err := tx.CreateBucket([]byte("state"))
			if err != nil {
				return err
			}
			raw, err := json.Marshal(state)
			if err != nil {
				return err
			}
			return putState(b, raw, "")
		})
		return errors.Join(err, db.Close())
	})
	if err != nil {
		return nil, storageError(err)
	}
	return Open(path)
}

// Open is for normal startup. In particular bbolt must never create a new
// database or initialize a zero-length file on a missing/replaced volume.
func Open(path string) (*Store, error) {
	return open(path, "")
}

func open(path, recoveredFor string) (*Store, error) {
	file, e := os.Lstat(path)
	if e != nil {
		return nil, storageError(e)
	}
	if !file.Mode().IsRegular() || file.Size() == 0 || file.Mode().Perm()&0200 == 0 {
		return nil, ErrStorage
	}
	openFile := func(path string, flag int, mode os.FileMode) (*os.File, error) {
		opener := secure.OpenPrivateFile
		if recoveredFor != "" {
			opener = openExisting
		}
		f, err := opener(path, flag&^os.O_CREATE, mode)
		if err != nil {
			return nil, err
		}
		current, err := f.Stat()
		if err != nil || !os.SameFile(file, current) || current.Size() == 0 {
			f.Close()
			return nil, ErrStorage
		}
		return f, nil
	}
	db, e := bbolt.Open(path, 0600, &bbolt.Options{Timeout: time.Second, OpenFile: openFile})
	if e != nil {
		return nil, storageError(e)
	}
	s := &Store{DB: db, file: file, path: path, recoveredFor: recoveredFor}
	e = db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("state"))
		if recoveredFor != "" {
			if err := verifyRecovery(tx, recoveredFor); err != nil {
				return err
			}
		} else if b != nil && b.Get([]byte(recoveryKey)) != nil {
			return errRecovery
		}
		if b == nil {
			return ErrStorage
		}
		s.raw = bytes.Clone(b.Get([]byte("v1")))
		var err error
		s.cache, err = decode(s.raw)
		return err
	})
	if e != nil {
		db.Close()
		return nil, e
	}
	// Restart clears observations. The Update below also rewrites old v1 data.
	s.cache.Requests = cloneRequests(s.cache.Requests, true)
	s.reindex()
	e = s.Update(func(*State) error { return nil })
	if e != nil {
		db.Close()
		return nil, e
	}
	return s, nil
}

// Ready checks the open database, not just the snapshot used by View. An
// unlinked bbolt file can still serve reads from its old memory mapping.
func (s *Store) Ready() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.viewCommitted(func([]byte) error { return nil }) == nil
}

// The value passed to read is valid only for the lifetime of the transaction.
func (s *Store) viewCommitted(read func([]byte) error) error {
	s.commitMu.RLock()
	defer s.commitMu.RUnlock()
	if s.closed || s.writeFailed || s.DB == nil || s.DB.IsReadOnly() || !s.sameDatabase() {
		return ErrStorage
	}
	return s.DB.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("state"))
		if b == nil {
			return ErrStorage
		}
		raw := b.Get([]byte("v1"))
		if len(raw) == 0 {
			return ErrStorage
		}
		return read(raw)
	})
}

func (s *Store) sameDatabase() bool {
	file, err := os.Lstat(s.path)
	return err == nil && os.SameFile(s.file, file) && file.Size() > 0 && file.Mode().Perm()&0200 != 0
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commitMu.Lock()
	defer s.commitMu.Unlock()
	s.closed = true
	return s.DB.Close()
}
func decode(b []byte) (State, error) {
	// Older versions could encode empty collections as null. Require the
	// complete v1 schema before normalizing them, including on an empty VPS.
	var schema struct{ Accounts, Devices, Requests, Pairs json.RawMessage }
	if json.Unmarshal(b, &schema) != nil || schema.Accounts == nil || schema.Devices == nil || schema.Requests == nil || schema.Pairs == nil {
		return State{}, ErrStorage
	}
	var v State
	if err := json.Unmarshal(b, &v); err != nil {
		return State{}, ErrStorage
	}
	if v.Accounts == nil {
		v.Accounts = map[string]Account{}
	}
	if v.Devices == nil {
		v.Devices = map[string]Device{}
	}
	if v.Requests == nil {
		v.Requests = map[string]model.Request{}
	}
	if v.Pairs == nil {
		v.Pairs = map[string]Pair{}
	}
	return v, nil
}
func (s *Store) View(fn func(State) error) error {
	s.mu.RLock()
	if s.closed || !s.sameDatabase() {
		s.mu.RUnlock()
		return storageError(bbolt.ErrDatabaseNotOpen)
	}
	snapshot := s.cache.Clone()
	s.mu.RUnlock()
	return fn(snapshot)
}
func (s *Store) Update(fn func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.sameDatabase() {
		return storageError(bbolt.ErrDatabaseNotOpen)
	}
	next := s.cache.Clone()
	if err := fn(&next); err != nil {
		return err
	}
	// Password authentication is disabled; do not retain obsolete hashes in new
	// snapshots (existing historical bbolt pages/backups require separate expiry).
	for id, a := range next.Accounts {
		a.Hash = ""
		a.PasswordHash = ""
		next.Accounts[id] = a
	}
	durable := next
	durable.Requests = cloneRequests(next.Requests, true)
	raw, err := json.Marshal(durable)
	if err != nil {
		return storageError(err)
	}
	// After a failed write, require a successful commit even for unchanged state.
	if !s.writeFailed && bytes.Equal(raw, s.raw) {
		// Reports alone need no bbolt write. As for a committed update, don't
		// retain caller-owned map/slice aliases in the published snapshot.
		s.cache.Requests = cloneRequests(next.Requests, false)
		return nil
	}
	s.commitMu.Lock()
	defer s.commitMu.Unlock()
	err = s.DB.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("state"))
		if b == nil || !bytes.Equal(b.Get([]byte("v1")), s.raw) {
			return ErrStorage
		}
		return putState(b, raw, s.recoveredFor)
	})
	s.writeFailed = err != nil
	if err != nil {
		return storageError(err)
	}
	// Callers can retain aliases from callbacks, so the published cache owns a
	// separate snapshot. Failed commits never publish cache or token-index state.
	s.cache = next.Clone()
	s.raw = raw
	s.reindex()
	return nil
}

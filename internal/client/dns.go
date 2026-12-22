package client

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/miekg/dns"
	"go.etcd.io/bbolt"
)

const (
	// Keep the legacy limit on retained mappings. Count retired slots
	// permanently, even if applications ignore the zero TTL.
	dnsWindow   = 131069
	dnsCapacity = dnsWindow + (1 << 24) - 2
	fakeBase    = 0xc6120000 // 198.18.0.0
	reserveBase = 0xf0000000 // 240.0.0.0
)

var (
	fakePrefixes = []netip.Prefix{
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("240.0.0.0/8"),
		netip.MustParsePrefix("fd04:6c69:6e65::/96"),
	}
	errDNSIndex = errors.New("inconsistent DNS mapping database")
	errDNSFull  = errors.New("DNS address space exhausted")
)

type FakeDNS struct{ db *bbolt.DB }

func OpenDNS(dir string) (*FakeDNS, error) {
	if err := secure.PrepareDirectory(dir); err != nil {
		return nil, err
	}
	// A legacy install has only dns.db. Once migrated, losing that file
	// must not silently restart allocation at a previously issued address.
	marker := filepath.Join(dir, "dns.initialized")
	_, err := os.Lstat(marker)
	first := os.IsNotExist(err)
	if err != nil && !first {
		return nil, err
	}
	open := func(path string, flag int, mode os.FileMode) (*os.File, error) {
		if !first {
			flag &^= os.O_CREATE
		}
		return secure.OpenPrivateFile(path, flag, mode)
	}
	db, err := bbolt.Open(filepath.Join(dir, "dns.db"), 0600, &bbolt.Options{Timeout: time.Second, OpenFile: open})
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		names, ids := tx.Bucket([]byte("names")), tx.Bucket([]byte("ids"))
		if first && names == nil && ids == nil {
			if _, err := tx.CreateBucket([]byte("names")); err != nil {
				return err
			}
			_, err := tx.CreateBucket([]byte("ids"))
			return err
		}
		if names == nil || ids == nil || names.Sequence() > dnsCapacity {
			return errDNSIndex
		}
		// Adopt the legacy sequence in place. Counting keys would reuse
		// retired addresses. Reject a sequence behind the last issued ID.
		last, _ := ids.Cursor().Last()
		if last != nil && (len(last) != 4 || !issuedID(binary.BigEndian.Uint32(last), names.Sequence())) {
			return errDNSIndex
		}
		return nil
	})
	if err == nil && first {
		err = secure.Save(marker, []byte("1"))
	}
	if err != nil {
		db.Close()
		return nil, err
	}
	return &FakeDNS{db}, nil
}

func (f *FakeDNS) Close() error { return f.db.Close() }

type dnsPoolStatus struct {
	Used        uint64 `json:"used"`
	Capacity    uint64 `json:"capacity"`
	Remaining   uint64 `json:"remaining"`
	Exhausted   bool   `json:"exhausted"`
	Unavailable bool   `json:"unavailable"`
}

func (f *FakeDNS) status() dnsPoolStatus {
	result := dnsPoolStatus{Capacity: dnsCapacity}
	err := f.db.View(func(tx *bbolt.Tx) error {
		result.Used = tx.Bucket([]byte("names")).Sequence()
		return nil
	})
	if err != nil {
		result.Unavailable = true
		return result
	}
	result.Exhausted = result.Used >= result.Capacity
	result.Remaining = result.Capacity - min(result.Used, result.Capacity)
	return result
}

// IDs are offsets from 198.18.0.0 in both indexes, as before. Skip the
// intervening public IPv4 space entirely. AAAA uses the same unique offset.
func poolID(n uint64) uint32 {
	if n <= dnsWindow {
		return uint32(n) + 1
	}
	return reserveBase - fakeBase + uint32(n-dnsWindow)
}

func issuedID(id uint32, used uint64) bool {
	return id >= 2 && id <= poolID(used) && (id <= dnsWindow+1 || id > reserveBase-fakeBase)
}

func (f *FakeDNS) ID(name string) (uint32, error) {
	if len(name) == 0 || len(name) > 253 {
		return 0, errDNSIndex
	}
	var id uint32
	err := f.db.Update(func(tx *bbolt.Tx) error {
		names, ids := tx.Bucket([]byte("names")), tx.Bucket([]byte("ids"))
		if v := names.Get([]byte(name)); v != nil {
			if len(v) != 4 || !issuedID(binary.BigEndian.Uint32(v), names.Sequence()) || string(ids.Get(v)) != name {
				return errDNSIndex
			}
			id = binary.BigEndian.Uint32(v)
			return nil
		}
		if names.Sequence() >= dnsCapacity {
			return errDNSFull
		}
		n, err := names.NextSequence()
		if err != nil {
			return err
		}
		// Retire both directions in the same transaction as allocation.
		// Established flows already hold their own target and route.
		var key [4]byte
		if n > dnsWindow {
			binary.BigEndian.PutUint32(key[:], poolID(n-dnsWindow))
			if old := ids.Get(key[:]); old != nil {
				if !bytes.Equal(names.Get(old), key[:]) {
					return errDNSIndex
				}
				if err = names.Delete(old); err != nil {
					return err
				}
				if err = ids.Delete(key[:]); err != nil {
					return err
				}
			}
		}
		id = poolID(n)
		binary.BigEndian.PutUint32(key[:], id)
		if ids.Get(key[:]) != nil {
			return errDNSIndex
		}
		if err = names.Put([]byte(name), key[:]); err != nil {
			return err
		}
		return ids.Put(key[:], []byte(name))
	})
	if err != nil {
		return 0, err
	}
	return id, nil
}

func fake4(id uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], fakeBase+id)
	return netip.AddrFrom4(b)
}
func fake6(id uint32) netip.Addr {
	b := [16]byte{0xfd, 0x04, 0x6c, 0x69, 0x6e, 0x65}
	binary.BigEndian.PutUint32(b[12:], id)
	return netip.AddrFrom16(b)
}
func IsFake(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	for _, prefix := range fakePrefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}
func (f *FakeDNS) Lookup(ip netip.Addr) (string, bool) {
	ip = ip.Unmap()
	if !IsFake(ip) {
		return ip.String(), false
	}
	var id uint32
	if ip.Is4() {
		b := ip.As4()
		id = binary.BigEndian.Uint32(b[:]) - fakeBase
	} else {
		b := ip.As16()
		id = binary.BigEndian.Uint32(b[12:])
	}
	var out string
	err := f.db.View(func(tx *bbolt.Tx) error {
		names := tx.Bucket([]byte("names"))
		if !issuedID(id, names.Sequence()) {
			return nil
		}
		var key [4]byte
		binary.BigEndian.PutUint32(key[:], id)
		name := tx.Bucket([]byte("ids")).Get(key[:])
		if len(name) != 0 && bytes.Equal(names.Get(name), key[:]) {
			out = string(name)
		}
		return nil
	})
	if err != nil {
		return "", true
	}
	return out, true
}
func (f *FakeDNS) Answer(payload []byte) ([]byte, error) {
	var q dns.Msg
	if e := q.Unpack(payload); e != nil {
		return nil, e
	}
	r := new(dns.Msg)
	r.SetReply(&q)
	r.RecursionAvailable = true
	if len(q.Question) != 1 {
		r.Rcode = dns.RcodeFormatError
		return r.Pack()
	}
	question := q.Question[0]
	name, e := policy.NormalizeTarget(question.Name)
	if e != nil {
		r.Rcode = dns.RcodeNameError
		return r.Pack()
	}
	if question.Qclass != dns.ClassINET {
		return r.Pack()
	}
	if question.Qtype == dns.TypeA || question.Qtype == dns.TypeAAAA {
		id, e := f.ID(name)
		if e != nil {
			r.Rcode = dns.RcodeServerFailure
			return r.Pack()
		}
		// TTL zero is advisory. Safety comes from never reissuing an address.
		h := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: 0}
		if question.Qtype == dns.TypeA {
			r.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IP(fake4(id).AsSlice())}}
		} else {
			r.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.IP(fake6(id).AsSlice())}}
		}
	}
	return r.Pack()
}

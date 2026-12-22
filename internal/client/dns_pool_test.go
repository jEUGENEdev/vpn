package client

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
	"go.etcd.io/bbolt"
)

func advancePool(t *testing.T, f *FakeDNS, n uint64) {
	t.Helper()
	if err := f.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte("names")).SetSequence(n)
	}); err != nil {
		t.Fatal(err)
	}
}

func poolQuery(t *testing.T, f *FakeDNS, host string, typ uint16, want int) netip.Addr {
	t.Helper()
	q := new(dns.Msg).SetQuestion(dns.Fqdn(host), typ)
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	raw, err = f.Answer(raw)
	if err != nil {
		t.Fatal(err)
	}
	var reply dns.Msg
	if err = reply.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	if reply.Rcode != want {
		t.Fatalf("%s returned %s, want %s", dns.TypeToString[typ], dns.RcodeToString[reply.Rcode], dns.RcodeToString[want])
	}
	if want != dns.RcodeSuccess {
		if len(reply.Answer) != 0 {
			t.Fatal("address published on failure")
		}
		return netip.Addr{}
	}
	if len(reply.Answer) != 1 || reply.Answer[0].Header().Rrtype != typ || reply.Answer[0].Header().Ttl != 0 {
		t.Fatal("expected one zero-TTL address")
	}
	if typ == dns.TypeA {
		ip, _ := netip.AddrFromSlice(reply.Answer[0].(*dns.A).A)
		return ip.Unmap()
	}
	ip, _ := netip.AddrFromSlice(reply.Answer[0].(*dns.AAAA).AAAA)
	return ip
}

func openPool(t *testing.T, dir string) *FakeDNS {
	t.Helper()
	f, err := OpenDNS(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestDNSPoolBoundaryAndRestart(t *testing.T) {
	dir := t.TempDir()
	f := openPool(t, dir)
	advancePool(t, f, 131068)
	const last, next = "last.example.org", "next.example.org"
	old := poolQuery(t, f, last, dns.TypeA, dns.RcodeSuccess)
	if old.String() != "198.19.255.254" {
		t.Fatal("legacy IPv4 address changed")
	}
	fresh := poolQuery(t, f, next, dns.TypeA, dns.RcodeSuccess)
	fresh6 := poolQuery(t, f, next, dns.TypeAAAA, dns.RcodeSuccess)
	if fresh.String() != "240.0.0.1" || !fresh6.Is6() || fresh6.Is4In6() {
		t.Fatal("missing or reused address")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	f = openPool(t, dir)
	old6 := poolQuery(t, f, last, dns.TypeAAAA, dns.RcodeSuccess)
	if old6 != fake6(131070) || poolQuery(t, f, next, dns.TypeA, dns.RcodeSuccess) != fresh {
		t.Fatal("restart changed binding")
	}
	for addr, want := range map[netip.Addr]string{
		old: last, old6: last, netip.AddrFrom16(old.As16()): last,
		fresh: next, fresh6: next, netip.AddrFrom16(fresh.As16()): next,
	} {
		if name, fake := f.Lookup(addr); !fake || name != want {
			t.Fatalf("wrong reverse mapping for %v", addr)
		}
	}
}

func TestDNSPoolLegacyMigrationAndRetirement(t *testing.T) {
	dir := t.TempDir()
	db, err := bbolt.Open(filepath.Join(dir, "dns.db"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The two buckets and big-endian value are exactly the legacy format.
	const host = "cached.example.org"
	err = db.Update(func(tx *bbolt.Tx) error {
		names, err := tx.CreateBucket([]byte("names"))
		if err != nil {
			return err
		}
		ids, err := tx.CreateBucket([]byte("ids"))
		if err != nil {
			return err
		}
		key := []byte{0, 0, 0, 2}
		if err = names.Put([]byte(host), key); err != nil {
			return err
		}
		if err = ids.Put(key, []byte(host)); err != nil {
			return err
		}
		return names.SetSequence(131069)
	})
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	f := openPool(t, dir)
	a := poolQuery(t, f, host, dns.TypeA, dns.RcodeSuccess)
	aaaa := poolQuery(t, f, host, dns.TypeAAAA, dns.RcodeSuccess)
	if a.String() != "198.18.0.2" || aaaa.String() != "fd04:6c69:6e65::2" {
		t.Fatal("legacy addresses changed during migration")
	}
	next := poolQuery(t, f, "new.example.org", dns.TypeA, dns.RcodeSuccess)
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	f = openPool(t, dir)
	if name, ok := f.Lookup(next); !ok || name != "new.example.org" {
		t.Fatal("new binding did not survive restart")
	}
	if err := f.db.View(func(tx *bbolt.Tx) error {
		for _, bucket := range []string{"names", "ids"} {
			if tx.Bucket([]byte(bucket)).Stats().KeyN != 1 {
				return errors.New("retired mapping still occupies an index")
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if fresh := poolQuery(t, f, host, dns.TypeA, dns.RcodeSuccess); fresh == a || fresh == next {
		t.Fatal("retired or occupied address reissued")
	}
	for _, ip := range []netip.Addr{a, aaaa, netip.AddrFrom16(a.As16())} {
		if name, fake := f.Lookup(ip); !fake || name != "" {
			t.Fatal("retired address routable after restart")
		}
	}
}

func TestDNSPoolConcurrentBoundary(t *testing.T) {
	c := testTrafficClient(t)
	advancePool(t, c.DNS, 131068)
	const count = 12
	t.Run("queries", func(t *testing.T) {
		for i := range count {
			for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
				t.Run(fmt.Sprintf("%d-%s", i, dns.TypeToString[typ]), func(t *testing.T) {
					t.Parallel()
					host := fmt.Sprintf("host%d.example.org", i)
					ip := poolQuery(t, c.DNS, host, typ, dns.RcodeSuccess)
					if name, err := c.target(ip); err != nil || name != host {
						t.Fatal("concurrent allocation lost the original domain")
					}
				})
			}
		}
	})
	if used := c.DNS.status().Used; used != 131068+count {
		t.Fatalf("concurrent A/AAAA consumed %d slots, want %d", used-131068, count)
	}
}

func TestDNSPoolWriteFailureRollsBackRetirement(t *testing.T) {
	c := testTrafficClient(t)
	f := c.DNS
	first := poolQuery(t, f, "first.example.org", dns.TypeA, dns.RcodeSuccess)
	advancePool(t, f, 131069)
	// A nested bucket collides with Put in the second index, after both
	// retirement and the first Put. bbolt must roll back the entire change.
	key := binary.BigEndian.AppendUint32(nil, poolID(131070))
	if err := f.db.Update(func(tx *bbolt.Tx) error {
		_, err := tx.Bucket([]byte("ids")).CreateBucket(key)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	const host = "failed.example.org"
	if id, err := f.ID(host); id != 0 || !errors.Is(err, bbolt.ErrIncompatibleValue) {
		t.Fatalf("failed write exposed id %d, error %v", id, err)
	}
	poolQuery(t, f, host, dns.TypeAAAA, dns.RcodeServerFailure)
	if name, err := c.target(first); err != nil || name != "first.example.org" || f.status().Used != 131069 {
		t.Fatal("failed commit retired the previous mapping or consumed a slot")
	}
	if _, err := c.target(netip.MustParseAddr("240.0.0.1")); err == nil {
		t.Fatal("uncommitted address escaped")
	}
	if err := f.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte("ids")).DeleteBucket(key)
	}); err != nil {
		t.Fatal(err)
	}
	poolQuery(t, f, host, dns.TypeA, dns.RcodeSuccess)
	if _, err := c.target(first); err == nil {
		t.Fatal("old binding still present after successful commit")
	}
}

func TestDNSPoolHardLimitAndDiagnostics(t *testing.T) {
	c := testTrafficClient(t)
	advancePool(t, c.DNS, dnsCapacity-1)
	const last = "last.example.org"
	if ip := poolQuery(t, c.DNS, last, dns.TypeA, dns.RcodeSuccess); ip.String() != "240.255.255.254" {
		t.Fatal("wrong last address")
	}
	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
		poolQuery(t, c.DNS, "overflow.example.org", typ, dns.RcodeServerFailure)
		poolQuery(t, c.DNS, last, typ, dns.RcodeSuccess)
	}
	raw, err := json.Marshal(c.State().(map[string]any)["dns_pool"])
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != 5 ||
		fields["capacity"] != float64(16908283) || fields["used"] != fields["capacity"] ||
		fields["remaining"] != float64(0) || fields["exhausted"] != true || fields["unavailable"] != false {
		t.Fatal("expected only numeric counters and flags at the hard limit")
	}
}

func TestDNSPoolMissingDatabaseDoesNotRestartSequence(t *testing.T) {
	c := testTrafficClient(t)
	poolQuery(t, c.DNS, "first.example.org", dns.TypeA, dns.RcodeSuccess)
	c.Close()
	if err := os.Remove(filepath.Join(c.dir, "dns.db")); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenDNS(c.dir); err == nil {
		f.Close()
		t.Fatal("missing database silently reset the address space")
	}
}

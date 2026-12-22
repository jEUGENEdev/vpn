package platform

import (
	"errors"
	"maps"
	"testing"
)

// Model a non-dynamic engine. Only Commit publishes pending writes to a new
// service instance. Each native operation, including readback, can fail.
type testWFP struct {
	live, tx                            map[wfpKey]wfpObject
	calls, fail, writes, reads, corrupt int
	abortFail                           bool
}

var errWFP = errors.New("injected WFP failure")

func (s *testWFP) step() error {
	s.calls++
	if s.calls == s.fail {
		return errWFP
	}
	return nil
}
func (s *testWFP) begin() error {
	if err := s.step(); err != nil {
		return err
	}
	s.tx = maps.Clone(s.live)
	return nil
}
func (s *testWFP) abort() error {
	s.tx = nil
	if s.abortFail {
		return errors.New("abort failed")
	}
	return nil
}
func (s *testWFP) commit() error {
	if err := s.step(); err != nil {
		return err
	}
	s.live, s.tx = s.tx, nil
	return nil
}
func (s *testWFP) inspect(want []wfpObject) (map[wfpKey]bool, error) {
	if err := s.step(); err != nil {
		return nil, err
	}
	items := s.tx
	if items == nil {
		items = s.live
	}
	seen := map[wfpKey]bool{}
	for k, item := range items {
		seen[k] = false
		for _, w := range want {
			if w == item {
				seen[k] = true
			}
		}
	}
	s.reads++
	if s.reads == s.corrupt {
		delete(seen, want[2].key)
	}
	return seen, nil
}
func (s *testWFP) add(r wfpObject) error {
	if err := s.step(); err != nil {
		return err
	}
	if _, exists := s.tx[r.key]; exists {
		return errors.New("duplicate object")
	}
	s.writes++
	s.tx[r.key] = r
	return nil
}
func (s *testWFP) remove(k wfpKey) error {
	if err := s.step(); err != nil {
		return err
	}
	if _, exists := s.tx[k]; !exists {
		return errors.New("unexpected delete")
	}
	s.writes++
	delete(s.tx, k)
	return nil
}

func wfpItems(objects []wfpObject) map[wfpKey]wfpObject {
	m := map[wfpKey]wfpObject{}
	for _, o := range objects {
		m[o.key] = o
	}
	return m
}

func TestWFPFailureAtEveryStep(t *testing.T) {
	base := wfpPolicy("agent", "", 0)
	full := wfpPolicy("agent", "system", 10)
	next := wfpPolicy("agent", "system", 20)
	partial := append([]wfpObject{}, full[:3]...)
	for _, tc := range []struct {
		name          string
		initial, want []wfpObject
	}{
		{"bootstrap", nil, base}, {"partial", partial, base}, {"attach", base, full},
		{"new-LUID", full, next}, {"restart", full, base}, {"off", full, nil}, {"partial-uninstall", partial, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, want := wfpItems(tc.initial), wfpItems(tc.want)
			pass := &testWFP{live: maps.Clone(old)}
			if err := applyWFP(pass, tc.want); err != nil || !maps.Equal(pass.live, want) {
				t.Fatalf("clean run: %v", err)
			}
			for i := 1; i <= pass.calls; i++ {
				s := &testWFP{live: maps.Clone(old), fail: i}
				if err := applyWFP(s, tc.want); !errors.Is(err, errWFP) {
					t.Fatalf("operation %d reported success or masked failure: %v", i, err)
				}
				if s.tx != nil {
					t.Fatalf("operation %d left transaction open", i)
				}
				// A read failure after a successful commit is still an error, but
				// the complete replacement must already be visible then.
				expected := old
				if i == pass.calls {
					expected = want
				}
				if !maps.Equal(s.live, expected) {
					t.Fatalf("operation %d published partial policy", i)
				}
				restart := &testWFP{live: s.live}
				if err := applyWFP(restart, tc.want); err != nil || !maps.Equal(restart.live, want) {
					t.Fatalf("restart after %d: %v", i, err)
				}
				restart.writes = 0
				if err := applyWFP(restart, tc.want); err != nil || restart.writes != 0 {
					t.Fatalf("non-idempotent restart after %d: %v", i, err)
				}
			}
		})
	}
}

func TestWFPDetectsDriftAndSilentFailure(t *testing.T) {
	want := wfpPolicy("agent", "system", 123)
	if len(want) != 12 {
		t.Fatal("expected provider, sublayer and ten filters")
	}
	s := &testWFP{live: wfpItems(want)}
	for k, r := range s.live {
		if r.kind == "deny" && r.v6 {
			r.kind = "permit"
			s.live[k] = r
		}
	}
	s.live[wfpKey{ID: [16]byte{42}}] = wfpObject{key: wfpKey{ID: [16]byte{42}}, kind: "obsolete"}
	if err := applyWFP(s, want); err != nil || !maps.Equal(s.live, wfpItems(want)) || s.writes != 3 {
		t.Fatalf("wrong deny or stale filter after reconciliation: %v", err)
	}
	for _, which := range []int{2, 3} {
		s = &testWFP{live: wfpItems(want[:3]), corrupt: which}
		if err := applyWFP(s, want); err == nil {
			t.Fatalf("incomplete readback %d accepted", which)
		}
		if which == 2 && !maps.Equal(s.live, wfpItems(want[:3])) {
			t.Fatal("bad staged rules committed")
		}
	}
	s = &testWFP{live: wfpItems(want[:3]), fail: 3, abortFail: true}
	if err := applyWFP(s, want); !errors.Is(err, errWFP) || err.Error() == errWFP.Error() {
		t.Fatal("lost operation or abort error")
	}
}

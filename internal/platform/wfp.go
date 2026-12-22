package platform

import (
	"crypto/sha256"
	"errors"
)

// WFP objects occupy separate key spaces. Keep the original byte layout and
// layer names, including for policies left behind by older versions.
type wfpKey struct {
	class string
	ID    [16]byte
}

func wfpID(name string) [16]byte {
	sum := sha256.Sum256([]byte(name))
	return [16]byte(sum[:16])
}

var (
	providerKey = wfpKey{"provider", wfpID("linevpn-provider")}
	sublayerKey = wfpKey{"sublayer", wfpID("linevpn-sublayer")}
)

type wfpObject struct {
	key           wfpKey
	kind          string
	v6            bool
	weight        uint64
	app           string
	luid          uint64
	local, remote uint16
}

func wfpPolicy(agent, system string, luid uint64) []wfpObject {
	objects := []wfpObject{{key: providerKey}, {key: sublayerKey}}
	for _, v6 := range []bool{false, true} {
		layer := "ALE_AUTH_CONNECT_V4"
		if v6 {
			layer = "ALE_AUTH_CONNECT_V6"
		}
		add := func(r wfpObject) {
			r.key = wfpKey{"filter", wfpID(r.kind + layer)}
			r.v6 = v6
			objects = append(objects, r)
		}
		add(wfpObject{kind: "deny", weight: 1})
		add(wfpObject{kind: "agent", weight: 100, app: agent})
		add(wfpObject{kind: "loopback", weight: 90})
		if luid != 0 {
			add(wfpObject{kind: "tunnel", weight: 80, luid: luid})
			if v6 {
				add(wfpObject{kind: "dhcp6", weight: 70, app: system, local: 546, remote: 547})
			} else {
				add(wfpObject{kind: "dhcp4", weight: 70, app: system, local: 68, remote: 67})
			}
		}
	}
	return objects
}

type wfpEngine interface {
	begin() error
	commit() error
	abort() error
	// Report only owned objects. True means the object matches the complete
	// requested definition. Unknown or stale owned filters must be replaced.
	inspect([]wfpObject) (map[wfpKey]bool, error)
	add(wfpObject) error
	remove(wfpKey) error
}

func verifyWFP(s wfpEngine, want []wfpObject) error {
	seen, err := s.inspect(want)
	if err != nil {
		return err
	}
	if len(seen) != len(want) {
		return errors.New("WFP: unexpected object count")
	}
	for _, r := range want {
		if !seen[r.key] {
			return errors.New("WFP: missing or inconsistent protection")
		}
	}
	return nil
}

// An empty policy is used only by explicit OFF/uninstall. Never compensate
// for a failed update by deleting live filters. WFP abort preserves the
// previously committed policy even when a replacement uses the same GUID.
func applyWFP(s wfpEngine, want []wfpObject) (err error) {
	if err = s.begin(); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			err = errors.Join(err, s.abort())
		}
	}()
	seen, err := s.inspect(want)
	if err != nil {
		return err
	}
	validProvider := seen[providerKey]
	validSublayer := validProvider && seen[sublayerKey]
	// Replace invalid parents and their dependants in dependency order.
	for k, valid := range seen {
		if k != providerKey && k != sublayerKey && (!valid || !validSublayer) {
			if err = s.remove(k); err != nil {
				return err
			}
			delete(seen, k)
		}
	}
	if _, ok := seen[sublayerKey]; ok && !validSublayer {
		if err = s.remove(sublayerKey); err != nil {
			return err
		}
		delete(seen, sublayerKey)
	}
	if _, ok := seen[providerKey]; ok && !validProvider {
		if err = s.remove(providerKey); err != nil {
			return err
		}
	}
	for _, r := range want {
		if !seen[r.key] {
			if err = s.add(r); err != nil {
				return err
			}
		}
	}
	if err = verifyWFP(s, want); err != nil {
		return err
	}
	if err = s.commit(); err != nil {
		return err
	}
	committed = true
	return verifyWFP(s, want)
}

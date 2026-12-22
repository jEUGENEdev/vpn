//go:build darwin || (linux && !android)

package owner

import (
	"context"
	"net/netip"
	"os/exec"
	"testing"
	"time"
)

// A child using only inherited anonymous pipes, without privileges or a socket.
func testResolver(t *testing.T, script string) *Desktop {
	t.Helper()
	lookup, closer, err := startHelper(exec.Command("/bin/sh", "-c", script))
	if err != nil {
		t.Fatal(err)
	}
	d := &Desktop{lookup: lookup, closer: closer, cache: map[string]cachedIdentity{}}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestOwnerHelperLoss(t *testing.T) {
	for _, test := range []struct {
		name, script string
	}{
		{"idle-exit", "exit 0"},
		{"read-timeout", "read -r request; read -r more"},
		{"broken-write", "read -r request"},
		{"bad-reply", "read -r request; echo invalid; read -r more"},
	} {
		t.Run(test.name, func(t *testing.T) {
			d := testResolver(t, test.script)
			if test.name == "broken-write" {
				d.closer.(*helper).input.Close()
			}
			if test.name != "idle-exit" {
				ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
				defer cancel()
				if _, err := d.Lookup(ctx, "tcp", netip.MustParseAddrPort("127.0.0.1:1234"), netip.MustParseAddrPort("127.0.0.1:443")); err == nil {
					t.Fatal("failed helper identified a process")
				}
			}
			select {
			case <-d.Done():
			case <-time.After(time.Second):
				t.Fatal("helper loss was not reported to the service")
			}
		})
	}
}

func TestOwnerHelperRejectsLateReply(t *testing.T) {
	d := testResolver(t, `read -r request
echo invalid
read -r more
echo '{"Process":{"PID":1,"Path":"/bin/sh"}}'
read -r last`)
	src, dst := netip.MustParseAddrPort("127.0.0.1:1234"), netip.MustParseAddrPort("127.0.0.1:443")
	if _, err := d.Lookup(t.Context(), "tcp", src, dst); err == nil {
		t.Fatal("malformed response accepted")
	}
	if _, err := d.Lookup(t.Context(), "udp", src, dst); err == nil {
		t.Fatal("reused a desynchronized helper for another flow")
	}
}

func TestOwnerHelperMissAndRestart(t *testing.T) {
	src, dst := netip.MustParseAddrPort("127.0.0.1:1234"), netip.MustParseAddrPort("127.0.0.1:443")
	for range 2 {
		d := testResolver(t, `read -r request
echo '{"Error":"owner unavailable"}'
read -r more
echo '{"Process":{"PID":1,"Path":"/bin/sh"}}'
read -r last`)
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := d.Lookup(cancelled, "tcp", src, dst); err == nil {
			t.Fatal("cancelled lookup succeeded")
		}
		if _, err := d.Lookup(t.Context(), "tcp", src, dst); err == nil {
			t.Fatal("an unknown process was identified")
		}
		if app, err := d.Lookup(t.Context(), "udp", src, dst); err != nil || app.ID == "" {
			t.Fatal("ordinary miss disabled attribution", err)
		}
		d.Close()
		select {
		case <-d.Done():
		default:
			t.Fatal("closed resolver still available")
		}
	}
}

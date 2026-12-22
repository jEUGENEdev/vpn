package platform

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"
)

// A successful Wait is still a loss of the temporary key unless we asked
// scutil to exit. No watcher may consume the Close result.
func TestDNSUnexpectedCleanExitVisibleBeforeClose(t *testing.T) {
	for _, want := range []error{nil, errors.New("scutil exited")} {
		r, w := io.Pipe()
		defer r.Close()
		s := newDNSSession(w, func() error { return want }, nil)
		select {
		case <-s.lost:
		case <-time.After(time.Second):
			t.Fatal("lost scutil exit")
		}
		for range 2 {
			if got := s.Close(); got != want {
				t.Fatal("lost wait result", got)
			}
		}
	}
}

func TestDNSWatchWakeAndInterfaceChange(t *testing.T) {
	for _, event := range []string{"wake", "interface"} {
		t.Run(event, func(t *testing.T) {
			changes, ticks := make(chan struct{}, 1), make(chan time.Time, 1)
			wake := func() {
				if event == "wake" {
					ticks <- time.Now()
				} else {
					changes <- struct{}{}
				}
			}
			var reads atomic.Int32
			r, w := io.Pipe()
			defer r.Close()
			s := newDNSSession(w, func() error { _, err := io.Copy(io.Discard, r); return err }, func(context.Context) ([]byte, error) {
				if reads.Add(1) == 1 {
					return []byte(installedDNS), nil
				}
				return []byte("No such key"), nil
			})
			defer s.Close()
			go s.watch(t.Context(), changes, ticks)
			wake()
			wake()
			select {
			case <-s.lost:
				if reads.Load() != 2 {
					t.Fatal("healthy network update restarted the service")
				}
			case <-time.After(time.Second):
				t.Fatal("lost DNS after network update")
			}
		})
	}
}

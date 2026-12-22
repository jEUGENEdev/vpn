package platform

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"
)

// Closing the input is sufficient even after the worker drops its UID.
// Only the waiter reaps the child. Both the watcher and Close observe exit.
type dnsSession struct {
	input               io.WriteCloser
	read                func(context.Context) ([]byte, error)
	lost                chan struct{}
	exited              chan error
	failOnce, closeOnce sync.Once
	err                 error
}

func newDNSSession(input io.WriteCloser, wait func() error, read func(context.Context) ([]byte, error)) *dnsSession {
	s := &dnsSession{input: input, read: read, lost: make(chan struct{}), exited: make(chan error, 1)}
	go func() {
		err := wait()
		s.fail()
		s.exited <- err
	}()
	return s
}

func (s *dnsSession) fail() { s.failOnce.Do(func() { close(s.lost) }) }

func (s *dnsSession) Close() error {
	s.closeOnce.Do(func() {
		s.fail()
		_ = s.input.Close()
		select {
		case s.err = <-s.exited:
		case <-time.After(3 * time.Second):
			s.err = errors.New("temporary DNS session did not close")
		}
	})
	return s.err
}

// Re-read only our own dictionary after a change of interface and periodically
// (including after sleep without a route change). Never write as _linevpn.
func (s *dnsSession) watch(ctx context.Context, changes <-chan struct{}, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.lost:
			return
		case <-changes:
		case <-ticks:
		}
		check, cancel := context.WithTimeout(ctx, 3*time.Second)
		data, err := s.read(check)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err != nil || !registeredDNS(data) {
			s.fail()
			return
		}
	}
}

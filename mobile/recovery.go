package mobile

import (
	"errors"
	"time"
)

var errConsentRequired = errors.New("Android не разрешил VPN. Откройте «Сеть» и подтвердите подключение")

// The service owns one worker. Failure notifications only wake it; they do
// not enqueue attempts or reset the delay while the same failure persists.
func (s *session) schedule() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *session) recover(dir string) {
	var timer <-chan time.Time
	delay := time.Second
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.wake:
		case <-timer:
			timer = nil
			if s.c == nil {
				mu.Lock()
				if starting == s {
					_ = s.open(dir)
				}
				mu.Unlock()
			} else {
				// Leave the UI available during slow native callbacks. Client.change
				// serializes recovery with OFF and client shutdown.
				s.retry()
			}
			delay = min(2*delay, 30*time.Second)
		}
		if s.c != nil && !s.pending() {
			timer, delay = nil, time.Second
		} else if timer == nil {
			timer = time.After(delay)
		}
	}
}

func (s *session) pending() bool {
	network, catalogue := s.c.AndroidRecovery()
	return (network || catalogue) && !s.consentRequired.Load() && s.ctx.Err() == nil
}

func (s *session) retry() {
	if !s.pending() {
		return
	}
	network, catalogue := s.c.AndroidRecovery()
	// A vanished package can prevent restoring the last selective allowlist.
	// Retry enumeration even in this case. A successful scan can already
	// have reapplied the scope, so never start a second TUN in the same tick.
	before := s.attempts.Load()
	if catalogue {
		_ = updateApplications(s.c, s.p)
	}
	if network && before == s.attempts.Load() && s.pending() {
		_ = s.c.RetryNetwork()
	}
}

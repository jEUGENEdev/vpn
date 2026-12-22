package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/jEUGENEdev/vpn/internal/store"
)

func (s *Server) readiness(w http.ResponseWriter, _ *http.Request) {
	ok := s.ready()
	status := http.StatusOK
	if !ok {
		status = http.StatusServiceUnavailable
	}
	JSON(w, status, map[string]bool{"ok": ok})
}

func (s *Server) ready() bool {
	// A commit and its Apply are one transition. Never report the old
	// runtime as ready or queue probes behind a blocked Apply.
	if !s.change.TryRLock() {
		return false
	}
	defer s.change.RUnlock()
	return !s.applyPending && s.Apply != nil && s.TransportReady != nil &&
		s.TransportReady() && s.Store.Ready()
}

// RunMaintenance applies the initial snapshot and recovers a failed or stopped
// transport. Only the server process starts this worker, never an HTTP probe.
func (s *Server) RunMaintenance(ctx context.Context) {
	retry := time.NewTimer(0)
	defer retry.Stop()
	expire := time.NewTicker(time.Minute)
	defer expire.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-retry.C:
			s.change.Lock()
			if ctx.Err() == nil {
				// applyLocked records failures and keeps them pending.
				s.retryLocked()
			}
			s.change.Unlock()
		case <-expire.C:
			if err := s.Expire(time.Now()); err != nil && !errors.Is(err, errApplyPending) {
				log.Printf("expired-device cleanup failed (%T)", err)
			}
		}
		retry.Reset(2 * time.Second)
	}
}

// Both maintenance and Expire retry only the latest committed state, under
// the same lock as revocations. A cached snapshot alone is insufficient.
func (s *Server) retryLocked() error {
	if s.Apply == nil || (!s.applyPending && (s.TransportReady == nil || s.TransportReady())) {
		return nil
	}
	if !s.Store.Ready() {
		return store.ErrStorage
	}
	return s.applyLocked()
}

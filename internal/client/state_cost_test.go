package client

import (
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
)

// Timings are intentionally opt-in and have no machine-dependent pass threshold.
func TestStatusLoad(t *testing.T) {
	if os.Getenv("LINEVPN_STATUS_LOAD") != "1" {
		t.Skip("measure without race instrumentation")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	for _, size := range [][3]int{{20, 100, 10}, {100, 500, 50}, {200, 1000, 100}} {
		c := testTrafficClient(t)
		for i := range size[0] {
			app := testApp("a")
			app.ID = fmt.Sprintf("%064x", i)
			app.Path = fmt.Sprintf("/apps/%d", i)
			c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "pending", FirstSeen: time.Now()}
		}
		for i := range size[1] - 1 {
			c.observeLocked(fmt.Sprintf("site%d.example.org", i), model.ApplicationInfo{}, time.Now())
		}
		c.observeLocked("127.0.0.1", model.ApplicationInfo{}, time.Now())
		for i := range size[2] {
			c.config.Profile.Rules = append(c.config.Profile.Rules, fmt.Sprintf("rule%d.example.net", i))
		}
		for _, poll := range []bool{false, true} {
			var samples [5][]uint64
			for range 20 {
				left, right := net.Pipe()
				c.mu.Lock()
				c.active[left] = activeFlow{Target: "media.example.org", Network: "tcp", Port: 443, Route: policy.AppVPN}
				c.mu.Unlock()
				stream := &tracked{Conn: left, c: c}
				stream.received.Store(true)
				go func() { _, _ = right.Write([]byte{1}) }()
				var before, after runtime.MemStats
				done := make(chan time.Duration, 1)
				runtime.ReadMemStats(&before)
				if poll {
					go func() { start := time.Now(); _ = c.State(); done <- time.Since(start) }()
					for c.mu.TryLock() {
						c.mu.Unlock()
						runtime.Gosched()
						if len(done) > 0 {
							break
						}
					}
				} else {
					done <- 0
				}
				dial := make(chan time.Duration, 1)
				go func() {
					start := time.Now()
					conn, err := c.Dial(t.Context(), "tcp", "127.0.0.1", uint16(ln.Addr().(*net.TCPAddr).Port))
					elapsed := time.Since(start)
					if err != nil {
						t.Error(err)
					} else {
						conn.Close()
					}
					dial <- elapsed
				}()
				start := time.Now()
				if _, err := io.ReadFull(stream, make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
				read := time.Since(start)
				state, open := <-done, <-dial
				runtime.ReadMemStats(&after)
				stream.Close()
				right.Close()
				for i, val := range []uint64{uint64(state), uint64(read), uint64(open), after.TotalAlloc - before.TotalAlloc, after.Mallocs - before.Mallocs} {
					samples[i] = append(samples[i], val)
				}
			}
			for i, a := range samples {
				slices.Sort(a)
				t.Logf("%v polling=%t %s median=%d p95=%d", size, poll, []string{"state_ns", "read_ns", "dial_ns", "bytes", "allocations"}[i], a[9]+(a[10]-a[9])/2, a[18])
			}
		}
	}
}

func TestStatusDerivationDoesNotBlockTrafficOrPublishRetiredPolicy(t *testing.T) {
	c := testTrafficClient(t)
	app := testApp("a")
	observe(t, c, "stale.example", app, time.Now())
	c.config.Pinned = []string{"stale.example"}
	left, right := net.Pipe()
	defer right.Close()
	c.active[left] = activeFlow{Target: "stale.example", Network: "tcp", Port: 443, Route: policy.AppVPN}
	stream := &tracked{Conn: left, c: c}
	defer stream.Close()
	stream.received.Store(true)
	entered, resume := make(chan struct{}), make(chan struct{})
	done := make(chan map[string]any, 1)
	go func() {
		first := true
		done <- c.stateWith(func(s *statusSnapshot) map[string]any {
			if first {
				first = false
				close(entered)
				<-resume
			}
			return s.render()
		})
	}()
	<-entered
	go func() { _, _ = right.Write([]byte{1}) }()
	read := make(chan error, 1)
	go func() { _, err := io.ReadFull(stream, make([]byte, 1)); read <- err }()
	select {
	case err := <-read:
		if err != nil {
			close(resume)
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		close(resume)
		t.Fatal("read blocked behind status calculation")
	}
	c.mu.Lock()
	c.config.Pinned = nil
	c.routeEpoch++
	c.resetDiagnosticsLocked()
	c.mu.Unlock()
	close(resume)
	out := <-done
	if len(out["rules"].([]string)) != 0 || len(out["pending_applications"].([]model.Application)) != 0 {
		t.Fatal("published retired policy")
	}
}

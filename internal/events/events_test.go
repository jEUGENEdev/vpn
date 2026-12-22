package events

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
)

func TestThrottle(t *testing.T) {
	c := New()
	n := time.Now()
	for i := 0; i < 100; i++ {
		c.Outage(n, "offline")
	}
	if len(c.List()) != 1 {
		t.Fatal("spam")
	}
	c.Recovered(n)
	c.Recovered(n)
	if len(c.List()) != 2 {
		t.Fatal("recovery")
	}
	c.FailedDirect(n, "a.example.com")
	c.FailedDirect(n, "b.example.com")
	c.FailedDirect(n, "c.example.com")
	if len(c.List()) != 3 {
		t.Fatal("suggestion")
	}
	c.FailedDirect(n, "other.com")
	c.FailedDirect(n, "other.com")
	if len(c.List()) != 3 {
		t.Fatal("global throttle")
	}
}

func TestEventCapturesTriggerAndKeepsHistoryIndependent(t *testing.T) {
	source := model.ApplicationInfo{ID: "browser-id", Name: "Browser", Path: "/apps/browser", Platform: "linux"}
	now := time.Now()
	tests := []struct {
		name string
		emit func(*Center, model.ApplicationInfo)
	}{
		{"suggestion", func(c *Center, app model.ApplicationInfo) { c.DirectUnavailable(now, "api.example.com", app) }},
		{"application", func(c *Center, app model.ApplicationInfo) { c.NewApplication(now, app, "api.example.com") }},
		{"outage", func(c *Center, app model.ApplicationInfo) { c.ConnectionOutage(now, "offline", "api.example.com", app) }},
		{"recovered", func(c *Center, app model.ApplicationInfo) {
			c.Outage(now, "offline")
			c.ConnectionRecovered(now, "api.example.com", app)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := New()
			test.emit(c, source)
			items := c.List()
			event := items[len(items)-1]
			if event.Kind != test.name || event.Target != "api.example.com" || event.Source == nil || *event.Source != source {
				t.Fatalf("lost trigger context: %+v", event)
			}
			if strings.Contains(event.Message, source.Name) || strings.Contains(event.Message, event.Target) {
				t.Error("traffic context was copied into the event text")
			}
			event.Source.Name = "changed by consumer"
			if items = c.List(); items[len(items)-1].Source.Name != source.Name {
				t.Fatal("consumer changed saved event source")
			}
		})
	}
}

func TestUnknownConnectionAndSystemEventAreDistinct(t *testing.T) {
	c := New()
	now := time.Now()
	c.DirectUnavailable(now, "2001:db8::1", model.ApplicationInfo{})
	c.Outage(now, "service offline")
	items := c.List()
	if items[0].Source != nil || items[0].Target != "2001:db8::1" || strings.Contains(items[0].Message, items[0].Target) {
		t.Fatal("unknown source must retain only the structured target")
	}
	if items[1].Source != nil || items[1].Target != "" || items[1].Message != "service offline" {
		t.Fatalf("system event acquired a request owner: %+v", items[1])
	}
}

func TestDifferentSourcesDoNotBypassNotificationThrottle(t *testing.T) {
	c := New()
	now := time.Now()
	for i := 0; i < 100; i++ {
		source := model.ApplicationInfo{ID: strings.Repeat("a", i+1), Name: "Browser", Path: "/apps/browser", Platform: "linux"}
		c.DirectUnavailable(now, "api.example.com", source)
		c.ConnectionOutage(now, "offline", "api.example.com", source)
	}
	items := c.List()
	if len(items) != 2 || items[0].Source.ID != "a" || items[1].Source.ID != "a" {
		t.Fatalf("throttle lost or original trigger overwritten: %+v", items)
	}
}

func TestFlappingDoesNotSpam(t *testing.T) {
	c := New()
	now := time.Now()
	for i := 0; i < 100; i++ {
		c.Outage(now.Add(time.Duration(i)*time.Second), "offline")
		c.Recovered(now.Add(time.Duration(i) * time.Second))
	}
	outages := 0
	for _, event := range c.List() {
		if event.Kind == "outage" {
			outages++
		}
	}
	if outages != 1 {
		t.Fatalf("flapping emitted %d outage notices", outages)
	}
}

func TestEventRetention(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New()
		source := model.ApplicationInfo{ID: "test", Name: "Browser", Path: "/browser"}
		c.ConnectionOutage(time.Now(), "offline", "api.example.org", source)
		c.DirectUnavailable(time.Now(), "api.example.org", source)
		time.Sleep(30*time.Minute - time.Second)
		if len(c.List()) != 2 {
			t.Fatal("recent diagnostics unavailable")
		}
		time.Sleep(time.Second)
		if len(c.List()) != 0 {
			t.Error("expired diagnostics still visible")
		}
		c.Recovered(time.Now())
		c.DirectUnavailable(time.Now(), "api.example.org", source)
		for _, e := range c.List() {
			if e.Kind == "recovered" {
				t.Error("expired outage treated as recovery")
			}
			if !e.At.Before(time.Now()) && e.Kind == "suggestion" {
				t.Error("expiry bypassed suggestion cooldown")
			}
		}
		time.Sleep(30 * time.Minute)
		c.DirectUnavailable(time.Now(), "api.example.org", source)
		if items := c.List(); len(items) != 1 || items[0].Kind != "suggestion" {
			t.Error("expected only a fresh suggestion after cooldown")
		}
	})
}

func TestDirectFailureLimit(t *testing.T) {
	c := New()
	now := time.Now()
	for i := 0; i < 4100; i++ {
		c.FailedDirect(now, fmt.Sprintf("host%d.example", i))
	}
	if len(c.failures) > 4096 {
		t.Fatalf("direct failure groups grew to %d", len(c.failures))
	}
	later := now.Add(61 * time.Second)
	c.FailedDirect(later, "fresh.example")
	c.FailedDirect(later, "fresh.example")
	if items := c.List(); len(items) != 1 || items[0].Target != "fresh.example" {
		t.Fatal("expired groups prevented a new suggestion")
	}
}

func TestEventSessionResetAndPrune(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New()
		source := model.ApplicationInfo{ID: "test", Name: "Browser", Path: "/browser"}
		c.NewApplication(time.Now(), source, "api.example.org")
		first := c.List()[0].ID
		c.FailedDirect(time.Now(), "api.example.org")
		time.Sleep(time.Minute)
		c.Prune(time.Now())
		if len(c.failures) != 0 {
			t.Error("expired direct failure retained")
		}
		time.Sleep(29 * time.Minute)
		c.Prune(time.Now())
		c.NewApplication(time.Now(), source, "api.example.org")
		if len(c.List()) != 0 {
			t.Error("application cooldown lost at history expiry")
		}
		time.Sleep(24*time.Hour - 30*time.Minute)
		c.Prune(time.Now())
		if len(c.cooldowns) != 0 {
			t.Error("expired throttling key retained")
		}

		c.Outage(time.Now(), "offline")
		c.ForgetOutage()
		c.Recovered(time.Now())
		if items := c.List(); len(items) != 1 || items[0].Kind != "outage" {
			t.Fatal("forgetting an outage produced a recovery")
		}
		c.Outage(time.Now(), "offline")
		c.FailedDirect(time.Now(), "api.example.org")
		c.Reset()
		c.Recovered(time.Now())
		if len(c.List()) != 0 || len(c.cooldowns) != 0 || len(c.failures) != 0 {
			t.Fatal("new session inherited old notifications or throttling data")
		}
		c.NewApplication(time.Now(), source, "api.example.org")
		if items := c.List(); len(items) != 1 || items[0].ID == first {
			t.Fatal("fresh session notification blocked or ID reused")
		}
	})
}

func TestNoticesFollowBoundedHistory(t *testing.T) {
	c := New()
	now := time.Now()
	for i := range 110 {
		c.add(now, "outage", fmt.Sprint(i), "test", "test", "", model.ApplicationInfo{}, time.Minute)
	}
	pending := c.NoticesAfter(0)
	if len(pending) != 100 || pending[0].ID != 11 || pending[99].ID != 110 || c.LastID() != 110 {
		t.Fatal("native history lost its sequence at eviction")
	}
	tail := c.NoticesAfter(109)
	if len(tail) != 1 || tail[0] != pending[99] || len(c.NoticesAfter(110)) != 0 {
		t.Fatal("failed to resume at last delivered event")
	}
}

func TestNoticeResetBetweenPolls(t *testing.T) {
	c := New()
	now := time.Now()
	c.Outage(now, "private.invalid")
	old := c.NoticesAfter(0)
	c.Reset()
	c.Recovered(now)
	c.Outage(now, "second.invalid")
	fresh := c.NoticesAfter(0)
	if len(old) != 1 || len(fresh) != 1 || old[0].ID == fresh[0].ID || fresh[0].Kind != "outage" {
		t.Fatal("profile boundary lost between two non-empty polls")
	}
	c.Revoked(now)
	c.Revoked(now)
	revoked := c.NoticesAfter(0)
	if len(revoked) != 2 || revoked[1].Kind != "revoked" {
		t.Fatal("revocation must have its own cooldown")
	}
}

func TestNoticeCursorSurvivesOutOfOrderExpiration(t *testing.T) {
	c := New()
	now := time.Now()
	for i, at := range []time.Time{now, now.Add(-Retention), now} {
		c.add(at, "outage", fmt.Sprint(i), "test", "test", "", model.ApplicationInfo{}, time.Minute)
	}
	all := c.NoticesAfter(0)
	tail := c.NoticesAfter(1)
	if len(all) != 2 || all[0].ID != 1 || all[1].ID != 3 || len(tail) != 1 || tail[0].ID != 3 {
		t.Fatal("expiry renumbered a delivered event")
	}
}

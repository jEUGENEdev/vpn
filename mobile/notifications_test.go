package mobile

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
)

func TestNotificationSnapshotExcludesDiagnostics(t *testing.T) {
	const private = "private.invalid 192.0.2.1 2001:db8::1 /private/app SecretApp marker-login http://127.0.0.1/#token=marker"
	p := &idleService{catalogueError: errors.New(private)}
	if _, err := Start(t.TempDir(), p); err != nil {
		t.Fatal(err)
	}
	defer Stop()
	current.Load().c.SetDeviceName("marker-login")
	app := model.ApplicationInfo{ID: "private-id", Name: "SecretApp", Path: "/private/app", Platform: "android"}
	now := time.Now()
	current.Load().c.Events.ConnectionOutage(now, private, "private.invalid", app)
	current.Load().c.Events.ConnectionRecovered(now.Add(time.Second), "192.0.2.1", app)
	current.Load().c.Events.NewApplication(now, app, "2001:db8::1")
	current.Load().c.Events.DirectUnavailable(now.Add(6*time.Minute), "private.invalid", app)
	raw := NotificationSnapshot(false, 0)
	for _, marker := range []string{"private.invalid", "192.0.2.1", "2001:db8::1", "/private/app", "SecretApp", "marker-login", "http://", "marker", "private-id"} {
		if strings.Contains(raw, marker) {
			t.Fatal("private marker in notification snapshot")
		}
		if !strings.Contains(Snapshot(), marker) {
			t.Fatal("diagnostic missing from full snapshot")
		}
	}
	var state struct {
		Status string
		Tunnel bool
		Events []map[string]any
	}
	if json.Unmarshal([]byte(raw), &state) != nil || state.Status != "permission_required" || state.Tunnel || len(state.Events) != 4 {
		t.Fatal("incorrect protection status or missing events")
	}
	for i, kind := range []string{"outage", "recovered", "application", "suggestion"} {
		e := state.Events[i]
		if len(e) != 2 || e["id"] == nil || e["kind"] != kind {
			t.Fatal("unexpected event payload")
		}
	}
}

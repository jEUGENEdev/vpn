package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/client"
	"github.com/jEUGENEdev/vpn/internal/desktopcontrol"
	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

func TestDesktopReadTokenCannotChangePolicy(t *testing.T) {
	c, err := client.New(t.TempDir(), &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	h := desktopHandler(c, "public-status-token", "owner", http.NotFoundHandler())
	r := httptest.NewRequest("POST", "http://localhost/local/traffic-mode", strings.NewReader(`{"mode":"all"}`))
	r.Header.Set("Authorization", "Bearer public-status-token")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Errorf("ordinary local process changed policy: HTTP %d", w.Code)
	}
	if c.State().(map[string]any)["traffic_mode"] != "selective" {
		t.Fatal("read token granted device-wide VPN")
	}
}

func TestDesktopStatusPrivacy(t *testing.T) {
	dir := t.TempDir()
	config := client.Config{API: "https://profile.test", Profile: model.Profile{
		Login: "fixture-user", AccountID: "fixture-account", DeviceID: "fixture-device",
		Rules: []string{"private.test"},
	}}
	app := model.ApplicationInfo{ID: strings.Repeat("a", 64), Name: "Fixture", Path: "/private/fixture", Platform: "darwin"}
	for file, value := range map[string]any{
		"profile.json":      config,
		"applications.json": map[string]model.Application{app.ID: {ApplicationInfo: app, Decision: "pending"}},
	} {
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := client.New(dir, &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeviceName("fixture-machine")
	c.SetGuard(true)
	c.SetNetworkError(errors.New("failed /private/fixture on 192.0.2.1"))
	c.Events.ConnectionOutage(time.Now(), "private message", "event.test", app)
	path := filepath.Join(dir, "desktop-operator.json")
	old, err := writeOperatorSession(path)
	if err != nil {
		t.Fatal(err)
	}
	current, err := writeOperatorSession(path)
	if err != nil {
		t.Fatal(err)
	}
	bridge := desktopcontrol.New("shared", "control", nil, c.DesktopCommands("control"), nil)
	h := bridge.Public(desktopHandler(c, "shared", current.StatusToken, http.NotFoundHandler()))
	t.Run("owner", func(t *testing.T) {
		res := statusRequest(h, "Bearer "+current.StatusToken)
		if res.Code != http.StatusOK || res.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("owner status unavailable: HTTP %d", res.Code)
		}
		want, err := json.Marshal(c.State())
		if err != nil || strings.TrimSpace(res.Body.String()) != string(want) ||
			!strings.Contains(res.Body.String(), `"source":`) || !strings.Contains(res.Body.String(), config.Profile.Login) {
			t.Fatal("owner lost private profile or nested diagnostic events")
		}
	})
	for _, tc := range []struct {
		name, authorization string
		code                int
		want                string
	}{
		{"other-user", "Bearer shared", 200, `{"vpn_enabled":true,"tunnel":false,"guard":true,"power_transition":false,"power_error":"network_error"}`},
		{"prompt-only", "Bearer " + current.Token, 401, `{"error":"unauthorized"}`},
		{"admin-channel", "Bearer control", 401, `{"error":"unauthorized"}`},
		{"expired", "Bearer " + old.StatusToken, 401, `{"error":"unauthorized"}`},
		{"absent", "", 401, `{"error":"unauthorized"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := statusRequest(h, tc.authorization)
			var got, want map[string]any
			if res.Code != tc.code || res.Header().Get("Cache-Control") != "no-store" ||
				json.Unmarshal(res.Body.Bytes(), &got) != nil || json.Unmarshal([]byte(tc.want), &want) != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("status outside allowed schema: HTTP %d, fields=%d, includes login=%t, applications=%t, nested source=%t, raw error=%t",
					res.Code, len(got), got["login"] != nil, got["applications"] != nil, strings.Contains(res.Body.String(), `"source":`), strings.Contains(res.Body.String(), "192.0.2.1"))
			}
		})
	}

	for _, first := range []string{"shared", current.StatusToken} {
		req := httptest.NewRequest(http.MethodGet, "/local/state", nil)
		req.Header.Add("Authorization", "Bearer "+first)
		req.Header.Add("Authorization", "Bearer "+old.StatusToken)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatal("ambiguous read credentials accepted")
		}
	}
	for _, auth := range []string{"Bearer ", "Bearer " + current.StatusToken} {
		headless := desktopHandler(c, "shared", "", http.NotFoundHandler())
		if statusRequest(headless, auth).Code != http.StatusUnauthorized {
			t.Fatal("installation without operator accepted a private read")
		}
	}
	for _, path := range []string{"/local/vpn", "/local/control/settings/vpn", "/local/control/request"} {
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"enabled":false,"confirm":true}`))
		r.Header.Set("Authorization", "Bearer "+current.StatusToken)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if (w.Code != 401 && w.Code != 403) || !c.VPNEnabled() {
			t.Fatal("read token accepted on command path")
		}
	}
}

func statusRequest(h http.Handler, authorization string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/local/state", nil)
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestDesktopCommandsDoNotReturnDiagnostics(t *testing.T) {
	c, err := client.New(t.TempDir(), &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeviceName("fixture-machine")
	h := c.DesktopCommands("control")
	if statusRequest(h, "Bearer control").Code != http.StatusMethodNotAllowed {
		t.Fatal("command handler served private status")
	}
	for _, tc := range []struct{ path, body string }{
		{"/local/traffic-mode", `{"mode":"selective"}`},
		{"/local/vpn", `{"enabled":true}`},
		{"/local/secondary-vpn", `{"remove":true,"confirm":true}`},
		{"/local/vpn", `{"enabled":false,"confirm":true}`},
		{"/local/logout", `{"confirm":true}`},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer control")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"ok":true}` {
			t.Fatalf("command %s returned more than an acknowledgement or failed: HTTP %d", tc.path, w.Code)
		}
	}
}

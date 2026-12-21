package client

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

func postLogout(c *Client, token, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/local/logout", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	c.Handler("local", http.NotFoundHandler()).ServeHTTP(w, r)
	return w
}

func TestLogoutRequiresConfirmationAndExplicitOff(t *testing.T) {
	c := testTrafficClient(t)
	c.config.Profile = model.Profile{AccountID: "previous", Token: secure.Token(), Rules: []string{"protected.example"}}
	const confirm = `{"confirm":true}`
	if postLogout(c, "other", confirm).Code != 401 || postLogout(c, "local", confirm).Code != 400 ||
		c.routeLocked("protected.example", "") != policy.Block || c.config.Profile.Token == "" {
		t.Fatal("logout bypassed local authorization or explicit VPN off")
	}
	c.SetNetworkController(networkStub{apply: func(bool) error { return ErrNetworkRestart }})
	if err := c.SetVPNEnabled(false); err != nil {
		t.Fatal(err)
	}
	if postLogout(c, "local", confirm).Code != 400 || c.config.Profile.Token == "" {
		t.Fatal("logout accepted during a service restart")
	}
	c.powerPending = false
	for _, body := range []string{`{}`, `{"confirm":false}`, `{"confirm":"true"}`} {
		if postLogout(c, "local", body).Code != 400 || c.config.Profile.Token == "" {
			t.Fatal("missing or invalid confirmation erased credentials")
		}
	}
	if w := postLogout(c, "local", confirm); w.Code != 200 {
		t.Fatalf("confirmed logout after VPN off: %d %s", w.Code, w.Body)
	}
}

func TestLogoutClearsLocalStateAcrossRestartAndAccountChange(t *testing.T) {
	c := testTrafficClient(t)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("local logout contacted the server")
		w.WriteHeader(500)
	}))
	defer api.Close()
	c.config = Config{
		API: api.URL, Pin: secure.Token(), BootstrapKey: secure.Token(), TrafficMode: TrafficDual, Secondary: transport.SecondaryURI(secondaryLink()),
		Profile: model.Profile{AccountID: "old", Login: "old-login", DeviceID: "old-device", Token: secure.Token(),
			UUID: secure.UUID(), AppUUID: secure.UUID(), Rules: []string{"old.example"}, Revision: 12},
		Pinned: []string{"unsaved.example"},
	}
	c.http = api.Client()
	if err := c.SetVPNEnabled(false); err != nil {
		t.Fatal(err)
	}
	app := testApp("a")
	c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "trusted", SyncPending: true, Target: "old.example"}
	if err := c.saveApplications(c.apps); err != nil {
		t.Fatal(err)
	}
	c.devices = []model.Device{{ID: "old-device"}}
	c.requests = []model.Request{{Target: "request.example", DirectFailed: true}}
	c.lastSync, c.syncPending, c.policySyncError = time.Now(), true, "old error"
	c.pending["old.example"], c.sent["old.example"], c.resolved["old.example"] = time.Now(), time.Now(), time.Now()
	c.dismissed["old.example"] = true
	c.observed["old.example"] = &observation{}
	c.Events.Outage(time.Now(), "old event")
	conn, peer := net.Pipe()
	defer peer.Close()
	c.active[conn] = activeFlow{Route: policy.Direct}
	epoch := c.routeEpoch
	w := postLogout(c, "local", `{"confirm":true}`)
	if w.Code != 200 {
		t.Fatalf("logout failed: %d %s", w.Code, w.Body)
	}
	var state map[string]any
	if json.Unmarshal(w.Body.Bytes(), &state) != nil || state["account_id"] != "" || state["server"] != "" ||
		state["secondary_configured"] != false || state["auth_required"] != false || state["vpn_enabled"] != false || state["traffic_mode"] != TrafficSelective {
		t.Fatal("logout did not return the unbound client state")
	}
	if c.routeEpoch == epoch || len(c.active) != 0 || len(c.requests)+len(c.devices)+len(c.pending)+len(c.sent)+len(c.resolved)+len(c.dismissed)+len(c.observed)+len(c.Events.List()) != 0 ||
		!c.lastSync.IsZero() || c.syncPending || c.policySyncError != "" {
		t.Fatal("old flows, account data or history survived logout")
	}
	check := func(client *Client) {
		t.Helper()
		if !reflect.DeepEqual(client.config, Config{Disabled: true}) || client.http != nil || len(client.apps) != 0 {
			t.Fatal("old server, credentials or application decisions survived logout")
		}
	}
	check(c)
	c.Close()
	fresh, err := New(c.dir, &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	check(fresh)
	bootstrap, key := secure.Token(), "lnv_"+secure.Token()
	newAPI := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data map[string]any
		if r.URL.Path != "/api/login" || r.Header.Get("Authorization") != "" || r.Header.Get("X-LineVPN-Profile") != bootstrap ||
			json.NewDecoder(r.Body).Decode(&data) != nil || data["access_key"] != key || data["device_id"] != nil {
			t.Error("new login used old credentials or device binding")
			w.WriteHeader(400)
			return
		}
		json.NewEncoder(w).Encode(model.Profile{AccountID: "other", Token: secure.Token(), Revision: 1})
	}))
	defer newAPI.Close()
	if err = fresh.SetBootstrap("linevpn://" + newAPI.Listener.Addr().String() + "?pin=" + secure.Pin(newAPI.Certificate()) + "&access=" + bootstrap); err != nil {
		t.Fatal(err)
	}
	if _, err = fresh.Auth(context.Background(), "login", map[string]any{"access_key": key}); err != nil {
		t.Fatal(err)
	}
	if fresh.config.Profile.AccountID != "other" || len(fresh.effectiveRules()) != 0 || fresh.pendingPolicyCountLocked() != 0 {
		t.Fatal("previous policy crossed accounts")
	}
}

func TestLogoutRevokedProfileAndAndroidInventory(t *testing.T) {
	c := testTrafficClient(t)
	c.config = Config{Disabled: true, Profile: model.Profile{AccountID: "revoked"}, BootstrapKey: secure.Token()}
	c.status = "auth_required"
	app := testApp("a")
	app.Platform, app.Path = "android", "example.browser"
	c.appInventory = map[string]bool{app.ID: true}
	c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "trusted", SyncConfirmed: true, Target: "old.example"}
	c.SetGuard(true)
	c.SetTunnel(true)
	if _, err := c.Action(context.Background(), "logout", map[string]any{"confirm": true}); err != nil {
		t.Fatal(err)
	}
	if !c.guard || !c.tunnel || c.apps[app.ID] != (model.Application{ApplicationInfo: app, Decision: "pending"}) {
		t.Fatal("logout changed lockdown or retained a previous app grant")
	}
	if c.State().(map[string]any)["auth_required"] != false || c.config.BootstrapKey != "" {
		t.Fatal("revoked profile still bound")
	}
}

func TestLogoutStorageFailureKeepsBinding(t *testing.T) {
	for _, file := range []string{"profile.json", "applications.json"} {
		t.Run(file, func(t *testing.T) {
			c := testTrafficClient(t)
			c.config = Config{Disabled: true, Profile: model.Profile{AccountID: "old", Token: secure.Token()}}
			app := testApp("a")
			c.apps[app.ID] = model.Application{ApplicationInfo: app, Decision: "trusted"}
			if err := os.Mkdir(filepath.Join(c.dir, file), 0700); err != nil {
				t.Fatal(err)
			}
			if postLogout(c, "local", `{"confirm":true}`).Code == 200 || c.config.Profile.Token == "" || c.apps[app.ID].Decision != "trusted" {
				t.Fatal("failed persistence published a partial logout")
			}
		})
	}
}

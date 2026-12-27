package desktopcontrol

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/secure"
)

func TestSettingsGrantScopeAndServiceRestart(t *testing.T) {
	b, calls := makeBridge(t)
	now := time.Now().Truncate(time.Second)
	b.now = func() time.Time { return now }
	dir := t.TempDir()
	first, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	first.Listener.Close()
	b.settingsKey = first.SettingsKey
	h := b.Public(http.NotFoundHandler())
	req := doRequest(h, "POST", "/local/control/request", "status-token", `{"action":"settings-session","data":{}}`)
	var ticket map[string]string
	if req.Code != 201 || json.Unmarshal(req.Body.Bytes(), &ticket) != nil {
		t.Fatal("session not staged")
	}
	if b.SettingsReviewPending() {
		t.Fatal("unprivileged proposal delayed recovery")
	}
	path := settingsPrefix + "traffic-mode"
	for _, token := range []string{"status-token", "private-token", ticket["id"], ticket["receipt"]} {
		if doRequest(h, "POST", path, token, "{}").Code != 401 {
			t.Fatal("unapproved settings request")
		}
	}
	var review map[string]string
	r := doRequest(b.Privileged(), "GET", "/review?id="+ticket["id"], "private-token", "")
	if json.Unmarshal(r.Body.Bytes(), &review) != nil || !strings.Contains(review["summary"], "12 часов") {
		t.Fatal("scope missing from approval")
	}
	if !b.SettingsReviewPending() {
		t.Fatal("settings review could be interrupted")
	}
	body, _ := json.Marshal(map[string]string{"digest": review["digest"]})
	r = doRequest(b.Privileged(), "POST", "/commit?id="+ticket["id"], "private-token", string(body))
	if r.Code != 200 || strings.Contains(r.Body.String(), "token") {
		t.Fatal("grant leaked to helper")
	}
	if !b.SettingsReviewPending() {
		t.Fatal("lost uncollected grant")
	}
	if doRequest(h, "GET", "/local/control/result/"+ticket["id"], "status-token", "").Code != 404 {
		t.Fatal("grant leaked to status reader")
	}
	r = doRequest(h, "GET", "/local/control/result/"+ticket["id"], ticket["receipt"], "")
	var result struct {
		Body struct {
			Token   string
			Expires int64 `json:"expires_at"`
		}
	}
	if json.Unmarshal(r.Body.Bytes(), &result) != nil || result.Body.Expires != now.Add(settingsLifetime).Unix() {
		t.Fatal("no approved grant")
	}
	if b.SettingsReviewPending() {
		t.Fatal("collected grant still delayed recovery")
	}
	token := result.Body.Token
	for _, action := range []string{"applications", "rules", "dismiss", "vpn", "traffic-mode", "applications/add"} {
		if doRequest(h, "POST", settingsPrefix+action, token, "{}").Code != 200 {
			t.Fatal("grant rejected", action)
		}
	}
	for _, action := range []string{"bootstrap", "secondary-vpn", "login", "logout", "register", "pair/claim", "access-key/rotate", "pair", "revoke", "settings-session", "../vpn"} {
		if doRequest(h, "POST", settingsPrefix+action, token, "{}").Code != 403 {
			t.Fatal("grant authorized account or unknown command", action)
		}
	}
	if doRequest(h, "GET", path, token, "").Code != 405 || calls.Load() != 6 {
		t.Fatal("unexpected delegated execution")
	}
	second, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Listener.Close()
	b.settingsKey = second.SettingsKey
	if doRequest(h, "POST", path, token, "{}").Code != 200 {
		t.Fatal("network restart lost settings session")
	}
	modified := []byte(token)
	if modified[0] == 'A' {
		modified[0] = 'B'
	} else {
		modified[0] = 'A'
	}
	if doRequest(h, "POST", path, string(modified), "{}").Code != 401 {
		t.Fatal("invalid grant accepted")
	}
	now = now.Add(settingsLifetime)
	if doRequest(h, "POST", path, token, "{}").Code != 401 {
		t.Fatal("expired grant accepted")
	}
	now = now.Add(-settingsLifetime)
	b.settingsKey, err = loadSettingsKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if doRequest(h, "POST", path, token, "{}").Code != 401 || calls.Load() != 7 {
		t.Fatal("grant accepted after reinstall")
	}
}

func TestSecondaryVPNConfirmation(t *testing.T) {
	id, key := secure.UUID(), secure.Token()
	uri := "vless://" + id + "@1.1.1.1:443?security=reality&type=xhttp&pbk=" + key + "&sni=example.com&sid=1234&path=%2Fsecret"
	raw, _ := json.Marshal(map[string]any{"uri": uri, "confirm": true})
	s, err := Description("secondary-vpn", raw, "https://vpn.example", nil)
	if err != nil || !strings.Contains(s, "1.1.1.1:443") || strings.Contains(s, id) || strings.Contains(s, key) || strings.Contains(s, "secret") {
		t.Fatal("confirmation must name the new endpoint without revealing the profile", err)
	}
	if _, err := Description("secondary-vpn", []byte(`{"uri":"invalid","confirm":true}`), "", nil); err == nil {
		t.Fatal("invalid import accepted")
	}
	if _, err := Description("traffic-mode", []byte(`{"mode":"dual"}`), "", nil); err != nil {
		t.Fatal(err)
	}
}

func TestCompanionConfirmationShowsBothEndpointsAndSelectedExecutable(t *testing.T) {
	id := strings.Repeat("a", 64)
	raw, _ := json.Marshal(map[string]any{"confirm": true, "app_id": id, "port": 1080, "endpoint": "1.1.1.1:443"})
	s, err := Description("secondary-vpn", raw, "https://vpn.example", func(selected string) string {
		if selected != id {
			t.Fatal("displayed wrong process")
		}
		return "/fixture/backend"
	})
	if err != nil || !strings.Contains(s, "127.0.0.1:1080") || !strings.Contains(s, "1.1.1.1:443") || !strings.Contains(s, "/fixture/backend") || !strings.Contains(s, id) {
		t.Fatal("missing confirmation target", err)
	}
}

func TestVPNAdapterConfirmation(t *testing.T) {
	id := strings.Repeat("a", 64)
	adapter := map[string]any{"name": "utun7", "id": strings.Repeat("b", 64)}
	fields := map[string]any{"confirm": true, "app_id": id, "adapter": adapter, "endpoint": "1.1.1.1:443"}
	describe := func() (string, error) {
		raw, _ := json.Marshal(fields)
		return Description("secondary-vpn", raw, "https://vpn.example", func(string) string { return "/fixture/backend" })
	}
	s, err := describe()
	if err != nil || !strings.Contains(s, "utun7") || !strings.Contains(s, "1.1.1.1:443") || !strings.Contains(s, "/fixture/backend") || !strings.Contains(s, id) || strings.Contains(s, "SOCKS5") {
		t.Fatal("expected approval of a running VPN adapter without a proxy or imported profile", err)
	}
	for key, extra := range map[string]any{"port": 1080, "uri": "vless://invalid", "other": true} {
		fields[key] = extra
		if _, err := describe(); err == nil {
			t.Fatal("accepted ambiguous second VPN", key)
		}
		delete(fields, key)
	}
	for _, name := range []string{"", "utun7\nother", "utun\u202e7", " utun7"} {
		adapter["name"] = name
		if _, err := describe(); err == nil {
			t.Fatal("accepted ambiguous adapter name", name)
		}
	}
}

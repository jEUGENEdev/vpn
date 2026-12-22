package client

import (
	"encoding/json"
	"errors"
	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/server"
	"io"
	"net/http"
	"strings"
)

// DesktopHealth is a separate allowlist. Do not copy State or forward raw
// errors here: both may contain profile data and nested connection events.
func (c *Client) DesktopHealth() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	powerError := ""
	if c.networkErrorLocked() != "" {
		powerError = "network_error"
	}
	return map[string]any{
		"vpn_enabled": !c.config.Disabled, "tunnel": c.tunnel, "guard": c.guard,
		"power_transition": c.powerPending, "power_error": powerError,
	}
}

func (c *Client) Handler(token string, static http.Handler) http.Handler {
	return c.localHandler(token, static, false)
}

// DesktopCommands executes reviewed actions. A settings grant or a receipt
// does not entitle its holder to a state snapshot or a server sync response.
func (c *Client) DesktopCommands(token string) http.Handler {
	return c.localHandler(token, http.NotFoundHandler(), true)
}

func (c *Client) localHandler(token string, static http.Handler, commandsOnly bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if !strings.HasPrefix(r.URL.Path, "/local/") {
			static.ServeHTTP(w, r)
			return
		}
		if token == "" || len(r.Header.Values("Authorization")) != 1 || !secure.Equal(r.Header.Get("Authorization"), "Bearer "+token) {
			server.JSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		if !commandsOnly && r.URL.Path == "/local/state" && r.Method == "GET" {
			server.JSON(w, 200, c.State())
			return
		}
		if r.Method != "POST" {
			http.Error(w, "method not allowed", 405)
			return
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 32768))
		if e != nil {
			http.Error(w, "body too large", 413)
			return
		}
		var data map[string]any
		if e = json.Unmarshal(raw, &data); e != nil {
			http.Error(w, "invalid JSON", 400)
			return
		}
		action := strings.TrimPrefix(r.URL.Path, "/local/")
		var out any
		switch action {
		case "bootstrap":
			uri, _ := data["uri"].(string)
			e = c.SetBootstrap(uri)
			out = map[string]bool{"ok": e == nil}
		case "login", "register", "pair/claim":
			out, e = c.Auth(r.Context(), action, data)
		case "applications/add":
			if name, ok := data["package"].(string); ok {
				out, e = c.addAndroidPackage(name)
				break
			}
			var info model.ApplicationInfo
			if e = json.Unmarshal(raw, &info); e == nil {
				out, e = c.addDesktopApplication(info)
			}
		case "logout", "rules", "dismiss", "pair", "revoke", "applications", "vpn", "traffic-mode", "secondary-vpn", "access-key/rotate":
			out, e = c.Action(r.Context(), action, data)
		default:
			e = errors.New("unknown action")
		}
		if commandsOnly {
			switch action {
			case "vpn", "traffic-mode", "secondary-vpn", "logout", "rules", "dismiss", "applications", "applications/add":
				if e != nil {
					server.JSON(w, 400, map[string]string{"error": "Не удалось применить настройку VPN"})
					return
				}
				ack := map[string]any{"ok": true}
				if result, ok := out.(map[string]any); ok && result["pending"] == true {
					ack["pending"] = true
					ack["message"] = "Решение сохранено на устройстве. Ожидается подтверждение сервера."
				}
				out = ack
			}
		}
		if e != nil {
			server.JSON(w, 400, map[string]string{"error": e.Error()})
			return
		}
		server.JSON(w, 200, out)
	})
}

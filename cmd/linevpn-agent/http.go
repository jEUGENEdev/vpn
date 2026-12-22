package main

import (
	"net/http"
	"strings"

	"github.com/jEUGENEdev/vpn/internal/client"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/server"
)

// Neither read credential may reach the local mutation API. Only the current
// installation owner's credential is accepted by the full state handler.
func desktopHandler(c *client.Client, publicToken, ownerToken string, static http.Handler) http.Handler {
	private := c.Handler(ownerToken, static)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/local/") {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			if r.Method != http.MethodGet || r.URL.Path != "/local/state" {
				server.JSON(w, http.StatusForbidden, map[string]string{"error": "Для изменения настроек откройте приложение «Сеть»"})
				return
			}
			if publicToken != "" && len(r.Header.Values("Authorization")) == 1 && secure.Equal(r.Header.Get("Authorization"), "Bearer "+publicToken) {
				server.JSON(w, http.StatusOK, c.DesktopHealth())
				return
			}
		}
		private.ServeHTTP(w, r)
	})
}

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestQUICListenerConfiguration(t *testing.T) {
	const defaults = `"public_ip":"8.8.8.8","address":":8443","transport":{"listen":"0.0.0.0","port":443,"path":"/test"}`
	key := strings.Repeat("a3", 32)
	for _, tc := range []struct {
		name, extra string
		valid       bool
	}{
		{"legacy", "", true},
		{"enabled", `,"quic_enabled":true`, true},
		{"ssh", `,"quic_enabled":true,"quic_ssh_key_hash":"` + key + `"`, true},
		{"disabled", `,"quic_enabled":false,"quic_ssh_key_hash":"` + key + `"`, true},
		{"plain key", `,"quic_enabled":true,"quic_ssh_key_hash":"example"`, false},
		{"uppercase", `,"quic_enabled":true,"quic_ssh_key_hash":"` + strings.ToUpper(key) + `"`, false},
		{"not hex", `,"quic_enabled":true,"quic_ssh_key_hash":"` + strings.Repeat("g", 64) + `"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg Config
			if err := json.Unmarshal([]byte("{"+defaults+tc.extra+"}"), &cfg); err != nil {
				t.Fatal(err)
			}
			if err := cfg.Validate(); (err == nil) != tc.valid {
				t.Fatalf("validation error = %v, want valid = %t", err, tc.valid)
			}
		})
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Address = "127.0.0.1:8443" },
		func(c *Config) { c.AdminAddress = "127.0.0.1:22" },
		func(c *Config) { c.PublicIP = "2606:4700:4700::1111" },
		func(c *Config) { c.Transport.Listen = "::" },
		func(c *Config) { c.Transport.Listen = "127.0.0.1" },
	} {
		var cfg Config
		if err := json.Unmarshal([]byte("{"+defaults+`,"quic_enabled":true}`), &cfg); err != nil {
			t.Fatal(err)
		}
		change(&cfg)
		if cfg.Validate() == nil {
			t.Error("exposed a nonstandard listener on UDP/443")
		}
	}
}

func TestPublicListenerNeverServesAdministration(t *testing.T) {
	f := newAuthFixture(t)
	admins, attempts := len(f.s.admins), len(f.s.attempts)
	for _, path := range []string{"/api/admin/login", "/api/admin/accounts", "/api/admin/bootstrap", "/api/admin/bootstrap/rotate", "/api/admin/account", "/api/admin/revoke", "/api/admin/logout", "/api/admin/access-key"} {
		for _, method := range []string{"GET", "POST"} {
			r := httptest.NewRequest(method, path, strings.NewReader(`{"password":"admin-password-very-long"}`))
			r.RemoteAddr = "127.0.0.1:1234"
			r.Host = "localhost:8444"
			r.Header.Set("X-Forwarded-For", "127.0.0.1")
			w := httptest.NewRecorder()
			f.s.Handler(nil).ServeHTTP(w, r)
			if w.Code != http.StatusNotFound {
				t.Fatalf("public %s %s: got %d", method, path, w.Code)
			}
		}
	}
	if len(f.s.admins) != admins || len(f.s.attempts) != attempts {
		t.Fatal("public listener reached admin authentication")
	}
}

// Test-only composition lets lifecycle tests use both isolated listeners.
func testServerHandler(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/admin/") {
			s.AdminHandler(nil).ServeHTTP(w, r)
		} else {
			s.Handler(nil).ServeHTTP(w, r)
		}
	})
}

func TestAdminListenAddressMustBeLoopback(t *testing.T) {
	c := Config{PublicIP: "8.8.8.8"}
	c.Transport.Port = 443
	c.Transport.Path = "/test"
	for _, address := range []string{"", "127.0.0.1:8444", "[::1]:8444"} {
		c.AdminAddress = address
		if err := c.Validate(); err != nil {
			t.Fatal(address, err)
		}
	}
	for _, address := range []string{":8444", "0.0.0.0:8444", "[::]:8444", "8.8.8.8:8444", "localhost:8444", "127.0.0.1:0"} {
		c.AdminAddress = address
		if c.Validate() == nil {
			t.Fatal("accepted public/ambiguous admin address", address)
		}
	}
}

func TestAdminLoginRateLimitAndCrossOrigin(t *testing.T) {
	f := newAuthFixture(t)
	h := f.s.AdminHandler(nil)
	for i := 0; i < 9; i++ {
		r := httptest.NewRequest("POST", "/api/admin/login", strings.NewReader(`{"password":"wrong"}`))
		r.RemoteAddr = "127.0.0.1:4321"
		r.Header.Set("X-Forwarded-For", "8.8.8.8")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		want := 401
		if i == 8 {
			want = 429
		}
		if w.Code != want {
			t.Fatal(i, w.Code)
		}
	}
	r := httptest.NewRequest("POST", "/api/admin/login", strings.NewReader(`{"password":"admin-password-very-long"}`))
	r.Header.Set("Origin", "https://attacker.invalid")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("cross-origin login accepted: %d", w.Code)
	}
}

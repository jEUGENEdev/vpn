package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/jEUGENEdev/vpn/internal/secure"
	"golang.org/x/crypto/bcrypt"
)

func TestServerFlagsPreserveIdentity(t *testing.T) {
	for _, field := range []string{"public_admin", "quic_enabled"} {
		t.Run(field, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "server.json")
			original := []byte(`{"address":":8443","public_ip":"8.8.8.8","database":"/var/lib/linevpn/server.db","admin_address":"127.0.0.1:8444","transport":{"listen":"0.0.0.0","port":443,"path":"/unchanged","private_key":"synthetic-key"},"future_field":{"retain":true}}`)
			if err := os.WriteFile(path, original, 0600); err != nil {
				t.Fatal(err)
			}
			var before map[string]any
			if err := json.Unmarshal(original, &before); err != nil {
				t.Fatal(err)
			}
			for _, enabled := range []bool{true, false} {
				changed, err := setServerFlag(path, field, enabled)
				if err != nil || !changed {
					t.Fatal("configuration update failed", changed, err)
				}
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var after map[string]any
				if err := json.Unmarshal(raw, &after); err != nil {
					t.Fatal(err)
				}
				if after[field] != enabled {
					t.Fatal("wrong server setting")
				}
				delete(after, field)
				if !reflect.DeepEqual(before, after) {
					t.Fatal("configuration update changed server identity or unrelated fields")
				}
				if changed, err := setServerFlag(path, field, enabled); err != nil || changed {
					t.Fatal("configuration update is not idempotent", err)
				}
			}
		})
	}
}

func TestPublicAdminConfigurationRejectsInvalidInputWithoutWriting(t *testing.T) {
	for _, raw := range []string{`null`, `{`, `{"public_ip":"127.0.0.1"}`} {
		path := filepath.Join(t.TempDir(), "server.json")
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if changed, err := setServerFlag(path, "public_admin", true); err == nil || changed {
			t.Fatal("invalid configuration accepted")
		}
		after, err := os.ReadFile(path)
		if err != nil || string(after) != raw {
			t.Fatal("invalid configuration was modified", err)
		}
	}
}

func TestEnsureAdminPasswordFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "admin-password")
	password := secure.Token()
	apply := func(input string, wantChange, wantError bool) {
		t.Helper()
		changed, err := ensureAdminPassword(path, input)
		if changed != wantChange || (err != nil) != wantError {
			t.Fatalf("unexpected result: changed=%v err=%v", changed, err)
		}
	}
	write := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	unchanged := func(want []byte) {
		t.Helper()
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("administrator credential was modified")
		}
	}

	apply("", false, true)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("missing password created a credential")
	}
	corrupt := []byte("$2b$broken" + password)
	write(corrupt)
	apply("", false, true)
	unchanged(corrupt)
	apply(password, true, false)
	hash, err := os.ReadFile(path)
	if err != nil || bcrypt.CompareHashAndPassword(hash, []byte(password)) != nil {
		t.Fatal("explicit password did not repair the credential")
	}
	withNewline := append(hash, '\r', '\n')
	write(withNewline)
	apply(password, false, false)
	apply("", false, false)
	apply(password+"\n", false, true)
	unchanged(withNewline)
}

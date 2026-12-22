package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func runKeygenAt(t *testing.T, dir, ip string, args ...string) error {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestKeygenProcess$", "--", "-dir", dir, "-ip", ip}, args...)...)
	cmd.Env = append(os.Environ(), "LINEVPN_KEYGEN_TEST_PROCESS=1")
	return cmd.Run()
}
func mustRead(t *testing.T, dir, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestRenewalRejectsIPDrift(t *testing.T) {
	dir := t.TempDir()
	if err := runKeygenAt(t, dir, "8.8.8.8"); err != nil {
		t.Fatal(err)
	}
	before := mustRead(t, dir, "api-cert.pem")
	for _, flag := range []string{"-renew", "-ensure-admin-san"} {
		if err := runKeygenAt(t, dir, "1.1.1.1", flag); err == nil {
			t.Errorf("%s unexpectedly accepted server IP drift", flag)
		}
		if !bytes.Equal(mustRead(t, dir, "api-cert.pem"), before) {
			t.Errorf("%s updated the active certificate without updating server.json", flag)
		}
	}
}

func TestStageAddressChangeOffline(t *testing.T) {
	for _, tc := range []struct{ from, to, listen string }{
		{"8.8.8.8", "2606:4700:4700::1111", "::"},
		{"2606:4700:4700::1111", "8.8.8.8", "0.0.0.0"},
	} {
		t.Run(tc.listen, func(t *testing.T) {
			root := t.TempDir()
			live, dest := filepath.Join(root, "live"), filepath.Join(root, "next")
			if err := runKeygenAt(t, live, tc.from); err != nil {
				t.Fatal(err)
			}
			raw, cfg, _, old, err := installedIdentity(live)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]any
			if err = json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			fields["future_field"] = true
			fields["public_admin"] = true
			fields["transport"].(map[string]any)["future_setting"] = "keep"
			raw, err = json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			if err = secure.Save(filepath.Join(live, "server.json"), raw); err != nil {
				t.Fatal(err)
			}
			before := map[string][]byte{"server.json": raw, "api-cert.pem": mustRead(t, live, "api-cert.pem"), "api-key.pem": mustRead(t, live, "api-key.pem")}
			unchanged := func() {
				t.Helper()
				for name, b := range before {
					if !bytes.Equal(b, mustRead(t, live, name)) {
						t.Fatal("modified live installation during staging")
					}
				}
			}
			for _, bad := range []string{"127.0.0.1", tc.from} {
				if err = stageIP(live, dest, bad, secure.Save); err == nil {
					t.Fatal("accepted invalid or unchanged address")
				}
			}
			writes := 0
			injected := errors.New("fixture write failure")
			err = stageIP(live, dest, tc.to, func(path string, data []byte) error {
				writes++
				if writes == 2 {
					return injected
				}
				return secure.Save(path, data)
			})
			if !errors.Is(err, injected) {
				t.Fatal("did not exercise partial staging")
			}
			if _, err = os.Stat(dest); !os.IsNotExist(err) {
				t.Fatal("incomplete staging directory left behind")
			}
			unchanged()
			if err = runKeygenAt(t, live, tc.to, "-stage-ip", dest); err != nil {
				t.Fatal(err)
			}
			if err = stageIP(live, dest, tc.to, secure.Save); err == nil {
				t.Fatal("overwrote prior stage")
			}
			unchanged()
			// Simulate the documented offline directory switch, then roll back.
			if err = secure.Save(filepath.Join(dest, "api-key.pem"), before["api-key.pem"]); err != nil {
				t.Fatal(err)
			}
			backup := filepath.Join(root, "previous")
			if err = os.Rename(live, backup); err != nil {
				t.Fatal(err)
			}
			if err = os.Rename(dest, live); err != nil {
				t.Fatal(err)
			}
			updated, next, _, cert, err := installedIdentity(live)
			if err != nil {
				t.Fatal(err)
			}
			if next.PublicIP != tc.to || next.Transport.Listen != tc.listen || !next.PublicAdmin || next.Transport.PrivateKey != cfg.Transport.PrivateKey || next.Transport.PublicKey != cfg.Transport.PublicKey || next.Transport.Path != cfg.Transport.Path {
				t.Fatal("inconsistent configuration after activation")
			}
			var retained map[string]any
			if json.Unmarshal(updated, &retained) != nil || retained["future_field"] != true || retained["transport"].(map[string]any)["future_setting"] != "keep" {
				t.Fatal("discarded unknown fields")
			}
			if secure.Pin(old) != secure.Pin(cert) || cert.VerifyHostname(tc.from) == nil || cert.VerifyHostname("127.0.0.1") != nil || cert.VerifyHostname("::1") != nil {
				t.Fatal("wrong SAN or changed TLS public key")
			}
			base, err := next.BootstrapBaseURI()
			if err != nil || base+"\n" != string(mustRead(t, live, "bootstrap.txt")) {
				t.Fatal("public identity does not match server export")
			}
			if err = runKeygenAt(t, live, tc.to, "-ensure-admin-san"); err != nil {
				t.Fatal(err)
			}
			if err = runKeygenAt(t, live, tc.to, "-renew"); err != nil {
				t.Fatal(err)
			}
			again, err := next.BootstrapBaseURI()
			if err != nil || again != base {
				t.Fatal("ordinary renewal changed public profile")
			}
			if err = os.Rename(live, dest); err != nil {
				t.Fatal(err)
			}
			if err = os.Rename(backup, live); err != nil {
				t.Fatal(err)
			}
			unchanged()
		})
	}
}

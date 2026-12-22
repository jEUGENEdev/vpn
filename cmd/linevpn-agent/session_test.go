package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/jEUGENEdev/vpn/internal/client"
	"github.com/jEUGENEdev/vpn/internal/desktopcontrol"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

func TestDesktopSessionFilesAndReadiness(t *testing.T) {
	dir := t.TempDir()
	if err := stateDirectoryPermissions(dir); err != nil {
		t.Fatal(err)
	}
	channel, err := desktopcontrol.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Listener.Close()
	operatorFile := filepath.Join(dir, "desktop-operator.json")
	if err := os.WriteFile(operatorFile, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}
	owner, err := writeOperatorSession(operatorFile)
	if err != nil {
		t.Fatal(err)
	}
	// A stale link must never turn a private credential into a public one.
	if runtime.GOOS != "windows" {
		if err := os.Symlink(operatorFile, filepath.Join(dir, "ui-token")); err != nil {
			t.Fatal(err)
		}
	}
	shared, err := publishHealthSession(dir, channel.Credentials.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]os.FileMode{
		".": 0711, "ui-token": 0644, "ui-session.json": 0644, "desktop-operator.json": 0600,
		"control": 0700, "control/session.json": 0600, "control/settings.key": 0600,
	}
	if runtime.GOOS != "windows" {
		for path, mode := range files {
			info, err := os.Lstat(filepath.Join(dir, path))
			if err != nil || info.Mode().Perm() != mode || info.Mode()&os.ModeSymlink != 0 {
				t.Fatalf("unexpected session permissions for %s", path)
			}
		}
	}
	var private operatorCredentials
	raw, err := os.ReadFile(operatorFile)
	if err != nil || json.Unmarshal(raw, &private) != nil || private != owner ||
		len(owner.StatusToken) != 43 || owner.StatusToken == owner.Token || owner.StatusToken == shared {
		t.Fatal("invalid owner credentials")
	}
	var public map[string]string
	raw, err = os.ReadFile(filepath.Join(dir, "ui-session.json"))
	if err != nil || json.Unmarshal(raw, &public) != nil || len(public) != 1 || public["certificate"] != channel.Credentials.Certificate {
		t.Fatal("public session must only contain the service certificate")
	}
	c, err := client.New(dir, &transport.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetTunnel(true)
	c.SetGuard(true)
	h := desktopHandler(c, shared, owner.StatusToken, http.NotFoundHandler())
	server := &http.Server{Handler: h}
	defer server.Close()
	go server.Serve(channel.Listener)
	if err := checkService(t.Context(), dir, channel.Credentials.Address); err != nil {
		t.Fatal(err)
	}
	c.SetGuard(false)
	if checkService(t.Context(), dir, channel.Credentials.Address) == nil {
		t.Fatal("missing guard reported ready")
	}
}

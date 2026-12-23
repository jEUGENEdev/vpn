package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/secure"
)

func TestInitCreatesOnePrivateConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ssh.json")
	pin := secure.Token()
	args := []string{"-init", "-config", path, "-endpoint", "192.0.2.1:443", "-pin", pin}
	var out bytes.Buffer
	if err := run(args, &out); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatal("missing or non-private configuration", err)
	}
	raw, err := os.ReadFile(path)
	var cfg map[string]string
	if err != nil || json.Unmarshal(raw, &cfg) != nil || len(cfg) != 3 ||
		cfg["endpoint"] != args[4] || cfg["pin"] != pin || len(cfg["key"]) != 43 || cfg["key"] == pin {
		t.Fatal("invalid configuration")
	}
	if got, err := load(path); err != nil || got.Key != cfg["key"] || got.Pin != pin || got.Endpoint.String() != args[4] {
		t.Fatal("cannot read back the generated SSH proxy configuration")
	}
	if out.String() != secure.Hash(cfg["key"])+"\n" {
		t.Fatal("initialization must report only the key hash")
	}
	out.Reset()
	if err := run(args, &out); err == nil || out.Len() != 0 {
		t.Fatal("second initialization must fail without disclosing a value")
	}
	if saved, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, saved) {
		t.Fatal("existing configuration changed")
	}
}

func TestRefuseInvalidConfigurationWithoutEchoingInput(t *testing.T) {
	key, pin := secure.Token(), secure.Token()
	path := filepath.Join(t.TempDir(), "ssh.json")
	for _, tc := range [][3]string{
		{"example.org:443", pin, key}, {"127.0.0.1:0", pin, key}, {"0.0.0.0:443", pin, key},
		{"[2001:db8::1]:443", pin, key}, {"[fe80::1%lo]:443", pin, key}, {"127.0.0.1:443", "", key}, {"127.0.0.1:443", strings.Repeat("?", 43), key},
		{"127.0.0.1:443", pin, ""}, {"127.0.0.1:443", pin, key + "="},
	} {
		raw, _ := json.Marshal(map[string]string{"endpoint": tc[0], "pin": tc[1], "key": tc[2]})
		if err := secure.Save(path, raw); err != nil {
			t.Fatal(err)
		}
		_, err := load(path)
		if err == nil || strings.Contains(err.Error(), key) || strings.Contains(err.Error(), pin) {
			t.Fatal("invalid input accepted or sensitive data emitted")
		}
	}
}

func TestNoOverridesOrCredentialFlags(t *testing.T) {
	path, key := filepath.Join(t.TempDir(), "ssh.json"), secure.Token()
	for _, args := range [][]string{
		{"-config", path, "-key", key},
		{"-config", path, "-endpoint", "127.0.0.1:443"},
		{"-init", "-config", path, "-endpoint", "127.0.0.1:443", "-pin", key + "="},
	} {
		var out bytes.Buffer
		err := run(args, &out)
		if err == nil || strings.Contains(err.Error(), key) || out.Len() != 0 {
			t.Fatal("accepted invalid options or logged sensitive data")
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("invalid options should leave no file")
		}
	}
}

func TestProxyPreservesBytesAfterStdinEOF(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	const sent, reply = "client\x00\xff", "server\r\n\x00\xfe"
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- relay(client, strings.NewReader(sent), &out) }()
	data, err := io.ReadAll(server)
	if err != nil || string(data) != sent {
		t.Fatal("did not receive complete client stream", err)
	}
	if _, err := io.WriteString(server, reply); err != nil {
		t.Fatal(err)
	}
	server.Close()
	if err := <-done; err != nil || out.String() != reply {
		t.Fatal("lost response on stdin EOF or wrote unrelated bytes to stdout", err)
	}
}

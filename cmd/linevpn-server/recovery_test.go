//go:build linux

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/server"
	"github.com/jEUGENEdev/vpn/internal/store"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

func drillOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("recovery drill failed (%T)", err)
	}
}

func drillConfig(t *testing.T, dir string) server.Config {
	t.Helper()
	drillOK(t, os.Chmod(dir, 0700))
	reality, err := ecdh.X25519().GenerateKey(rand.Reader)
	drillOK(t, err)
	cfg := server.Config{
		Address: "127.0.0.1:8443", PublicIP: "8.8.8.8", Database: filepath.Join(dir, "server.db"),
		Cert: filepath.Join(dir, "api-cert.pem"), Key: filepath.Join(dir, "api-key.pem"),
		AdminPasswordFile: filepath.Join(dir, "admin-password"),
		Transport: transport.ServerOptions{
			Listen: "127.0.0.1", Port: 443, SNI: "example.invalid", Target: "example.invalid:443",
			ShortID: secure.Hash(secure.Token())[:16], Path: "/test",
			PublicKey:  base64.RawURLEncoding.EncodeToString(reality.PublicKey().Bytes()),
			PrivateKey: base64.RawURLEncoding.EncodeToString(reality.Bytes()),
		},
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	drillOK(t, err)
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	drillOK(t, err)
	drillOK(t, secure.Save(cfg.Key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})))
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP(cfg.PublicIP), net.ParseIP("127.0.0.1"), net.IPv6loopback},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	drillOK(t, err)
	drillOK(t, secure.Save(cfg.Cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	return cfg
}

func drillConfigFile(t *testing.T, cfg server.Config) string {
	t.Helper()
	path := filepath.Join(filepath.Dir(cfg.Database), "server.json")
	raw, err := json.Marshal(cfg)
	drillOK(t, err)
	drillOK(t, secure.Save(path, raw))
	return path
}

// Exercise only the offline command modes. No listeners or system services.
func drillCLI(path, mode string) error {
	args, flags := os.Args, flag.CommandLine
	defer func() { os.Args, flag.CommandLine = args, flags }()
	os.Args = []string{"linevpn-server", "-config", path, mode}
	flag.CommandLine = flag.NewFlagSet("linevpn-server", flag.PanicOnError)
	return run()
}

func TestRecoveryDrill(t *testing.T) {
	const accounts = 256
	src, dst := t.TempDir(), t.TempDir()
	live, target := drillConfig(t, src), drillConfig(t, dst)
	target.RequireRecovery = true
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	drillOK(t, secure.Save(filepath.Join(src, "backup.key"), key))
	pw, err := secure.AdminHash(secure.Token())
	drillOK(t, err)
	drillOK(t, secure.Save(target.AdminPasswordFile, pw))

	st, err := store.Initialize(live.Database)
	drillOK(t, err)
	defer st.Close()
	drillOK(t, st.Update(func(s *store.State) error {
		s.BootstrapKey = secure.Token()
		now := time.Now().UTC()
		for i := range accounts {
			id, dev := secure.UUID(), secure.UUID()
			s.Accounts[id] = store.Account{
				Account: model.Account{ID: id, Login: fmt.Sprintf("test-%03d", i), Status: "active", Created: now, Revision: 1},
				KeyHash: secure.Hash("lnv_" + secure.Token()),
			}
			s.Devices[dev] = store.Device{
				Device: model.Device{ID: dev, AccountID: id, Name: "test", Platform: "linux", Created: now, Expires: now.Add(time.Hour)},
				Hash:   secure.Hash(secure.Token()), Secret: secure.UUID(), AppSecret: secure.UUID(),
			}
		}
		return nil
	}))
	copyFile := func(from, to string) {
		t.Helper()
		data, err := os.ReadFile(from)
		drillOK(t, err)
		drillOK(t, secure.Save(to, data))
	}
	srcConfig := drillConfigFile(t, live)
	// Deliver the signal to this test process only. No systemd or listeners.
	func() {
		stop := watchBackups(st, live, srcConfig)
		defer stop()
		drillOK(t, syscall.Kill(os.Getpid(), syscall.SIGUSR1))
		deadline := time.Now().Add(30 * time.Second)
		for {
			_, err := os.Stat(live.Database + ".lvb")
			if err == nil {
				break
			}
			if !os.IsNotExist(err) || time.Now().After(deadline) {
				t.Fatal("snapshot signal did not produce an archive")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	if backup(st, live, srcConfig) == nil {
		t.Fatal("overwrote the prior backup")
	}
	copyFile(live.Database+".lvb", target.Database+".lvb")
	drillOK(t, secure.Save(filepath.Join(dst, "backup.key"), key))
	reject := func(cfg server.Config, mode, reason string) {
		t.Helper()
		if drillCLI(drillConfigFile(t, cfg), mode) == nil {
			t.Fatalf("%s accepted %s", mode, reason)
		}
		if _, err := os.Lstat(cfg.Database); !os.IsNotExist(err) {
			t.Fatalf("%s published a database for %s", mode, reason)
		}
	}
	foreign := target.Transport
	target.Transport = live.Transport
	reject(target, "-restore", "foreign API key")
	copyFile(live.Cert, target.Cert)
	copyFile(live.Key, target.Key)
	target.Transport.PublicKey, target.Transport.PrivateKey = foreign.PublicKey, foreign.PrivateKey
	reject(target, "-restore", "foreign REALITY key")
	target.Transport = live.Transport
	target.RequireRecovery = false
	reject(target, "-restore", "normal installation")
	target.RequireRecovery = true
	reject(target, "-check-recovery", "missing database")
	drillOK(t, os.Chmod(target.AdminPasswordFile, 0644))
	reject(target, "-restore", "exposed administrator hash")
	drillOK(t, os.Chmod(target.AdminPasswordFile, 0600))
	drillOK(t, os.Chmod(filepath.Join(dst, "backup.key"), 0644))
	reject(target, "-restore", "exposed backup key")
	drillOK(t, os.Chmod(filepath.Join(dst, "backup.key"), 0600))

	dstConfig := drillConfigFile(t, target)
	started := time.Now()
	drillOK(t, drillCLI(dstConfig, "-restore"))
	elapsed := time.Since(started)
	before, err := os.ReadFile(target.Database)
	drillOK(t, err)
	if drillCLI(dstConfig, "-restore") == nil {
		t.Fatal("replaced existing destination")
	}
	after, err := os.ReadFile(target.Database)
	drillOK(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("failed restore modified the destination")
	}
	drillOK(t, os.Remove(filepath.Join(dst, "backup.key")))
	drillOK(t, drillCLI(dstConfig, "-check-recovery"))
	serverID, err := recoveryIdentity(target)
	drillOK(t, err)
	restored, err := store.OpenRecovered(target.Database, serverID)
	drillOK(t, err)
	defer restored.Close()
	drillOK(t, restored.View(func(s store.State) error {
		if len(s.Accounts) != accounts || len(s.Devices) != 0 || len(s.Pairs) != 0 {
			t.Fatal("account loss or stale device or pairing on restart")
		}
		for _, a := range s.Accounts {
			if a.Status != "blocked" || a.KeyHash != "" {
				t.Fatal("recovered account still authorized on restart")
			}
		}
		return nil
	}))
	t.Logf("%d accounts, %d devices, offline restore %s", accounts, accounts, elapsed)
}

func TestInitializationIsAnExplicitOfflineCommand(t *testing.T) {
	cfg := drillConfig(t, t.TempDir())
	hash, err := secure.AdminHash(secure.Token())
	drillOK(t, err)
	drillOK(t, secure.Save(cfg.AdminPasswordFile, hash))
	config := drillConfigFile(t, cfg)
	drillOK(t, drillCLI(config, "-check"))
	if _, err := os.Stat(cfg.Database); !os.IsNotExist(err) {
		t.Fatal("validation touched database")
	}
	drillOK(t, drillCLI(config, "-init-db"))
	if err := drillCLI(config, "-init-db"); err == nil {
		t.Fatal("replaced existing database")
	}
	st, err := store.Open(cfg.Database)
	drillOK(t, err)
	drillOK(t, st.Close())
	cfg.RequireRecovery = true
	cfg.Database = filepath.Join(filepath.Dir(cfg.Database), "recovery.db")
	if err := drillCLI(drillConfigFile(t, cfg), "-init-db"); err == nil {
		t.Fatal("initialized recovery as a new installation")
	}
}

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/server"
	"github.com/jEUGENEdev/vpn/internal/store"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

var errIdentity = errors.New("invalid server identity for backup or recovery")

// Use independently provisioned key pairs. Renewing a certificate with the
// same key must not invalidate prior backups.
func recoveryIdentity(cfg server.Config) (string, error) {
	pair, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
	if err != nil {
		return "", errIdentity
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	now := time.Now()
	if err != nil || cert.VerifyHostname(cfg.PublicIP) != nil || now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return "", errIdentity
	}
	raw, err := base64.RawURLEncoding.DecodeString(cfg.Transport.PrivateKey)
	if err != nil {
		return "", errIdentity
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil || base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()) != cfg.Transport.PublicKey {
		return "", errIdentity
	}
	return secure.Pin(cert) + ":" + cfg.Transport.PublicKey, nil
}

func validateRecoveryAdmin(password []byte) error {
	hash := bytes.TrimRight(password, "\r\n")
	validated, err := secure.AdminHash(string(hash))
	if err != nil || !bytes.Equal(hash, validated) {
		return errors.New("recovery requires a current admin password hash")
	}
	return nil
}

func validateTransport(cfg server.Config, state store.State) error {
	if err := transport.ValidateConfig(transport.ServerConfig(state, cfg.Transport, time.Now())); err != nil {
		log.Printf("VPN configuration validation failed (%T)", err)
		return server.ErrInvalidConfiguration
	}
	return nil
}

// Root-owned service secrets can also be readable by the service group.
func readRecoverySecret(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("missing or invalid recovery secret file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) || current.Mode().Perm()&0037 != 0 || current.Size() > 1024 {
		return nil, errors.New("invalid recovery secret file or permissions")
	}
	return io.ReadAll(io.LimitReader(f, 1025))
}

func backupKey(configPath string) ([]byte, error) {
	key, err := readRecoverySecret(filepath.Join(filepath.Dir(configPath), "backup.key"))
	if err != nil || len(key) != 32 {
		return nil, errors.New("expected a private 32-byte backup key")
	}
	return key, nil
}

func backup(st *store.Store, cfg server.Config, configPath string) error {
	key, err := backupKey(configPath)
	if err != nil {
		return err
	}
	id, err := recoveryIdentity(cfg)
	if err != nil {
		return err
	}
	return st.Backup(cfg.Database+".lvb", key, id)
}

func restoreBackup(cfg server.Config, configPath, id string) error {
	key, err := backupKey(configPath)
	if err != nil {
		return err
	}
	// The quarantined database has no transport users, even temporarily.
	if err := validateTransport(cfg, store.Empty()); err != nil {
		return err
	}
	if err := store.Restore(cfg.Database+".lvb", cfg.Database, key, id); err != nil {
		return errors.New("restore failed: verify archive, server identity, free space and unused destination")
	}
	log.Print("restore complete, accounts blocked, service offline")
	return nil
}

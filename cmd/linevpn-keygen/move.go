package main

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"

	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/server"
)

var errIPDrift = errors.New("public IP or TLS identity mismatch; check the current installation before using -stage-ip")

// Load the matching key and certificate before any deployment or renewal
// writes. An expired certificate may still be renewed with its original key.
func installedIdentity(dir string) ([]byte, server.Config, *ecdsa.PrivateKey, *x509.Certificate, error) {
	var cfg server.Config
	raw, err := os.ReadFile(filepath.Join(dir, "server.json"))
	if err != nil || json.Unmarshal(raw, &cfg) != nil || cfg.Cert != filepath.Join(dir, "api-cert.pem") || cfg.Key != filepath.Join(dir, "api-key.pem") {
		return nil, cfg, nil, nil, errIPDrift
	}
	pair, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
	if err != nil {
		return nil, cfg, nil, nil, errIPDrift
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if err != nil || !ok || net.ParseIP(cfg.PublicIP) == nil || cert.VerifyHostname(cfg.PublicIP) != nil {
		return nil, cfg, nil, nil, errIPDrift
	}
	return raw, cfg, key, cert, nil
}

// stageIP writes only the three address-dependent files in a new private
// directory. Installation and rollback are separate, offline operator steps.
// server.json continues to name the canonical live paths after the switch.
func stageIP(dir, dest, ip string, save func(string, []byte) error) error {
	if !filepath.IsAbs(dest) || filepath.Dir(filepath.Clean(dir)) != filepath.Dir(filepath.Clean(dest)) {
		return errors.New("use a new absolute staging directory alongside the current configuration directory")
	}
	raw, cfg, key, old, err := installedIdentity(dir)
	if err != nil {
		return err
	}
	if err = cfg.Validate(); err != nil {
		return err
	}
	if net.ParseIP(cfg.PublicIP).Equal(net.ParseIP(ip)) {
		return errors.New("requested IP is already configured")
	}
	if cfg.Address != ":8443" || (cfg.Transport.Listen != "0.0.0.0" && cfg.Transport.Listen != "::") {
		return errors.New("custom listener configuration requires a manual migration")
	}
	cfg.PublicIP = ip
	if err = cfg.Validate(); err != nil {
		return err
	}
	cfg.Transport.Listen = listenFor(ip)
	var fields, transport map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || json.Unmarshal(fields["transport"], &transport) != nil || transport == nil {
		return errIPDrift
	}
	fields["public_ip"], _ = json.Marshal(cfg.PublicIP)
	transport["listen"], _ = json.Marshal(cfg.Transport.Listen)
	fields["transport"], err = json.Marshal(transport)
	if err != nil {
		return err
	}
	updated, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		return err
	}
	cert, err := issueCertificate(ip, key)
	if err != nil || secure.Pin(old) != secure.Pin(cert) || cert.VerifyHostname(ip) != nil {
		return errIPDrift
	}
	if err = os.Mkdir(dest, 0700); err != nil {
		return err
	}
	for _, file := range []struct {
		name string
		data []byte
	}{
		{"api-cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})},
		{"bootstrap.txt", []byte(publicIdentity(ip, cert))},
		{"server.json", updated},
	} {
		if err = save(filepath.Join(dest, file.name), file.data); err != nil {
			return errors.Join(err, os.RemoveAll(dest))
		}
	}
	return nil
}

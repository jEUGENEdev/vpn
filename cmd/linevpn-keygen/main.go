package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/server"
	"github.com/jEUGENEdev/vpn/internal/transport"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func main() {
	dir := flag.String("dir", "/etc/linevpn", "configuration directory")
	ip := flag.String("ip", "", "public server IP")
	sni := flag.String("reality-target", "www.microsoft.com", "REALITY handshake destination")
	stage := flag.String("stage-ip", "", "write the files for an offline public IP migration into a new directory")
	renew := flag.Bool("renew", false, "renew API certificate using the existing pinned key")
	ensureAdminSAN := flag.Bool("ensure-admin-san", false, "renew an existing certificate only if loopback SANs are missing or renewal is due")
	hashAdmin := flag.Bool("hash-admin-password", false, "hash admin password supplied on stdin")
	ensureAdmin := flag.String("ensure-admin-password", "", "install admin password from stdin, or migrate the existing file on empty input")
	migrateAdmin := flag.String("migrate-admin-password", "", "replace legacy admin password file with bcrypt hash")
	publicAdmin := flag.String("public-admin", "", "set true or false to configure public HTTPS administration on an existing server")
	quicEnabled := flag.String("quic-enabled", "", "set true or false to configure HTTP/3 on an existing server")
	flag.Parse()
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "quic-enabled" && *quicEnabled != "true" && *quicEnabled != "false" {
			log.Fatal("-quic-enabled must be true or false")
		}
		if *quicEnabled != "" && (flag.NArg() != 0 || f.Name != "dir" && f.Name != "quic-enabled") {
			log.Fatal("use -quic-enabled only with -dir")
		}
	})
	if *stage != "" {
		if *renew || *ensureAdminSAN || *hashAdmin || *publicAdmin != "" || *ensureAdmin != "" || *migrateAdmin != "" || flag.NArg() != 0 {
			log.Fatal("use -stage-ip only with -dir and -ip")
		}
		if err := stageIP(*dir, *stage, *ip, secure.Save); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *publicAdmin != "" || *quicEnabled != "" {
		field, value := "public_admin", *publicAdmin
		if *quicEnabled != "" {
			field, value = "quic_enabled", *quicEnabled
		}
		enabled, err := strconv.ParseBool(value)
		if err != nil {
			log.Fatalf("%s must be true or false", field)
		}
		changed, err := setServerFlag(filepath.Join(*dir, "server.json"), field, enabled)
		if err != nil {
			log.Fatal(err)
		}
		if changed {
			fmt.Println("changed")
		}
		return
	}
	if *ensureAdmin != "" || *migrateAdmin != "" {
		path := *migrateAdmin
		var password []byte
		if *ensureAdmin != "" {
			path = *ensureAdmin
			var err error
			password, err = io.ReadAll(io.LimitReader(os.Stdin, 1024))
			if err != nil {
				log.Fatal(err)
			}
		}
		changed, err := ensureAdminPassword(path, string(password))
		if err != nil {
			log.Fatal(err)
		}
		if changed {
			fmt.Println("changed")
		}
		return
	}
	if *hashAdmin {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1024))
		if err != nil {
			log.Fatal(err)
		}
		hash, err := secure.AdminHash(strings.TrimRight(string(raw), "\r\n"))
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(string(hash))
		return
	}
	if net.ParseIP(*ip) == nil {
		log.Fatal("-ip must be an IP address")
	}
	configPath := filepath.Join(*dir, "server.json")
	keyPath := filepath.Join(*dir, "api-key.pem")
	var key *ecdsa.PrivateKey
	var err error
	if *renew || *ensureAdminSAN {
		var cfg server.Config
		var cert *x509.Certificate
		_, cfg, key, cert, err = installedIdentity(*dir)
		if err != nil || !net.ParseIP(cfg.PublicIP).Equal(net.ParseIP(*ip)) {
			log.Fatal(errIPDrift)
		}
		if *ensureAdminSAN && cert.VerifyHostname("127.0.0.1") == nil && cert.VerifyHostname("::1") == nil && time.Now().Before(cert.NotAfter.Add(-30*24*time.Hour)) {
			return
		}
		*renew = true
	} else {
		for _, path := range []string{configPath, keyPath, filepath.Join(*dir, "api-cert.pem")} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				log.Fatal("existing server files; check the installation before generating keys")
			}
		}
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			log.Fatal(err)
		}
		raw, _ := x509.MarshalPKCS8PrivateKey(key)
		if e := secure.Save(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})); e != nil {
			log.Fatal(e)
		}
	}
	parsed, e := issueCertificate(*ip, key)
	if e != nil {
		log.Fatal(e)
	}
	certPath := filepath.Join(*dir, "api-cert.pem")
	if e = secure.Save(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: parsed.Raw})); e != nil {
		log.Fatal(e)
	}
	if !*renew {
		rk, e := ecdh.X25519().GenerateKey(rand.Reader)
		if e != nil {
			log.Fatal(e)
		}
		sid := make([]byte, 8)
		rand.Read(sid)
		listen := listenFor(*ip)
		cfg := server.Config{Address: ":8443", AdminAddress: "127.0.0.1:8444", PublicIP: *ip, Database: "/var/lib/linevpn/server.db", Cert: certPath, Key: keyPath, AdminPasswordFile: filepath.Join(*dir, "admin-password"), Transport: transport.ServerOptions{Listen: listen, Port: 443, PrivateKey: base64.RawURLEncoding.EncodeToString(rk.Bytes()), PublicKey: base64.RawURLEncoding.EncodeToString(rk.PublicKey().Bytes()), SNI: *sni, Target: net.JoinHostPort(*sni, "443"), ShortID: fmt.Sprintf("%x", sid), Path: "/line/" + secure.Token()[:24]}}
		raw, _ := json.MarshalIndent(cfg, "", "  ")
		if e = secure.Save(configPath, raw); e != nil {
			log.Fatal(e)
		}
	}
	if *renew {
		fmt.Println("changed")
		return
	}
	fmt.Print(publicIdentity(*ip, parsed))
}

func listenFor(ip string) string {
	if net.ParseIP(ip).To4() == nil {
		return "::"
	}
	return "0.0.0.0"
}

func publicIdentity(ip string, cert *x509.Certificate) string {
	return fmt.Sprintf("linevpn://%s?pin=%s\n", net.JoinHostPort(ip, "8443"), secure.Pin(cert))
}

func issueCertificate(ip string, key *ecdsa.PrivateKey) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	cert := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "LineVPN API"}, IPAddresses: []net.IP{net.ParseIP(ip), net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		return nil, e
	}
	return x509.ParseCertificate(der)
}

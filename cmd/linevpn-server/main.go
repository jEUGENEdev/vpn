package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/server"
	"github.com/jEUGENEdev/vpn/internal/store"
	"github.com/jEUGENEdev/vpn/internal/transport"
	"github.com/jEUGENEdev/vpn/internal/ui"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run() error {
	path := flag.String("config", "/etc/linevpn/server.json", "configuration path")
	initDB := flag.Bool("init-db", false, "initialize a new installation without starting the server")
	check := flag.Bool("check", false, "validate configuration without opening listeners")
	restore := flag.Bool("restore", false, "restore a backup into a new, quarantined database and exit")
	checkRecovery := flag.Bool("check-recovery", false, "verify a recovered installation offline and exit")
	flag.Parse()
	if flag.NArg() != 0 || (*initDB && (*check || *restore || *checkRecovery)) || (*check && (*restore || *checkRecovery)) || (*restore && *checkRecovery) {
		return errors.New("invalid server command")
	}
	raw, e := os.ReadFile(*path)
	if e != nil {
		return e
	}
	var cfg server.Config
	if e = json.Unmarshal(raw, &cfg); e != nil {
		return e
	}
	if e = cfg.Validate(); e != nil {
		return e
	}
	loader, e := secure.CertificateLoader(cfg.Cert, cfg.Key)
	if e != nil {
		return e
	}
	if _, err := cfg.BootstrapBaseURI(); err != nil {
		return errors.New("invalid or expired API certificate for configured public IP")
	}
	if *check {
		return nil
	}
	readAdmin := os.ReadFile
	if cfg.RequireRecovery {
		readAdmin = readRecoverySecret
	}
	password, e := readAdmin(cfg.AdminPasswordFile)
	if e != nil {
		return e
	}
	cfg.Transport.BlockedIPs = append(cfg.Transport.BlockedIPs, cfg.PublicIP)
	if (*restore || *checkRecovery) && !cfg.RequireRecovery {
		return errors.New("recovery requires a separate configuration with require_recovery enabled")
	}
	if *initDB {
		if cfg.RequireRecovery {
			return errors.New("initialization forbidden in recovery mode")
		}
		if _, err := secure.AdminHash(strings.TrimRight(string(password), "\r\n")); err != nil {
			return err
		}
		st, err := store.Initialize(cfg.Database)
		if err != nil {
			return err
		}
		return st.Close()
	}
	var st *store.Store
	if cfg.RequireRecovery {
		id, err := recoveryIdentity(cfg)
		if err != nil {
			return err
		}
		if err := validateRecoveryAdmin(password); err != nil {
			return err
		}
		if *restore {
			return restoreBackup(cfg, *path, id)
		}
		st, e = store.OpenRecovered(cfg.Database, id)
	} else {
		st, e = store.Open(cfg.Database)
	}
	if e != nil {
		return e
	}
	defer st.Close()
	if *checkRecovery {
		return st.View(func(state store.State) error { return validateTransport(cfg, state) })
	}
	publicIP := netip.MustParseAddr(cfg.PublicIP).Unmap()
	transport.InstallDialer(&transport.Dialer{PublicOnly: true, Deny: []netip.Prefix{netip.PrefixFrom(publicIP, publicIP.BitLen())}})
	var runtime transport.Runtime
	defer runtime.Close()
	apply := func(state store.State) error {
		return runtime.Apply(transport.ServerConfig(state, cfg.Transport, time.Now()))
	}
	s, e := server.New(st, cfg, strings.TrimRight(string(password), "\r\n"), apply)
	if e != nil {
		return e
	}
	s.ValidateApply = func(state store.State) error { return validateTransport(cfg, state) }
	s.TransportReady = runtime.Ready
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()

	newHTTPServer := func(address string, handler http.Handler) *http.Server {
		return &http.Server{Addr: address, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: loader}}
	}
	h := newHTTPServer(cfg.Address, s.Handler(ui.Handler("admin")))
	admin := newHTTPServer(cfg.AdminListenAddress(), s.AdminHandler(ui.Handler("admin")))
	// Reserve all configured sockets before serving.
	publicListener, e := net.Listen("tcp", h.Addr)
	if e != nil {
		return e
	}
	defer publicListener.Close()
	adminListener, e := net.Listen("tcp", admin.Addr)
	if e != nil {
		return e
	}
	defer adminListener.Close()
	defer h.Close()
	defer admin.Close()
	serveErrors := make(chan error, 3)
	h3, e := listenQUIC(":443", cfg, h, runtime.Ready)
	if e != nil {
		return e
	}
	if h3 != nil {
		defer h3.Close()
		go func() { serveErrors <- h3.ServeListener(h3.listener) }()
	}
	go func() {
		serveErrors <- admin.ServeTLS(adminListener, "", "")
	}()
	go func() {
		serveErrors <- h.ServeTLS(publicListener, "", "")
	}()
	var maintenance sync.WaitGroup
	maintenance.Go(func() { s.RunMaintenance(ctx) })
	stopBackups := watchBackups(st, cfg, *path)
	defer stopBackups()
	log.Print("LineVPN server started")
	select {
	case e = <-serveErrors:
	case <-ctx.Done():
		e = nil
	}
	cancel()
	stop, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopCancel()
	h.Shutdown(stop)
	admin.Shutdown(stop)
	if h3 != nil {
		h3.Shutdown(stop)
	}
	maintenance.Wait()
	if e == http.ErrServerClosed {
		return nil
	}
	return e
}

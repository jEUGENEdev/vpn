package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/jEUGENEdev/vpn/internal/client"
	"github.com/jEUGENEdev/vpn/internal/desktopcontrol"
	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/owner"
	"github.com/jEUGENEdev/vpn/internal/platform"
	"github.com/jEUGENEdev/vpn/internal/secure"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--operator-dialog" {
		if err := serveOperatorDialog(os.Args[2]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--identify-application" {
		info, err := owner.IdentifySelection(context.Background(), os.Args[2])
		if err != nil {
			log.Fatal(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(info); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "--approve-control" {
		if err := approveControl(os.Args[2]); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--lookup-owner" {
		if e := owner.ServeHelper(); e != nil {
			log.Fatal(e)
		}
		return
	}
	grant := flag.Bool("grant-service-control", false, "grant Windows service start/stop to the installer account")
	prepare := flag.Bool("prepare-install", false, "prepare a fresh Windows installation after explicit removal")
	uninstall := flag.Bool("uninstall-state", false, "remove local Windows client state after the service stops")
	dir := flag.String("data", platform.DefaultDir(), "protected state directory")
	service := flag.Bool("service", false, "run as Windows service")
	check := flag.Bool("check-service", false, "wait for authenticated local service readiness without changing state")
	recover := flag.Bool("recover-network", false, "explicitly restore DNS and remove LineVPN firewall rules")
	flag.Parse()
	if *grant {
		if err := grantServiceControl(); err != nil {
			reportInstallerError(err)
			log.Fatal(err)
		}
		return
	}
	if *prepare || *uninstall {
		if err := cleanInstallation(*prepare); err != nil {
			reportInstallerError(err)
			log.Fatal(err)
		}
		return
	}
	if *check {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if err := waitForService(ctx, *dir, "https://127.0.0.1:17891"); err != nil {
			reportInstallerError(err)
			log.Fatal(err)
		}
		return
	}
	if *recover {
		if e := platform.Recover(*dir); e != nil {
			log.Fatal(e)
		}
		return
	}
	run := func(ctx context.Context) error {
		for ctx.Err() == nil {
			err := serve(ctx, *dir)
			// macOS dropped UID: launchd must start a fresh privileged instance.
			// Windows keeps its service identity and can restart in process.
			if !errors.Is(err, client.ErrNetworkRestart) || runtime.GOOS == "darwin" {
				return err
			}
		}
		return nil
	}
	if *service {
		if e := runService(run); e != nil {
			log.Fatal(e)
		}
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	if e := run(ctx); e != nil {
		log.Fatal(e)
	}
}

// These are the only two world-readable files. Replace each atomically from
// private temporary files, never follow or chmod a previous session's inode.
func publishHealthSession(dir, certificate string) (string, error) {
	body, err := json.Marshal(map[string]string{"certificate": certificate})
	if err != nil {
		return "", err
	}
	token := secure.Token()
	for name, data := range map[string][]byte{"ui-token": []byte(token), "ui-session.json": body} {
		path := filepath.Join(dir, name)
		if err := secure.Save(path, data); err != nil {
			return "", err
		}
		if err := publicFilePermissions(path); err != nil {
			return "", err
		}
	}
	return token, nil
}

func serve(ctx context.Context, dir string) error {
	if ctx.Err() != nil {
		return nil
	}
	if err := secure.PrepareDirectory(dir); err != nil {
		return err
	}
	if err := stateDirectoryPermissions(dir); err != nil {
		return err
	}
	// Reserve the public endpoint before publishing a fresh private session.
	ln, e := net.Listen("tcp", "127.0.0.1:17891")
	if e != nil {
		return e
	}
	defer ln.Close()
	control, e := desktopcontrol.Open(dir)
	if e != nil {
		return e
	}
	defer control.Listener.Close()
	operator, err := openDesktopOperator(dir)
	if err != nil {
		log.Print("desktop operator session unavailable")
	}
	if operator != nil && operator.close != nil {
		defer operator.close()
	}
	token, e := publishHealthSession(dir, control.Credentials.Certificate)
	if e != nil {
		return e
	}
	ln = tls.NewListener(ln, control.TLS)
	ctx, cancel := context.WithCancel(ctx)
	d, e := platform.Start(ctx, dir)
	if e != nil {
		cancel()
		return e
	}
	bridge := desktopcontrol.New(token, control.Credentials.Token, control.SettingsKey, d.Client.DesktopCommands(control.Credentials.Token), func(action string, data json.RawMessage) (string, error) {
		state := d.Client.State().(map[string]any)
		server, _ := state["server"].(string)
		return desktopcontrol.Description(action, data, server, func(id string) string {
			apps, _ := state["applications"].([]model.Application)
			for _, app := range apps {
				if app.ID == id {
					return app.Name + "\n" + app.Path
				}
			}
			return id
		})
	})
	restart, workerDone := startNetworkWorker(ctx, d.Client, bridge.SettingsReviewPending)
	defer func() {
		cancel()
		<-workerDone
		d.Close()
	}()
	mux := http.NewServeMux()
	var statusToken string
	if operator != nil {
		statusToken = operator.session.StatusToken
		mux.Handle("/local/control/confirm", bridge.Operator(operator.session.Token, operator.confirm))
	}
	mux.Handle("/", bridge.Public(desktopHandler(d.Client, token, statusToken, http.NotFoundHandler())))
	h := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second}
	admin := &http.Server{Handler: bridge.Privileged(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second}
	go func() {
		if err := admin.Serve(control.Listener); err != nil && err != http.ErrServerClosed {
			cancel()
		}
	}()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
		case <-restart:
		}
		shutdown, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		// Flush the switching response before closing the old dataplane/DB.
		if err := h.Shutdown(shutdown); err != nil {
			h.Close()
		}
		// Flush the privileged commit response before a power change exits.
		if err := admin.Shutdown(shutdown); err != nil {
			admin.Close()
		}
	}()
	fmt.Println("Сеть: служба запущена")
	e = h.Serve(ln)
	if e == http.ErrServerClosed {
		<-stopped
		select {
		case <-restart:
			return client.ErrNetworkRestart
		default:
		}
		return nil
	}
	return e
}

// Register power control before either a sync tick or an HTTP action can
// consume a startup error. The caller cancels and joins this worker on exit.
func startNetworkWorker(ctx context.Context, c *client.Client, reviewing func() bool) (restart, stopped <-chan struct{}) {
	power := &servicePower{ctx: ctx, restart: make(chan struct{}), reviewing: reviewing, reviewLimit: time.Now().Add(30 * time.Second)}
	c.SetNetworkController(power)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx)
	}()
	return power.restart, done
}

type servicePower struct {
	ctx         context.Context
	restart     chan struct{}
	once        sync.Once
	reviewing   func() bool
	reviewLimit time.Time
}

// A restart invalidates pending approval receipts. Give the user a bounded
// opportunity to finish an authorized settings prompt (including explicit off).
func (p *servicePower) DeferNetworkRetry() bool {
	return time.Now().Before(p.reviewLimit) && p.reviewing()
}

func (p *servicePower) Check(bool) error { return p.ctx.Err() }
func (p *servicePower) Apply(bool) error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	p.once.Do(func() { close(p.restart) })
	return client.ErrNetworkRestart
}

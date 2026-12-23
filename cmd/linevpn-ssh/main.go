// Command linevpn-ssh carries one OpenSSH ProxyCommand stream to the configured
// server. OpenSSH still authenticates the host and the administrator.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/transport/bridge"
)

type config struct {
	Endpoint netip.AddrPort `json:"endpoint"`
	Pin      string         `json:"pin"`
	Key      string         `json:"key"`
}

func validToken(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32
}

func (c config) valid() bool {
	ip := c.Endpoint.Addr()
	return ip.Is4() && c.Endpoint.Port() != 0 &&
		(ip.IsGlobalUnicast() || ip.IsLoopback()) && validToken(c.Pin) && validToken(c.Key)
}

func initialize(c config, path string, out io.Writer) error {
	if !c.valid() {
		return errors.New("invalid IPv4 endpoint or certificate pin")
	}
	f, err := secure.OpenPrivateFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("cannot create private config file, check permissions or choose a new path")
	}
	if err = json.NewEncoder(f).Encode(c); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		os.Remove(path)
		return errors.New("cannot save SSH proxy configuration")
	}
	_, err = fmt.Fprintln(out, secure.Hash(c.Key))
	return err
}

func load(path string) (config, error) {
	raw, err := secure.ReadPrivateFile(path)
	if err != nil {
		return config{}, errors.New("cannot read private SSH proxy configuration")
	}
	var c config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF || !c.valid() {
		return config{}, errors.New("invalid SSH proxy configuration")
	}
	return c, nil
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("linevpn-ssh", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	checkOnly := fs.Bool("check", false, "compare TCP and HTTP/3 readiness without credentials")
	initFile := fs.Bool("init", false, "create a new private configuration")
	path := fs.String("config", "", "path to SSH proxy configuration")
	var endpoint netip.AddrPort
	fs.TextVar(&endpoint, "endpoint", netip.AddrPort{}, "server IPv4:port")
	pin := fs.String("pin", "", "trusted server certificate SPKI pin")
	usage := errors.New("linevpn-ssh -config PATH [-init -endpoint IPv4:PORT -pin PIN] or linevpn-ssh -check -endpoint IPv4:443 -pin PIN")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return usage
	}
	if *checkOnly {
		ip := endpoint.Addr()
		if *initFile || *path != "" || !ip.Is4() || !ip.IsGlobalUnicast() || endpoint.Port() != 443 || !validToken(*pin) {
			return usage
		}
		return check(ip.String(), *pin, (&net.Dialer{}).DialContext, out)
	}
	if *path == "" || !*initFile && fs.NFlag() != 1 {
		return usage
	}
	if *initFile {
		return initialize(config{Endpoint: endpoint, Pin: *pin, Key: secure.Token()}, *path, out)
	}
	cfg, err := load(*path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	conn, err := bridge.Dial(ctx, (&net.Dialer{}).DialContext, cfg.Endpoint, cfg.Pin, bridge.SSH, cfg.Key)
	cancel()
	if err != nil {
		return errors.New("cannot establish the SSH proxy connection")
	}
	if err := relay(conn, os.Stdin, out); err != nil {
		return errors.New("SSH proxy stream interrupted")
	}
	return nil
}

// An EOF from OpenSSH ends only the upload. Drain the server's final reply.
// If the server exits first, process exit releases the blocked stdin reader.
func relay(conn net.Conn, in io.Reader, out io.Writer) error {
	defer conn.Close()
	done := make(chan error, 2)
	go func() {
		_, err := io.Copy(conn, in)
		if w, ok := conn.(interface{ CloseWrite() error }); ok && err == nil {
			if err = w.CloseWrite(); err == nil {
				return
			}
		}
		done <- err
	}()
	go func() { _, err := io.Copy(out, conn); done <- err }()
	return <-done
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

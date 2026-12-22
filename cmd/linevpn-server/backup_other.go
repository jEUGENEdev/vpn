//go:build !linux

package main

import (
	"github.com/jEUGENEdev/vpn/internal/server"
	"github.com/jEUGENEdev/vpn/internal/store"
)

// The deployed server and its systemd signal protocol are Linux-only.
func watchBackups(*store.Store, server.Config, string) func() { return func() {} }

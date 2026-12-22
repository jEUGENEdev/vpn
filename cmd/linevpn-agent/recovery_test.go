package main

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jEUGENEdev/vpn/internal/client"
	"github.com/jEUGENEdev/vpn/internal/transport"
)

// A fresh worker has no login yet. Exercise the service controller, including
// the initial Run call that would otherwise spin across fresh worker restarts.
func TestServiceRetriesStartupAfterDelay(t *testing.T) {
	for _, action := range []string{"auto", "manual", "cancel", "off", "review"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				c, err := client.New(t.TempDir(), &transport.Dialer{})
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				c.SetNetworkError(errors.New("transient filter error"))
				restart, done := startNetworkWorker(ctx, c, func() bool { return action == "off" || action == "review" })
				defer func() { cancel(); <-done }()
				if action == "off" || action == "review" {
					time.Sleep(10 * time.Second)
				} else {
					time.Sleep(time.Second)
				}
				synctest.Wait()
				select {
				case <-restart:
					t.Fatal("immediate restart loop")
				default:
				}
				switch action {
				case "manual":
					_, err = c.Action(ctx, "vpn", map[string]any{"enabled": true, "retry": true})
				case "off":
					err = c.SetVPNEnabled(false)
				case "cancel":
					cancel()
				}
				if err != nil {
					t.Fatal(err)
				}
				if action != "manual" {
					time.Sleep(30 * time.Second)
					synctest.Wait()
				}
				select {
				case <-restart:
					if action == "cancel" {
						t.Fatal("restart after cancellation")
					}
					if c.VPNEnabled() != (action != "off") || c.State().(map[string]any)["power_transition"] != true {
						t.Fatal("wrong intent or false completion")
					}
				default:
					if action != "cancel" {
						t.Fatal("no restart request")
					}
				}
			})
		})
	}
}

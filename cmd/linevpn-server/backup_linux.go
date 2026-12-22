package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/jEUGENEdev/vpn/internal/server"
	"github.com/jEUGENEdev/vpn/internal/store"
)

// Only the process holding bbolt's file lock can take an online snapshot.
// One worker, fixed paths, no HTTP surface. Finish it before closing the DB.
func watchBackups(st *store.Store, cfg server.Config, path string) func() {
	requests := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(requests, syscall.SIGUSR1)
	go func() {
		defer close(done)
		for range requests {
			if err := backup(st, cfg, path); err != nil {
				log.Printf("backup failed (%T)", err)
			} else {
				log.Print("backup complete")
			}
		}
	}()
	return func() {
		signal.Stop(requests)
		close(requests)
		<-done
	}
}

//go:build !windows

package main

import (
	"context"
	"errors"
	"os"
)

func runService(run func(context.Context) error) error {
	return errors.New("service flag is Windows only")
}

func stateDirectoryPermissions(dir string) error { return os.Chmod(dir, 0711) }
func publicFilePermissions(path string) error    { return os.Chmod(path, 0644) }

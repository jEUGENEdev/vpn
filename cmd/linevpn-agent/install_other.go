//go:build !windows

package main

import "errors"

func reportInstallerError(error) {}

func grantServiceControl() error {
	return errors.New("service permissions are Windows only")
}

func cleanInstallation(bool) error {
	return errors.New("use the macOS installer to remove the application")
}

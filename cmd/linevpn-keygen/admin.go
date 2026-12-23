package main

import (
	"encoding/json"
	"errors"
	"os"
	"strings"

	"github.com/jEUGENEdev/vpn/internal/secure"
	"github.com/jEUGENEdev/vpn/internal/server"
)

// Change one deployment setting, retaining keys and unknown config fields.
func setServerFlag(path, field string, enabled bool) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var cfg server.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return false, errors.New("invalid server configuration")
	}
	var setting *bool
	switch field {
	case "public_admin":
		setting = &cfg.PublicAdmin
	case "quic_enabled":
		setting = &cfg.QUICEnabled
	default:
		return false, errors.New("unknown server setting")
	}
	changed := *setting != enabled
	*setting = enabled
	if err := cfg.Validate(); err != nil {
		return false, err
	}
	if !changed {
		return false, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return false, errors.New("invalid server configuration")
	}
	fields[field], err = json.Marshal(enabled)
	if err != nil {
		return false, err
	}
	raw, err = json.MarshalIndent(fields, "", "  ")
	if err != nil {
		return false, err
	}
	if err := secure.Save(path, raw); err != nil {
		return false, err
	}
	return true, nil
}

// An empty input preserves the installed credential or migrates legacy plaintext.
func ensureAdminPassword(path, password string) (bool, error) {
	var current string
	info, err := os.Lstat(path)
	switch {
	case os.IsNotExist(err):
		if password == "" {
			return false, errors.New("admin password required on first deployment")
		}
	case err != nil:
		return false, err
	case !info.Mode().IsRegular() || info.Size() > 1024:
		return false, errors.New("invalid administrator password file")
	default:
		raw, err := os.ReadFile(path)
		if err != nil {
			return false, err
		}
		current = strings.TrimRight(string(raw), "\r\n")
	}
	if password == "" {
		password = current
	}
	hash, err := secure.AdminHashWithExisting(password, current)
	if err != nil || string(hash) == current {
		return false, err
	}
	if err := secure.Save(path, hash); err != nil {
		return false, err
	}
	return true, nil
}

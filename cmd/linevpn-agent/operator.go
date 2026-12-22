package main

import (
	"context"
	"encoding/json"

	"github.com/jEUGENEdev/vpn/internal/secure"
)

type operatorCredentials struct {
	Token       string `json:"token"`        // Request a native confirmation.
	StatusToken string `json:"status_token"` // Read diagnostics only.
}

type desktopOperator struct {
	session operatorCredentials
	confirm func(context.Context, string) (bool, error)
	close   func()
}

// Replace the file privately before granting the installer's UID/SID read
// access. Never reuse either credential, even across a service restart.
func writeOperatorSession(path string) (operatorCredentials, error) {
	session := operatorCredentials{Token: secure.Token(), StatusToken: secure.Token()}
	body, err := json.Marshal(session)
	if err != nil {
		return operatorCredentials{}, err
	}
	if err = secure.Save(path, body); err != nil {
		return operatorCredentials{}, err
	}
	return session, nil
}

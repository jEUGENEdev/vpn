package model

import (
	"encoding/hex"
	"strings"
	"time"
)

// ApplicationRule contains no application name, executable path or traffic.
// The OS-derived identity includes the platform and executable/signing identity.
type ApplicationRule struct {
	ID       string `json:"id"`
	Platform string `json:"platform"`
	Decision string `json:"decision"`
}

func (r ApplicationRule) Valid() bool {
	id, err := hex.DecodeString(r.ID)
	return err == nil && len(id) == 32 && r.ID == strings.ToLower(r.ID) &&
		(r.Decision == "trusted" || r.Decision == "addresses" || r.Decision == "denied") &&
		(r.Platform == "android" || r.Platform == "windows" || r.Platform == "darwin" || r.Platform == "linux")
}

type ApplicationRuleChange struct {
	ID           string `json:"id"`
	Decision     string `json:"decision"`
	OnlyIfAbsent bool   `json:"only_if_absent,omitempty"`
}

// ApplicationInfo comes from the local operating system, never from a domain
// name, reverse DNS lookup or a server-supplied display name.
type ApplicationInfo struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Path     string `json:"path"`
	Platform string `json:"platform"`
	// Local capture binding. The signed package ID, not its temporary UID,
	// is the stable key for account decisions across reinstallations.
	AndroidUID int `json:"android_uid,omitempty"`
}

type Application struct {
	ApplicationInfo
	Decision string `json:"decision"`
	// Local status only. The persistent catalogue uses Policy().
	FirstSeen time.Time `json:"first_seen,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
	Target    string    `json:"target,omitempty"`
	// Legacy decisions have neither flag and are migrated only if absent.
	SyncPending   bool `json:"sync_pending,omitempty"`
	SyncConfirmed bool `json:"sync_confirmed,omitempty"`
}

// Policy keeps the OS identity and all decisions, including unsent changes.
func (a Application) Policy() Application {
	return Application{ApplicationInfo: a.ApplicationInfo, Decision: a.Decision,
		SyncPending: a.SyncPending, SyncConfirmed: a.SyncConfirmed}
}

type RequestGroup struct {
	Target    string            `json:"target"`
	FirstSeen time.Time         `json:"first_seen"`
	LastSeen  time.Time         `json:"last_seen"`
	Count     int               `json:"count"`
	Requests  []Request         `json:"requests"`
	Sources   []ApplicationInfo `json:"sources"`
	Unknown   bool              `json:"unknown_source"`
}

// RuleSources describes observed local traffic, not who created a shared rule.
type RuleSources struct {
	Sources []ApplicationInfo `json:"sources"`
	Unknown bool              `json:"unknown_source"`
}

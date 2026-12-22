//go:build !darwin

package platform

import "context"

// Windows DNS belongs to the Wintun interface. Android uses VpnService.
func startTunnelDNS(context.Context) (*dnsSession, error) { return nil, nil }

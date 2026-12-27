//go:build !android && !darwin && !windows

package platform

import "net"

func nativeVPNDevice(*net.Interface) string { return "" }

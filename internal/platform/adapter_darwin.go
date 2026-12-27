package platform

import (
	"net"
	"strconv"
	"strings"
)

func nativeVPNDevice(i *net.Interface) string {
	number, found := strings.CutPrefix(i.Name, "utun")
	if !found || i.Flags&net.FlagPointToPoint == 0 {
		return ""
	}
	if _, err := strconv.ParseUint(number, 10, 32); err != nil {
		return ""
	}
	return "utun"
}

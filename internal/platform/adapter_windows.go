package platform

import (
	"fmt"
	"net"

	"golang.org/x/sys/windows"
)

func nativeVPNDevice(i *net.Interface) string {
	row := windows.MibIfRow2{InterfaceIndex: uint32(i.Index)}
	if windows.GetIfEntry2Ex(0, &row) != nil || row.InterfaceLuid == 0 ||
		row.OperStatus != windows.IfOperStatusUp || windows.UTF16ToString(row.Alias[:]) != i.Name {
		return ""
	}
	// Wintun uses IF_TYPE_PROP_VIRTUAL (53). Do not accept Ethernet/TAP,
	// Wi-Fi, generic PPP uplinks, or hardware interfaces renamed to "VPN".
	const ifTypePropVirtual = 53
	if (row.Type != ifTypePropVirtual && row.Type != windows.IF_TYPE_TUNNEL) || row.InterfaceAndOperStatusFlags&1 != 0 {
		return ""
	}
	return fmt.Sprintf("%d/%d/%v", row.Type, row.InterfaceLuid, row.InterfaceGuid)
}

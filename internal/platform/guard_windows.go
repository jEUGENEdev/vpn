package platform

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

var provider = wf.ProviderID(guid("linevpn-provider"))
var sublayer = wf.SublayerID(guid("linevpn-sublayer"))

func guid(s string) windows.GUID {
	id := wfpID(s)
	return *(*windows.GUID)(unsafe.Pointer(&id))
}

func Guard(name string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	agent, err := wf.AppID(exe)
	if err != nil {
		return err
	}
	if agent == "" {
		return errors.New("WFP: missing agent AppID")
	}
	var system string
	var luid uint64
	if name != "" {
		dir, err := windows.GetSystemDirectory()
		if err != nil {
			return err
		}
		system, err = wf.AppID(filepath.Join(dir, "svchost.exe"))
		if err != nil {
			return err
		}
		if system == "" {
			return errors.New("WFP: missing service host AppID")
		}
		luid, err = tunnelLUID(name)
		if err != nil {
			return err
		}
	}
	if err := updateWFP(wfpPolicy(agent, system, luid)); err != nil {
		return err
	}
	if name != "" {
		// A rename or adapter replacement during the transaction invalidates
		// both permits. Restore the bootstrap guard without granting direct access.
		current, err := tunnelLUID(name)
		if err != nil || current != luid {
			return errors.Join(errors.New("WFP: tunnel changed during setup"), err, updateWFP(wfpPolicy(agent, "", 0)))
		}
	}
	return nil
}

func tunnelLUID(name string) (uint64, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	row := windows.MibIfRow2{InterfaceIndex: uint32(iface.Index)}
	if err := windows.GetIfEntry2Ex(0, &row); err != nil {
		return 0, err
	}
	if row.InterfaceLuid == 0 || windows.UTF16ToString(row.Alias[:]) != name {
		return 0, errors.New("WFP: invalid tunnel LUID")
	}
	return row.InterfaceLuid, nil
}

func ConfigureDNS(dir string) error   { _, e := exec.Command("ipconfig", "/flushdns").Output(); return e }
func DropPrivileges(dir string) error { return nil }

func Recover(dir string) error {
	if err := updateWFP(nil); err != nil {
		return err
	}
	return ConfigureDNS(dir)
}

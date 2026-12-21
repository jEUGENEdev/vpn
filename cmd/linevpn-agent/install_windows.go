package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"github.com/jEUGENEdev/vpn/internal/platform"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// MSI executable actions do not capture stderr. Keep the actual failure in the
// OS-managed Application log so error 1722 is diagnosable without a repair tool.
func reportInstallerError(err error) {
	if events, e := eventlog.Open("LineVPN Installer"); e == nil {
		defer events.Close()
		_ = events.Error(1, err.Error())
	}
}

// This deferred MSI action runs once after authenticated readiness. The
// operator can stop/start our service through Task Manager's Services tab.
// Do not change the LocalSystem process ACL or grant service configuration.
func grantServiceControl() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("service delegation requires an elevated installer")
	}
	sid, err := desktopOperatorSID()
	if err != nil {
		// Domain accounts may be unavailable offline. Keep the existing
		// administrator-only fallback without granting an unverified SID.
		reportInstallerError(fmt.Errorf("service control remains administrative: %w", err))
		return nil
	}
	if sid == nil {
		return nil // No interactive operator on a system deployment.
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	service, err := m.OpenService("LineVPN")
	if err != nil {
		return err
	}
	defer service.Close()
	config, err := service.Config()
	if err != nil {
		return err
	}
	image, err := os.Executable()
	if err != nil {
		return err
	}
	args, err := windows.DecomposeCommandLine(config.BinaryPathName)
	if err != nil || len(args) != 2 || !strings.EqualFold(args[0], image) || args[1] != "-service" {
		return errors.New("unexpected LineVPN service image")
	}
	sd, err := windows.GetSecurityInfo(service.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	old, _, err := sd.DACL()
	if err != nil || old == nil {
		return errors.New("missing LineVPN service DACL")
	}
	// TrusteeValue stores a uintptr. Keep its Go allocation pinned until
	// ACLFromEntries copies the SID into the merged ACL.
	var pin runtime.Pinner
	pin.Pin(sid)
	defer pin.Unpin()
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.SERVICE_QUERY_STATUS | windows.SERVICE_START | windows.SERVICE_STOP,
		AccessMode:        windows.GRANT_ACCESS,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}, old)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(service.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// MSI executes this copy from its Binary table, so removal still works when
// the installed agent is missing. No path comes from MSI properties or -data.
func cleanInstallation(fresh bool) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("для установки и удаления требуются права администратора")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	service, err := m.OpenService("LineVPN")
	if err == nil {
		defer service.Close()
		status, e := service.Query()
		if e != nil {
			return e
		}
		if fresh || status.State != svc.Stopped {
			return fmt.Errorf("сначала удалите прежнюю установку «Сеть»; служба должна быть остановлена (state=%d)", status.State)
		}
	} else if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return err
	}
	if err = closeInstalledUI(); err != nil {
		return fmt.Errorf("close installed processes: %w", err)
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return err
	}
	dir := filepath.Join(base, "LineVPN")
	// An old MSI may have left the entire data directory on explicit removal.
	// The fresh package must never load those credentials or disabled intent.
	if err = platform.Recover(dir); err != nil {
		return fmt.Errorf("remove owned network settings: %w", err)
	}
	if err = removeOwnedDirectory(dir); err != nil {
		return fmt.Errorf("remove private state: %w", err)
	}
	profiles, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`, registry.READ)
	if err != nil {
		return err
	}
	defer profiles.Close()
	names, err := profiles.ReadSubKeyNames(-1)
	if err != nil {
		return err
	}
	for _, name := range names {
		profile, e := registry.OpenKey(profiles, name, registry.READ)
		if e != nil {
			return e
		}
		home, _, e := profile.GetStringValue("ProfileImagePath")
		profile.Close()
		if e != nil {
			return e
		}
		home, e = registry.ExpandString(home)
		if e != nil {
			return e
		}
		if !filepath.IsAbs(home) {
			return errors.New("invalid Windows profile path")
		}
		if e = removeOwnedDirectory(filepath.Join(home, "AppData", "Roaming", "LineVPN")); e != nil {
			return fmt.Errorf("remove local UI state: %w", e)
		}
	}
	if fresh {
		base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
		if err != nil {
			return err
		}
		// The previous MSI has already been removed and no worker is alive.
		// Clear stale payload too, so Windows file-version rules cannot retain it.
		return removeOwnedDirectory(filepath.Join(base, "LineVPN"))
	}
	return nil
}

func closeInstalledUI() error {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return err
	}
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	err = windows.Process32First(snapshot, &entry)
	for err == nil {
		name := windows.UTF16ToString(entry.ExeFile[:])
		agent := strings.EqualFold(name, "set-agent.exe") || strings.EqualFold(name, "linevpn-agent.exe")
		if agent || strings.EqualFold(name, "Сеть.exe") || strings.EqualFold(name, "LineVPN.exe") {
			// SCM stops the service. Waiting for either worker never requires
			// termination rights, including while LocalSystem is exiting.
			access := uint32(windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.SYNCHRONIZE)
			if !agent {
				access |= windows.PROCESS_TERMINATE
			}
			process, e := windows.OpenProcess(access, false, entry.ProcessID)
			if e != nil {
				if !errors.Is(e, windows.ERROR_INVALID_PARAMETER) {
					return fmt.Errorf("open %s process %d: %w", name, entry.ProcessID, e)
				}
			} else {
				buffer := make([]uint16, 32768)
				size := uint32(len(buffer))
				e = windows.QueryFullProcessImageName(process, 0, &buffer[0], &size)
				if e != nil {
					// A helper can already be tearing down after its parent
					// exits, while its process handle is not signaled yet.
					// Confirm actual exit before accepting the failed query.
					if result, waitErr := windows.WaitForSingleObject(process, 10000); waitErr == nil && result == windows.WAIT_OBJECT_0 {
						e = nil
					} else {
						e = fmt.Errorf("query %s process %d: %w", name, entry.ProcessID, e)
					}
					size = 0 // Never interpret an incomplete image-name buffer.
				}
				installed := filepath.Join(base, "LineVPN", name)
				if agent {
					installed = filepath.Join(base, "LineVPN", "resources", "agent", name)
				}
				if e == nil && strings.EqualFold(windows.UTF16ToString(buffer[:size]), installed) {
					// SCM can report STOPPED shortly before the process exits.
					// Wait for the worker; only the explicitly removed UI may
					// be terminated. Do not release WFP under a live worker.
					e = waitInstalledProcess(process, !agent)
				}
				windows.CloseHandle(process)
				if e != nil {
					return fmt.Errorf("stop installed UI: %w", e)
				}
			}
		}
		err = windows.Process32Next(snapshot, &entry)
	}
	if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil
	}
	return err
}

func waitInstalledProcess(process windows.Handle, terminate bool) error {
	if result, err := windows.WaitForSingleObject(process, 0); err != nil {
		return err
	} else if result == windows.WAIT_OBJECT_0 {
		return nil
	}
	if terminate {
		if err := windows.TerminateProcess(process, 0); err != nil {
			// ERROR_ACCESS_DENIED also means the process has started exiting.
			// Termination is asynchronous: a zero-time probe races with it.
			if result, waitErr := windows.WaitForSingleObject(process, 10000); waitErr == nil && result == windows.WAIT_OBJECT_0 {
				return nil
			}
			return fmt.Errorf("terminate installed UI: %w", err)
		}
	}
	result, err := windows.WaitForSingleObject(process, 10000)
	if err != nil {
		return err
	}
	if result != windows.WAIT_OBJECT_0 {
		return errors.New("процесс «Сеть» ещё работает; перезагрузите Windows и повторите удаление")
	}
	return nil
}

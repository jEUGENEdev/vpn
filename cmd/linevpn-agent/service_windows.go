package main

import (
	"context"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
	"time"
)

type handler struct{ run func(context.Context) error }

func (h handler) Execute(args []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case e := <-done:
			if e != nil {
				return false, 1
			}
			return false, 0
		case r := <-requests:
			switch r.Cmd {
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending, WaitHint: 10000, CheckPoint: 1}
				cancel()
				select {
				case <-done:
				case <-time.After(8 * time.Second):
					// Process exit releases the TUN; the persistent guard remains.
				}
				return false, 0
			case svc.Interrogate:
				changes <- r.CurrentStatus
			}
		}
	}
}
func runService(run func(context.Context) error) error {
	m, e := mgr.Connect()
	if e != nil {
		return e
	}
	defer m.Disconnect()
	s, e := m.OpenService("LineVPN")
	if e != nil {
		return e
	}
	defer s.Close()
	if e = s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}, {Type: mgr.ServiceRestart, Delay: 15 * time.Second}, {Type: mgr.ServiceRestart, Delay: time.Minute}}, 86400); e != nil {
		return e
	}
	if e = s.SetRecoveryActionsOnNonCrashFailures(true); e != nil {
		return e
	}
	return svc.Run("LineVPN", handler{run})
}

// Replace the entire DACL, including explicit grants from earlier installs.
// Users can traverse the directory but their access never propagates to files.
func stateDirectoryPermissions(dir string) error {
	return setSessionACL(dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;GRGX;;;BU)")
}

func publicFilePermissions(path string) error {
	return setSessionACL(path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GR;;;BU)")
}

func setSessionACL(path, descriptor string) error {
	sd, err := windows.SecurityDescriptorFromString(descriptor)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

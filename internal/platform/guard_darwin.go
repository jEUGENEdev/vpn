package platform

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func Guard(name string) error {
	if os.Geteuid() != 0 {
		return errors.New("нужна установленная фоновая служба")
	}
	rules, e := guardRules(name)
	if e != nil {
		return e
	}
	hook, e := exec.Command("/sbin/pfctl", "-sr").Output()
	if e != nil {
		return errors.New("Не удалось проверить правила PF")
	}
	update, e := pfHookUpdate(string(hook))
	if e != nil {
		return e
	}
	if update != "" {
		if name != "" {
			return errors.New("PF hook lost during startup")
		}
		// Limit bootstrap to the filter rules, without loading unrelated NAT,
		// redirection rules or anchor contents from disk.
		load := exec.Command("/sbin/pfctl", "-R", "-f", "-")
		load.Stdin = strings.NewReader(update)
		if e = load.Run(); e != nil {
			return fmt.Errorf("PF hook: %w", e)
		}
		hook, e = exec.Command("/sbin/pfctl", "-sr").Output()
		if e != nil {
			return errors.New("Не удалось проверить правила PF")
		}
		if update, e = pfHookUpdate(string(hook)); e != nil || update != "" {
			return errors.New("PF hook unavailable")
		}
	}
	cmd := exec.Command("/sbin/pfctl", "-a", "linevpn", "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if b, e := cmd.CombinedOutput(); e != nil {
		return fmt.Errorf("PF: %s: %w", b, e)
	}
	info, e := exec.Command("/sbin/pfctl", "-s", "info").CombinedOutput()
	if e == nil && !strings.Contains(string(info), "Status: Enabled") {
		if b, err := exec.Command("/sbin/pfctl", "-e").CombinedOutput(); err != nil {
			return fmt.Errorf("PF enable: %s: %w", b, err)
		}
		info, e = exec.Command("/sbin/pfctl", "-s", "info").CombinedOutput()
	}
	if e != nil || !strings.Contains(string(info), "Status: Enabled") {
		return errors.New("PF is not enabled")
	}
	// This affects every provider. An existing anchor cannot prove that
	// floating states predating protection are gone. See macos-network-recovery.md.
	if name == "" {
		if e := exec.Command("/sbin/pfctl", "-F", "states").Run(); e != nil {
			return e
		}
	}
	return nil
}

func Recover(dir string) error {
	if os.Geteuid() != 0 {
		return errors.New("для восстановления сети нужны права администратора")
	}
	// Independent cleanup: a broken DNS backup must not preserve a PF deny.
	var failures []error
	if b, err := exec.Command("/sbin/pfctl", "-a", "linevpn", "-F", "rules").CombinedOutput(); err != nil {
		failures = append(failures, fmt.Errorf("PF recovery: %s: %w", b, err))
	}
	failures = append(failures, systemDNS(dir).restore())
	return errors.Join(failures...)
}

func DropPrivileges(dir string) error {
	u, e := user.Lookup("_linevpn")
	if e != nil {
		return e
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if uid == 0 {
		return errors.New("invalid service UID")
	}
	if e = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Chown(path, uid, gid)
	}); e != nil {
		return e
	}
	if e = syscall.Setgroups([]int{gid}); e != nil {
		return e
	}
	if e = syscall.Setgid(gid); e != nil {
		return e
	}
	return syscall.Setuid(uid)
}

package platform

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

func startTunnelDNS(ctx context.Context) (*dnsSession, error) {
	key := fmt.Sprintf("State:/Network/Service/dev.linevpn.%d/DNS", os.Getpid())
	cmd := exec.Command("/usr/sbin/scutil")
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		input.Close()
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	s := newDNSSession(input, func() error {
		defer cancel() // An early exit must interrupt the startup probe, even on exit 0.
		return cmd.Wait()
	}, func(ctx context.Context) ([]byte, error) {
		check := exec.CommandContext(ctx, "/usr/sbin/scutil")
		check.Stdin = strings.NewReader("show " + key + "\n")
		return check.Output()
	})
	// SCDynamicStoreAddTemporaryValue lives only as long as this scutil session.
	// Never write Setup:/ keys or physical-interface DNS preferences.
	script := "d.init\nd.add ServerAddresses * " + tunnelDNS + "\nd.add SupplementalMatchDomains * \"\"\nd.add SupplementalMatchDomainsNoSearch # 1\nd.add SupplementalMatchOrders * # 1\nadd " + key + " temporary\n"
	if _, err = io.WriteString(input, script); err == nil {
		err = waitDNSRegistration(ctx, s.read)
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

package platform

import (
	"context"
	"fmt"
	"regexp"
	"time"
)

// scutil prints an indexed array for each key. Match the exact single DNS
// address and the catch-all domain, not a prefix or the NoSearch flag.
var (
	dnsAddress = regexp.MustCompile(`(?m)^\s*ServerAddresses\s*:\s*<array>\s*\{\s*0\s*:\s*` + regexp.QuoteMeta(tunnelDNS) + `\s*\}`)
	dnsDomain  = regexp.MustCompile(`(?m)^\s*SupplementalMatchDomains\s*:\s*<array>\s*\{\s*0\s*:\s*("")?\s*\}`)
)

func registeredDNS(data []byte) bool { return dnsAddress.Match(data) && dnsDomain.Match(data) }

// Registration is asynchronous. Only a read of the installed DNS dictionary
// can confirm readiness; a missing/incomplete key must not be reported as ready.
func waitDNSRegistration(ctx context.Context, read func(context.Context) ([]byte, error)) error {
	for {
		output, err := read(ctx)
		if err != nil {
			return fmt.Errorf("temporary DNS registration: %w", err)
		}
		if ctx.Err() == nil && registeredDNS(output) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("temporary DNS registration: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
}

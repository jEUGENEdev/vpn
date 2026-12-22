package platform

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const installedDNS = `<dictionary> {
  ServerAddresses : <array> {
    0 : 172.29.255.2
  }
  SupplementalMatchDomains : <array> {
    0 :
  }
  SupplementalMatchDomainsNoSearch : 1
  SupplementalMatchOrders : <array> {
    0 : 1
  }
}`

func TestDNSReadinessWaitsForInstalledDictionary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	reads := 0
	err := waitDNSRegistration(ctx, func(context.Context) ([]byte, error) {
		reads++
		if reads == 1 {
			return []byte("No such key"), nil
		}
		return []byte(installedDNS), nil
	})
	if err != nil || reads != 2 {
		t.Fatal("asynchronous registration was not confirmed", reads, err)
	}
}

func TestDNSReadinessRejectsMissingOrDifferentDictionary(t *testing.T) {
	for _, value := range []string{"No such key", "ServerAddresses : " + tunnelDNS, "SupplementalMatchDomains : 1.1.1.1"} {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := waitDNSRegistration(ctx, func(context.Context) ([]byte, error) { return []byte(value), nil })
		if !errors.Is(err, context.Canceled) {
			t.Fatal("invalid DNS state reported ready", value, err)
		}
	}
	failure := errors.New("configd unavailable")
	if err := waitDNSRegistration(context.Background(), func(context.Context) ([]byte, error) { return nil, failure }); !errors.Is(err, failure) {
		t.Fatal("DNS read failure hidden", err)
	}
}

func TestDNSReadinessRejectsPartialOrForeignValues(t *testing.T) {
	for _, raw := range []string{
		strings.Replace(installedDNS, tunnelDNS, tunnelDNS+"0", 1),
		strings.Replace(installedDNS, "0 :\n", "0 : example.com\n", 1),
		strings.Replace(installedDNS, "0 : 172", "1 : 172", 1),
		strings.Replace(installedDNS, tunnelDNS, tunnelDNS+"\n    1 : 127.0.0.1", 1),
		"ServerAddresses : 172.29.255.20\nSupplementalMatchDomains :",
		"ServerAddresses : 172.29.255.2\nSupplementalMatchDomainsNoSearch : 1",
		"ServerAddresses : 172.29.255.2\nSupplementalMatchDomains : example.com",
	} {
		if registeredDNS([]byte(raw)) {
			t.Error("wrong temporary DNS dictionary reported ready")
		}
	}
}

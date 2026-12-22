package platform

import (
	"errors"
	"strconv"
	"strings"
)

// Keep PF rules pure so both IPv4/IPv6 deny coverage and interface validation
// can be checked without changing the host firewall.
func guardRules(name string) (string, error) {
	if name != "" {
		if !strings.HasPrefix(name, "utun") {
			return "", errors.New("invalid tunnel interface")
		}
		if _, err := strconv.ParseUint(strings.TrimPrefix(name, "utun"), 10, 32); err != nil {
			return "", errors.New("invalid tunnel interface")
		}
	}
	rules := "pass out quick on lo0 all flags any no state\npass out quick proto { tcp udp } from any to any user _linevpn keep state (if-bound)\npass out quick inet proto udp from any port 68 to 255.255.255.255 port 67\npass out quick inet6 proto udp from any port 546 to ff02::1:2 port 547\npass out quick inet6 proto icmp6 icmp6-type { routersol, neighbrsol, neighbradv }\n"
	if name != "" {
		rules += "pass out quick on " + name + " all keep state (if-bound)\n"
	}
	return rules + "block drop out quick all\n", nil
}

// A fresh install has written /etc/pf.conf but its hook may not yet be live.
// Never replay that file over dynamically installed rules. Only bootstrap a
// stock (or empty) filter, preserving the system hooks and their subanchors.
func pfHookUpdate(live string) (string, error) {
	var stock strings.Builder
	foreign := false
	for _, line := range strings.Split(live, "\n") {
		switch strings.TrimSpace(line) {
		case "":
		case `anchor "linevpn" all`, `anchor "linevpn"`:
			return "", nil
		case `scrub-anchor "com.apple/*" all fragment reassemble`, `scrub-anchor "com.apple/*" all`:
			stock.WriteString("scrub-anchor \"com.apple/*\"\n")
		case `anchor "com.apple/*" all`:
			stock.WriteString("anchor \"com.apple/*\"\n")
		default:
			foreign = true
		}
	}
	if foreign {
		return "", errors.New("В активных правилах PF отсутствует anchor linevpn. Сторонние правила оставлены без изменений.")
	}
	return stock.String() + "anchor \"linevpn\"\n", nil
}

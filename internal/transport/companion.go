package transport

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"

	"github.com/jEUGENEdev/vpn/internal/policy"
)

// Companion identifies the locally approved SOCKS process and the sole
// remote gateway it may reach outside the tunnel. It is device-local.
type Companion struct {
	AppID    string         `json:"app_id"`
	Port     uint16         `json:"port"`
	Endpoint netip.AddrPort `json:"endpoint"`
}

func (p Companion) Valid() bool {
	id, err := hex.DecodeString(p.AppID)
	return err == nil && len(id) == 32 && p.AppID == strings.ToLower(p.AppID) && p.Port != 0 &&
		p.Endpoint.IsValid() && p.Endpoint.Port() != 0 && p.Endpoint.Port() != 53 &&
		!p.Endpoint.Addr().Is4In6() && policy.Public(p.Endpoint.Addr())
}

// Both the native confirmation and the service use the same validated tuple.
func ParseCompanion(fields map[string]any) (*Companion, error) {
	id, _ := fields["app_id"].(string)
	raw, _ := fields["endpoint"].(string)
	endpoint, err := netip.ParseAddrPort(strings.TrimSpace(raw))
	port, _ := fields["port"].(float64)
	if err != nil || len(fields) != 4 || fields["confirm"] != true || port < 1 || port > 65535 || port != float64(uint16(port)) {
		return nil, errors.New("укажите приложение, порт SOCKS5 и IP:порт сервера второго VPN")
	}
	profile := &Companion{AppID: id, Endpoint: endpoint, Port: uint16(port)}
	if !profile.Valid() {
		return nil, errors.New("нужны проверенное приложение и публичный IP сервера с портом, отличным от 53")
	}
	return profile, nil
}

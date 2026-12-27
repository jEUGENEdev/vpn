package transport

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jEUGENEdev/vpn/internal/policy"
)

// VPNAdapter is a local selection, never an interface index supplied to the OS.
// The platform resolves the identity again before binding each socket.
type VPNAdapter struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

func validCompanionID(s string) bool {
	if len(s) != 64 || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (a VPNAdapter) Valid() bool {
	if !validCompanionID(a.ID) || a.Name == "" || len(a.Name) > 256 || !utf8.ValidString(a.Name) || a.Name != strings.TrimSpace(a.Name) {
		return false
	}
	for _, r := range a.Name {
		if !unicode.IsPrint(r) || r == unicode.ReplacementChar {
			return false
		}
	}
	return true
}

// Companion pins one executable and gateway. The data path is either an
// independently managed TUN or a verified local SOCKS5 listener, never both.
type Companion struct {
	AppID    string         `json:"app_id"`
	Port     uint16         `json:"port,omitempty"`
	Adapter  *VPNAdapter    `json:"adapter,omitempty"`
	Endpoint netip.AddrPort `json:"endpoint"`
}

func (p Companion) Valid() bool {
	pathOK := p.Port != 0
	if p.Adapter != nil {
		pathOK = p.Port == 0 && p.Adapter.Valid()
	}
	return pathOK && validCompanionID(p.AppID) &&
		p.Endpoint.IsValid() && p.Endpoint.Port() != 0 && p.Endpoint.Port() != 53 &&
		!p.Endpoint.Addr().Is4In6() && policy.Public(p.Endpoint.Addr())
}

// Both the native confirmation and the service use the same validated tuple.
func ParseCompanion(fields map[string]any) (*Companion, error) {
	id, _ := fields["app_id"].(string)
	raw, _ := fields["endpoint"].(string)
	endpoint, err := netip.ParseAddrPort(strings.TrimSpace(raw))
	if err != nil || len(fields) != 4 || fields["confirm"] != true {
		return nil, errors.New("укажите приложение и IP:порт сервера второго VPN")
	}
	profile := &Companion{AppID: id, Endpoint: endpoint}
	if value, ok := fields["adapter"]; ok {
		adapter, _ := value.(map[string]any)
		name, _ := adapter["name"].(string)
		key, _ := adapter["id"].(string)
		profile.Adapter = &VPNAdapter{Name: name, ID: key}
		if len(adapter) != 2 || !profile.Adapter.Valid() {
			return nil, errors.New("выберите адаптер второго VPN")
		}
	} else {
		port, _ := fields["port"].(float64)
		if port < 1 || port > 65535 || port != float64(uint16(port)) {
			return nil, errors.New("укажите локальный порт SOCKS5")
		}
		profile.Port = uint16(port)
	}
	if !profile.Valid() {
		return nil, errors.New("нужны проверенное приложение и публичный IP сервера с портом, отличным от 53")
	}
	return profile, nil
}

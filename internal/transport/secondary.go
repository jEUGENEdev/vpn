package transport

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/jEUGENEdev/vpn/internal/model"
	"github.com/jEUGENEdev/vpn/internal/policy"
	"github.com/xtls/xray-core/common/uuid"
)

// SecondaryURI is a local credential. Only the private profile file may
// serialize it. Neither URI parsing errors nor Xray errors are safe to display.
type SecondaryURI string

func (SecondaryURI) String() string         { return "SecondaryURI{redacted}" }
func (u SecondaryURI) GoString() string     { return u.String() }
func (u SecondaryURI) LogValue() slog.Value { return slog.StringValue(u.String()) }

var (
	errSecondary = errors.New("проверьте ссылку VLESS с REALITY и параметры XHTTP или TCP")
	xhttpPath    = regexp.MustCompile("^/[a-zA-Z0-9._~/-]*$")
)

// Endpoint returns only the validated IP and port for the native confirmation.
func (u SecondaryURI) Endpoint() (string, error) {
	_, endpoint, err := u.parse()
	return endpoint, err
}

// Config generates a single outbound. Never import arbitrary Xray JSON,
// extra transports, DNS settings, listeners, routing rules or local file paths.
func (u SecondaryURI) Config() (map[string]any, error) {
	cfg, _, err := u.parse()
	if err != nil {
		return nil, err
	}
	if ValidateConfig(cfg) != nil {
		return nil, errSecondary
	}
	return cfg, nil
}

func (u SecondaryURI) parse() (obj, string, error) {
	if len(u) == 0 || len(u) > 4096 {
		return nil, "", errSecondary
	}
	link, err := url.Parse(string(u))
	if err != nil || link.Scheme != "vless" || link.User == nil || link.Path != "" {
		return nil, "", errSecondary
	}
	// Xray also accepts arbitrary text as an ID. Only accept UUID links here.
	id, err := uuid.ParseString(link.User.Username())
	if _, hasPassword := link.User.Password(); err != nil || hasPassword || !strings.EqualFold(id.String(), link.User.Username()) || id == (uuid.UUID{}) {
		return nil, "", errSecondary
	}
	// Both VPN servers are contacted outside the TUN. A hostname would
	// require a direct resolver and permit rebinding to a local service.
	addr, err := netip.ParseAddrPort(link.Host)
	if err != nil || addr.Port() == 0 || !policy.Public(addr.Addr()) {
		return nil, "", errors.New("для второго VPN нужен публичный IP-адрес с портом")
	}
	q, err := url.ParseQuery(link.RawQuery)
	if err != nil || q.Get("security") != "reality" {
		return nil, "", errSecondary
	}
	for name, values := range q {
		if len(values) != 1 {
			return nil, "", errSecondary
		}
		switch name {
		case "security", "type", "sni", "pbk", "sid", "fp", "encryption", "spx", "flow", "headerType", "path", "host", "mode":
		default:
			return nil, "", errSecondary
		}
	}
	if (q.Has("encryption") && q.Get("encryption") != "none") || (q.Has("fp") && q.Get("fp") != "chrome") || (q.Has("spx") && q.Get("spx") != "/") {
		return nil, "", errSecondary
	}
	sni := secondaryDomain(q.Get("sni"))
	key, err := base64.RawURLEncoding.Strict().DecodeString(q.Get("pbk"))
	if sni == "" || err != nil || len(q.Get("pbk")) != 43 || len(key) != 32 || [32]byte(key) == [32]byte{} {
		return nil, "", errSecondary
	}
	sid, err := hex.DecodeString(q.Get("sid"))
	if err != nil || len(sid) < 1 || len(sid) > 8 {
		return nil, "", errSecondary
	}

	cfg := ClientConfig(model.Profile{
		Server: addr.Addr().Unmap().String(), Port: int(addr.Port()), UUID: id.String(),
		SNI: sni, PublicKey: q.Get("pbk"), ShortID: q.Get("sid"), Path: q.Get("path"),
	})
	out := cfg["outbounds"].([]obj)[0]
	stream := out["streamSettings"].(obj)
	switch q.Get("type") {
	case "xhttp":
		path := q.Get("path")
		if len(path) > 1024 || !xhttpPath.MatchString(path) || strings.HasPrefix(path, "//") || q.Get("flow") != "" || q.Has("headerType") {
			return nil, "", errSecondary
		}
		x := stream["xhttpSettings"].(obj)
		if host := q.Get("host"); host != "" {
			if normalized := secondaryDomain(host); normalized != "" {
				x["host"] = normalized
			} else {
				return nil, "", errSecondary
			}
		}
		switch mode := q.Get("mode"); mode {
		case "":
		case "auto", "packet-up", "stream-up", "stream-one":
			x["mode"] = mode
		default:
			return nil, "", errSecondary
		}
	case "tcp", "raw":
		flow := q.Get("flow")
		if q.Has("path") || q.Has("host") || q.Has("mode") || (q.Has("headerType") && q.Get("headerType") != "none") {
			return nil, "", errSecondary
		}
		switch flow {
		case "", "xtls-rprx-vision", "xtls-rprx-vision-udp443":
		default:
			return nil, "", errSecondary
		}
		stream["network"] = "tcp"
		delete(stream, "xhttpSettings")
		if flow != "" {
			next := out["settings"].(obj)["vnext"].([]obj)[0]
			next["users"].([]obj)[0]["flow"] = flow
		}
	default:
		return nil, "", errSecondary
	}
	return cfg, addr.String(), nil
}

func secondaryDomain(s string) string {
	name, err := policy.NormalizeTarget(s)
	if err != nil || strings.TrimSpace(s) != s {
		return ""
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return ""
	}
	return name
}

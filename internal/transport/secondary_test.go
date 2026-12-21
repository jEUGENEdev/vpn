package transport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/jEUGENEdev/vpn/internal/secure"
)

func TestSecondaryURIOnlyGeneratesProtectedOutbound(t *testing.T) {
	id, key := secure.UUID(), secure.Token()
	for _, tc := range []struct {
		network, endpoint, settings, flow string
	}{
		{"xhttp", "1.1.1.1:443", "&path=%2Ftest&host=example.com&mode=packet-up", ""},
		{"tcp", "[2606:4700:4700::1111]:8443", "&headerType=none&flow=xtls-rprx-vision", "xtls-rprx-vision"},
		{"raw", "8.8.8.8:443", "&flow=xtls-rprx-vision-udp443", "xtls-rprx-vision-udp443"},
		{"tcp", "1.1.1.1:443", "", ""},
	} {
		t.Run(tc.network, func(t *testing.T) {
			u := SecondaryURI("vless://" + id + "@" + tc.endpoint + "?encryption=none&security=reality&sni=example.com&fp=chrome&pbk=" + key + "&sid=12ab&spx=%2F&type=" + tc.network + tc.settings + "#private-label")
			if endpoint, err := u.Endpoint(); err != nil || endpoint != tc.endpoint {
				t.Fatal("bad confirmation endpoint", err)
			}
			cfg, err := u.Config()
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg) != 2 || cfg["log"].(obj)["loglevel"] != "none" || len(cfg["outbounds"].([]obj)) != 1 {
				t.Fatal("unexpected listener, logging or fallback")
			}
			out := cfg["outbounds"].([]obj)[0]
			stream := out["streamSettings"].(obj)
			user := out["settings"].(obj)["vnext"].([]obj)[0]["users"].([]obj)[0]
			if out["protocol"] != "vless" || stream["security"] != "reality" || stream["realitySettings"].(obj)["publicKey"] != key || user["id"] != id {
				t.Fatal("transport settings changed")
			}
			if tc.network == "xhttp" {
				x := stream["xhttpSettings"].(obj)
				if stream["network"] != "xhttp" || x["host"] != "example.com" || x["path"] != "/test" || x["mode"] != "packet-up" {
					t.Fatal("XHTTP settings changed")
				}
			} else if flow, _ := user["flow"].(string); flow != tc.flow || stream["network"] != "tcp" || stream["xhttpSettings"] != nil {
				t.Fatal("TCP settings changed")
			}
			// Start and stop Xray without dialing the endpoint.
			var r Runtime
			if r.Apply(cfg) != nil {
				t.Fatal("generated config cannot start")
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			var logs bytes.Buffer
			slog.New(slog.NewJSONHandler(&logs, nil)).Info("test", "uri", u)
			logs.WriteString(fmt.Sprintf("%s %q %#v", u, u, u))
			if strings.Contains(logs.String(), id) || strings.Contains(logs.String(), key) || strings.Contains(logs.String(), "private-label") {
				t.Fatal("formatted URI contains secrets")
			}
			var saved SecondaryURI
			raw, err := json.Marshal(u)
			if err != nil || json.Unmarshal(raw, &saved) != nil || saved != u {
				t.Fatal("private JSON persistence lost the profile")
			}
		})
	}
}

func TestSecondaryURIRejectsUnsafeOrAmbiguousInput(t *testing.T) {
	id, key := secure.UUID(), secure.Token()
	valid := "vless://" + id + "@1.1.1.1:443?security=reality&pbk=" + key + "&sni=example.com&sid=12ab&type=xhttp&path=%2Ftest"
	for i, tc := range []struct{ from, to string }{
		{"vless:", "https:"}, {id, "custom-secret"}, {id, id + ":password"},
		{"1.1.1.1", "example.com"}, {"1.1.1.1", "127.0.0.1"}, {"1.1.1.1", "[::ffff:10.0.0.1]"},
		{"1.1.1.1", "169.254.169.254"}, {"1.1.1.1", "[fe80::1%25eth0]"},
		{":443", ""}, {":443", ":0"}, {":443", ":65536"}, {":443", ":443/secret"},
		{"security=reality", "security=none"}, {"security=reality", "security=tls"},
		{"security=reality", "security=reality&security=reality"}, {"security=reality", "allowInsecure=1"},
		{key, "abc"}, {key, key + "%0a"}, {"sid=12ab", "sid="}, {"sid=12ab", "sid=bad"}, {"sid=12ab", "sid=gg"},
		{"sid=12ab", "sid=1234567890abcdef00"}, {"example.com", "127.0.0.1"}, {"example.com", "host%0D%0A"},
		{"type=xhttp", "type=ws"}, {"type=xhttp", "type=tcp"}, {"%2Ftest", "%2F%2Fexample.com"}, {"%2Ftest", "%2F%00"},
		{"%2Ftest", "%2Ftest&extra=%7B%7D"}, {"%2Ftest", "%2Ftest&x=%zz"},
		{"%2Ftest", "%2Ftest&mode=bad"}, {"%2Ftest", "%2Ftest&flow=xtls-rprx-vision"},
		{"%2Ftest", "%2Ftest&encryption=unknown"}, {"%2Ftest", "%2Ftest&fp=unsafe"},
		{"xhttp&path=%2Ftest", "tcp&flow=unknown"}, {"%2Ftest", strings.Repeat("x", 4096)},
	} {
		u := SecondaryURI(strings.Replace(valid, tc.from, tc.to, 1))
		cfg, err := u.Config()
		endpoint, endpointErr := u.Endpoint()
		if err == nil || cfg != nil || endpoint != "" || endpointErr == nil {
			t.Errorf("unsafe substitution %d accepted", i)
			continue
		}
		for _, secret := range []string{id, key, "custom-secret", "password"} {
			if strings.Contains(err.Error()+endpointErr.Error(), secret) {
				t.Fatal("error disclosed input")
			}
		}
	}
}

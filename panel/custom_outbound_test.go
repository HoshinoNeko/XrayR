package panel

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func TestCustomOutboundCompatibility(t *testing.T) {
	for _, tc := range []struct{ protocol, key, extra string }{
		{"vmess", "vnext", `,"users":[{"id":"123e4567-e89b-42d3-a456-426614174000","security":"auto"}]`},
		{"vless", "vnext", `,"users":[{"id":"123e4567-e89b-42d3-a456-426614174000","encryption":"none","flow":"xtls-rprx-vision"}]`},
		{"socks", "servers", ""},
		{"socks", "servers", `,"users":[{"user":"alice","pass":"example"}]`},
		{"http", "servers", `,"users":[{"user":"alice","pass":"example"}]`},
		{"shadowsocks", "servers", `,"method":"aes-128-gcm","password":"example"`},
		{"trojan", "servers", `,"password":"example"`},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			data := fmt.Sprintf(`[{"protocol":%q,"tag":"legacy","settings":{%q:[{"address":"127.0.0.1","port":1080%s}]}}]`, tc.protocol, tc.key, tc.extra)
			configs, err := parseCustomOutbounds([]byte(data))
			if err != nil {
				t.Fatal(err)
			}
			var flat map[string]any
			if err := json.Unmarshal(*configs[0].Settings, &flat); err != nil {
				t.Fatal(err)
			}
			if flat["address"] != "127.0.0.1" || flat["port"] != float64(1080) || flat[tc.key] != nil || flat["users"] != nil {
				t.Fatalf("unexpected endpoint: %v", flat)
			}
			if tc.protocol == "vless" && flat["flow"] != "xtls-rprx-vision" {
				t.Fatal("lost flow")
			}
			if _, err := configs[0].Build(); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, raw := range []string{
		`{"servers":[{"address":"","port":1080}]}`,
		`{"servers":[{"address":"localhost","port":null}]}`,
		`{"servers":[{"address":"localhost","port":0}]}`,
		`{"servers":[{"address":"localhost","port":65536}]}`,
		`{"servers":[{"address":"localhost","port":1080,"users":null}]}`,
		`{"servers":[{"address":"localhost","port":1080,"users":[{"Address":"other"}]}]}`,
		`{"servers":[]}`,
		`{"servers":[null]}`,
		`{"servers":[{},{}]}`,
		`{"address":"localhost","servers":[{"address":"localhost","port":1080}]}`,
		`{"servers":[{"address":"localhost","port":1080,"users":[{},{}]}]}`,
	} {
		if _, err := parseCustomOutbounds([]byte(`[{"protocol":"socks","settings":` + raw + `}]`)); err == nil {
			t.Errorf("accepted ambiguous settings %s", raw)
		}
	}
	data, err := os.ReadFile("../release/config/custom_outbound.json")
	if err != nil {
		t.Fatal(err)
	}
	configs, err := parseCustomOutbounds(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range configs {
		if _, err := c.Build(); err != nil {
			t.Fatal(err)
		}
	}
}

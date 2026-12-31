package sspanel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/HoshinoNeko/XrayR/api"
)

func TestGetNodeInfoHysteria2Contract(t *testing.T) {
	var capability string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capability = r.Header.Get("X-XrayR-Capabilities")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ret":1,"data":{"sort":15,"server":"hy.example.com","version":"2026.9.0","enabled":true,"node_speedlimit":100,"custom_config":{"offset_port_node":"443","host":"hy.example.com","allow_insecure":false,"hysteria2":{"version":2,"udpIdleTimeout":60,"finalmask":{"udp":[{"type":"salamander","settings":{"password":"obfs"}}],"quicParams":{"congestion":"bbr"}},"portHopping":{"enabled":true,"autoConfigureFirewall":false,"ports":"20000-20100"}}}}}`))
	}))
	defer server.Close()

	client := New(&api.Config{APIHost: server.URL, NodeID: 7, NodeType: "V2ray"})
	node, err := client.GetNodeInfo()
	if err != nil {
		t.Fatal(err)
	}
	if capability == "" {
		t.Fatal("capability header was not sent")
	}
	if node.NodeType != "Hysteria2" || node.Port != 443 || node.TransportProtocol != "hysteria" {
		t.Fatalf("unexpected node: %#v", node)
	}
	if node.Hysteria2 == nil || node.Hysteria2.PortHopping == nil || node.Hysteria2.PortHopping.Ports != "20000-20100" {
		t.Fatalf("hysteria2 config not preserved: %#v", node.Hysteria2)
	}
}

func TestParseDisabledNode(t *testing.T) {
	enabled := false
	custom, _ := json.Marshal(map[string]any{
		"offset_port_node": "443",
		"hysteria2":        map[string]any{"version": 2},
	})
	client := New(&api.Config{NodeID: 7, NodeType: "V2ray"})
	node, err := client.ParseSSPanelNodeInfo(&NodeInfoResponse{Sort: 15, Enabled: &enabled, CustomConfig: custom})
	if err != nil {
		t.Fatal(err)
	}
	if !node.Disabled {
		t.Fatal("disabled panel state was not preserved")
	}
}

func TestSubtractTrafficAfterIdempotentRetry(t *testing.T) {
	current := []UserTraffic{{UID: 1, Upload: 150, Download: 260}, {UID: 2, Upload: 10}}
	reported := []UserTraffic{{UID: 1, Upload: 100, Download: 200}}
	got := subtractTraffic(current, reported)
	if len(got) != 2 || got[0].Upload != 50 || got[0].Download != 60 || got[1].Upload != 10 {
		t.Fatalf("unexpected residual traffic: %#v", got)
	}
}

func TestKeepConnectUserLimitWinsOverLocalNodeLimit(t *testing.T) {
	client := New(&api.Config{NodeType: "V2ray", SpeedLimit: 100})
	users, err := client.ParseUserListResponse(&[]UserResponse{{
		ID:         1,
		UUID:       "00000000-0000-4000-8000-000000000001",
		SpeedLimit: 1,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(*users) != 1 || (*users)[0].SpeedLimit != 125000 {
		t.Fatalf("expected exhausted user to retain 1 Mbps limit, got %#v", *users)
	}
}

func TestVlessFlagMatchesPanelSubscriptionValues(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{`{}`, false},
		{`{"enable_vless":0}`, false},
		{`{"enable_vless":"0"}`, false},
		{`{"enable_vless":false}`, false},
		{`{"enable_vless":"true"}`, false},
		{`{"enable_vless":"\u0031"}`, true},
		{`{"enable_vless":null}`, false},
		{`{"enable_vless":1}`, true},
		{`{"enable_vless":"1"}`, true},
		{`{"enable_vless":true}`, true},
	} {
		var config CustomConfig
		if err := json.Unmarshal([]byte(tc.raw), &config); err != nil {
			t.Fatalf("unmarshal %s: %v", tc.raw, err)
		}
		if bool(config.EnableVless) != tc.want {
			t.Fatalf("enable_vless %s: got %v, want %v", tc.raw, config.EnableVless, tc.want)
		}
		var settings map[string]any
		if err := json.Unmarshal([]byte(tc.raw), &settings); err != nil {
			t.Fatal(err)
		}
		settings["offset_port_node"] = "443"
		settings["network"] = "tcp"
		settings["flow"] = "xtls-rprx-vision"
		custom, err := json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		client := New(&api.Config{NodeType: "V2ray"})
		node, err := client.ParseSSPanelNodeInfo(&NodeInfoResponse{Sort: 11, CustomConfig: custom})
		if err != nil {
			t.Fatalf("parse %s: %v", tc.raw, err)
		}
		if node.EnableVless != tc.want || node.VlessFlow != "xtls-rprx-vision" {
			t.Fatalf("node %s: unexpected VLESS/flow %#v", tc.raw, node)
		}
	}
}

func TestVlessTransportDefaultsAndAliases(t *testing.T) {
	for _, tc := range []struct{ network, want string }{
		{"", "tcp"}, {"raw", "tcp"}, {"websocket", "ws"}, {"WS", "ws"}, {"splithttp", "xhttp"},
	} {
		raw, err := json.Marshal(map[string]any{"enable_vless": 1, "offset_port_node": "443", "network": tc.network})
		if err != nil {
			t.Fatal(err)
		}
		node, err := New(&api.Config{NodeType: "V2ray"}).ParseSSPanelNodeInfo(&NodeInfoResponse{Sort: 11, CustomConfig: raw})
		if err != nil {
			t.Fatal(err)
		}
		if node.TransportProtocol != tc.want {
			t.Fatalf("network %q: got %q, want %q", tc.network, node.TransportProtocol, tc.want)
		}
	}
}

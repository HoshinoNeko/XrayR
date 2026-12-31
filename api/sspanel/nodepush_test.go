package sspanel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HoshinoNeko/XrayR/api"
	"github.com/gorilla/websocket"
)

func TestNodePushSettings(t *testing.T) {
	for _, tc := range []struct {
		version, flag             string
		local, ignore, want, warn bool
	}{
		{"26.7.0", "", false, false, false, false},
		{"26.5.0", "true", false, false, false, true},
		{"v26.5.0", "", true, false, false, true},
		{"2026.4.99", "1", false, false, false, true},
		{"26.5.1", "", true, false, true, false},
		{"v26.6.0", "true", false, false, true, false},
		{"2026.7.0", `"1"`, false, false, true, false},
		{"26.7.0", "0", true, false, false, false},
		{"26.7.0", "false", true, false, false, false},
		{"26.7.0", `"0"`, true, false, false, false},
		{"26.7.0", "null", true, false, true, false},
		{"26.7.0", "true", false, true, false, false},
		{"26.7.0", `"invalid"`, true, false, false, true},
		{"26.7.bad", "1", false, false, false, true},
	} {
		t.Run(tc.version+"_"+tc.flag, func(t *testing.T) {
			panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				field := ""
				if tc.flag != "" {
					field = `,"enable_node_push":` + tc.flag
				}
				fmt.Fprintf(w, `{"ret":1,"data":{"version":%q,"sort":11,"server":"localhost;443;0;tcp;;","custom_config":{"offset_port_node":443,"network":"tcp"%s}}}`, tc.version, field)
			}))
			defer panel.Close()
			c := New(&api.Config{APIHost: panel.URL, NodeID: 7, NodeType: "V2ray", EnableNodePush: tc.local, DisableCustomConfig: tc.ignore})
			c.client.SetTransport(panel.Client().Transport)
			if _, err := c.GetNodeInfo(); err != nil {
				t.Fatal(err)
			}
			if (c.pushConfig.sort != 0) != tc.want || (c.pushConfig.warning != "") != tc.warn {
				t.Fatalf("unexpected settings %+v", c.pushConfig)
			}
		})
	}
}

func TestNodePushWSS(t *testing.T) {
	var polls, alive atomic.Int32
	socket := make(chan *websocket.Conn, 1)
	done := make(chan struct{})
	pong := make(chan struct{}, 1)
	const key = "test&+/="
	panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/mod_mu/users":
			polls.Add(1)
			fmt.Fprint(w, `{"ret":1,"data":[{"id":42,"uuid":"fallback"}]}`)
		case "/api/v2/server/handshake":
			if r.Method != "POST" || r.FormValue("node_id") != "7" || r.FormValue("token") != key || r.URL.RawQuery != "" {
				t.Error("invalid handshake")
			}
			fmt.Fprintf(w, `{"websocket":{"enabled":true,"ws_url":"wss://%s/ws/node","replaces_pull":true}}`, r.Host)
		case "/ws/node":
			if r.URL.Query().Get("token") != key || r.URL.Query().Get("node_id") != "7" {
				t.Error("invalid socket auth")
			}
			conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer close(done)
			defer conn.Close()
			socket <- conn
			for {
				var m pushMessage
				if conn.ReadJSON(&m) != nil {
					return
				}
				if m.Event == "pong" {
					pong <- struct{}{}
				}
			}
		case "/api/v1/server/UniProxy/alivelist":
			if r.URL.Query().Get("token") != key {
				t.Error("no alive auth")
			}
			alive.Add(1)
			fmt.Fprint(w, `{"alive":{"2":2}}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	defer panel.Close()
	c := New(&api.Config{APIHost: panel.URL, Key: key, NodeID: 7, NodeType: "V2ray", EnableNodePush: true})
	c.client.SetTransport(panel.Client().Transport)
	c.version = "2026.7.0"
	c.configurePush(&NodeInfoResponse{Sort: 11})
	events := make(chan bool, 10)
	c.SetNodePushHandler(func(ctx context.Context, config bool) { events <- config })
	defer c.SetNodePushHandler(nil)
	var conn *websocket.Conn
	select {
	case conn = <-socket:
	case <-time.After(3 * time.Second):
		t.Fatal("no WSS connection")
	}
	send := func(s string) {
		t.Helper()
		if err := conn.WriteMessage(websocket.TextMessage, []byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	next := func(config bool) {
		t.Helper()
		select {
		case got := <-events:
			if got != config {
				t.Fatalf("config event = %v", got)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("no update")
		}
	}
	users := func() []api.UserInfo {
		t.Helper()
		u, err := c.GetUserList()
		if err != nil {
			t.Fatal(err)
		}
		return *u
	}
	if u := users(); len(u) != 1 || u[0].UID != 42 {
		t.Fatal("did not poll before sync")
	}
	send(`{"event":"auth.success","data":{"node_id":7}}`)
	send(`{"event":"ping","data":{}}`)
	select {
	case <-pong:
	case <-time.After(3 * time.Second):
		t.Fatal("no pong")
	}
	send(`{"event":"sync.users","data":{"node_id":7,"users":[{"id":0,"uuid":"nobody","speed_limit":0,"device_limit":0}]}}`)
	next(false)
	if len(users()) != 0 {
		t.Fatal("placeholder authorized")
	}
	send(`{"event":"sync.user.delta","data":{"node_id":7,"action":"add","users":[{"id":2,"uuid":"first","speed_limit":50,"device_limit":0}]}}`)
	next(false)
	if u := users(); len(u) != 1 || u[0].UUID != "first" || u[0].SpeedLimit != 6250000 || alive.Load() != 0 {
		t.Fatal(u)
	}
	send(`{"event":"sync.user.delta","data":{"node_id":7,"action":"add","users":[{"id":2,"uuid":"new","speed_limit":1,"device_limit":3}]}}`)
	next(false)
	c.LastReportOnline[2] = 1
	c.lastOnlineAt = time.Now()
	for range 2 {
		if u := users(); len(u) != 1 || u[0].DeviceLimit != 2 || u[0].UUID != "new" || u[0].SpeedLimit != 125000 {
			t.Fatal(u)
		}
	}
	send(`{"event":"sync.config","data":{"node_id":7,"config":{}}}`)
	next(true)
	send(`{"event":"sync.user.delta","data":{"node_id":7,"action":"remove","users":[{"id":2}]}}`)
	next(false)
	if len(users()) != 0 || polls.Load() != 1 || alive.Load() != 2 {
		t.Fatal("unexpected HTTP pull or user retained")
	}
	send(`{"event":"sync.users","data":{"node_id":8,"users":[]}}`)
	next(true)
	if u := users(); len(u) != 1 || u[0].UID != 42 || polls.Load() != 2 {
		t.Fatal("no fallback on wrong node")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("connection not closed")
	}
}

func TestNodePushRefusesUnsafeEndpoint(t *testing.T) {
	for _, endpoint := range []string{"ws://%s/ws/node", "wss://other.invalid/ws/node?%s", "wss://%s/ws/node?node=8", "wss://%s/other"} {
		panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"websocket":{"enabled":true,"ws_url":%q,"replaces_pull":true}}`, fmt.Sprintf(endpoint, r.Host))
		}))
		c := New(&api.Config{APIHost: panel.URL, Key: "secret"})
		c.client.SetTransport(panel.Client().Transport)
		_, err := c.connectPush(context.Background())
		panel.Close()
		if err == nil || !strings.Contains(err.Error(), "untrusted") {
			t.Fatalf("endpoint %s: %v", endpoint, err)
		}
	}
}

func TestNodePushRejectPartialUpdates(t *testing.T) {
	p := new(pushSession)
	for _, raw := range []string{
		`{"event":"sync.user.delta","data":{"action":"remove","users":[{"id":2}]}}`,
		`{"event":"sync.users","data":{"users":[{"id":2,"uuid":"test"}]}}`,
		`{"event":"sync.users","data":{}}`,
	} {
		var m pushMessage
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatal(err)
		}
		if p.apply(m) == nil || p.users != nil {
			t.Fatal("accepted invalid baseline")
		}
	}
}

func TestNodePushRetryAfterUnavailable(t *testing.T) {
	var attempts atomic.Int32
	stopped := make(chan struct{})
	panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v2/server/handshake":
			if attempts.Add(1) == 1 {
				fmt.Fprint(w, `{"websocket":{"enabled":false}}`)
				return
			}
			fmt.Fprintf(w, `{"websocket":{"enabled":true,"ws_url":"wss://%s/ws/node","replaces_pull":true}}`, r.Host)
		case "/ws/node":
			conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			defer close(stopped)
			conn.WriteMessage(websocket.TextMessage, []byte(`{"event":"auth.success","data":{"node_id":7}}`))
			conn.WriteMessage(websocket.TextMessage, []byte(`{"event":"sync.users","data":{"node_id":7,"users":[{"id":12,"uuid":"test","speed_limit":0,"device_limit":0}]}}`))
			conn.ReadMessage()
		default:
			t.Error("unexpected request")
		}
	}))
	defer panel.Close()
	c := New(&api.Config{APIHost: panel.URL, Key: "test", NodeID: 7, EnableNodePush: true})
	c.client.SetTransport(panel.Client().Transport)
	c.version = "26.7.0"
	c.configurePush(&NodeInfoResponse{Sort: 15})
	event := make(chan struct{}, 1)
	c.SetNodePushHandler(func(context.Context, bool) { event <- struct{}{} })
	defer c.SetNodePushHandler(nil)
	select {
	case <-event:
	case <-time.After(10 * time.Second):
		t.Fatal("no retry after disabled handshake")
	}
	users, err := c.GetUserList()
	if err != nil || attempts.Load() != 2 || len(*users) != 1 || (*users)[0].UID != 12 {
		t.Fatal("failed to install snapshot after retry")
	}
	c.SetNodePushHandler(nil)
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("socket leaked")
	}
}

func TestNodePushLegacyIncomplete(t *testing.T) {
	c := New(&api.Config{})
	if _, err := c.ParseV2rayNodeResponse(&NodeInfoResponse{RawServerString: "node.example.com;443;0;tcp;none"}); err == nil {
		t.Fatal("accepted truncated server string")
	}
}

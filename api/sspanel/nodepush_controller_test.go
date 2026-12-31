package sspanel

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy"

	"github.com/HoshinoNeko/XrayR/api"
	"github.com/HoshinoNeko/XrayR/app/mydispatcher"
	"github.com/HoshinoNeko/XrayR/service/controller"
)

// A long poll interval ensures that all changes below come from NodePush.
func TestNodePushController(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	var polls, reports atomic.Int32
	var off atomic.Bool
	connected := make(chan *websocket.Conn, 1)
	closed := make(chan struct{})
	panel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/mod_mu/nodes/7/info":
			fmt.Fprintf(w, `{"ret":1,"data":{"sort":11,"version":"2026.7.0","custom_config":{"enable_node_push":%t,"offset_port_node":%d,"network":"tcp","enable_vless":1}}}`, !off.Load(), port)
		case "/mod_mu/users":
			polls.Add(1)
			fmt.Fprint(w, `{"ret":1,"data":[]}`)
		case "/api/v2/server/handshake":
			fmt.Fprintf(w, `{"websocket":{"enabled":true,"ws_url":"wss://%s/ws/node","replaces_pull":true}}`, r.Host)
		case "/ws/node":
			s, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer s.Close()
			defer close(closed)
			connected <- s
			s.ReadMessage()
		case "/mod_mu/users/traffic":
			var report struct {
				ID   string        `json:"report_id"`
				Data []UserTraffic `json:"data"`
			}
			if json.NewDecoder(r.Body).Decode(&report) != nil || report.ID == "" || len(report.Data) != 1 || report.Data[0].UID != 5 || report.Data[0].Download != 1234 {
				t.Error("wrong final report")
			}
			reports.Add(1)
			fmt.Fprint(w, `{"ret":1}`)
		default:
			t.Errorf("unexpected route %s", r.URL.Path)
		}
	}))
	defer panel.Close()
	dispatcher := new(mydispatcher.DefaultDispatcher)
	cfg := conf.Config{Stats: &conf.StatsConfig{}}
	built, err := cfg.Build()
	if err != nil {
		t.Fatal(err)
	}
	coreServer, err := core.NewWithDispatcher(context.Background(), built, dispatcher)
	if err != nil {
		t.Fatal(err)
	}
	defer coreServer.Close()
	if err = coreServer.Start(); err != nil {
		t.Fatal(err)
	}
	client := New(&api.Config{APIHost: panel.URL, Key: "test", NodeID: 7, NodeType: "V2ray"})
	client.client.SetTransport(panel.Client().Transport)
	c := controller.New(coreServer, client, &controller.Config{ListenIP: "127.0.0.1", SendIP: "0.0.0.0", UpdatePeriodic: 3600, DisableGetRule: true}, "SSpanel")
	if err = c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var conn *websocket.Conn
	select {
	case conn = <-connected:
	case <-time.After(4 * time.Second):
		t.Fatal("missing connection")
	}
	send := func(m string) {
		t.Helper()
		if err := conn.WriteMessage(websocket.TextMessage, []byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	h, err := coreServer.Inbound.GetHandler(context.Background(), c.Tag)
	if err != nil {
		t.Fatal(err)
	}
	manager := h.Proxy.(proxy.UserManager)
	tag := c.Tag + "||5"
	wait := func(present bool) {
		t.Helper()
		for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
			if (manager.GetUser(context.Background(), tag) != nil) == present {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("VLESS user present != %v", present)
	}
	send(`{"event":"auth.success","data":{"node_id":7}}`)
	send(`{"event":"sync.users","data":{"node_id":7,"users":[]}}`)
	send(`{"event":"sync.user.delta","data":{"node_id":7,"action":"add","users":[{"id":5,"uuid":"48c2a4ce-b100-4772-9443-e78690ae9f2e","speed_limit":1,"device_limit":0}]}}`)
	wait(true)
	bucket, limited, rejected := dispatcher.Limiter.GetUserBucket(c.Tag, tag, "127.0.0.1")
	if rejected || !limited || bucket.Limit() != 125000 {
		t.Fatal("missing 1 Mbps limit")
	}
	counter, err := coreServer.Stats.GetOrRegisterCounter("user>>>" + tag + ">>>traffic>>>downlink")
	if err != nil {
		t.Fatal(err)
	}
	counter.Add(1234)
	send(`{"event":"sync.user.delta","data":{"node_id":7,"action":"remove","users":[{"id":5}]}}`)
	wait(false)
	if _, _, reject := dispatcher.Limiter.GetUserBucket(c.Tag, tag, "127.0.0.1"); !reject || reports.Load() != 1 || polls.Load() != 1 {
		t.Fatalf("reject=%v, reports=%d, pulls=%d", reject, reports.Load(), polls.Load())
	}
	off.Store(true)
	send(`{"event":"sync.config","data":{"node_id":7,"config":{}}}`)
	select {
	case <-closed:
	case <-time.After(4 * time.Second):
		t.Fatal("panel override did not stop WSS")
	}
	for deadline := time.Now().Add(3 * time.Second); polls.Load() < 2 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if polls.Load() != 2 || reports.Load() != 1 {
		t.Fatal("HTTP polling did not resume cleanly")
	}
}

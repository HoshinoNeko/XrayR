package sspanel

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	log "github.com/sirupsen/logrus"

	"github.com/HoshinoNeko/XrayR/api"
)

var panelVersion = regexp.MustCompile(`^(?:20)?[0-9]{2}\.(?:0?[1-9]|1[0-2])\.[0-9]{1,6}$`)

// Ownership of the session and handler is serialized by the controller.
// The socket reader never calls the controller with the table locked.
type pushConfig struct {
	local   bool
	sort    int
	warning string
	handler func(context.Context, bool)
}

type pushSession struct {
	cancel        context.CancelFunc
	changed       chan struct{}
	mu            sync.Mutex
	configChanged bool
	users         map[int]UserResponse // nil until the authenticated full snapshot
}

func (c *APIClient) configurePush(node *NodeInfoResponse) {
	enabled := c.pushConfig.local
	var custom struct {
		Flag json.RawMessage `json:"enable_node_push"`
	}
	warning := ""
	if !c.DisableCustomConfig && json.Unmarshal(node.CustomConfig, &custom) == nil {
		switch string(custom.Flag) {
		case "", "null":
		case "true", "1", `"1"`, `"true"`:
			enabled = true
		case "false", "0", `"0"`, `"false"`:
			enabled = false
		default:
			enabled = false
			warning = "invalid custom_config.enable_node_push"
		}
	}
	if enabled {
		switch {
		case !panelVersion.MatchString(c.version) || compareVersion(c.version, "26.5.0") <= 0:
			warning = "SSPanel version " + strconv.Quote(c.version) + " does not support WSS NodePush (requires > 26.5.0)"
		case !strings.HasPrefix(c.APIHost, "https://"):
			warning = "WSS NodePush requires an HTTPS ApiHost"
		case node.Sort != 11 && node.Sort != 14 && node.Sort != 15 && node.Sort != 1:
			warning = "node type does not support WSS NodePush"
		}
	}
	if warning != "" && warning != c.pushConfig.warning {
		log.Warnf("SSPanel node %d: %s, using HTTP polling", c.NodeID, warning)
	}
	c.pushConfig.warning = warning
	sort := 0
	if enabled && warning == "" && (node.Enabled == nil || *node.Enabled) {
		sort = node.Sort
	}
	if sort != c.pushConfig.sort {
		c.stopPush()
		c.pushConfig.sort = sort
		c.startPush()
	}
}

// SetNodePushHandler is installed after HTTP bootstrap and removed on Close.
// A true notification also refreshes the authoritative /mod_mu node and rules.
func (c *APIClient) SetNodePushHandler(handler func(context.Context, bool)) {
	c.stopPush()
	c.pushConfig.handler = handler
	c.startPush()
}

func (c *APIClient) stopPush() {
	if c.push != nil {
		c.push.cancel()
		c.push = nil
	}
}

func (c *APIClient) startPush() {
	handler := c.pushConfig.handler
	if handler == nil || c.pushConfig.sort == 0 {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &pushSession{cancel: cancel, changed: make(chan struct{}, 1)}
	c.push = p
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-p.changed:
				p.mu.Lock()
				config := p.configChanged
				p.configChanged = false
				p.mu.Unlock()
				handler(ctx, config)
			}
		}
	}()
	go c.runPush(ctx, p)
}

func (p *pushSession) notify(config bool) {
	p.mu.Lock()
	p.configChanged = p.configChanged || config
	p.mu.Unlock()
	select {
	case p.changed <- struct{}{}:
	default:
	}
}

// Keep credentials out of redirects, Resty debug dumps and transport errors.
// Use the panel's transport (including its CA roots) for both protocols.
func (c *APIClient) pushRequest(ctx context.Context, path string, result any) error {
	form := url.Values{"token": {c.Key}, "node_id": {strconv.Itoa(c.NodeID)}}
	host := strings.TrimRight(c.APIHost, "/")
	method := http.MethodGet
	var body io.Reader
	if path == "/api/v2/server/handshake" {
		method = http.MethodPost
		body = strings.NewReader(form.Encode())
	} else {
		path += "?" + form.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, host+path, body)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil {
		return errors.New("invalid HTTPS API address")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := *c.client.GetClient()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return errors.New("NodePush API request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 32<<20)).Decode(result) != nil {
		return errors.New("invalid NodePush API response")
	}
	return nil
}

func (c *APIClient) connectPush(ctx context.Context) (*websocket.Conn, error) {
	var hello struct {
		Websocket struct {
			Enabled      bool   `json:"enabled"`
			URL          string `json:"ws_url"`
			ReplacesPull bool   `json:"replaces_pull"`
		} `json:"websocket"`
	}
	if err := c.pushRequest(ctx, "/api/v2/server/handshake", &hello); err != nil {
		return nil, err
	}
	ws := hello.Websocket
	if !ws.Enabled || !ws.ReplacesPull {
		return nil, errors.New("panel did not offer NodePush synchronization")
	}
	base, _ := url.Parse(c.APIHost)
	u, err := url.Parse(ws.URL)
	if err != nil || base == nil || u.Scheme != "wss" || !strings.EqualFold(u.Host, base.Host) || u.User != nil || u.Fragment != "" || u.Path != "/ws/node" || u.RawQuery != "" {
		return nil, errors.New("untrusted or remapped NodePush endpoint")
	}
	u.RawQuery = url.Values{"token": {c.Key}, "node_id": {strconv.Itoa(c.NodeID)}}.Encode()
	dialer := websocket.Dialer{HandshakeTimeout: c.client.GetClient().Timeout, Proxy: http.ProxyFromEnvironment}
	if transport, ok := c.client.GetClient().Transport.(*http.Transport); ok {
		dialer.TLSClientConfig = transport.TLSClientConfig.Clone()
		if dialer.TLSClientConfig != nil {
			dialer.TLSClientConfig.NextProtos = []string{"http/1.1"}
		}
	}
	conn, res, err := dialer.DialContext(ctx, u.String(), nil)
	if err != nil {
		if res != nil {
			res.Body.Close()
		}
		return nil, errors.New("WSS connection failed")
	}
	return conn, nil
}

func (c *APIClient) runPush(ctx context.Context, p *pushSession) {
	delay := 5 * time.Second
	for ctx.Err() == nil {
		err := c.readPush(ctx, p)
		p.mu.Lock()
		active := p.users != nil
		p.users = nil
		p.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		if active {
			p.notify(true)
			delay = 5 * time.Second
		}
		if err == nil {
			// Scheduled refresh, not a failure. A new session must start with a full table.
			continue
		}
		log.Warnf("SSPanel node %d: WSS NodePush unavailable (%v), polling HTTP, retry in %v", c.NodeID, err, delay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
			delay = min(2*delay, time.Minute)
		}
	}
}

func (c *APIClient) readPush(ctx context.Context, p *pushSession) error {
	conn, err := c.connectPush(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetReadLimit(32 << 20)
	authed, ready := false, false
	// No replay cursor in the upstream protocol. Renew the baseline periodically.
	refresh := time.Now().Add(time.Hour)
	deadline := time.Now().Add(90 * time.Second)
	for {
		conn.SetReadDeadline(deadline)
		var m pushMessage
		if conn.ReadJSON(&m) != nil {
			if !time.Now().Before(refresh) {
				return nil
			}
			return errors.New("socket closed or invalid message")
		}
		if m.Event == "ping" {
			conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if conn.WriteMessage(websocket.TextMessage, []byte(`{"event":"pong","data":{}}`)) != nil {
				return errors.New("pong failed")
			}
		} else if m.Event == "error" || m.Data.NodeID != c.NodeID {
			return errors.New("node authentication or identity mismatch")
		} else if !authed {
			if m.Event != "auth.success" {
				return errors.New("expected auth.success")
			}
			authed = true
		} else if m.Event == "sync.config" {
			p.notify(true)
		} else {
			if err := p.apply(m); err != nil {
				return err
			}
			if !ready {
				log.Infof("SSPanel node %d: WSS NodePush synchronized", c.NodeID)
			}
			ready = true
			p.notify(false)
		}
		if ready {
			deadline = time.Now().Add(120 * time.Second)
			if deadline.After(refresh) {
				deadline = refresh
			}
		}
	}
}

type pushMessage struct {
	Event string `json:"event"`
	Data  struct {
		NodeID int    `json:"node_id"`
		Action string `json:"action"`
		Users  []struct {
			ID      *int     `json:"id"`
			UUID    string   `json:"uuid"`
			Speed   *float64 `json:"speed_limit"`
			Devices *int     `json:"device_limit"`
		} `json:"users"`
	} `json:"data"`
}

func (p *pushSession) apply(m pushMessage) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	full := m.Event == "sync.users"
	remove := !full && m.Data.Action == "remove"
	if m.Data.Users == nil || !full && (m.Event != "sync.user.delta" || p.users == nil || !remove && m.Data.Action != "add") {
		return errors.New("invalid update or missing initial snapshot")
	}
	// Validate the entire frame before publishing any mutation.
	for _, u := range m.Data.Users {
		if u.ID == nil || *u.ID < 0 || !remove && (u.UUID == "" || u.Speed == nil || *u.Speed < 0 || u.Devices == nil || *u.Devices < 0) {
			return errors.New("invalid user in NodePush update")
		}
	}
	if full {
		p.users = make(map[int]UserResponse, len(m.Data.Users))
	}
	for _, u := range m.Data.Users {
		id := *u.ID
		if id == 0 { // UniProxy placeholder for an empty table
			continue
		}
		if remove {
			delete(p.users, id)
		} else {
			p.users[id] = UserResponse{ID: id, UUID: u.UUID, SpeedLimit: *u.Speed, DeviceLimit: *u.Devices}
		}
	}
	return nil
}

func (c *APIClient) pushedUsers() (*[]api.UserInfo, bool) {
	// Shadowsocks credentials depend on the panel's method and user_key.
	// Use its /mod_mu projection instead of treating a pushed UUID as a password.
	if c.pushConfig.sort == 1 {
		return nil, false
	}
	p := c.push
	p.mu.Lock()
	if p.users == nil {
		p.mu.Unlock()
		return nil, false
	}
	users := make([]UserResponse, 0, len(p.users))
	limits := false
	for _, u := range p.users {
		limits = limits || u.DeviceLimit > 0 || c.DeviceLimit > 0
		users = append(users, u)
	}
	p.mu.Unlock()
	if limits {
		var result struct {
			Alive map[int]int `json:"alive"`
		}
		if c.pushRequest(context.Background(), "/api/v1/server/UniProxy/alivelist", &result) != nil || result.Alive == nil {
			return nil, false
		}
		for i := range users {
			users[i].AliveIP = result.Alive[users[i].ID]
		}
	}
	list, err := c.ParseUserListResponse(&users)
	return list, err == nil
}

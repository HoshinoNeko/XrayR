package controller

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HoshinoNeko/XrayR/api"
	"github.com/HoshinoNeko/XrayR/api/sspanel"
	"github.com/HoshinoNeko/XrayR/app/mydispatcher"
	"github.com/HoshinoNeko/XrayR/common/mylego"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/vless"
)

func TestVisionTrafficReports(t *testing.T) {
	t.Setenv(platform.UseFreedomSplice, "enable")
	for _, security := range []string{"tls", "reality"} {
		t.Run(security, func(t *testing.T) {
			fixture := newVisionTest(t, security, 3600)
			want := fixture.transfer(t)
			c := fixture.controller
			c.stateMu.Lock()
			err := c.flushTrafficCounters()
			up, down, _, _ := c.getTraffic(c.buildUserTag(&api.UserInfo{UID: fixture.userID}))
			retryErr := c.flushTrafficCounters()
			c.stateMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if retryErr != nil {
				t.Fatal(retryErr)
			}
			// Check the counters before the TCP connection closes.
			if up < want || down < want || up > want+32768 || down > want+32768 {
				t.Fatalf("accounted %d up / %d down for %d bytes each way", up, down, want)
			}
			if fixture.uploaded.Load() != up || fixture.downloaded.Load() != down {
				t.Fatalf("panel got %d up / %d down; counters were %d up / %d down",
					fixture.uploaded.Load(), fixture.downloaded.Load(), up, down)
			}
			t.Logf("payload %d bytes each way, reported %d up / %d down while connected", want, up, down)
		})
	}
}

func TestVisionRevocationClosesConnection(t *testing.T) {
	t.Setenv(platform.UseFreedomSplice, "enable")
	for _, security := range []string{"tls", "reality"} {
		t.Run(security, func(t *testing.T) {
			fixture := newVisionTest(t, security, 1)
			fixture.transfer(t)

			// Put the origin in send-only mode. Once the user is removed, no
			// client write can independently catch the revocation on uplink.
			fixture.exchange(t, make([]byte, len(visionPayload)))
			fixture.revoked.Store(true)
			c := fixture.controller
			deadline := time.Now().Add(10 * time.Second)
			for {
				c.stateMu.Lock()
				removed := c.userList != nil && len(*c.userList) == 0
				c.stateMu.Unlock()
				if removed {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("controller did not apply the empty SSPanel user list")
				}
				time.Sleep(10 * time.Millisecond)
			}

			_ = fixture.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			close(fixture.sendAfterRevocation)
			var b [1]byte
			n, err := fixture.conn.Read(b[:])
			if n != 0 || err == nil {
				t.Fatalf("revoked connection still received downlink data: %d bytes, %v", n, err)
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				t.Fatalf("revoked connection did not close: %v", err)
			}
			t.Logf("existing connection closed after SSPanel removed user: %v", err)
		})
	}
}

// Keep each application record smaller than the core's TCP read buffer so
// Vision can recognize a complete TLS record and enter direct copy.
var visionPayload = bytes.Repeat([]byte("vision accounting"), 128)

type visionTest struct {
	controller           *Controller
	conn                 *tls.Conn
	userID               int
	uploaded, downloaded atomic.Int64
	revoked              atomic.Bool
	sendAfterRevocation  chan struct{}
}

func newVisionTest(t *testing.T, security string, updatePeriodic int) *visionTest {
	t.Helper()
	const (
		userID   = 123
		nodeID   = 41
		userUUID = "123e4567-e89b-42d3-a456-426614174000"
		sni      = "vision.test"
		shortID  = "0123456789abcdef"
	)
	fixture := &visionTest{userID: userID, sendAfterRevocation: make(chan struct{})}
	certificate, fingerprint := cert.MustGenerate(nil, cert.DNSNames(sni))
	certPEM, keyPEM := certificate.ToPEM()
	keyPair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	echo, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{keyPair}, MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	stopEcho := make(chan struct{})
	t.Cleanup(func() {
		close(stopEcho)
		_ = echo.Close()
	})
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
				message := make([]byte, len(visionPayload))
				for {
					if _, err := io.ReadFull(conn, message); err != nil {
						return
					}
					if _, err := conn.Write(message); err != nil {
						return
					}
					if message[0] == 0 {
						select {
						case <-fixture.sendAfterRevocation:
							_, _ = conn.Write(visionPayload)
							// Keep the origin open so the test can distinguish
							// revocation from normal upstream EOF.
							<-stopEcho
						case <-stopEcho:
						}
						return
					}
				}
			}()
		}
	}()

	nodePort := visionTestPort(t)
	clientPort := visionTestPort(t)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for file, content := range map[string][]byte{certFile: certPEM, keyFile: keyPEM} {
		if err := os.WriteFile(file, content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	customConfig := map[string]any{
		"offset_port_node": nodePort, "enable_vless": "1",
		"network": "tcp", "flow": vless.XRV, "security": security,
	}
	clientStream := map[string]any{"network": "tcp", "security": security}
	if security == "reality" {
		privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		customConfig["enable_reality"] = true
		customConfig["reality-opts"] = map[string]any{
			"dest": echo.Addr().String(), "server_names": []string{sni},
			"private_key": base64.RawURLEncoding.EncodeToString(privateKey.Bytes()),
			"short_ids":   []string{shortID},
		}
		clientStream["realitySettings"] = map[string]any{
			"serverName": sni, "fingerprint": "chrome", "shortId": shortID,
			"password": base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes()),
		}
	} else {
		clientStream["tlsSettings"] = map[string]any{
			"serverName": sni, "pinnedPeerCertSha256": fmt.Sprintf("%x", fingerprint),
		}
	}
	nodeIDString := strconv.Itoa(nodeID)
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data any
		switch r.URL.Path {
		case "/mod_mu/nodes/" + nodeIDString + "/info":
			data = map[string]any{"enabled": true, "version": "2026.3.0", "sort": 11, "custom_config": customConfig}
		case "/mod_mu/users":
			if fixture.revoked.Load() {
				data = []any{}
			} else {
				data = []any{map[string]any{"id": userID, "uuid": userUUID}}
			}
		case "/mod_mu/users/aliveip":
		case "/mod_mu/users/traffic":
			var report struct {
				ID   string `json:"report_id"`
				Data []struct {
					UID  int   `json:"user_id"`
					Up   int64 `json:"u"`
					Down int64 `json:"d"`
				} `json:"data"`
			}
			if err := json.NewDecoder(r.Body).Decode(&report); err != nil || report.ID == "" ||
				len(report.Data) != 1 || report.Data[0].UID != userID || r.URL.Query().Get("node_id") != nodeIDString {
				t.Errorf("unexpected traffic report: %+v, %v", report, err)
				http.Error(w, "invalid report", http.StatusBadRequest)
				return
			}
			fixture.uploaded.Add(report.Data[0].Up)
			fixture.downloaded.Add(report.Data[0].Down)
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ret": 1, "data": data})
	}))
	t.Cleanup(panel.Close)

	server := startVisionTestCore(t, `{"log":{"loglevel":"warning"},"stats":{},
		"policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}}}}`, true)
	c := New(server, sspanel.New(&api.Config{
		APIHost: panel.URL, NodeID: nodeID, NodeType: "V2ray",
	}), &Config{
		ListenIP: "127.0.0.1", SendIP: "0.0.0.0", UpdatePeriodic: updatePeriodic,
		DisableGetRule: true, DisableLocalREALITYConfig: true, DisableSniffing: true,
		CertConfig: &mylego.CertConfig{CertMode: "file", CertFile: certFile, KeyFile: keyFile},
	}, "SSpanel")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	fixture.controller = c
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	})
	// The test destination is on loopback, which the default freedom rules reject.
	echoSettings := json.RawMessage(`{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}`)
	echoOutbound, err := (&conf.OutboundDetourConfig{Tag: c.Tag, Protocol: "freedom", Settings: &echoSettings}).Build()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.removeOutbound(c.Tag); err != nil {
		t.Fatal(err)
	}
	if err := c.addOutbound(echoOutbound); err != nil {
		t.Fatal(err)
	}
	stream, err := json.Marshal(clientStream)
	if err != nil {
		t.Fatal(err)
	}
	startVisionTestCore(t, fmt.Sprintf(`{"log":{"loglevel":"warning"},
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door",
		"settings":{"address":"127.0.0.1","port":%d,"network":"tcp"}}],
		"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":%d,
		"id":%q,"encryption":"none","flow":%q},"streamSettings":%s}]}`,
		clientPort, echo.Addr().(*net.TCPAddr).Port, nodePort, userUUID, vless.XRV, stream), false)

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", clientPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	roots := x509.NewCertPool()
	roots.AddCert(keyPair.Leaf)
	// An inner TLS 1.3 session is needed to trigger Vision's raw copy transition.
	fixture.conn = tls.Client(conn, &tls.Config{
		ServerName: sni, MinVersion: tls.VersionTLS13,
		RootCAs: roots,
	})
	return fixture
}

func (f *visionTest) transfer(t *testing.T) int64 {
	t.Helper()
	received := make([]byte, len(visionPayload))
	for range 512 {
		f.exchangeInto(t, visionPayload, received)
	}
	return int64(512 * len(visionPayload))
}

func (f *visionTest) exchange(t *testing.T, payload []byte) {
	t.Helper()
	f.exchangeInto(t, payload, make([]byte, len(payload)))
}

func (f *visionTest) exchangeInto(t *testing.T, payload, received []byte) {
	t.Helper()
	if _, err := f.conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(f.conn, received); err != nil || !bytes.Equal(received, payload) {
		t.Fatalf("TLS echo failed: %v", err)
	}
}

func visionTestPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func startVisionTestCore(t *testing.T, raw string, managed bool) *core.Instance {
	t.Helper()
	var config conf.Config
	if err := json.Unmarshal([]byte(raw), &config); err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	if managed {
		for i, app := range built.App {
			if app.Type == "xray.app.dispatcher.Config" {
				built.App[i] = serial.ToTypedMessage(&mydispatcher.Config{})
			}
		}
	}
	instance, err := core.New(built)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	return instance
}

package controller

import (
	"bytes"
	"context"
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
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HoshinoNeko/XrayR/api"
	"github.com/HoshinoNeko/XrayR/api/sspanel"
	"github.com/HoshinoNeko/XrayR/app/mydispatcher"
	"github.com/HoshinoNeko/XrayR/common/mylego"
	applog "github.com/xtls/xray-core/app/log"
	xctx "github.com/xtls/xray-core/common/ctx"
	xlog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport"
)

// Only the controller test binary can select the control expectations. The CI
// script also removes the splice guard from that binary via a temporary overlay.
var visionSpliceMode = "fixed"

const visionSpliceRecord = 2176

type visionCase struct {
	recordSize  int
	controlSkip string
	revoke      bool
	chain       bool
	speedMbps   int
	download    int
}

func runVisionCases(t *testing.T, cases []visionCase, run func(*testing.T, *visionTest)) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("Vision splice regression requires the Linux TCP splice path")
	}
	for _, security := range []string{"tls", "reality"} {
		for _, tc := range cases {
			name := fmt.Sprintf("%s/%d", security, tc.recordSize)
			if tc.chain {
				name += "/chain"
			}
			t.Run(name, func(t *testing.T) {
				if visionSpliceMode == "control" && tc.controlSkip != "" {
					t.Skip(tc.controlSkip)
				}
				splice := "enable"
				if tc.chain {
					// A Vision outbound can splice even with freedom splice off.
					splice = "disable"
				}
				t.Setenv(platform.UseFreedomSplice, splice)
				f := newVisionTest(t, security, tc)
				run(t, f)
			})
		}
	}
}

var visionTrafficCases = []visionCase{
	{recordSize: visionSpliceRecord},
	{recordSize: 8704, controlSkip: "known not to trigger splice in this fixture: a TLS record exceeds the core TCP read buffer"},
	{recordSize: 16384},
	{recordSize: visionSpliceRecord, chain: true},
}

func TestVisionTrafficReports(t *testing.T) {
	runVisionCases(t, visionTrafficCases, func(t *testing.T, f *visionTest) {
		want := f.transfer(t, 1<<20)
		f.checkSplice(t)
		c := f.controller
		c.stateMu.Lock()
		err := c.flushTrafficCounters()
		up, down, _, _ := c.getTraffic(c.buildUserTag(&api.UserInfo{UID: f.userID}))
		retryErr := c.flushTrafficCounters()
		c.stateMu.Unlock()
		if err := errors.Join(err, retryErr); err != nil {
			t.Fatal(err)
		}
		if f.uploaded.Load() != up || f.downloaded.Load() != down {
			t.Fatalf("panel got %d up / %d down; counters were %d up / %d down",
				f.uploaded.Load(), f.downloaded.Load(), up, down)
		}
		if visionSpliceMode == "control" {
			if up < want || down <= 0 || down >= want/10 {
				t.Fatalf("splice path not exercised; test is invalid: payload %d, accounted %d up / %d down", want, up, down)
			}
		} else if up < want || down < want || up > want+32768 || down > want+32768 {
			t.Fatalf("accounted %d up / %d down for %d bytes each way", up, down, want)
		}
		t.Logf("%s: payload %d bytes each way, reported %d up / %d down while connected", visionSpliceMode, want, up, down)
	})
}

func TestVisionRevocationClosesConnection(t *testing.T) {
	cases := append([]visionCase(nil), visionTrafficCases...)
	for i := range cases {
		cases[i].revoke = true
	}
	runVisionCases(t, cases, func(t *testing.T, f *visionTest) {
		f.transfer(t, 64<<10)
		f.checkSplice(t)
		// After this request the origin sends without further client writes.
		f.exchange(t, make([]byte, len(f.payload)), make([]byte, len(f.payload)))
		f.revoked.Store(true)
		c := f.controller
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

		_ = f.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		close(f.sendFromOrigin)
		var b [1]byte
		n, err := f.conn.Read(b[:])
		f.checkSplice(t)
		if visionSpliceMode == "control" {
			if n != 1 || err != nil {
				t.Fatalf("splice path not exercised; test is invalid: revoked stream read %d bytes, %v", n, err)
			}
			t.Log("control: revoked stream still received downlink")
			return
		}
		var netErr net.Error
		if n != 0 || err == nil || (errors.As(err, &netErr) && netErr.Timeout()) {
			t.Fatalf("revoked connection did not close: read %d bytes, %v", n, err)
		}
		t.Logf("fixed: existing connection closed after SSPanel removed user: %v", err)
	})
}

func TestVisionRateLimitWithoutStats(t *testing.T) {
	const (
		bytesPerSecond = 1_000_000
		download       = 4_000_000
	)
	runVisionCases(t, []visionCase{{recordSize: visionSpliceRecord, speedMbps: 8, download: download}}, func(t *testing.T, f *visionTest) {
		f.transfer(t, 64<<10)
		f.checkSplice(t)
		f.exchange(t, make([]byte, len(f.payload)), make([]byte, len(f.payload)))
		_ = f.conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		start := time.Now()
		close(f.sendFromOrigin)
		if _, err := io.CopyN(io.Discard, f.conn, download); err != nil {
			t.Fatal(err)
		}
		elapsed := time.Since(start)
		f.checkSplice(t)
		// The limiter grants an initial burst of one second of traffic.
		// Even with a full bucket, this transfer needs roughly 3 seconds.
		minimum := 7 * time.Duration(download-bytesPerSecond) * time.Second / (10 * bytesPerSecond)
		if visionSpliceMode == "control" {
			if elapsed >= minimum/2 {
				t.Fatalf("splice path not exercised; test is invalid: control rate still limited (%v)", elapsed)
			}
		} else if elapsed < minimum {
			t.Fatalf("rate limit bypassed: downloaded %d bytes in %v, expected at least %v", download, elapsed, minimum)
		}
		up, down, _, _ := f.controller.getTraffic(f.controller.buildUserTag(&api.UserInfo{UID: f.userID}))
		if up != 0 || down != 0 || f.uploaded.Load() != 0 || f.downloaded.Load() != 0 {
			t.Fatal("user stats were active during the rate-only test")
		}
		t.Logf("%s: %d bytes at configured %d bytes/s, user stats off, took %v", visionSpliceMode, download, bytesPerSecond, elapsed)
	})
}

type visionTest struct {
	controller           *Controller
	conn                 *tls.Conn
	userID               int
	payload              []byte
	uploaded, downloaded atomic.Int64
	revoked              atomic.Bool
	sendFromOrigin       chan struct{}
	outboundSession      atomic.Uint32
	spliced              atomic.Bool
}

type visionOutbound struct {
	outbound.Handler
	session *atomic.Uint32
}

func (h visionOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	h.session.Store(uint32(xctx.IDFromContext(ctx)))
	h.Handler.Dispatch(ctx, link)
}

type visionSpliceLog struct {
	xlog.SeverityLogger
	fixture *visionTest
}

func (l visionSpliceLog) Severity() xlog.Severity { return xlog.Severity_Debug }

func (l visionSpliceLog) Handle(msg xlog.Message) {
	if event, ok := msg.(*xlog.GeneralMessage); ok && event.Severity == xlog.Severity_Debug {
		if id := l.fixture.outboundSession.Load(); id != 0 {
			want := fmt.Sprintf("[%d] proxy: CopyRawConn splice", id)
			if strings.Contains(event.String(), want) {
				l.fixture.spliced.Store(true)
			}
		}
	}
	l.SeverityLogger.Handle(msg)
}

func (f *visionTest) checkSplice(t *testing.T) {
	t.Helper()
	if f.outboundSession.Load() == 0 {
		t.Fatal("could not identify the XrayR outbound session")
	}
	if visionSpliceMode == "control" && !f.spliced.Load() {
		t.Fatal("splice path not exercised; test is invalid: missing XrayR outbound splice log")
	}
	if visionSpliceMode != "control" && f.spliced.Load() {
		t.Fatal("protected XrayR connection entered splice")
	}
}

func newVisionTest(t *testing.T, security string, tc visionCase) *visionTest {
	t.Helper()
	const (
		userID   = 123
		nodeID   = 41
		userUUID = "123e4567-e89b-42d3-a456-426614174000"
		sni      = "vision.test"
		shortID  = "0123456789abcdef"
	)
	fixture := &visionTest{userID: userID, sendFromOrigin: make(chan struct{}), payload: bytes.Repeat([]byte{0x5a}, tc.recordSize)}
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
				message := make([]byte, len(fixture.payload))
				for {
					if _, err := io.ReadFull(conn, message); err != nil {
						return
					}
					if _, err := conn.Write(message); err != nil {
						return
					}
					if message[0] == 0 {
						select {
						case <-fixture.sendFromOrigin:
							remaining := max(len(fixture.payload), tc.download)
							for remaining > 0 {
								n, err := conn.Write(fixture.payload[:min(remaining, len(fixture.payload))])
								if err != nil {
									break
								}
								remaining -= n
							}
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
				data = []any{map[string]any{"id": userID, "uuid": userUUID, "node_speedlimit": tc.speedMbps}}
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

	stats := tc.speedMbps == 0
	server := startVisionTestCore(t, fmt.Sprintf(`{"log":{"loglevel":"warning"},"stats":{},
		"policy":{"levels":{"0":{"statsUserUplink":%t,"statsUserDownlink":%t}}}}`, stats, stats), true)
	updatePeriodic := 3600
	if tc.revoke {
		updatePeriodic = 1
	}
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
	// Force the test destination through a locally controlled outbound.
	echoSettings := json.RawMessage(`{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}`)
	detour := conf.OutboundDetourConfig{Tag: c.Tag, Protocol: "freedom", Settings: &echoSettings}
	if tc.chain {
		downstreamPort := visionTestPort(t)
		startVisionTestCore(t, fmt.Sprintf(`{"log":{"loglevel":"warning"},
			"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"vless",
			"settings":{"clients":[{"id":%q,"flow":%q}],"decryption":"none"},
			"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"certificates":
			[{"certificateFile":%q,"keyFile":%q}]}}}],
			"outbounds":[{"protocol":"freedom","settings":%s}]}`,
			downstreamPort, userUUID, vless.XRV, certFile, keyFile, echoSettings), false)
		detour = makeVisionOutbound(t, c.Tag, downstreamPort, userUUID, map[string]any{
			"network": "tcp", "security": "tls", "tlsSettings": map[string]any{
				"serverName": sni, "pinnedPeerCertSha256": fmt.Sprintf("%x", fingerprint),
			},
		})
	}
	built, err := detour.Build()
	if err != nil {
		t.Fatal(err)
	}
	handler, err := core.CreateObject(server, built)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.removeOutbound(c.Tag); err != nil {
		t.Fatal(err)
	}
	if err := c.obm.AddHandler(context.Background(), visionOutbound{Handler: handler.(outbound.Handler), session: &fixture.outboundSession}); err != nil {
		t.Fatal(err)
	}
	clientOutbound, err := json.Marshal(visionOutboundJSON("", nodePort, userUUID, clientStream))
	if err != nil {
		t.Fatal(err)
	}
	client := startVisionTestCore(t, fmt.Sprintf(`{"log":{"loglevel":"warning"},
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door",
		"settings":{"address":"127.0.0.1","port":%d,"network":"tcp"}}],
		"outbounds":[%s]}`, clientPort, echo.Addr().(*net.TCPAddr).Port, clientOutbound), false)
	logger := client.GetFeature((*applog.Instance)(nil)).(xlog.SeverityLogger)
	xlog.RegisterHandler(visionSpliceLog{SeverityLogger: logger, fixture: fixture})
	t.Cleanup(func() { xlog.RegisterHandler(logger) })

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

func visionOutboundJSON(tag string, port int, user string, stream map[string]any) map[string]any {
	return map[string]any{
		"tag": tag, "protocol": "vless", "streamSettings": stream,
		"settings": map[string]any{
			"address": "127.0.0.1", "port": port, "id": user, "encryption": "none", "flow": vless.XRV,
		},
	}
}

func makeVisionOutbound(t *testing.T, tag string, port int, user string, stream map[string]any) conf.OutboundDetourConfig {
	t.Helper()
	raw, err := json.Marshal(visionOutboundJSON(tag, port, user, stream))
	if err != nil {
		t.Fatal(err)
	}
	var config conf.OutboundDetourConfig
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	return config
}

func (f *visionTest) transfer(t *testing.T, minimum int) int64 {
	t.Helper()
	received := make([]byte, len(f.payload))
	writes := (minimum + len(f.payload) - 1) / len(f.payload)
	for range writes {
		f.exchange(t, f.payload, received)
	}
	return int64(writes * len(f.payload))
}

func (f *visionTest) exchange(t *testing.T, payload, received []byte) {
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

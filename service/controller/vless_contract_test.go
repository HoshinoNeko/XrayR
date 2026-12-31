package controller

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"github.com/HoshinoNeko/XrayR/api"
	"github.com/HoshinoNeko/XrayR/api/sspanel"
	"github.com/HoshinoNeko/XrayR/app/mydispatcher"
	_ "github.com/HoshinoNeko/XrayR/cmd/distro/all"
	"github.com/HoshinoNeko/XrayR/common/mylego"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

func vlessContractDirectory() string {
	if dir := os.Getenv("VLESS_CONTRACT_DIR"); dir != "" {
		return dir
	}
	return filepath.Join("testdata", "sspanel-vless")
}

// Fixtures come from SSPanel's real controllers and subscription generators.
func TestVlessPanelSubscriptionContract(t *testing.T) {
	directory := vlessContractDirectory()
	files, err := filepath.Glob(filepath.Join(directory, "*.json"))
	if err != nil || len(files) != 8 {
		t.Fatalf("expected eight panel contracts, got %d: %v", len(files), err)
	}
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) { testVlessContract(t, file) })
	}
}

// Validate the entire generated subscription, including its real example template.
func TestVlessFullSubscriptionProfiles(t *testing.T) {
	directory := vlessContractDirectory()
	profiles := filepath.Join(directory, "profiles")
	for _, name := range []string{"xray-tcp.json", "xray-legacy-template.json", "xray-mixed.json"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(profiles, name))
			if err != nil {
				t.Fatal(err)
			}
			var cfg conf.Config
			if err = json.Unmarshal(data, &cfg); err != nil {
				t.Fatal(err)
			}
			built, err := cfg.Build()
			if err != nil {
				t.Fatal(err)
			}
			instance, err := core.New(built)
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
		})
	}
	if binary := os.Getenv("VLESS_SINGBOX_BIN"); binary != "" && os.Getenv("VLESS_CONTRACT_DIR") != "" {
		for _, name := range []string{"singbox-tcp.json", "singbox-xhttp-only.json", "singbox-empty.json"} {
			t.Run(name, func(t *testing.T) {
				output, err := exec.Command(binary, "check", "-c", filepath.Join(profiles, name)).CombinedOutput()
				if err != nil {
					t.Fatalf("full sing-box profile: %v\n%s", err, output)
				}
				if name != "singbox-tcp.json" {
					testVlessEmptyProfileRejectsTraffic(t, binary, filepath.Join(profiles, name))
				}
			})
		}
	}
	if binary := os.Getenv("VLESS_MIHOMO_BIN"); binary != "" && os.Getenv("VLESS_CONTRACT_DIR") != "" {
		t.Run("mihomo-tcp.yaml", func(t *testing.T) {
			dir := t.TempDir()
			if assets := os.Getenv("VLESS_MIHOMO_GEODATA"); assets != "" {
				for _, name := range []string{"Country.mmdb", "geosite.dat", "geoip.dat"} {
					if err := os.Symlink(filepath.Join(assets, name), filepath.Join(dir, name)); err != nil {
						t.Fatal(err)
					}
				}
			}
			output, err := exec.Command(binary, "-t", "-d", dir, "-f", filepath.Join(profiles, "mihomo-tcp.yaml")).CombinedOutput()
			if err != nil {
				t.Fatalf("full Mihomo profile: %v\n%s", err, output)
			}
		})
	}
}

func testVlessEmptyProfileRejectsTraffic(t *testing.T, binary, profilePath string) {
	t.Helper()
	data, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	var profile map[string]any
	if err = json.Unmarshal(data, &profile); err != nil {
		t.Fatal(err)
	}
	// Retain the generated groups and rejection rule; omit unrelated remote rule sets/DNS.
	firstRule := profile["route"].(map[string]any)["rules"].([]any)[0]
	socket, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyPort := socket.Addr().(*net.TCPAddr).Port
	socket.Close()
	config := map[string]any{"outbounds": profile["outbounds"], "route": map[string]any{"rules": []any{firstRule}, "final": "select"},
		"inbounds": []any{map[string]any{"type": "mixed", "listen": "127.0.0.1", "listen_port": proxyPort}}}
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.json")
	data, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(binary, "run", "-c", path)
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { command.Process.Kill(); command.Wait() }()
	address := fmt.Sprintf("127.0.0.1:%d", proxyPort)
	ready := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		conn, e := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if e == nil {
			conn.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatal("empty profile did not start")
	}
	hits := make(chan struct{}, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case hits <- struct{}{}:
		default:
		}
		fmt.Fprint(w, "unexpected-direct-traffic")
	}))
	defer target.Close()
	dialer, err := proxy.SOCKS5("tcp", address, nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{DialContext: dialer.(proxy.ContextDialer).DialContext}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport, Timeout: 3 * time.Second}).Get(target.URL)
	if err == nil {
		response.Body.Close()
		if response.StatusCode < 400 {
			t.Fatal("empty profile accepted traffic")
		}
	}
	select {
	case <-hits:
		t.Fatal("empty subscription leaked direct traffic")
	default:
	}
}

func testVlessContract(t *testing.T, file string) {
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Node     map[string]any  `json:"node_response"`
		Users    json.RawMessage `json:"user_response"`
		Outbound map[string]any  `json:"client_outbound"`
		Clash    map[string]any  `json:"clash_proxy"`
		SingBox  map[string]any  `json:"singbox_outbound"`
	}
	if err = json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cover.example.com"}, DNSNames: []string{"cover.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	cover := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "cover") }))
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	cover.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	cover.EnableHTTP2 = true
	cover.StartTLS()
	defer cover.Close()
	socket, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := socket.Addr().(*net.TCPAddr).Port
	socket.Close()
	custom := fixture.Node["data"].(map[string]any)["custom_config"].(map[string]any)
	custom["offset_port_node"] = fmt.Sprint(port)
	if options, ok := custom["reality-opts"].(map[string]any); ok {
		options["dest"] = strings.TrimPrefix(cover.URL, "https://")
	}
	endpoint := fixture.Outbound["settings"].(map[string]any)
	endpoint["address"], endpoint["port"] = "127.0.0.1", port
	stream := fixture.Outbound["streamSettings"].(map[string]any)
	if options, ok := stream["tlsSettings"].(map[string]any); ok {
		options["pinnedPeerCertSha256"] = fmt.Sprintf("%x", sha256.Sum256(der))
	}
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/info") {
			json.NewEncoder(w).Encode(fixture.Node)
		} else {
			w.Write(fixture.Users)
		}
	}))
	defer panel.Close()
	base := &conf.Config{Stats: &conf.StatsConfig{}, Policy: &conf.PolicyConfig{Levels: map[uint32]*conf.Policy{0: {StatsUserUplink: true, StatsUserDownlink: true}}}}
	built, err := base.Build()
	if err != nil {
		t.Fatal(err)
	}
	server, err := core.NewWithDispatcher(context.Background(), built, new(mydispatcher.DefaultDispatcher))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err = server.Start(); err != nil {
		t.Fatal(err)
	}
	clientAPI := sspanel.New(&api.Config{APIHost: panel.URL, NodeID: 1, NodeType: "V2ray"})
	c := New(server, clientAPI, &Config{ListenIP: "127.0.0.1", SendIP: "0.0.0.0", UpdatePeriodic: 3600, DisableGetRule: true, DisableLocalREALITYConfig: true, CertConfig: &mylego.CertConfig{CertMode: "file", CertFile: certFile, KeyFile: keyFile}}, "SSpanel")
	if err = c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !c.nodeInfo.EnableVless || len(*c.userList) != 1 {
		t.Fatal("panel VLESS user not installed")
	}
	// Permit only the local HTTP test target, preserving production private-IP policy.
	settings := json.RawMessage(`{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}`)
	outbound, err := (&conf.OutboundDetourConfig{Tag: c.Tag, Protocol: "freedom", Settings: &settings}).Build()
	if err != nil {
		t.Fatal(err)
	}
	if err = c.removeOutbound(c.Tag); err != nil {
		t.Fatal(err)
	}
	if err = c.addOutbound(outbound); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"outbounds": []any{fixture.Outbound}})
	if err != nil {
		t.Fatal(err)
	}
	var config conf.Config
	if err = json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	clientBuilt, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	client, err := core.New(clientBuilt)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err = client.Start(); err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "panel-subscription-ok") }))
	defer target.Close()
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		destination, err := xnet.ParseDestination("tcp:" + address)
		if err != nil {
			return nil, err
		}
		return core.Dial(ctx, client, destination)
	}}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport, Timeout: 10 * time.Second}).Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "panel-subscription-ok" {
		t.Fatalf("HTTP forwarding: %q, %v", body, err)
	}
	if binary := os.Getenv("VLESS_MIHOMO_BIN"); binary != "" {
		t.Run("mihomo", func(t *testing.T) { testVlessNativeClient(t, binary, "mihomo", fixture.Clash, port, target.URL) })
	}
	if binary := os.Getenv("VLESS_SINGBOX_BIN"); binary != "" && fixture.SingBox != nil {
		t.Run("singbox", func(t *testing.T) {
			testVlessNativeClient(t, binary, "singbox", fixture.SingBox, port, target.URL)
		})
	}
}

func testVlessNativeClient(t *testing.T, binary, kind string, outbound map[string]any, serverPort int, target string) {
	t.Helper()
	dir := t.TempDir()
	socket, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyPort := socket.Addr().(*net.TCPAddr).Port
	socket.Close()
	outbound["server"] = "127.0.0.1"
	var config map[string]any
	var command *exec.Cmd
	path := filepath.Join(dir, "config.json")
	if kind == "mihomo" {
		outbound["port"] = serverPort
		if _, reality := outbound["reality-opts"]; !reality {
			outbound["skip-cert-verify"] = true // Only the ordinary TLS test certificate.
		}
		config = map[string]any{"log-level": "debug", "allow-lan": false, "mixed-port": proxyPort, "mode": "rule", "proxies": []any{outbound}, "rules": []string{"MATCH,Example"}}
		command = exec.Command(binary, "-d", dir, "-f", path)
	} else {
		outbound["server_port"] = serverPort
		if options, ok := outbound["tls"].(map[string]any); ok {
			if _, reality := options["reality"]; !reality {
				options["insecure"] = true
			}
		}
		config = map[string]any{"inbounds": []any{map[string]any{"type": "mixed", "listen": "127.0.0.1", "listen_port": proxyPort}}, "outbounds": []any{outbound}, "route": map[string]any{"final": "Example"}}
		command = exec.Command(binary, "run", "-c", path)
	}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	logFile, err := os.Create(filepath.Join(dir, "client.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	command.Stdout, command.Stderr = logFile, logFile
	if err = command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { command.Process.Kill(); command.Wait() }()
	address := fmt.Sprintf("127.0.0.1:%d", proxyPort)
	ready := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		conn, e := net.DialTimeout("tcp", address, 100*time.Millisecond)
		if e == nil {
			conn.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		logs, _ := os.ReadFile(logFile.Name())
		t.Fatalf("%s not listening: %s", kind, logs)
	}
	// Exercise the native client's SOCKS5 ingress and the generated VLESS outbound.
	dialer, err := proxy.SOCKS5("tcp", address, nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{DialContext: dialer.(proxy.ContextDialer).DialContext}
	defer transport.CloseIdleConnections()
	if kind == "mihomo" {
		// Mihomo opens its listener before executor.ApplyConfig calls OnRunning.
		// Until then tunnel.handleTCPConn silently closes connections. Probe the
		// data path, then make a separate assertion after startup is complete.
		readyClient := &http.Client{Transport: transport, Timeout: time.Second}
		forwardingReady := false
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			probe, probeErr := readyClient.Get(target)
			if probeErr == nil {
				body, readErr := io.ReadAll(probe.Body)
				probe.Body.Close()
				if readErr == nil && string(body) == "panel-subscription-ok" {
					forwardingReady = true
					break
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !forwardingReady {
			logs, _ := os.ReadFile(logFile.Name())
			t.Fatalf("Mihomo forwarding did not become ready: %s", logs)
		}
	}
	response, err := (&http.Client{Transport: transport, Timeout: 10 * time.Second}).Get(target)
	if err != nil {
		logs, _ := os.ReadFile(logFile.Name())
		t.Fatalf("%s forwarding: %v\n%s", kind, err, logs)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "panel-subscription-ok" {
		logs, _ := os.ReadFile(logFile.Name())
		t.Fatalf("%s HTTP (%s): %q, %v\n%s", kind, response.Status, body, err, logs)
	}
}

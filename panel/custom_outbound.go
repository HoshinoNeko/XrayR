package panel

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
)

// parseCustomOutbounds accepts the single-server forms supported before
// v26.12.22. Reject ambiguous inputs instead of silently changing the route.
func parseCustomOutbounds(data []byte) ([]conf.OutboundDetourConfig, error) {
	var configs []conf.OutboundDetourConfig
	if err := json.Unmarshal(data, &configs); err != nil {
		return nil, err
	}
	for i := range configs {
		c := &configs[i]
		if c.Settings == nil {
			continue
		}
		var key string
		switch strings.ToLower(c.Protocol) {
		case "vless", "vmess":
			key = "vnext"
		case "trojan", "shadowsocks", "http", "socks":
			key = "servers"
		default:
			continue
		}
		settings, err := flattenOutbound(*c.Settings, key)
		if err != nil {
			return nil, fmt.Errorf("outbound %d (%s): %w", i, c.Tag, err)
		}
		c.Settings = &settings
	}
	return configs, nil
}

func flattenOutbound(raw json.RawMessage, key string) (json.RawMessage, error) {
	type fields = map[string]json.RawMessage
	var settings fields
	if err := json.Unmarshal(raw, &settings); err != nil {
		return nil, err
	}
	if _, ok := settings[key]; !ok {
		return raw, nil
	}
	var endpoints []fields
	if err := json.Unmarshal(settings[key], &endpoints); err != nil || len(endpoints) != 1 || endpoints[0] == nil {
		return nil, fmt.Errorf("%s must contain exactly one server", key)
	}
	delete(settings, key)
	endpoint := endpoints[0]
	var address string
	var port uint16
	if json.Unmarshal(endpoint["address"], &address) != nil || strings.TrimSpace(address) == "" ||
		json.Unmarshal(endpoint["port"], &port) != nil || port == 0 {
		return nil, fmt.Errorf("invalid server address or port in %s", key)
	}
	var users []fields
	if data, ok := endpoint["users"]; ok {
		if err := json.Unmarshal(data, &users); err != nil || users == nil || len(users) > 1 || (len(users) == 1 && users[0] == nil) {
			return nil, fmt.Errorf("expected at most one valid outbound user")
		}
		delete(endpoint, "users")
	}
	if key == "vnext" && len(users) != 1 {
		return nil, fmt.Errorf("vnext requires exactly one user")
	}
	for _, group := range append([]fields{endpoint}, users...) {
		for name, value := range group {
			for existing := range settings {
				if strings.EqualFold(existing, name) {
					return nil, fmt.Errorf("conflicting legacy and flat settings for %s", name)
				}
			}
			settings[name] = value
		}
	}
	return json.Marshal(settings)
}

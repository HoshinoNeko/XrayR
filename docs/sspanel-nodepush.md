# SSPanel-UIM 的 WSS NodePush

XrayR 默认沿用 HTTP 轮询。启用 NodePush 后，每个 SSPanel 节点建立一条独立的 WSS 连接。用户列表改用增量推送，计费和在线 IP 仍通过原有 WebAPI 上报。

## 启用条件

- 面板节点信息接口返回的版本必须严格大于 `26.5.0`。例如 `26.5.1` 可以进行能力检测，`26.5.0` 不可以。支持 `26.7.0`、`v26.7.0` 和 `2026.7.0`。
- 面板需要实际提供 [NodePush](https://github.com/Anankke/SSPanel-UIM/blob/26.7.0/src/Command/NodePush.php) 和 [UniProxy 握手](https://github.com/Anankke/SSPanel-UIM/blob/26.7.0/src/Controllers/NodeApi/UniProxy.php)。仅修改旧面板的版本号无法启用推送。
- 使用 HTTPS 的 `ApiHost`，节点凭据须同时有权访问该节点的 WebAPI 与 NodePush。建议使用节点专属密钥。XrayR 只接受与面板同主机、同端口的 `wss://…/ws/node`，不接受节点 ID 重映射。
- 使用上游 26.7.0 时，确保常驻进程 `php xcat NodePush` 正在运行，反向代理把 `/ws/node` 转交给它，并保留 Host 和 WebSocket 升级头。默认监听 `127.0.0.1:8076`。上游连接参数包含凭据，请避免记录完整请求 URL。

## 配置开关

在现有节点的 `config.yml` 中加入 `EnableNodePush`。以下只列出相关配置，保留原有协议、证书及其他参数。

```yaml
Nodes:
  - PanelType: SSpanel
    ApiConfig:
      ApiHost: "https://panel.example.com"
      ApiKey: "YOUR_NODE_KEY"
      NodeID: 230
      NodeType: V2ray
      EnableNodePush: true
      DisableCustomConfig: false
    ControllerConfig:
      UpdatePeriodic: 60
```

要单独控制某个节点，把以下字段合并到该节点现有的 `custom_config` 顶层。不要覆盖其他字段，也不要放进 `hysteria2` 内部。

```json
{
  "enable_node_push": true
}
```

| 面板开关 | YAML 开关 | 通过版本检查后的行为 |
|---|---|---|
| `true`、`1`、`"1"`、`"true"` | 任意 | 尝试 WSS |
| `false`、`0`、`"0"`、`"false"` | 任意 | HTTP 轮询 |
| 缺失或 `null` | `true` | 尝试 WSS |
| 缺失或 `null` | 缺失或 `false` | HTTP 轮询 |
| 无效值 | 任意 | 警告并使用 HTTP |

`DisableCustomConfig: true` 时忽略面板开关。Hysteria2 仍要求 `DisableCustomConfig: false`。面板开关可以动态切换。处于 HTTP 模式时，下次节点轮询读取到开关后才会发起握手。

## 同步与回退

1. 启动时通过 `/mod_mu` 初始化节点和用户。若请求启用推送但版本过低或格式不合法，启动日志会出现 `does not support WSS NodePush (requires > 26.5.0)`，同一警告不会每轮重复打印。
2. 请求 `POST /api/v2/server/handshake`，要求同时返回 `enabled=true` 和 `replaces_pull=true`。收到匹配本节点的 `auth.success` 和首份 `sync.users` 后，日志出现 `WSS NodePush synchronized`。此前继续从 HTTP 获取用户。
3. VMess、VLESS、Trojan、Hysteria2 使用 `sync.user.delta` 更新本地用户表。新增和修改共用 `add`，撤销使用 `remove`。ID 0 的占位用户不会获得授权。有设备数限制时补查 `/api/v1/server/UniProxy/alivelist`。Shadowsocks 的 sort 1 使用推送触发 HTTP 刷新，保留面板生成的密码。其他 sort 使用 HTTP。
4. `sync.config` 触发节点配置和规则刷新。原有 `UpdatePeriodic` 继续执行配置检查、流量上报、在线设备上报和用户状态核对。保留 `report_id` 重试与最终结算逻辑。面板未提供明确的 `enabled` 状态时，空表只撤销用户，不能据此关闭入站。
5. 握手失败、断线、消息异常时使用 HTTP，重试间隔从 5 秒递增至最多 60 秒。每小时重新建立连接以获取最新全量表。重连必须收到新快照后才会采用增量。面板和 WSS 同时离线时，现有内存状态不提供跨进程重启恢复。

## 本地验证

```bash
go test -mod=readonly -race -tags minimal ./api/sspanel ./panel -run '^TestNodePush' -count=1
```

测试使用本地 TLS 模拟面板、WebSocket 连接和真实 Xray-core 入站，不需要生产密钥。

## Xray-core v26.12.22 与 SSPanel NodePush

- 升级至 [HoshinoNeko/Xray-core 71df03e5](https://github.com/HoshinoNeko/Xray-core/commit/71df03e5240fb7070fd07b4c3f200ce606e0f00c)，保留 VLESS Vision 计费、限速和用户撤销保护，以及 TLS 证书快照、Hysteria2 UDP 边界修复和默认关闭 MPTCP 的设置。
- SSPanel 新增可选 WSS 用户增量推送。默认关闭。在节点的 `ApiConfig` 设置 `EnableNodePush: true`，也可用面板的 `custom_config.enable_node_push` 单独覆盖。要求面板版本高于 26.5.0，使用 HTTPS 且已运行 NodePush。握手失败或断线时回退 HTTP，流量上报继续使用原有接口。详见 [NodePush 配置与限制](https://github.com/HoshinoNeko/XrayR/blob/v0.9.9/docs/sspanel-nodepush.md)。
- 升级前请检查自定义出站。建议使用扁平 `settings`，将旧 `mux` 和 `proxySettings` 迁移到新配置。详见 [升级与回滚说明](https://github.com/HoshinoNeko/XrayR/blob/v0.9.9/docs/upgrade-v26.12.22.md)。

使用外部证书或无需自动签发时可选 minimal。需要内置 ACME 的节点请使用完整版。

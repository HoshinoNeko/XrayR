# Xray-core 26.12.22 升级与验收

## 组件和依赖

| 组件 | 本次代码 | 回退基线 |
| --- | --- | --- |
| Xray-core | 官方 `cb0b20ee851d` 合并到 HoshinoNeko/Xray-core，定制提交 `71df03e5240f` | `7afd4a49d8d4` |
| XrayR | `upgrade/xray-core-v26.12.22` | v0.9.8，`f74839ad06d1` |
| HoshinoWork/SSPanel-UIM | `2abcefd9`，新增 Xray JSON，原接口保留 | `a36b7cc5` |

Go 1.27 继续使用模块路径 `github.com/xtls/xray-core`。require 指向官方提交，replace 指向自有仓库的 `v1.260327.1-0.20261231011959-71df03e5240f`。伪版本前缀由 Go 按历史标签计算。检查实际使用的提交可执行以下命令。

```sh
go list -m -json github.com/xtls/xray-core
go mod verify
```

Core 独立运行保留原生分发器。XrayR 通过 `NewWithDispatcher` 为各实例安装自己的分发器。缺少该分发器时控制器拒绝启动，避免绕开计费和授权。上游已显式处理 MPTCP 默认值并在删除 VLESS 账号时取消账号上下文。保留 Go 监听器默认设置、TLS 证书快照、UDP 报文完整性和 Vision 用户路径保护。后者也覆盖仅限速、关闭统计的场景。

## 升级前检查

- 现有 SSPanel 后端 API、节点 sort 和用户 UUID 保持不变。`sort=11` 的 `enable_vless` 接受 `1`、`"1"` 和 `true`。保留 TLS、REALITY、Vision，以及 `raw`、`websocket`、`splithttp` 别名。端口偏移仍由部署方配置对应转发。
- 新版 Xray 客户端选择用户中心的 **Xray JSON**，使用 `/sub/TOKEN/xrayjson`。旧客户端继续使用 `/sub/TOKEN/v2rayjson`。公网 VLESS 请使用 TLS 或 REALITY。新版订阅会跳过不符合 Core 限制的公网明文节点。模板和节点都没有出站时返回 blackhole。
- `custom_outbound.json` 推荐使用扁平的 `settings`。XrayR 在读取文件时兼容 VMess/VLESS 的单个 `vnext` 与单用户，以及 SOCKS、HTTP、Shadowsocks、Trojan 的单个 `servers`。多服务器、多用户、重复字段或无效的嵌套端口会报错。建议拆成有独立 tag 的出站，再显式配置路由。独立 Xray 客户端没有该兼容层。
- 检查原有 `mux` 和 `proxySettings`。上游忽略旧 `mux`，需按实际需求设置 VMess/VLESS 的 `settings.multiplex`。旧 `proxySettings` 需迁移到 `streamSettings.sockopt.dialerProxy`。两项均未自动转换。
- Hysteria2 可继续使用 `finalmask.udp` 中的 Salamander 和 udphop。核对带宽单位，1 Mbps 按 125000 字节每秒计算。文件证书和无证书场景可以使用 minimal。涉及自动签发请使用 full。

## 本地验收记录

2026-12-31 使用临时面板、模拟用户和本地回环目标，无生产凭据。模拟数据来自面板 SQLite 测试。重跑方法见 [测试数据说明](../service/controller/testdata/sspanel-vless/README.md)。

- 在支持 MPTCP 的 Linux arm64 虚拟机验证 IPv4、IPv6 默认关闭与显式开启。Core 的实例、TLS 快照和 UDP 专项测试通过。
- full、minimal、nolego 分别运行 20 个 Vision 保护用例和 20 个关闭保护的对照用例。保护组使用 race 检测。包括 TLS 和 REALITY，freedom 直出与 Vision 链式出站，2176、8704、16384 字节记录，流量上报、限速和撤销。
- 保护组 24 次面板删用户后，原连接收到的新增数据均为 0 字节。2176 字节用例还验证同 UUID 恢复后重新连接并按新增流量计费。单独撤销限速器时，未保护的对照连接仍能收到数据。两个机制分别断言，避免把 Core 异步关连接当成限速器生效。
- 关闭统计、设置 8 Mbps 的保护组下载 4000000 字节耗时约 3.18 秒，包含初始突发额度。Hysteria2 覆盖普通、Salamander 和叠加端口跳跃，UDP 最大测试 65507 字节。另验证节点停用恢复、绑定失败回滚和重载不重复计费。
- 真实客户端经本地 HTTP 目标验证响应正文，Xray 26.12.22 和 Mihomo 1.19.36 各 8 组，sing-box 1.14.12 共 7 组，均含 REALITY Vision。面板对 sing-box 省略 XHTTP。另用原生 Core 加载默认、旧版转换和六协议混合模板。
- XrayR 23 个发布平台的 full 与 minimal、MIPS 两种字节序各两份软浮点、8 组 nolego 共 58 次编译。构建检查包含固定 Core 提交。Linux arm64 以本地二进制构建 Alpine 测试镜像，三版均通过 Docker 启动检查。full 经 UPX 压缩和校验。Core 的两组发布矩阵仅验证工作流和 30 个目标的文件名映射。
- PHP 订阅集成测试通过 30 项、324 个断言。合并模板与 Hysteria2 测试共 33 项、351 个断言。macOS 上 Pest 使用临时 bootstrap 统一 helpers 文件名大小写。PHP Insights 四项得分为 100、92.8、100、100。未改动的 composer.lock 在基线及本分支均被报告 208 条依赖安全提示，命令退出码为 1。未禁用检查。

### 本地性能对照

同一 Linux arm64 虚拟机、2 vCPU、minimal、Vision TLS、freedom。预热后每轮合计下载 512 MiB，各五轮取中位数。CPU 时间和 Go 堆包含客户端、服务端和回环目标。堆值取自传输结束时，无法据此估算生产 RSS、峰值或长期内存占用。

| 并发 | v0.9.8 吞吐 MiB/s | 升级后 MiB/s | CPU 秒，旧 → 新 | HeapAlloc MiB，旧 → 新 |
| --- | ---: | ---: | ---: | ---: |
| 1 | 3115.8 | 3161.9 | 0.326 → 0.317 | 6.5 → 4.9 |
| 32 | 1665.2 | 1705.3 | 0.368 → 0.366 | 21.1 → 18.2 |

吞吐差异在短测波动范围内。生产灰度还需观察流量倍率、持续连接、RSS、swap、丢包和重启次数。

## 发布顺序和回滚

1. 先将定制 Core 提交推到 HoshinoNeko/Xray-core，核对远端 SHA。Core 的开发工作树可能将 origin 指向 XTLS，务必确认目标。禁止改写官方标签。
2. 在无 Git URL 重写和本地 replace 的干净环境，使用新的 GOMODCACHE 运行 `go mod download` 和 `go mod verify`。本地已用全新缓存和本地 Git 作为源验证两项校验和。公网下载及公共校验服务仍待上游提交可见后复验。
3. 推送 XrayR 和面板各自的审核分支，执行远程 Actions、仓库 Dockerfile 的完整多阶段构建和镜像检查。处理面板依赖告警。发布前更新 XrayR 的 `cmd/version.go` 和工作流引用的发行说明。当前升级分支尚未分配新版本号。
4. 先灰度一台节点，核对面板账单和撤销效果。回退前确认最后一批流量上报成功，保留旧二进制、配置和证书。回退 XrayR 至 v0.9.8 时同时还原原配置和旧 Core 依赖，不混用新旧配置。面板不涉及数据库迁移。回退面板前先确认使用新入口的客户端已迁往可用订阅，新版 Core 不能直接读取旧 VLESS 嵌套出站。

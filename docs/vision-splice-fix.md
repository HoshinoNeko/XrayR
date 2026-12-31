# VLESS Vision 流量统计修复

修复 Linux 上 VLESS Vision（TCP + TLS、TCP + REALITY）进入内核 TCP splice 后的下行漏计。旧路径直接在两个 socket 间复制数据，跳过 XrayR 的用户计数、限速和权限撤销检查。

面板管理的用户连接，以及启用了用户统计的自定义入站连接，现在会通过 XrayR 的转发链路。用户被面板移除后，已有连接会在下一次读写时被拒绝。Vision 的协议与配置继续适用，免除外层 TLS 重复加密的直拷贝仍可使用。

受影响连接的下行统计可能明显增加，统计值包含被代理的内层 TLS 记录开销。高吞吐时，关闭这些连接的内核 splice 可能增加 CPU 开销。

继续使用 v0.9.6 或 v0.9.7，且 **Vision 入站由 `freedom` 直接出站**时，可执行 `sudo systemctl edit XrayR.service`，在 systemd drop-in 中加入以下配置。

```ini
[Service]
Environment=XRAY_BUF_SPLICE=disable
```

保存后执行 `sudo systemctl restart XrayR.service`。该变量只关闭 `freedom` 出站使用的 splice。**VLESS Vision 出站的链式中转不受该变量控制，必须升级到包含修复的版本。**

Linux 回归覆盖了 TLS 和 REALITY 两种 Vision 入站，分别走 `freedom` 直出与 VLESS Vision + TLS 链式出站。对照测试确认，即使关闭 `freedom` 的 splice，旧逻辑仍会在 VLESS 出站触发 splice 并绕过计费和撤销检查。

## 本地性能对照

在 2 vCPU 的 Linux arm64 虚拟机（7.3.7-1-virt）内，用本地 TLS 1.3 服务通过 VLESS Vision + TLS 入站和 `freedom` 出站下载固定字节数。两个版本都用 minimal 构建，旧版 v0.9.6 设置 `XRAY_BUF_SPLICE=disable`。每条连接先完成 Vision 直拷贝切换，再开始计时。每轮下载总计 1 GiB，32 条连接时每条下载 32 MiB。表中为三轮中位数，CPU 只计 XrayR 服务端进程，用 `/proc/<pid>/stat` 的用户态及内核态时间差计算，100% 相当于占用一颗 vCPU。

| 并发连接 | v0.9.6 + 关闭 splice 吞吐 | 修复版吞吐 | v0.9.6 服务端 CPU | 修复版服务端 CPU |
|---:|---:|---:|---:|---:|
| 1 | 1,832 MiB/s | 1,937 MiB/s | 46.6% | 47.3% |
| 32 | 262 MiB/s | 309 MiB/s | 9.9% | 11.7% |

这是两个均未使用内核 splice 的版本之间的回环对照。两版采用不同 Xray-core，三轮结果也有波动，数据仅用于核对本地性能量级。

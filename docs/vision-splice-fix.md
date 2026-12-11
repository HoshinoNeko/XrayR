# VLESS Vision 流量统计修复

修复 Linux 上 VLESS Vision（TCP + TLS、TCP + REALITY）进入内核 TCP splice 后的下行漏计。旧路径直接在两个 socket 间复制数据，跳过 XrayR 的用户计数、限速和权限撤销检查。

面板管理的用户连接，以及启用了用户统计的自定义入站连接，现在会通过 XrayR 的转发链路。用户被面板移除后，已有连接会在下一次读写时被拒绝。Vision 的协议与配置继续适用，免除外层 TLS 重复加密的直拷贝仍可使用。

受影响连接的下行统计可能明显增加，统计值包含被代理的内层 TLS 记录开销。高吞吐时，关闭这些连接的内核 splice 可能增加 CPU 开销。

继续使用 v0.9.6 或 v0.9.7 时，可以执行 `sudo systemctl edit XrayR.service`，在 systemd drop-in 中加入：

```ini
[Service]
Environment=XRAY_BUF_SPLICE=disable
```

保存后执行 `sudo systemctl restart XrayR.service`。这个临时配置会关闭整个 XrayR 进程的 splice。

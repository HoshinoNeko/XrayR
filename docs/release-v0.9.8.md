## 修复 VLESS Vision 流量统计

- 修复 Linux 上 VLESS Vision 的 TCP splice 绕过下行计费、限速和用户撤销检查的问题。覆盖 TCP + TLS、TCP + REALITY，以及 `freedom` 直出和 VLESS Vision 链式出站。
- 需要计费或权限检查的连接继续通过 XrayR 的转发链路。客户端可继续使用 `xtls-rprx-vision`，现有 SSPanel 节点无需修改。原先漏计的节点升级后，下行统计会更接近实际用量。
- 增加 Linux 正反对照和 race 回归，验证连接中途撤销及关闭用户统计时的限速行为。

本版提供 full 和 minimal 二进制。旧版本使用的 `XRAY_BUF_SPLICE=disable` 只影响 `freedom` 出站，不能修复 VLESS Vision 链式出站。完整说明见 [Vision splice 回归与性能对照](https://github.com/HoshinoNeko/XrayR/blob/v0.9.8/docs/vision-splice-fix.md)。

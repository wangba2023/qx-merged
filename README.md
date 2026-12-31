# qx 三份清单 · 拒绝 / 直连 / 代理

34 个公开规则源合并后**跨源去重**，按策略拆成三份 Quantumult X 清单，每天北京时间 03:00 自动更新。

## 订阅地址

| 类别 | 地址 |
|---|---|
| 拒绝（广告/劫持/追踪） | `https://raw.githubusercontent.com/wangba2023/qx-merged/main/qx-reject.list` |
| 直连（中国 IP/微信/抖音/业务保护） | `https://raw.githubusercontent.com/wangba2023/qx-merged/main/qx-direct.list` |
| 代理（GitHub 等） | `https://raw.githubusercontent.com/wangba2023/qx-merged/main/qx-proxy.list` |

监听 `设置 → 订阅 → 规则 → 添加`，三条分别添加。三份文件已自带策略，**不要**设 `force-policy`；三份之间已全局去重，添加顺序不影响结果。

## 约定

- 业务保护 20 条（抖音集卡、番茄启动、微信登录等精确域名）位于 `qx-direct.list` 最前
- 冲突按 **保护 > 拒绝 > 代理 > 直连** 决定归属，每个域名只出现一次
- `IP-ASN` 在 QX 无对应语法，virgilclyne/ASN.China 源已跳过，中国 IP 由 `ChinaIPs.list` 覆盖

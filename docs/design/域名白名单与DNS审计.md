# 域名白名单与 DNS 审计（Domain Allowlist + DNS Audit）

M3 W11 / M3-Q8（ADR-20，【还 M2 债】）。为 `network: "egress"` 沙箱提供**域名粒度**出口白名单：默认拒绝、仅放行白名单域名解析出的 IPv4；所有 DNS 查询写入 append-only 审计。

## 用法

创建沙箱时给出可选字段 `allow_domains`（仅 `network: "egress"` 合法，否则 create 期拒绝）：

```json
POST /v1/sandboxes
{
  "template": "python",
  "network": "egress",
  "allow_domains": ["pypi.org", "*.pythonhosted.org"]
}
```

- 裸域 `example.com`：匹配自身及任意子域（`example.com`、`a.example.com`、`a.b.example.com`）。
- 通配 `*.example.com`：只匹配子域，不匹配 `example.com` 本身。
- `*`：放行全部域名。
- 大小写、尾点不敏感（`Example.COM.` 等价于 `example.com`）。
- `allow_domains` 为空或缺省：保持原有**开放 egress** 行为（零回归）。

部署边界：仅 **FC 后端 + 守护 root 运行**。

## 拓扑

```
guest 应用 ── UDP/TCP 53 ──▶ 沙箱 netns
   │  nftables DNAT（forward→prerouting nat 链 / output→output nat 链）
   ▼
节点侧 per-sandbox resolver  172.16.0.1:5353
   │  ├─ 允许域名 → 上游解析 → IPv4 写入 per-sandbox nft 集合 dns4
   │  ├─ 拒绝/未匹配 → 拒答（并记审计）
   │  ├─ 非 A 查询（如 AAAA）→ NOERROR 空答案（防 IPv6 绕过）
   │  └─ 每次查询 → append-only 审计（action=dns_query）
   ▼
egress 链：ip daddr @dns4 accept；其余默认 drop
```

上游 DNS：优先 `SL_DNS_UPSTREAM`（`ip:port`）；未设读 `/etc/resolv.conf` 首个 nameserver；再缺省 `1.1.1.1:53`。

## nftables 规则

- 每个沙箱独立 table（ADR-21）。
- **DNS 劫持**：沙箱所有 UDP/TCP 53 查询 DNAT 到 `172.16.0.1:5353`；`hook forward` 走 prerouting nat 链，`hook output` 走 output nat 链（覆盖 guest 经 tap 转发与本地生成两种路径）。
- **动态放行**：per-sandbox 集合 `dns4`；egress 链 `ip daddr @dns4 accept`，未在集合中的目的地址默认 drop。
- **DoH/DoT 缓解**：drop UDP/TCP 853；drop 到 `DEFAULT_DOH_IPS`（知名公共 DoH 端点 IP 列表）的 TCP/443。

## DNS 劫持与动态集合流程

1. guest 发起 DNS 查询（UDP/TCP 53），被 nftables DNAT 到 resolver。
2. resolver 解析查询名并与白名单匹配：
   - 允许 → 向上游解析 A 记录；结果 IPv4 写入 `dns4` 集合并带 TTL（60s）跟踪；返回应答。
   - 非 A（AAAA 等）→ 返回 NOERROR 空答案，避免走 IPv6 绕过白名单。
   - 被拒/未匹配 → 拒答。
3. 放行条目按 60s TTL 过期回收（后台 sweep 定时清理，无需等待下一次查询）；同一 IP 被多个域名引用时用**引用计数**，只要仍有域名引用就不提前删除，消化 CDN/TTL 漂移。
4. 每次查询都重新解析允许域名，使 IP 变化能随查询与 TTL 窗口收敛。

## 审计

- 每次 DNS 查询写入现有 append-only 审计：`audit/<ts>-<seq>`，`action=dns_query`，`target=<sandbox>/<domain>`，附带 `qtype` / `decision` / `ips` / `code`。
- 通过 `GET /v1/audit` 查询；`--require-auth` 模式下按调用者项目过滤。

## 对账与探针

- `sl-node --dns-reconcile`（需 root）：使用 netns + 本地监听器 + 探针，离线可跑；覆盖允许解析、53 劫持、拒绝、动态放行、拒绝流量、DoT、DoH、审计、规则检查、零残留；输出 `{"metric":"dns_allowlist",...}`。
- 隐藏探针子命令：`sl-node --dns-probe SERVER:PORT DOMAIN`。

## 已知限制（必须读）

- **共享 CDN IP 放大放行范围**：白名单以解析出的 IP 放行，共享 CDN/托管 IP 上的其他站点也会变得可达；严格 SNI 代理模式为 P2（按计划移 GA）。
- **DoH 缓解不完全**：仅封禁知名公共 DoH 端点 IP 的 TCP/443 以及 853，无法覆盖私有或冷门 DoH 服务；对刻意绕过 DNS 审计的场景不构成强隔离。
- **TTL / CDN 漂移**：由 resolver 持续重解析 + 60s TTL 消化，属于时间窗口内的收敛，不是瞬时强一致。
- **仅支持 IPv4 / A 记录**：AAAA 等非 A 查询返回 NOERROR 空答案，不提供 IPv6 出口。
- **无 SNI 严格模式**：当前只做 DNS 解析结果动态放行，不做 TLS SNI 级强制。
- 仅 FC 后端 + root；构建期 `build_network = "whitelist"` 已强制（同一套 nft 门禁 + DNS resolver；`whitelist` 条目为 `host:port`，IPv4 走 allow4/allowport、域名走 dns4；构建期 DNS 查询也写入同一 append-only 审计 store，actor=`build`）。

## 运维注意事项

- 对账命令需 root（netns / nftables 操作），可在无外网环境离线运行。
- 上游 DNS 可用 `SL_DNS_UPSTREAM=ip:port` 指向内网解析器；缺省依次回落 `/etc/resolv.conf` 与 `1.1.1.1:53`。
- 白名单域名应尽量收敛到实际依赖的域名；对共享 CDN 域名需知悉其放行范围会被放大。
- 沙箱销毁时其 nft table / 集合与 resolver 一并清理（对账覆盖零残留）。
- 审计条目持续增长，按现有审计运维方式归档/保留；DNS 查询量较大时应关注审计存储。

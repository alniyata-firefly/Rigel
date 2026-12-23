# Rigel

Rigel (`0.1.0`) 是一个基于 Rust 的可视化 DAG DNS 解析与智能分流引擎，内嵌 React 19 + Ant Design 6 + `@xyflow/react` + Vite 8 控制台，以单二进制形式分发。

## 架构概览

Rigel 采用三层解耦架构：

1. **全局资源层 (`resources`)**：统一管理上游服务器组、域名规则集、IP/ASN 规则集、广告规则、本地解析与设备发现、响应缓存、优选优化器、限速防护策略与查询日志库。
2. **统一条件引擎 (`ConditionExpr`)**：支持任意嵌套 `AND` / `OR` / `NOT` 逻辑组合，覆盖请求、响应与运行态全维度字段，内置线性时间 Rust 正则引擎（无回溯 ReDoS 风险）。
3. **8 节点可视化 DAG 编排 (`workflows`)**：`entry`、`rate_limit`、`switch`、`cache`、`query`、`optimize`、`transform`、`respond`（支持可复用子流程），构建前执行 Kahn 拓扑环检测与端口静态校验。

## 核心能力

- **全协议双栈传输**：支持 UDP（`SO_REUSEPORT` 多 worker + Linux `IP_PKTINFO`/`IPV6_RECVPKTINFO`）、TCP、DoT、DoH、DoH3（HTTP/3 QUIC）与 DoQ（RFC 9250）；TLS 证书支持零断连热重载；上游支持 SOCKS5/HTTP 代理、网卡绑定（`SO_BINDTODEVICE`）、源 IP 绑定与动态 Bootstrap TTL 刷新。
- **高性能缓存与主动预热**：O(1) 分片 LRU 内存缓存 + 零 AST 线速直出 + Singleflight 防击穿 + 热点条目未过期前主动预刷新；严格遵循 TTL 过期删除策略（不返回过期数据）；热重载无缝继承存活缓存。
- **高可用与智能优选**：EWMA RTT 调度、多组竞速合并（`race_merge`）、加权分发、状态化主备故障切换与后台指数退避探测；支持 TCP / 非特权 ICMPv4 & ICMPv6 测速优选与智能双栈控制。
- **规则生态与防护**：支持 AdGuard 规则（含 `$dnsrewrite=`、CNAME/SVCB 伪装复检、多 URL 订阅与临时暂停）、v2ray `geosite.dat`/`geoip.dat`、MaxMind `.mmdb`、Sing-box 规则集、`china-operator-ip` 与 `O(log N)` ASN 查表；支持入口 QPS 限速与可配置任意 IPv4 (`0..=32`) / IPv6 (`0..=128`) 聚合掩码的 UDP RRL（含 `slip` `TC=1` 滑窗）。
- **局域网解析与运维可观测**：支持通配符 `*.lan`、完整 RR 类型（`SRV`/`MX`/`CAA`/`HTTPS`）、DHCP 租约 / ARP / 被动 mDNS & LLMNR 设备发现、SQLite WAL 游标分页历史与启动 24 小时统计恢复、Prometheus 指标、Home Assistant 摘要接口 (`/api/summary`)、两阶段零丢包热重载与原生 `systemd` (`sd_notify` / `WATCHDOG`) 集成。

## 构建与运行

```bash
# 1. 构建内嵌 WebUI
cd webui && npm install && npm run build

# 2. 编译 Release 单二进制（需要 Rust 1.85+ / Edition 2024）
cd .. && cargo build --release

# 3. 校验配置并启动
./target/release/rigel check -c config.example.json
./target/release/rigel start -c config.example.json
```

Systemd 服务单元模板位于 [deploy/rigel.service](deploy/rigel.service)。

## 许可证

本项目采用 [Apache License 2.0](LICENSE) 许可证。

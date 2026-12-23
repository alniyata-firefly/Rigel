# Rigel

Rigel 是一个用 Rust 编写的原子化插件编排 DNS 解析与智能分流引擎，内嵌 React 19 + Ant Design 6 + Vite 8 控制台，以单二进制形式分发。

## 核心特性

- **双栈全协议传输**：支持 UDP（`SO_REUSEPORT` 多 worker + Linux `IP_PKTINFO`/`IPV6_RECVPKTINFO`）、TCP、DoT、DoH（TLS + HTTP/2 + HTTP/1.1）与 DoQ（RFC 9250），加密协议默认支持 RFC 8467 468 字节填充。
- **原子化规则与功能编排**：60 个内置规则类与功能类原子插件通过 `sequence` 自由组合，构建前执行拓扑依赖校验、环检测与流水线静态检查。
- **线速分片内存缓存**：O(1) 侵入式分片 LRU，严格按 TTL 过期（无过期续命），热路径支持零 AST 线速补丁直出，热重载无缝保留存活缓存。
- **高可用与智能优选**：多上游 EWMA RTT 优选与死节点退避、自动故障切换与指数退避恢复探测、并发多端口 TCP 测速优选及智能双栈（含 HTTPS/SVCB `ipv6hint` 剥离）。
- **协议安全与防护**：RFC 9619 入站校验、上游响应清洗、默认 `ANY` 拒答（`REFUSED` + EDE 21）、AdGuard 规则引擎（含 `$important`/`$dnstype`/`$denyallow`/`$badfilter`/hosts/定时订阅）、CNAME/SVCB 伪装复检、DNS Rebinding 防护与 RFC 6303 私网防泄漏。
- **零中断运维与观测**：两阶段事务配置保存与 `SIGHUP` 热重载、Prometheus 分维度指标、内存环形缓冲 / SQLite 增量回收 / 远端 HTTP 审计日志与 SSE 实时推送。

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

## 许可证

本项目采用 [Apache License 2.0](LICENSE) 许可证。

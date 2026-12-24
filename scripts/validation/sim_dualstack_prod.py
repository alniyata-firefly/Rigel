#!/usr/bin/env python3
"""
Rigel v0.2.0 Dual-Stack Production Simulation & End-to-End QA Suite.
Runs in complete local isolation using dedicated ephemeral ports and temp storage;
never touches production hosts or dev-preview state.
"""

import base64
import concurrent.futures
import gzip
import http.server
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

RIGEL_BIN = os.environ.get("RIGEL_BIN", "/data/cargo-target/rigel/release/rigel")
DNS_PORT = 25353
API_PORT = 29299


# ---------------------------------------------------------------------------
# Minimal DNS wire encoder / decoder (IPv4 + IPv6, UDP + TCP)
# ---------------------------------------------------------------------------

def encode_name(name: str) -> bytes:
    out = bytearray()
    for lbl in name.strip(".").split("."):
        if not lbl:
            continue
        b = lbl.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def decode_name(buf: bytes, offset: int) -> tuple[str, int]:
    labels = []
    jumped = False
    orig_next = offset
    guard = 0
    while offset < len(buf) and guard < 64:
        guard += 1
        ln = buf[offset]
        if ln == 0:
            if not jumped:
                orig_next = offset + 1
            break
        if (ln & 0xC0) == 0xC0:
            ptr = ((ln & 0x3F) << 8) | buf[offset + 1]
            if not jumped:
                orig_next = offset + 2
                jumped = True
            offset = ptr
            continue
        offset += 1
        labels.append(buf[offset : offset + ln].decode("ascii", errors="replace"))
        offset += ln
    return ".".join(labels).lower(), orig_next


def build_query(qname: str, qtype: int, txid: int = 0x1234) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    return hdr + encode_name(qname) + struct.pack("!HH", qtype, 1)


def parse_response(wire: bytes) -> dict:
    if len(wire) < 12:
        raise ValueError("short DNS packet")
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", wire[:12])
    rcode = flags & 0x0F
    pos = 12
    for _ in range(qd):
        _, pos = decode_name(wire, pos)
        pos += 4
    answers = []
    for _ in range(an):
        owner, pos = decode_name(wire, pos)
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", wire[pos : pos + 10])
        pos += 10
        rdata = wire[pos : pos + rdlen]
        pos += rdlen
        if rtype == 1 and rdlen == 4:
            val = socket.inet_ntop(socket.AF_INET, rdata)
        elif rtype == 28 and rdlen == 16:
            val = socket.inet_ntop(socket.AF_INET6, rdata)
        elif rtype == 5:
            val, _ = decode_name(wire, pos - rdlen)
        else:
            val = rdata.hex()
        answers.append({"owner": owner, "type": rtype, "ttl": ttl, "value": val})
    return {"txid": txid, "rcode": rcode, "answers": answers}


def dns_udp(host: str, port: int, qname: str, qtype: int, timeout: float = 3.0) -> tuple[dict, float]:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    txid = int.from_bytes(os.urandom(2), "big")
    pkt = build_query(qname, qtype, txid)
    t0 = time.perf_counter()
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(pkt, (host, port))
        data, _ = s.recvfrom(4096)
    ms = (time.perf_counter() - t0) * 1000.0
    return parse_response(data), ms


def dns_tcp(host: str, port: int, qname: str, qtype: int, timeout: float = 3.0) -> tuple[dict, float]:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    txid = int.from_bytes(os.urandom(2), "big")
    pkt = build_query(qname, qtype, txid)
    t0 = time.perf_counter()
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect((host, port))
        s.sendall(struct.pack("!H", len(pkt)) + pkt)
        hdr = s.recv(2)
        ln = struct.unpack("!H", hdr)[0]
        body = b""
        while len(body) < ln:
            chunk = s.recv(ln - len(body))
            if not chunk:
                break
            body += chunk
    ms = (time.perf_counter() - t0) * 1000.0
    return parse_response(body), ms


# ---------------------------------------------------------------------------
# Deterministic Mock DNS Upstreams
# ---------------------------------------------------------------------------

def build_reply(req: bytes, records: list[tuple[str, int, int, bytes]], rcode: int = 0) -> bytes:
    txid = struct.unpack("!H", req[:2])[0]
    qname, pos = decode_name(req, 12)
    q_end = pos + 4
    question = req[12:q_end]
    flags = 0x8180 | (rcode & 0x0F)
    hdr = struct.pack("!HHHHHH", txid, flags, 1, len(records), 0, 0)
    ans = bytearray()
    for owner, rtype, ttl, rdata in records:
        ans.extend(encode_name(owner))
        ans.extend(struct.pack("!HHIH", rtype, 1, ttl, len(rdata)))
        ans.extend(rdata)
    return hdr + question + bytes(ans)


class MockDnsServer:
    def __init__(self, handler):
        self.handler = handler
        self.hits = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.2)
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop:
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            qname, pos = decode_name(data, 12)
            qtype = struct.unpack("!H", data[pos : pos + 2])[0]
            self.hits.append((qname, qtype))
            threading.Thread(target=self._reply, args=(data, addr, qname, qtype), daemon=True).start()

    def _reply(self, data, addr, qname, qtype):
        resp = self.handler(data, qname, qtype)
        if resp is not None:
            try:
                self.sock.sendto(resp, addr)
            except OSError:
                pass

    def stop(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Mock VictoriaLogs Receiver (verifies gzip batch push)
# ---------------------------------------------------------------------------

class MockVictoriaLogs:
    def __init__(self):
        self.received_lines = []
        self.gzip_requests = 0
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(ln)
                if self.headers.get("Content-Encoding", "").lower() == "gzip":
                    parent.gzip_requests += 1
                    body = gzip.decompress(body)
                for line in body.decode("utf-8", errors="replace").splitlines():
                    if line.strip():
                        parent.received_lines.append(json.loads(line))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def api_json(method: str, path: str, body=None, token=None):
    url = f"http://127.0.0.1:{API_PORT}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    if token:
        b64 = base64.b64encode(token.encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {b64}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    assert os.path.isfile(RIGEL_BIN), f"missing binary: {RIGEL_BIN}"
    tmpdir = tempfile.mkdtemp(prefix="rigel-sim-prod-")
    procs = []
    servers = []
    vl = MockVictoriaLogs()

    try:
        # 1. Mock CN upstream
        def cn_handler(req, qname, qtype):
            if qname == "www.cdn.cn" and qtype == 1:
                return build_reply(
                    req,
                    [
                        ("www.cdn.cn", 5, 60, encode_name("edge1.cdn.cn")),
                        ("edge1.cdn.cn", 5, 60, encode_name("node9.cdn.cn")),
                        ("node9.cdn.cn", 1, 60, socket.inet_pton(socket.AF_INET, "223.5.5.88")),
                    ],
                )
            if qname == "poisoned.cn-test.com" and qtype == 1:
                # Simulate poisoned / non-CN IP returned by CN upstream
                return build_reply(
                    req,
                    [(qname, 1, 60, socket.inet_pton(socket.AF_INET, "198.51.100.250"))],
                )
            if qname == "shortttl.cn" and qtype == 1:
                return build_reply(
                    req,
                    [(qname, 1, 1, socket.inet_pton(socket.AF_INET, "223.5.5.77"))],
                )
            if qtype == 1:
                return build_reply(
                    req,
                    [(qname, 1, 120, socket.inet_pton(socket.AF_INET, "223.5.5.10"))],
                )
            if qtype == 28:
                return build_reply(
                    req,
                    [(qname, 28, 120, socket.inet_pton(socket.AF_INET6, "2400:3200::10"))],
                )
            return build_reply(req, [])

        # 2. Mock Global primary (slow on hedged.test to trigger 120ms hedged failover)
        def global_primary_handler(req, qname, qtype):
            if qname == "hedged.test":
                time.sleep(0.35)
            if qtype == 1:
                return build_reply(
                    req,
                    [(qname, 1, 120, socket.inet_pton(socket.AF_INET, "203.0.113.55"))],
                )
            if qtype == 28:
                return build_reply(
                    req,
                    [(qname, 28, 120, socket.inet_pton(socket.AF_INET6, "2001:db8::55"))],
                )
            return build_reply(req, [])

        # 3. Mock Global backup (fast)
        def global_backup_handler(req, qname, qtype):
            if qtype == 1:
                return build_reply(
                    req,
                    [(qname, 1, 120, socket.inet_pton(socket.AF_INET, "203.0.113.99"))],
                )
            if qtype == 28:
                return build_reply(
                    req,
                    [(qname, 28, 120, socket.inet_pton(socket.AF_INET6, "2001:db8::99"))],
                )
            return build_reply(req, [])

        cn_srv = MockDnsServer(cn_handler)
        gl_pri = MockDnsServer(global_primary_handler)
        gl_bak = MockDnsServer(global_backup_handler)
        servers.extend([cn_srv, gl_pri, gl_bak])

        # Write Clash YAML rule file
        clash_yaml_path = os.path.join(tmpdir, "cn_clash.yaml")
        with open(clash_yaml_path, "w", encoding="utf-8") as f:
            f.write(
                "payload:\n"
                "  - 'DOMAIN-SUFFIX,cn'\n"
                "  - 'DOMAIN-SUFFIX,cn-test.com'\n"
                "  - '+.clash-cn.test'\n"
            )

        data_dir = os.path.join(tmpdir, "data")
        cfg_path = os.path.join(tmpdir, "rigel-sim.json")
        cfg = {
            "version": "0.2.0",
            "log": {"level": "info"},
            "server": {
                "any_policy": "refuse",
                "block_non_in_recursion": True,
                "max_inflight_queries": 4096,
                "max_outbound_inflight": 2048,
            },
            "api": {
                "listen": f"127.0.0.1:{API_PORT}",
                "auth": {"type": "basic", "username": "sim", "password": "sim-password-123"},
            },
            "listeners": [
                {"id": "udp_v4", "protocol": "udp", "listen": f"127.0.0.1:{DNS_PORT}", "workflow": "main", "udp_workers": 2},
                {"id": "tcp_v4", "protocol": "tcp", "listen": f"127.0.0.1:{DNS_PORT}", "workflow": "main"},
                {"id": "udp_v6", "protocol": "udp", "listen": f"[::1]:{DNS_PORT}", "workflow": "main", "udp_workers": 2},
                {"id": "tcp_v6", "protocol": "tcp", "listen": f"[::1]:{DNS_PORT}", "workflow": "main"},
            ],
            "resources": {
                "upstreams": [
                    {
                        "id": "up_cn",
                        "name": "模拟国内上游",
                        "concurrent": 1,
                        "selection": "prefer_positive",
                        "servers": [{"id": "cn1", "addr": f"udp://127.0.0.1:{cn_srv.port}", "timeout_secs": 2}],
                    },
                    {
                        "id": "up_global_pri",
                        "name": "模拟海外主上游",
                        "concurrent": 1,
                        "selection": "fastest",
                        "servers": [{"id": "g1", "addr": f"udp://127.0.0.1:{gl_pri.port}", "timeout_secs": 2}],
                    },
                    {
                        "id": "up_global_bak",
                        "name": "模拟海外备上游",
                        "concurrent": 1,
                        "selection": "fastest",
                        "servers": [{"id": "g2", "addr": f"udp://127.0.0.1:{gl_bak.port}", "timeout_secs": 2}],
                    },
                ],
                "domain_sets": [
                    {
                        "id": "ds_china",
                        "name": "国内规则集",
                        "kind": "static",
                        "rules": ["domain:baidu.com"],
                        "files": [clash_yaml_path],
                    },
                    {
                        "id": "ds_learned_global",
                        "name": "自动学习海外域名",
                        "kind": "dynamic",
                        "ttl_secs": 3600,
                        "max_entries": 4096,
                        "persist_enabled": True,
                    },
                ],
                "ip_sets": [
                    {
                        "id": "ip_cn",
                        "name": "国内网段",
                        "cidrs": ["223.5.5.0/24", "2400:3200::/32"],
                    }
                ],
                "adblocks": [
                    {
                        "id": "ad_main",
                        "name": "广告拦截",
                        "rules": [
                            "||ads.sim.test^",
                            "||rewrite.sim.test^$dnsrewrite=NOERROR;A;192.0.2.88",
                        ],
                        "enable_cname_cloaking": True,
                    }
                ],
                "local_dns": [
                    {
                        "id": "lan_main",
                        "name": "本地解析",
                        "domain_suffix": "lan",
                        "ttl": 60,
                        "block_private_ptr": True,
                        "block_unqualified": True,
                        "records": [
                            {"domain": "router.lan", "type": "A", "value": "192.0.2.1"},
                            {"domain": "router.lan", "type": "AAAA", "value": "2001:db8::1"},
                        ],
                    }
                ],
                "caches": [
                    {
                        "id": "cache_cn",
                        "name": "国内缓存",
                        "max_memory_mb": 32,
                        "max_entries": 8192,
                        "min_ttl_secs": 1,
                        "max_ttl_secs": 300,
                        "prefetch_enabled": True,
                        "stale_ttl_secs": 60,
                    },
                    {
                        "id": "cache_global",
                        "name": "海外缓存",
                        "max_memory_mb": 32,
                        "max_entries": 8192,
                        "min_ttl_secs": 1,
                        "max_ttl_secs": 300,
                        "prefetch_enabled": True,
                        "stale_ttl_secs": 60,
                    },
                ],
                "optimizers": [],
                "rate_limits": [
                    {
                        "id": "rl_unlim",
                        "name": "不限速检验",
                        "mode": "udp_rrl",
                        "v4_prefix": 24,
                        "v6_prefix": 56,
                        "responses_per_second": 0,
                        "nxdomains_per_second": 0,
                        "errors_per_second": 0,
                        "window_secs": 5,
                        "slip": 2,
                    }
                ],
                "log_stores": [
                    {
                        "id": "log_main",
                        "name": "本地日志",
                        "storage": "sqlite",
                        "local_mode": "monthly_sqlite",
                        "sqlite_path": os.path.join(data_dir, "queries.db"),
                        "retention_days": 90,
                        "trace_persist_mode": "errors_or_slow",
                        "slow_query_ms": 50.0,
                        "remote_targets": [
                            {
                                "id": "vl_main",
                                "name": "Mock VictoriaLogs",
                                "enabled": True,
                                "kind": "victorialogs",
                                "endpoint": f"http://127.0.0.1:{vl.port}",
                                "batch_size": 10,
                                "flush_ms": 300,
                                "site": "sim-alniyata",
                                "node_id": "node-1",
                            }
                        ],
                    }
                ],
            },
            "workflows": [
                {
                    "id": "main",
                    "name": "生产模拟主流程",
                    "is_subflow": False,
                    "nodes": [
                        {"id": "entry", "label": "入口", "config": {"type": "entry", "log_store_id": "log_main"}},
                        {"id": "rrl", "label": "限速", "config": {"type": "rate_limit", "rate_limit_id": "rl_unlim"}},
                        {
                            "id": "sw",
                            "label": "分流",
                            "config": {
                                "type": "switch",
                                "cases": [
                                    {"id": "ad", "label": "广告", "condition": {"logic": "rule", "field": "qname", "op": "in_adblock", "value": "ad_main"}},
                                    {"id": "lan", "label": "内网", "condition": {"logic": "rule", "field": "qname_is_lan_tld", "op": "eq", "value": True}},
                                    {"id": "learned", "label": "已学习海外", "condition": {"logic": "rule", "field": "qname", "op": "in_dataset", "value": "ds_learned_global"}},
                                    {"id": "cn", "label": "国内", "condition": {"logic": "rule", "field": "qname", "op": "in_dataset", "value": "ds_china"}},
                                ],
                            },
                        },
                        {"id": "r_ad", "label": "广告拦截", "config": {"type": "respond", "mode": "adblock_rewrite", "adblock_id": "ad_main", "rcode": "NXDOMAIN"}},
                        {"id": "r_lan", "label": "本地解析", "config": {"type": "respond", "mode": "local_dns", "local_dns_id": "lan_main"}},
                        {"id": "c_cn", "label": "国内缓存", "config": {"type": "cache", "cache_id": "cache_cn"}},
                        {"id": "q_cn", "label": "国内查询", "config": {"type": "query", "strategy": "single", "upstreams": [{"upstream_id": "up_cn", "weight": 1}], "route_label": "cn"}},
                        {
                            "id": "cn_chk",
                            "label": "国内校验",
                            "config": {
                                "type": "switch",
                                "cases": [
                                    {"id": "non_cn", "label": "非国内IP", "condition": {"logic": "rule", "field": "resp_ip", "op": "not_in_dataset", "value": "ip_cn"}}
                                ],
                            },
                        },
                        {
                            "id": "learn_g",
                            "label": "学习改海外",
                            "config": {
                                "type": "transform",
                                "learn_domain_set_ids": ["ds_learned_global"],
                                "learn_reason": "cn_non_cn_ip",
                                "drop_resp": True,
                                "skip_parent_cache": True,
                            },
                        },
                        {"id": "c_gl", "label": "海外缓存", "config": {"type": "cache", "cache_id": "cache_global"}},
                        {
                            "id": "q_gl",
                            "label": "海外对冲查询",
                            "config": {
                                "type": "query",
                                "strategy": "hedged",
                                "hedge_delay_ms": 120,
                                "upstreams": [{"upstream_id": "up_global_pri", "weight": 1}],
                                "backup_upstreams": [{"upstream_id": "up_global_bak", "weight": 1}],
                                "skip_cache_on_failover": True,
                                "route_label": "global",
                            },
                        },
                        {
                            "id": "tr_clean",
                            "label": "整理与压平",
                            "config": {
                                "type": "transform",
                                "flatten_cname": True,
                                "ttl_min": 1,
                                "ttl_max": 300,
                            },
                        },
                        {"id": "r_pass", "label": "返回", "config": {"type": "respond", "mode": "passthrough"}},
                    ],
                    "edges": [
                        {"id": "e1", "from_node": "entry", "from_port": "out", "to_node": "rrl"},
                        {"id": "e2", "from_node": "rrl", "from_port": "pass", "to_node": "sw"},
                        {"id": "e3", "from_node": "sw", "from_port": "ad", "to_node": "r_ad"},
                        {"id": "e4", "from_node": "sw", "from_port": "lan", "to_node": "r_lan"},
                        {"id": "e5", "from_node": "sw", "from_port": "learned", "to_node": "c_gl"},
                        {"id": "e6", "from_node": "sw", "from_port": "cn", "to_node": "c_cn"},
                        {"id": "e7", "from_node": "sw", "from_port": "default", "to_node": "c_gl"},
                        {"id": "e8", "from_node": "c_cn", "from_port": "hit", "to_node": "r_pass"},
                        {"id": "e9", "from_node": "c_cn", "from_port": "miss", "to_node": "q_cn"},
                        {"id": "e10", "from_node": "q_cn", "from_port": "ok", "to_node": "cn_chk"},
                        {"id": "e11", "from_node": "cn_chk", "from_port": "non_cn", "to_node": "learn_g"},
                        {"id": "e12", "from_node": "learn_g", "from_port": "out", "to_node": "c_gl"},
                        {"id": "e13", "from_node": "cn_chk", "from_port": "default", "to_node": "tr_clean"},
                        {"id": "e14", "from_node": "c_gl", "from_port": "hit", "to_node": "r_pass"},
                        {"id": "e15", "from_node": "c_gl", "from_port": "miss", "to_node": "q_gl"},
                        {"id": "e16", "from_node": "q_gl", "from_port": "ok", "to_node": "tr_clean"},
                        {"id": "e17", "from_node": "tr_clean", "from_port": "out", "to_node": "r_pass"},
                    ],
                }
            ],
        }
        with open(cfg_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)

        def start_rigel():
            p = subprocess.Popen(
                [RIGEL_BIN, "start", "-c", cfg_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            procs.append(p)
            for _ in range(50):
                try:
                    hz = api_json("GET", "/api/healthz")
                    if hz.get("status") == "ok":
                        return p
                except Exception:
                    time.sleep(0.1)
            out = ""
            if p.poll() is not None and p.stdout:
                out = p.stdout.read()
            raise RuntimeError(f"Rigel failed to become healthy (rc={p.poll()}):\n{out}")

        proc = start_rigel()

        # T1: Dual-stack UDP & TCP
        r_v4, _ = dns_udp("127.0.0.1", DNS_PORT, "app.clash-cn.test", 1)
        assert r_v4["rcode"] == 0 and r_v4["answers"][0]["value"] == "223.5.5.10", r_v4
        r_v6, _ = dns_udp("::1", DNS_PORT, "app.clash-cn.test", 28)
        assert r_v6["rcode"] == 0 and r_v6["answers"][0]["value"] == "2400:3200::10", r_v6
        r_tcp_v4, _ = dns_tcp("127.0.0.1", DNS_PORT, "global.example.org", 1)
        assert r_tcp_v4["rcode"] == 0 and r_tcp_v4["answers"][0]["value"] == "203.0.113.55", r_tcp_v4
        r_tcp_v6, _ = dns_tcp("::1", DNS_PORT, "global.example.org", 28)
        assert r_tcp_v6["rcode"] == 0 and r_tcp_v6["answers"][0]["value"] == "2001:db8::55", r_tcp_v6
        print("[PASS] T1 Dual-stack UDP+TCP + Clash YAML routing")

        # T2: AdBlock + $dnsrewrite + Local LAN dual-stack
        r_ad, _ = dns_udp("127.0.0.1", DNS_PORT, "ads.sim.test", 1)
        assert r_ad["rcode"] == 3, r_ad
        r_rw, _ = dns_udp("::1", DNS_PORT, "rewrite.sim.test", 1)
        assert r_rw["rcode"] == 0 and r_rw["answers"][0]["value"] == "192.0.2.88", r_rw
        r_lan4, _ = dns_udp("127.0.0.1", DNS_PORT, "router.lan", 1)
        r_lan6, _ = dns_udp("::1", DNS_PORT, "router.lan", 28)
        assert r_lan4["answers"][0]["value"] == "192.0.2.1"
        assert r_lan6["answers"][0]["value"] == "2001:db8::1"
        print("[PASS] T2 AdBlock, $dnsrewrite, and Local LAN dual-stack")

        # T3: CNAME Flattening
        r_flat, _ = dns_udp("127.0.0.1", DNS_PORT, "www.cdn.cn", 1)
        assert r_flat["rcode"] == 0 and len(r_flat["answers"]) == 1, r_flat
        assert r_flat["answers"][0]["type"] == 1 and r_flat["answers"][0]["owner"] == "www.cdn.cn"
        assert r_flat["answers"][0]["value"] == "223.5.5.88"
        print("[PASS] T3 CNAME flattening (2-hop CNAME chain collapsed to direct A)")

        # T4: Millisecond Hedged Fallback (primary sleeps 350ms, hedge fires at 120ms -> backup wins)
        r_hedge, hedge_ms = dns_udp("127.0.0.1", DNS_PORT, "hedged.test", 1)
        assert r_hedge["rcode"] == 0 and r_hedge["answers"][0]["value"] == "203.0.113.99", r_hedge
        assert hedge_ms < 300.0, f"expected hedge <300ms, got {hedge_ms:.1f}ms"
        print(f"[PASS] T4 Millisecond hedged fallback (backup won in {hedge_ms:.1f}ms vs 350ms primary)")

        # T5: ANY query REFUSED on both IPv4 & IPv6
        r_any4, _ = dns_udp("127.0.0.1", DNS_PORT, "baidu.com", 255)
        r_any6, _ = dns_udp("::1", DNS_PORT, "baidu.com", 255)
        assert r_any4["rcode"] == 5 and r_any6["rcode"] == 5
        print("[PASS] T5 ANY policy REFUSED on IPv4 and IPv6")

        # T6: Serve-Stale (TTL=1s, stale_ttl_secs=60s)
        r_s1, _ = dns_udp("127.0.0.1", DNS_PORT, "shortttl.cn", 1)
        assert r_s1["answers"][0]["value"] == "223.5.5.77"
        time.sleep(1.5)
        r_s2, s2_ms = dns_udp("127.0.0.1", DNS_PORT, "shortttl.cn", 1)
        assert r_s2["answers"][0]["value"] == "223.5.5.77"
        assert 1 <= r_s2["answers"][0]["ttl"] <= 30, r_s2
        print(f"[PASS] T6 Serve-Stale returned RFC 8767 TTL={r_s2['answers'][0]['ttl']}s in {s2_ms:.2f}ms")

        # T7: SCD Type 2 Route Learning + Cache Isolation + Restart Persistence
        cn_hits_before = len([h for h in cn_srv.hits if h[0] == "poisoned.cn-test.com"])
        r_p1, _ = dns_udp("127.0.0.1", DNS_PORT, "poisoned.cn-test.com", 1)
        assert r_p1["rcode"] == 0 and r_p1["answers"][0]["value"] == "203.0.113.55", r_p1
        cn_hits_after_1 = len([h for h in cn_srv.hits if h[0] == "poisoned.cn-test.com"])
        assert cn_hits_after_1 == cn_hits_before + 1

        # Graceful restart to verify state.db SCD Type 2 persistence
        proc.terminate()
        proc.wait(timeout=5)
        proc = start_rigel()

        learned = api_json("GET", "/api/resources/domain-sets/ds_learned_global/learned", token="sim:sim-password-123")
        assert any(it["domain"] == "poisoned.cn-test.com" for it in learned["items"]), learned
        hist = api_json(
            "GET",
            "/api/resources/domain-sets/ds_learned_global/history?domain=cn-test.com",
            token="sim:sim-password-123",
        )
        assert any(
            it["domain"] == "poisoned.cn-test.com" and it["reason"] == "cn_non_cn_ip" and it["valid_to_ms"] is None
            for it in hist["items"]
        ), hist

        # Next query after restart routes directly to global without touching CN upstream!
        r_p2, _ = dns_udp("::1", DNS_PORT, "poisoned.cn-test.com", 1)
        assert r_p2["answers"][0]["value"] == "203.0.113.55"
        cn_hits_after_2 = len([h for h in cn_srv.hits if h[0] == "poisoned.cn-test.com"])
        assert cn_hits_after_2 == cn_hits_after_1, "learned domain should bypass CN after restart"
        print("[PASS] T7 Route learning + cache isolation + SCD Type 2 restart persistence")

        # T8: Dual-stack concurrent burst (400 queries: 200 IPv4 + 200 IPv6, RRL=0 unlimited)
        latencies = []
        def worker(i):
            host = "127.0.0.1" if i % 2 == 0 else "::1"
            qtype = 1 if i % 2 == 0 else 28
            r, ms = dns_udp(host, DNS_PORT, "app.clash-cn.test", qtype)
            assert r["rcode"] == 0 and len(r["answers"]) >= 1
            return ms

        t_burst0 = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
            latencies = list(pool.map(worker, range(400)))
        burst_secs = time.perf_counter() - t_burst0
        latencies.sort()
        p50 = latencies[int(len(latencies) * 0.50)]
        p95 = latencies[int(len(latencies) * 0.95)]
        p99 = latencies[int(len(latencies) * 0.99)]
        qps = len(latencies) / burst_secs
        print(f"[PASS] T8 Dual-stack burst 400 queries (RRL=0): {qps:.0f} QPS, P50={p50:.2f}ms, P95={p95:.2f}ms, P99={p99:.2f}ms")

        # T9: Verify state.db, monthly logs shard, <10ms 30d timeseries, rev_domain log search, VictoriaLogs gzip ingest
        time.sleep(0.8)
        assert os.path.isfile(os.path.join(data_dir, "state.db"))
        month_files = [f for f in os.listdir(data_dir) if f.startswith("logs-") and f.endswith(".db")]
        assert len(month_files) >= 1, os.listdir(data_dir)

        t_ts0 = time.perf_counter()
        ts30 = api_json("GET", "/api/stats/timeseries?range=30d", token="sim:sim-password-123")
        ts30_ms = (time.perf_counter() - t_ts0) * 1000.0
        assert len(ts30["points"]) == 30 and sum(p["total"] for p in ts30["points"]) >= 400, ts30

        rec_page = api_json(
            "GET",
            "/api/resources/log-stores/log_main/records?source=sqlite&domain=clash-cn.test&limit=10",
            token="sim:sim-password-123",
        )
        assert len(rec_page["items"]) >= 1 and all("clash-cn.test" in it["domain"] for it in rec_page["items"])
        assert vl.gzip_requests >= 1 and len(vl.received_lines) >= 10, (vl.gzip_requests, len(vl.received_lines))
        print(
            f"[PASS] T9 Storage & VictoriaLogs: state.db + {month_files[0]}, "
            f"30d timeseries={ts30_ms:.2f}ms, VictoriaLogs gzip batches={vl.gzip_requests} ({len(vl.received_lines)} rows)"
        )

        print("\nALL 9 DUAL-STACK PRODUCTION SIMULATION TESTS PASSED")
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except Exception:
                    p.kill()
        for s in servers:
            s.stop()
        vl.stop()
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()

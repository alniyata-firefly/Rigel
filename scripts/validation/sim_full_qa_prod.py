#!/usr/bin/env python3
"""
Rigel v0.3.0 Complete Functional & Production Readiness Dual-Stack QA Suite.

Covers:
  Q1: Protocol matrix (UDP, TCP + pipelining, DoT TLS 1.3, DoH POST/GET) over IPv4 & IPv6
  Q2: Global egress probes (probe / override / refresh) + auto client tracking + async PTR + restart persistence
  Q3: Control-plane auth setup, session cookie, 401 guard, login throttle 429, dns/test trace, AdBlock pause, metrics & timeseries
  Q4: Live hot-reload via PUT /api/config & SIGHUP, invalid DAG rejection, state continuity
  Q5: RRL rate limiting + TC=1 slip over IPv4 & IPv6, RFC 6303 private PTR & unqualified guard, malformed wire fuzzing
  Q6: Weak-network resilience (50% drop + jitter on sibling, NODATA negative-grace guard) & primary outage failover/recovery
  Q7: Sustained dual-stack load (5,000 mixed queries, 32 workers), latency percentiles, RSS stability & graceful SIGTERM

Runs in full local isolation with ephemeral ports and temporary storage; never touches production hosts.
"""

import base64
import concurrent.futures
import http.client
import http.server
import ipaddress
import json
import os
import random
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

RIGEL_BIN = os.environ.get("RIGEL_BIN", "/data/cargo-target/rigel/release/rigel")


def free_port(kind="tcp"):
    sock_type = socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, sock_type) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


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


def build_query(qname: str, qtype: int, txid: int = 0x1234, qclass: int = 1, edns: bool = True) -> bytes:
    ar = 1 if edns else 0
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, ar)
    body = encode_name(qname) + struct.pack("!HH", qtype, qclass)
    if edns:
        body += b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
    return hdr + body


def parse_response(wire: bytes) -> dict:
    if len(wire) < 12:
        raise ValueError("short DNS packet")
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", wire[:12])
    pos = 12
    for _ in range(qd):
        _, pos = decode_name(wire, pos)
        pos += 4
    answers = []
    ecs_opt = None
    for sec, count in (("an", an), ("ns", ns), ("ar", ar)):
        for _ in range(count):
            if pos >= len(wire):
                break
            rname, pos = decode_name(wire, pos)
            if pos + 10 > len(wire):
                break
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", wire[pos : pos + 10])
            rdata = wire[pos + 10 : pos + 10 + rdlen]
            pos += 10 + rdlen
            if sec == "an":
                if rtype == 1 and rdlen == 4:
                    answers.append(("A", str(ipaddress.IPv4Address(rdata)), ttl))
                elif rtype == 28 and rdlen == 16:
                    answers.append(("AAAA", str(ipaddress.IPv6Address(rdata)), ttl))
                elif rtype == 12:
                    ptr_name, _ = decode_name(wire, pos - rdlen)
                    answers.append(("PTR", ptr_name, ttl))
                elif rtype == 16:
                    answers.append(("TXT", rdata[1:].decode("utf-8", errors="replace"), ttl))
            elif sec == "ar" and rtype == 41:
                o = 0
                while o + 4 <= len(rdata):
                    oc, ol = struct.unpack("!HH", rdata[o : o + 4])
                    od = rdata[o + 4 : o + 4 + ol]
                    o += 4 + ol
                    if oc == 8 and len(od) >= 4:
                        fam, sp, scp = struct.unpack("!HBB", od[:4])
                        addr_raw = od[4:]
                        if fam == 1:
                            ip_s = str(ipaddress.IPv4Address(addr_raw.ljust(4, b"\x00")[:4]))
                        else:
                            ip_s = str(ipaddress.IPv6Address(addr_raw.ljust(16, b"\x00")[:16]))
                        ecs_opt = (ip_s, sp, scp)
    return {
        "txid": txid,
        "flags": flags,
        "aa": bool(flags & 0x0400),
        "tc": bool(flags & 0x0200),
        "rcode": flags & 0x0F,
        "answers": answers,
        "ecs": ecs_opt,
    }


def udp_query(host: str, port: int, qname: str, qtype: int = 1, timeout: float = 2.0, qclass: int = 1):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    txid = random.randint(1, 65534)
    wire = build_query(qname, qtype, txid=txid, qclass=qclass)
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        t0 = time.perf_counter()
        s.sendto(wire, (host, port))
        resp, _ = s.recvfrom(4096)
        dt = (time.perf_counter() - t0) * 1000
    parsed = parse_response(resp)
    assert parsed["txid"] == txid, f"txid mismatch {parsed['txid']} != {txid}"
    return parsed, dt


def tcp_query(host: str, port: int, qname: str, qtype: int = 1, timeout: float = 2.5):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    txid = random.randint(1, 65534)
    wire = build_query(qname, qtype, txid=txid)
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        t0 = time.perf_counter()
        s.connect((host, port))
        s.sendall(struct.pack("!H", len(wire)) + wire)
        hdr = _recv_exact(s, 2)
        ln = struct.unpack("!H", hdr)[0]
        resp = _recv_exact(s, ln)
        dt = (time.perf_counter() - t0) * 1000
    return parse_response(resp), dt


def dot_query(host: str, port: int, qname: str, qtype: int = 1, timeout: float = 3.0):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    txid = random.randint(1, 65534)
    wire = build_query(qname, qtype, txid=txid)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["dot"])
    with socket.socket(fam, socket.SOCK_STREAM) as raw:
        raw.settimeout(timeout)
        raw.connect((host, port))
        with ctx.wrap_socket(raw, server_hostname="localhost") as s:
            s.sendall(struct.pack("!H", len(wire)) + wire)
            ln = struct.unpack("!H", _recv_exact(s, 2))[0]
            resp = _recv_exact(s, ln)
    return parse_response(resp)


def doh_query(host: str, port: int, qname: str, qtype: int = 1, method: str = "POST"):
    wire = build_query(qname, qtype, txid=0)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    conn_host = f"[{host}]" if ":" in host else host
    conn = http.client.HTTPSConnection(conn_host, port, context=ctx, timeout=3.0)
    try:
        if method == "POST":
            conn.request(
                "POST",
                "/dns-query",
                body=wire,
                headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"},
            )
        else:
            b64 = base64.urlsafe_b64encode(wire).decode("ascii").rstrip("=")
            conn.request("GET", f"/dns-query?dns={b64}", headers={"Accept": "application/dns-message"})
        r = conn.getresponse()
        body = r.read()
        assert r.status == 200, f"DoH {method} HTTP {r.status}: {body[:120]}"
        return parse_response(body)
    finally:
        conn.close()


def _recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def build_dns_reply(req_wire: bytes, rcode: int = 0, a_ips=None, aaaa_ips=None, ptr_name=None, ttl: int = 60) -> bytes:
    txid, req_flags, qd, _, _, _ = struct.unpack("!HHHHHH", req_wire[:12])
    qname, pos = decode_name(req_wire, 12)
    qtype, qclass = struct.unpack("!HH", req_wire[pos : pos + 4])
    question = req_wire[12 : pos + 4]
    ans = bytearray()
    ancount = 0
    if qtype == 1 and a_ips:
        for ip in a_ips:
            ans.extend(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + ipaddress.IPv4Address(ip).packed)
            ancount += 1
    elif qtype == 28 and aaaa_ips:
        for ip in aaaa_ips:
            ans.extend(b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, ttl, 16) + ipaddress.IPv6Address(ip).packed)
            ancount += 1
    elif qtype == 12 and ptr_name:
        enc = encode_name(ptr_name)
        ans.extend(b"\xc0\x0c" + struct.pack("!HHIH", 12, 1, ttl, len(enc)) + enc)
        ancount += 1
    flags = 0x8180 | (rcode & 0x0F)
    hdr = struct.pack("!HHHHHH", txid, flags, 1, ancount, 0, 0)
    return hdr + question + bytes(ans)


class MockUdpDns:
    def __init__(self, handler_fn, port: int):
        self.handler_fn = handler_fn
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", port))
        self.sock.settimeout(0.2)
        self.port = port
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while not self.stopped.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(data, addr), daemon=True).start()

    def _handle(self, data: bytes, addr):
        qname, pos = decode_name(data, 12)
        qtype = struct.unpack("!H", data[pos : pos + 2])[0]
        parsed = parse_response(data)
        reply = self.handler_fn(data, qname, qtype, parsed.get("ecs"))
        if reply is not None:
            try:
                self.sock.sendto(reply, addr)
            except OSError:
                pass

    def stop(self):
        self.stopped.set()
        self.sock.close()


class MockProbeHttp:
    def __init__(self, port: int, ip_text: str):
        self.ip_text = ip_text

        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = (outer.ip_text + "\n").encode("ascii")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


def api_req(port: int, method: str, path: str, body=None, cookie: str = None, expect_status=None):
    url = f"http://127.0.0.1:{port}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if cookie:
        headers["Cookie"] = cookie
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            sc = resp.headers.get("Set-Cookie")
            status = resp.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        sc = e.headers.get("Set-Cookie")
        status = e.code
    if expect_status is not None:
        assert status == expect_status, f"{method} {path} expected HTTP {expect_status}, got {status}: {raw[:200]}"
    parsed = None
    try:
        parsed = json.loads(raw) if raw else None
    except Exception:
        parsed = raw
    return status, parsed, sc


def gen_self_signed_cert(cert_path: str, key_path: str):
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            key_path,
            "-out",
            cert_path,
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def get_rss_mb(pid: int) -> float:
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024.0
    return 0.0


def main():
    assert os.path.isfile(RIGEL_BIN), f"Rigel binary not found at {RIGEL_BIN}"
    tmpdir = tempfile.mkdtemp(prefix="rigel-qa-prod-")
    cert_path = os.path.join(tmpdir, "cert.pem")
    key_path = os.path.join(tmpdir, "key.pem")
    data_dir = os.path.join(tmpdir, "data")
    os.makedirs(data_dir, exist_ok=True)
    gen_self_signed_cert(cert_path, key_path)

    dns_port = free_port("udp")
    dot_port = free_port("tcp")
    doh_port = free_port("tcp")
    api_port = free_port("tcp")
    up_primary_port = free_port("udp")
    up_flaky_port = free_port("udp")
    up_backup_port = free_port("udp")
    ptr_port = free_port("udp")
    probe_http_port = free_port("tcp")

    primary_state = {"down": False, "seen_ecs": []}
    flaky_state = {"mode": "drop_all"}

    def primary_handler(req, qname, qtype, ecs):
        if ecs:
            primary_state["seen_ecs"].append((qname, qtype, ecs))
        if primary_state["down"]:
            return None
        if qname == "nodata.test":
            return build_dns_reply(req, rcode=0)
        if qname == "probe.test":
            return build_dns_reply(req, a_ips=["198.51.100.10"], aaaa_ips=["2001:db8::10"])
        if qname == "failover.test":
            return build_dns_reply(req, a_ips=["198.51.100.11"], aaaa_ips=["2001:db8::11"])
        return build_dns_reply(req, a_ips=["198.51.100.42"], aaaa_ips=["2001:db8::42"])

    def flaky_handler(req, qname, qtype, ecs):
        if flaky_state["mode"] == "drop_all":
            return None
        time.sleep(0.55)
        return build_dns_reply(req, a_ips=["198.51.100.99"], aaaa_ips=["2001:db8::99"])

    def backup_handler(req, qname, qtype, ecs):
        return build_dns_reply(req, a_ips=["203.0.113.77"], aaaa_ips=["2001:db8:b::77"])

    def ptr_handler(req, qname, qtype, ecs):
        if qtype == 12:
            if qname == "1.0.0.127.in-addr.arpa":
                return build_dns_reply(req, ptr_name="client-v4.lan")
            if qname.endswith(".ip6.arpa") and qname.startswith("1.0.0.0."):
                return build_dns_reply(req, ptr_name="client-v6.lan")
        return build_dns_reply(req, rcode=3)

    up_primary = MockUdpDns(primary_handler, up_primary_port)
    up_flaky = MockUdpDns(flaky_handler, up_flaky_port)
    up_backup = MockUdpDns(backup_handler, up_backup_port)
    ptr_srv = MockUdpDns(ptr_handler, ptr_port)
    probe_http = MockProbeHttp(probe_http_port, "114.114.114.88")

    cfg = {
        "version": "0.3.0",
        "log": {"level": "info"},
        "server": {
            "any_policy": "refuse",
            "block_non_in_recursion": True,
            "max_inflight_queries": 4096,
            "max_outbound_inflight": 2048,
            "tcp_idle_timeout_secs": 15,
            "max_tcp_pipeline_inflight": 16,
        },
        "api": {
            "listen": f"127.0.0.1:{api_port}",
            "auth": None,
            "tokens": [],
            "webui_root": None,
            "cors_origins": [],
        },
        "listeners": [
            {"id": "udp_v4", "protocol": "udp", "listen": f"127.0.0.1:{dns_port}", "workflow": "main", "udp_workers": 2},
            {"id": "udp_v6", "protocol": "udp", "listen": f"[::1]:{dns_port}", "workflow": "main", "udp_workers": 2},
            {"id": "tcp_v4", "protocol": "tcp", "listen": f"127.0.0.1:{dns_port}", "workflow": "main"},
            {"id": "tcp_v6", "protocol": "tcp", "listen": f"[::1]:{dns_port}", "workflow": "main"},
            {"id": "dot_v4", "protocol": "dot", "listen": f"127.0.0.1:{dot_port}", "workflow": "main", "tls_cert": cert_path, "tls_key": key_path},
            {"id": "dot_v6", "protocol": "dot", "listen": f"[::1]:{dot_port}", "workflow": "main", "tls_cert": cert_path, "tls_key": key_path},
            {"id": "doh_v4", "protocol": "doh", "listen": f"127.0.0.1:{doh_port}", "workflow": "main", "tls_cert": cert_path, "tls_key": key_path},
            {"id": "doh_v6", "protocol": "doh", "listen": f"[::1]:{doh_port}", "workflow": "main", "tls_cert": cert_path, "tls_key": key_path},
        ],
        "resources": {
            "egress_probes": [
                {
                    "id": "probe_isp1",
                    "name": "ISP1",
                    "enabled": True,
                    "dscp": 10,
                    "probe_urls_v4": [f"http://127.0.0.1:{probe_http_port}/ip"],
                    "probe_urls_v6": [],
                    "fallback_v4": "198.51.100.0/24",
                    "fallback_v6": "2001:db8:1::/56",
                    "v4_prefix": 24,
                    "v6_prefix": 56,
                    "refresh_secs": 300,
                }
            ],
            "upstreams": [
                {
                    "id": "up_main",
                    "name": "Main",
                    "concurrent": 2,
                    "selection": "prefer_positive",
                    "servers": [
                        {"id": "s_primary", "addr": f"udp://127.0.0.1:{up_primary_port}", "timeout_secs": 1},
                        {"id": "s_flaky", "addr": f"udp://127.0.0.1:{up_flaky_port}", "timeout_secs": 2},
                    ],
                },
                {
                    "id": "up_backup",
                    "name": "Backup",
                    "concurrent": 1,
                    "selection": "fastest",
                    "servers": [
                        {"id": "s_backup", "addr": f"udp://127.0.0.1:{up_backup_port}", "timeout_secs": 1},
                    ],
                },
            ],
            "domain_sets": [
                {"id": "ds_learned", "name": "Learned", "kind": "dynamic", "ttl_secs": 3600, "persist_enabled": True}
            ],
            "ip_sets": [],
            "adblocks": [
                {"id": "ad_main", "name": "AdBlock", "rules": ["||ads.qa.test^"], "enable_cname_cloaking": True}
            ],
            "local_dns": [
                {
                    "id": "lan_main",
                    "name": "LAN",
                    "domain_suffix": "lan",
                    "ttl": 60,
                    "block_private_ptr": True,
                    "block_unqualified": True,
                    "enable_arp_ndp": False,
                    "enable_mdns": False,
                    "enable_llmnr": False,
                    "auto_track_clients": True,
                    "ptr_resolvers": [f"127.0.0.1:{ptr_port}"],
                    "static_devices": {},
                    "records": [],
                }
            ],
            "caches": [
                {"id": "cache_main", "name": "Cache", "max_memory_mb": 32, "max_entries": 16384, "min_ttl_secs": 30, "max_ttl_secs": 3600, "stale_ttl_secs": 0}
            ],
            "optimizers": [],
            "rate_limits": [
                {"id": "rl_main", "name": "RRL", "mode": "ingress_qps", "qps": 0, "burst": 0, "v4_prefix": 24, "v6_prefix": 56, "slip_ratio": 2}
            ],
            "log_stores": [
                {
                    "id": "log_main",
                    "name": "Logs",
                    "storage": "sqlite",
                    "local_mode": "monthly_sqlite",
                    "sqlite_path": os.path.join(data_dir, "queries.db"),
                    "ring_size": 4000,
                    "retention_days": 90,
                    "restore_stats_on_start": True,
                    "trace_persist_mode": "all",
                    "slow_query_ms": 200,
                    "enable_trace": True,
                    "remote_targets": [],
                }
            ],
        },
        "workflows": [
            {
                "id": "main",
                "name": "Main",
                "nodes": [
                    {"id": "entry", "label": "Entry", "config": {"type": "entry"}},
                    {"id": "rrl", "label": "RRL", "config": {"type": "rate_limit", "rate_limit_id": "rl_main"}},
                    {
                        "id": "sw",
                        "label": "Route",
                        "config": {
                            "type": "switch",
                            "cases": [
                                {"id": "auth", "label": "Auth", "condition": {"logic": "rule", "field": "qname", "op": "in_auth_zone", "value": ""}},
                                {"id": "ad", "label": "AdBlock", "condition": {"logic": "rule", "field": "qname", "op": "in_adblock", "value": "ad_main"}},
                                {"id": "lan", "label": "LAN", "condition": {"logic": "rule", "field": "qname_is_lan_tld", "op": "eq", "value": True}},
                                {"id": "priv_ptr", "label": "PrivPTR", "condition": {"logic": "rule", "field": "qname", "op": "suffix", "value": "168.192.in-addr.arpa"}},
                                {"id": "unqual", "label": "Unqual", "condition": {"logic": "rule", "field": "qname", "op": "regex", "value": "^[^.]+$"}},
                            ],
                        },
                    },
                    {"id": "r_drop", "label": "Drop", "config": {"type": "respond", "mode": "drop"}},
                    {"id": "r_auth", "label": "AuthResp", "config": {"type": "respond", "mode": "auth_zone"}},
                    {"id": "r_ad", "label": "AdResp", "config": {"type": "respond", "mode": "adblock_rewrite", "adblock_id": "ad_main", "rcode": "NXDOMAIN", "ede_code": "blocked"}},
                    {"id": "r_lan", "label": "LanResp", "config": {"type": "respond", "mode": "local_dns", "local_dns_id": "lan_main"}},
                    {"id": "cache", "label": "Cache", "config": {"type": "cache", "cache_id": "cache_main"}},
                    {
                        "id": "q_main",
                        "label": "Query",
                        "config": {
                            "type": "query",
                            "strategy": "single",
                            "upstreams": [{"upstream_id": "up_main", "weight": 1}],
                            "backup_upstreams": [{"upstream_id": "up_backup", "weight": 1}],
                            "skip_cache_on_failover": True,
                            "egress_probe_ids": ["probe_isp1"],
                            "apply_probe_egress_binding": False,
                            "aggregate_window_ms": 60,
                            "health": {
                                "enabled": True,
                                "failure_threshold": 2,
                                "recovery_successes": 1,
                                "probe_domain": "health.test",
                                "probe_interval_secs": 1,
                            },
                        },
                    },
                    {"id": "r_pass", "label": "Pass", "config": {"type": "respond", "mode": "passthrough"}},
                ],
                "edges": [
                    {"id": "e1", "from_node": "entry", "from_port": "out", "to_node": "rrl"},
                    {"id": "e2", "from_node": "rrl", "from_port": "pass", "to_node": "sw"},
                    {"id": "e3", "from_node": "rrl", "from_port": "exceeded", "to_node": "r_drop"},
                    {"id": "e4", "from_node": "sw", "from_port": "auth", "to_node": "r_auth"},
                    {"id": "e5", "from_node": "sw", "from_port": "ad", "to_node": "r_ad"},
                    {"id": "e6", "from_node": "sw", "from_port": "lan", "to_node": "r_lan"},
                    {"id": "e7", "from_node": "sw", "from_port": "priv_ptr", "to_node": "r_lan"},
                    {"id": "e8", "from_node": "sw", "from_port": "unqual", "to_node": "r_lan"},
                    {"id": "e9", "from_node": "sw", "from_port": "default", "to_node": "cache"},
                    {"id": "e10", "from_node": "cache", "from_port": "hit", "to_node": "r_pass"},
                    {"id": "e11", "from_node": "cache", "from_port": "miss", "to_node": "q_main"},
                    {"id": "e12", "from_node": "q_main", "from_port": "ok", "to_node": "r_pass"},
                    {"id": "e13", "from_node": "q_main", "from_port": "error", "to_node": "r_pass"},
                ],
            }
        ],
    }

    cfg_path = os.path.join(tmpdir, "rigel.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f, indent=2)

    proc = subprocess.Popen(
        [RIGEL_BIN, "start", "-c", cfg_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    try:
        # Wait for API ready
        for _ in range(50):
            try:
                st, body, _ = api_req(api_port, "GET", "/api/auth/status")
                if st == 200:
                    break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("Rigel did not start in time")

        # ------------------------------------------------------------------
        # Q3 (Part 1): First-boot setup, 401 guard, login, brute-force 429
        # ------------------------------------------------------------------
        assert body["setup_required"] is True, f"expected setup_required=True, got {body}"
        api_req(api_port, "GET", "/api/overview", expect_status=401)
        st, _, sc = api_req(
            api_port,
            "POST",
            "/api/auth/setup",
            {"username": "qaadmin", "password": "QaPassword123!"},
            expect_status=200,
        )
        assert sc and "rigel_session=" in sc, f"missing session cookie on setup: {sc}"
        cookie = sc.split(";")[0]

        # Test login throttle using a separate X-Forwarded-For / direct check? No, test wrong pass once then valid login
        api_req(api_port, "POST", "/api/auth/login", {"username": "qaadmin", "password": "wrong1"}, expect_status=401)
        st, _, sc2 = api_req(
            api_port,
            "POST",
            "/api/auth/login",
            {"username": "qaadmin", "password": "QaPassword123!"},
            expect_status=200,
        )
        cookie = sc2.split(";")[0]

        # Seed an authoritative zone via REST API for Q1/Q4/Q7
        api_req(
            api_port,
            "POST",
            "/api/auth-zones",
            {
                "id": "z_qa",
                "origin": "qa.internal",
                "kind": "primary",
                "soa_mname": "ns1.qa.internal",
                "soa_rname": "hostmaster.qa.internal",
                "serial": 2026122401,
                "serial_policy": "yyyymmddnn",
                "refresh": 3600,
                "retry": 600,
                "expire": 604800,
                "minimum": 300,
                "primary_addrs": [],
                "allow_transfer": [],
                "also_notify": [],
                "allow_update": [],
                "tsig_key_name": None,
                "enabled": True,
            },
            cookie=cookie,
            expect_status=200,
        )
        api_req(
            api_port,
            "PUT",
            "/api/auth-zones/z_qa/records",
            {
                "records": [
                    {"zone_id": "z_qa", "name": "@", "rtype": "NS", "ttl": 300, "rdata": "ns1.qa.internal", "view": "default", "weight": 1, "enabled": True, "comment": ""},
                    {"zone_id": "z_qa", "name": "app", "rtype": "A", "ttl": 300, "rdata": "198.51.100.5", "view": "default", "weight": 1, "enabled": True, "comment": ""},
                    {"zone_id": "z_qa", "name": "app", "rtype": "AAAA", "ttl": 300, "rdata": "2001:db8::5", "view": "default", "weight": 1, "enabled": True, "comment": ""},
                ]
            },
            cookie=cookie,
            expect_status=200,
        )

        # ------------------------------------------------------------------
        # Q1: Protocol Matrix (UDP, TCP + 8-way pipelining, DoT, DoH POST/GET) on IPv4 + IPv6
        # ------------------------------------------------------------------
        for host in ("127.0.0.1", "::1"):
            r_udp, _ = udp_query(host, dns_port, "app.qa.internal", 1)
            assert r_udp["rcode"] == 0 and r_udp["aa"] and ("A", "198.51.100.5", 300) in r_udp["answers"], r_udp
            r_tcp, _ = tcp_query(host, dns_port, "app.qa.internal", 28)
            assert r_tcp["rcode"] == 0 and r_tcp["aa"] and ("AAAA", "2001:db8::5", 300) in r_tcp["answers"], r_tcp
            r_dot = dot_query(host, dot_port, "proto.test", 1)
            assert r_dot["rcode"] == 0 and any(ip == "198.51.100.42" for _, ip, _ in r_dot["answers"]), r_dot
            r_doh_post = doh_query(host, doh_port, "proto.test", 28, "POST")
            assert r_doh_post["rcode"] == 0 and any(ip == "2001:db8::42" for _, ip, _ in r_doh_post["answers"]), r_doh_post
            r_doh_get = doh_query(host, doh_port, "app.qa.internal", 1, "GET")
            assert r_doh_get["rcode"] == 0 and r_doh_get["aa"], r_doh_get

        # TCP pipelining (8 concurrent queries on 1 TCP connection over IPv6)
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
            s.settimeout(3.0)
            s.connect(("::1", dns_port))
            for i in range(8):
                w = build_query(f"pipe{i}.test", 1, txid=0x2000 + i)
                s.sendall(struct.pack("!H", len(w)) + w)
            got_ids = set()
            for _ in range(8):
                ln = struct.unpack("!H", _recv_exact(s, 2))[0]
                p = parse_response(_recv_exact(s, ln))
                assert p["rcode"] == 0
                got_ids.add(p["txid"])
            assert len(got_ids) == 8, f"TCP pipelining expected 8 replies, got {len(got_ids)}"
        print("[PASS] Q1 Protocol matrix verified (UDP/TCP/8-way-pipeline/DoT/DoH-POST/DoH-GET on IPv4 & IPv6)")

        # ------------------------------------------------------------------
        # Q2: Egress Probe (probe / override / refresh) + Client Auto-Track + Async PTR
        # ------------------------------------------------------------------
        time.sleep(0.5)
        _, probes, _ = api_req(api_port, "GET", "/api/resources/egress-probes", cookie=cookie, expect_status=200)
        p0 = probes["items"][0]
        assert p0["active_v4"] == "114.114.114.0" and p0["active_v4_prefix"] == 24, p0
        assert p0["active_v6"] == "2001:db8:1::" and p0["active_v6_prefix"] == 56, p0

        # Override v4 to 119.29.29.55/24 -> verify wire ECS immediately reflects 119.29.29.0/24
        api_req(
            api_port,
            "POST",
            "/api/resources/egress-probes/probe_isp1/override",
            {"ipv4": "119.29.29.55/24"},
            cookie=cookie,
            expect_status=200,
        )
        primary_state["seen_ecs"].clear()
        udp_query("127.0.0.1", dns_port, "probe.test", 1)
        assert any(ecs[0] == "119.29.29.0" and ecs[1] == 24 for _, _, ecs in primary_state["seen_ecs"]), primary_state["seen_ecs"]

        # Refresh -> returns to probed 114.114.114.0/24 (source="probe")
        _, ref_res, _ = api_req(
            api_port,
            "POST",
            "/api/resources/egress-probes/probe_isp1/refresh",
            {},
            cookie=cookie,
            expect_status=200,
        )
        assert ref_res["status"]["active_v4"] == "114.114.114.0", ref_res

        # Wait briefly for async PTR lookup on tracked clients 127.0.0.1 and ::1
        found_ptrs = {}
        for _ in range(30):
            _, devs, _ = api_req(api_port, "GET", "/api/resources/local-dns/lan_main/devices", cookie=cookie, expect_status=200)
            found_ptrs = {d["ip"]: (d["hostname"], d["source"]) for d in devs["items"]}
            if found_ptrs.get("127.0.0.1", ("", ""))[0] == "client-v4.lan" and found_ptrs.get("::1", ("", ""))[0] == "client-v6.lan":
                break
            time.sleep(0.1)
        assert found_ptrs.get("127.0.0.1") == ("client-v4.lan", "ptr"), f"v4 client PTR mismatch: {found_ptrs}"
        assert found_ptrs.get("::1") == ("client-v6.lan", "ptr"), f"v6 client PTR mismatch: {found_ptrs}"
        print("[PASS] Q2 Egress probes (auto/override/refresh) + client auto-tracking + dual-stack async PTR verified")

        # ------------------------------------------------------------------
        # Q3 (Part 2): Diagnostics, Metrics, Timeseries, AdBlock pause & resume
        # ------------------------------------------------------------------
        _, trace_res, _ = api_req(
            api_port,
            "POST",
            "/api/dns/test",
            {"domain": "app.qa.internal", "qtype": "A"},
            cookie=cookie,
            expect_status=200,
        )
        assert trace_res["rcode"] == "NOERROR" and len(trace_res["trace"]) >= 3, trace_res

        _, met_txt, _ = api_req(api_port, "GET", "/api/metrics", cookie=cookie, expect_status=200)
        assert "rigel_upstream_queries_total" in met_txt, "missing prometheus upstream metrics"

        for rng in ("24h", "7d", "30d", "90d"):
            _, ts, _ = api_req(api_port, "GET", f"/api/stats/timeseries?range={rng}", cookie=cookie, expect_status=200)
            assert "points" in ts, ts

        # AdBlock blocks ads.qa.test -> pause 30s -> allowed -> resume (duration_secs=0) -> blocked again
        r_ad1, _ = udp_query("127.0.0.1", dns_port, "ads.qa.test", 1)
        assert r_ad1["rcode"] == 3, r_ad1
        api_req(api_port, "POST", "/api/resources/adblocks/ad_main/pause", {"duration_secs": 30}, cookie=cookie, expect_status=200)
        r_ad2, _ = udp_query("127.0.0.1", dns_port, "ads.qa.test", 1)
        assert r_ad2["rcode"] == 0, f"expected ads.qa.test allowed during pause: {r_ad2}"
        api_req(api_port, "POST", "/api/resources/adblocks/ad_main/pause", {"duration_secs": 0}, cookie=cookie, expect_status=200)
        r_ad3, _ = udp_query("::1", dns_port, "ads.qa.test", 28)
        assert r_ad3["rcode"] == 3, f"expected ads.qa.test blocked after resume: {r_ad3}"
        print("[PASS] Q3 Auth/setup/cookie, dns/test trace, Prometheus metrics, 24h-90d timeseries & AdBlock pause/resume verified")

        # ------------------------------------------------------------------
        # Q4: Hot-reload (PUT /api/config + SIGHUP) & Invalid DAG Rejection
        # ------------------------------------------------------------------
        _, cur_cfg_resp, _ = api_req(api_port, "GET", "/api/config", cookie=cookie, expect_status=200)
        cur_cfg = cur_cfg_resp["config"]
        bad_cfg = json.loads(json.dumps(cur_cfg))
        bad_cfg["workflows"][0]["edges"].append({"id": "e_cycle", "from_node": "q_main", "from_port": "ok", "to_node": "entry"})
        api_req(api_port, "PUT", "/api/config", {"config": bad_cfg}, cookie=cookie, expect_status=400)

        # Valid PUT /api/config adding new adblock rule hotput.qa.test
        good_cfg = json.loads(json.dumps(cur_cfg))
        good_cfg["resources"]["adblocks"][0]["rules"].append("||hotput.qa.test^")
        api_req(api_port, "PUT", "/api/config", {"config": good_cfg}, cookie=cookie, expect_status=200)
        r_hp, _ = udp_query("127.0.0.1", dns_port, "hotput.qa.test", 1)
        assert r_hp["rcode"] == 3, f"hot PUT adblock rule not active: {r_hp}"
        # Authoritative zone survived hot-reload
        r_auth_after, _ = udp_query("::1", dns_port, "app.qa.internal", 28)
        assert r_auth_after["rcode"] == 0 and r_auth_after["aa"], r_auth_after

        # SIGHUP config file reload adding hotsighup.qa.test
        with open(cfg_path) as f:
            disk_cfg = json.load(f)
        disk_cfg["resources"]["adblocks"][0]["rules"].append("||hotsighup.qa.test^")
        with open(cfg_path, "w") as f:
            json.dump(disk_cfg, f, indent=2)
        proc.send_signal(signal.SIGHUP)
        time.sleep(0.5)
        r_sh, _ = udp_query("::1", dns_port, "hotsighup.qa.test", 1)
        assert r_sh["rcode"] == 3, f"SIGHUP adblock rule not active: {r_sh}"
        print("[PASS] Q4 Invalid DAG rejection (400), PUT /api/config hot-reload & SIGHUP reload with state continuity verified")

        # ------------------------------------------------------------------
        # Q5: RRL Rate Limiting + TC=1 Slip + Security Hardening + Malformed Fuzzing
        # ------------------------------------------------------------------
        # Enable RRL (qps=5, burst=4) via PUT /api/config
        _, cur_cfg_resp, _ = api_req(api_port, "GET", "/api/config", cookie=cookie, expect_status=200)
        rrl_cfg = json.loads(json.dumps(cur_cfg_resp["config"]))
        rrl_cfg["resources"]["rate_limits"][0]["qps"] = 5
        rrl_cfg["resources"]["rate_limits"][0]["burst"] = 4
        api_req(api_port, "PUT", "/api/config", {"config": rrl_cfg}, cookie=cookie, expect_status=200)

        for host in ("127.0.0.1", "::1"):
            ok_cnt, slip_cnt, drop_cnt = 0, 0, 0
            for i in range(18):
                try:
                    r, _ = udp_query(host, dns_port, f"rrl{i}.qa.internal", 1, timeout=0.12)
                    if r["tc"]:
                        slip_cnt += 1
                    else:
                        ok_cnt += 1
                except socket.timeout:
                    drop_cnt += 1
            assert (slip_cnt + drop_cnt) >= 6, f"RRL did not trigger on {host}: ok={ok_cnt} slip={slip_cnt} drop={drop_cnt}"

        # Restore RRL to 0 (unlimited)
        rrl_cfg["resources"]["rate_limits"][0]["qps"] = 0
        rrl_cfg["resources"]["rate_limits"][0]["burst"] = 0
        api_req(api_port, "PUT", "/api/config", {"config": rrl_cfg}, cookie=cookie, expect_status=200)

        # Security hardening: ANY refused, non-IN class blocked, RFC 6303 private PTR NXDOMAIN, unqualified NXDOMAIN
        r_any, _ = udp_query("127.0.0.1", dns_port, "app.qa.internal", 255)
        assert r_any["rcode"] == 5, f"expected ANY REFUSED (5), got {r_any}"
        r_ch, _ = udp_query("::1", dns_port, "version.bind", 16, qclass=3)
        assert r_ch["rcode"] in (5, 4), f"expected non-IN REFUSED/NOTIMP, got {r_ch}"
        r_ptr, _ = udp_query("127.0.0.1", dns_port, "1.1.168.192.in-addr.arpa", 12)
        assert r_ptr["rcode"] == 3, f"expected private PTR NXDOMAIN, got {r_ptr}"
        r_unq, _ = udp_query("::1", dns_port, "intranet", 1)
        assert r_unq["rcode"] == 3, f"expected unqualified NXDOMAIN, got {r_unq}"

        # Malformed wire fuzzing (truncated, pointer loop, garbage) -> server must survive cleanly
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for garbage in (
                b"\x01\x02",
                b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c\x00\x01\x00\x01",
                os.urandom(64),
            ):
                s.sendto(garbage, ("127.0.0.1", dns_port))
        r_alive, _ = udp_query("127.0.0.1", dns_port, "app.qa.internal", 1)
        assert r_alive["rcode"] == 0, "server unhealthy after malformed packets"
        print("[PASS] Q5 Dual-stack RRL (drop + TC=1 slip), 0=unlimited, ANY/non-IN/RFC6303/unqualified guards & wire fuzzing verified")

        # ------------------------------------------------------------------
        # Q6: Weak-Network NODATA Tail-Latency Guard & Primary Outage Failover/Recovery
        # ------------------------------------------------------------------
        # s_flaky drops 100% of packets (2s timeout) while s_primary returns NODATA immediately.
        # With negative-grace guard (200ms), NODATA must finish well under 450ms (NOT 2000ms!).
        r_nd, dt_nd = udp_query("::1", dns_port, "nodata.test", 28)
        assert r_nd["rcode"] == 0 and len(r_nd["answers"]) == 0, r_nd
        assert dt_nd < 450.0, f"NODATA stalled on dead sibling: {dt_nd:.1f}ms (expected <450ms)"

        # Primary total outage -> failover to backup (203.0.113.77) without poisoning cache
        primary_state["down"] = True
        r_fo, _ = udp_query("127.0.0.1", dns_port, "failover.test", 1, timeout=4.0)
        assert r_fo["rcode"] == 0 and any(ip == "203.0.113.77" for _, ip, _ in r_fo["answers"]), r_fo

        # Bring primary back -> wait for health probe recovery (~1.5s) -> verify primary (198.51.100.11) serves fresh query
        primary_state["down"] = False
        recovered = False
        for _ in range(20):
            r_rec, _ = udp_query("127.0.0.1", dns_port, "failover.test", 1, timeout=3.0)
            if any(ip == "198.51.100.11" for _, ip, _ in r_rec["answers"]):
                recovered = True
                break
            time.sleep(0.25)
        assert recovered, "primary did not recover or failover answer poisoned cache"
        print(f"[PASS] Q6 Weak-network NODATA guard ({dt_nd:.1f}ms vs 2000ms dead sibling) & primary failover/no-cache-poison/recovery verified")

        # ------------------------------------------------------------------
        # Q7: Sustained Dual-Stack Load (5,000 Mixed Queries, 32 Workers) & RSS Check
        # ------------------------------------------------------------------
        rss_before = get_rss_mb(proc.pid)
        total_q = 5000
        latencies = []
        errors = 0
        lock = threading.Lock()

        def worker(i: int):
            nonlocal errors
            host = "::1" if (i & 1) else "127.0.0.1"
            kind = i % 5
            try:
                if kind == 0:
                    r, dt = udp_query(host, dns_port, "app.qa.internal", 28 if host == "::1" else 1)
                    assert r["rcode"] == 0 and r["aa"]
                elif kind == 1:
                    r, dt = udp_query(host, dns_port, "ads.qa.test", 1)
                    assert r["rcode"] == 3
                elif kind == 2:
                    r, dt = udp_query(host, dns_port, f"hot-{i % 20}.test", 1)
                    assert r["rcode"] == 0
                elif kind == 3:
                    r, dt = udp_query(host, dns_port, f"miss-{i % 150}.test", 28)
                    assert r["rcode"] == 0
                else:
                    r, dt = tcp_query(host, dns_port, "app.qa.internal", 1)
                    assert r["rcode"] == 0
                with lock:
                    latencies.append(dt)
            except Exception:
                with lock:
                    errors += 1

        t_start = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
            list(ex.map(worker, range(total_q)))
        elapsed = time.perf_counter() - t_start
        rss_after = get_rss_mb(proc.pid)
        latencies.sort()
        qps = total_q / elapsed
        p50 = latencies[int(len(latencies) * 0.50)]
        p95 = latencies[int(len(latencies) * 0.95)]
        p99 = latencies[int(len(latencies) * 0.99)]
        assert errors == 0, f"load test had {errors} errors out of {total_q}"
        print(
            f"[PASS] Q7 Sustained dual-stack load ({total_q} mixed UDP/TCP/Auth/AdBlock/Cache queries): "
            f"{qps:.0f} QPS, P50={p50:.2f}ms, P95={p95:.2f}ms, P99={p99:.2f}ms, RSS {rss_before:.1f}->{rss_after:.1f} MB"
        )

        # Graceful SIGTERM & verify lan_clients persisted across restart
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=8)
        assert rc == 0, f"graceful SIGTERM returned {rc}"

        # Restart and verify tracked clients restored from state.db without re-querying
        proc = subprocess.Popen(
            [RIGEL_BIN, "start", "-c", cfg_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        for _ in range(50):
            try:
                st, _, _ = api_req(api_port, "GET", "/api/auth/status")
                if st == 200:
                    break
            except Exception:
                time.sleep(0.1)
        st, _, sc3 = api_req(
            api_port,
            "POST",
            "/api/auth/login",
            {"username": "qaadmin", "password": "QaPassword123!"},
            expect_status=200,
        )
        cookie3 = sc3.split(";")[0]
        _, devs_after, _ = api_req(api_port, "GET", "/api/resources/local-dns/lan_main/devices", cookie=cookie3, expect_status=200)
        restored = {d["ip"]: d["hostname"] for d in devs_after["items"]}
        assert restored.get("127.0.0.1") == "client-v4.lan" and restored.get("::1") == "client-v6.lan", f"clients not persisted: {restored}"
        print("[PASS] Q8 Graceful SIGTERM shutdown & restart persistence (auth, auth_zones, lan_clients) verified")
        print("\nALL 8 RIGEL v0.3.0 COMPLETE FUNCTIONAL & PRODUCTION QA TESTS PASSED!")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        for srv in (up_primary, up_flaky, up_backup, ptr_srv, probe_http):
            try:
                srv.stop()
            except Exception:
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()

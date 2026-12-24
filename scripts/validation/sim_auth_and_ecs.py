#!/usr/bin/env python3
"""
Rigel v0.3.0 End-to-End Dual-Stack Validation Suite:
1. Authoritative DNS (IPv4 + IPv6): AA=1/RA=0, SOA/NS, RFC 4592 ENT & Wildcards,
   Subdomain Delegation + Glue (AA=0), Apex ALIAS, In-Zone CNAME Chase,
   GeoDNS View + RFC 7871 ECS Scope Echo, BIND Import/Export, Revision Rollback.
2. RFC 8945 TSIG (HMAC-SHA256) + RFC 2136 DNS UPDATE (ACME DNS-01 add/delete + auth guard).
3. Primary -> Secondary Live Replication via RFC 1996 NOTIFY + RFC 1995 TCP AXFR (TSIG, IPv4 & IPv6).
4. Dual-Stack Multi-Exit ECS Probe (IPv4 & IPv6 HTTP/DNS echo probes -> QTYPE-aware ECS injection).
"""
import base64
import hashlib
import hmac
import http.server
import ipaddress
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


def free_port_tcp(v6=False):
    fam = socket.AF_INET6 if v6 else socket.AF_INET
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.bind(("::1" if v6 else "127.0.0.1", 0))
        return s.getsockname()[1]


def free_port_udp_tcp_pair():
    # Find a port free on both IPv4 & IPv6 UDP and TCP
    for _ in range(100):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u4:
            u4.bind(("127.0.0.1", 0))
            port = u4.getsockname()[1]
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as u6, \
                     socket.socket(socket.AF_INET, socket.SOCK_STREAM) as t4, \
                     socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as t6:
                    u6.bind(("::1", port))
                    t4.bind(("127.0.0.1", port))
                    t6.bind(("::1", port))
                    return port
            except OSError:
                continue
    raise RuntimeError("failed to find free dual-stack UDP/TCP port")


def encode_qname(name: str) -> bytes:
    name = name.strip(".")
    if not name:
        return b"\x00"
    out = b""
    for label in name.split("."):
        b = label.encode("ascii")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def decode_name(buf: bytes, offset: int):
    labels = []
    jumped = False
    orig_next = offset
    seen = set()
    while True:
        if offset >= len(buf):
            raise ValueError("truncated name")
        length = buf[offset]
        if length == 0:
            if not jumped:
                orig_next = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            ptr = ((length & 0x3F) << 8) | buf[offset + 1]
            if ptr in seen:
                raise ValueError("compression loop")
            seen.add(ptr)
            if not jumped:
                orig_next = offset + 2
                jumped = True
            offset = ptr
        else:
            offset += 1
            labels.append(buf[offset:offset + length].decode("ascii", errors="replace"))
            offset += length
    return ".".join(labels), orig_next


def build_query(qname: str, qtype: int, ecs=None, txid=0x1234):
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 1)
    question = encode_qname(qname) + struct.pack("!HH", qtype, 1)
    opt_rdata = b""
    if ecs is not None:
        net = ipaddress.ip_network(ecs, strict=False)
        if net.version == 4:
            fam = 1
            raw = net.network_address.packed
        else:
            fam = 2
            raw = net.network_address.packed
        nbytes = (net.prefixlen + 7) // 8
        payload = struct.pack("!HBB", fam, net.prefixlen, 0) + raw[:nbytes]
        opt_rdata = struct.pack("!HH", 8, len(payload)) + payload
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, len(opt_rdata)) + opt_rdata
    return header + question + opt


def parse_response(data: bytes):
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    aa = bool((flags >> 10) & 1)
    ra = bool((flags >> 7) & 1)
    rcode = flags & 0x0F
    off = 12
    for _ in range(qd):
        _, off = decode_name(data, off)
        off += 4

    def read_rrs(count):
        nonlocal off
        out = []
        for _ in range(count):
            name, off = decode_name(data, off)
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            rdata = data[off:off + rdlen]
            off += rdlen
            val = rdata
            if rtype == 1 and len(rdata) == 4:
                val = str(ipaddress.IPv4Address(rdata))
            elif rtype == 28 and len(rdata) == 16:
                val = str(ipaddress.IPv6Address(rdata))
            elif rtype in (2, 5):
                val, _ = decode_name(data, off - rdlen)
            elif rtype == 16 and len(rdata) >= 1:
                tlen = rdata[0]
                val = rdata[1:1 + tlen].decode("utf-8", errors="replace")
            out.append({"name": name.lower(), "type": rtype, "class": rclass, "ttl": ttl, "data": val})
        return out

    answers = read_rrs(an)
    authority = read_rrs(ns)
    additional = read_rrs(ar)

    ecs_echo = None
    for rr in additional:
        if rr["type"] == 41 and isinstance(rr["data"], bytes):
            raw = rr["data"]
            p = 0
            while p + 4 <= len(raw):
                code, olen = struct.unpack("!HH", raw[p:p + 4])
                p += 4
                oval = raw[p:p + olen]
                p += olen
                if code == 8 and len(oval) >= 4:
                    fam, src_p, scope_p = struct.unpack("!HBB", oval[:4])
                    addr_bytes = oval[4:]
                    if fam == 1:
                        ip = str(ipaddress.IPv4Address(addr_bytes.ljust(4, b"\x00")))
                    else:
                        ip = str(ipaddress.IPv6Address(addr_bytes.ljust(16, b"\x00")))
                    ecs_echo = (ip, src_p, scope_p)

    return {
        "txid": txid,
        "aa": aa,
        "ra": ra,
        "rcode": rcode,
        "answers": answers,
        "authority": authority,
        "additional": additional,
        "ecs": ecs_echo,
    }


def udp_query(host: str, port: int, pkt: bytes, timeout=3.0):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(pkt, (host, port))
        resp, _ = s.recvfrom(4096)
        return resp


def sign_tsig_sha256(msg_wire: bytes, key_name: str, secret_bytes: bytes) -> bytes:
    now = int(time.time())
    key_wire = encode_qname(key_name.lower())
    alg_wire = encode_qname("hmac-sha256")
    time_hi = (now >> 32) & 0xFFFF
    time_lo = now & 0xFFFFFFFF
    fudge = 300
    orig_id = struct.unpack("!H", msg_wire[:2])[0]

    tsig_vars = (
        key_wire
        + struct.pack("!HI", 255, 0)
        + alg_wire
        + struct.pack("!HIHHH", time_hi, time_lo, fudge, 0, 0)
    )
    mac = hmac.new(secret_bytes, msg_wire + tsig_vars, hashlib.sha256).digest()
    rdata = (
        alg_wire
        + struct.pack("!HIHH", time_hi, time_lo, fudge, len(mac))
        + mac
        + struct.pack("!HHH", orig_id, 0, 0)
    )
    tsig_rr = key_wire + struct.pack("!HHIH", 250, 255, 0, len(rdata)) + rdata
    out = bytearray(msg_wire)
    arcount = struct.unpack("!H", out[10:12])[0]
    struct.pack_into("!H", out, 10, arcount + 1)
    out.extend(tsig_rr)
    return bytes(out)


def build_rfc2136_update(zone: str, rr_name: str, rr_type: int, rr_class: int, ttl: int, rdata: bytes, txid=0x55AA):
    # Opcode 5 (UPDATE) => flags = 0x2800
    header = struct.pack("!HHHHHH", txid, 0x2800, 1, 0, 1, 0)
    zsec = encode_qname(zone) + struct.pack("!HH", 6, 1)  # SOA IN
    usec = encode_qname(rr_name) + struct.pack("!HHIH", rr_type, rr_class, ttl, len(rdata)) + rdata
    return header + zsec + usec


def api_req(base_url: str, method: str, path: str, body=None, auth=("admin", "testpass")):
    url = base_url + path
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method)
    token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
    req.add_header("Authorization", f"Basic {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=10) as resp:
        raw = resp.read().decode("utf-8")
        if resp.headers.get("Content-Type", "").startswith("application/json"):
            return json.loads(raw)
        return raw


def wait_api(base_url: str, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(base_url + "/api/healthz", timeout=1) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.15)
    raise RuntimeError(f"API {base_url} did not become ready")


class EchoUpstreamUdp:
    """Mock DNS upstream that captures incoming ECS option and IP_TOS/DSCP and returns a fixed A/AAAA."""
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # Linux IP_RECVTOS = 13
            self.sock.setsockopt(socket.IPPROTO_IP, 13, 1)
        except OSError:
            pass
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.captured = []
        self.captured_dscp = []
        self.stop_ev = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        self.sock.settimeout(0.2)
        while not self.stop_ev.is_set():
            try:
                data, ancdata, _, peer = self.sock.recvmsg(4096, 1024)
            except socket.timeout:
                continue
            except OSError:
                break
            dscp_val = None
            for level, ctype, cdata in ancdata:
                if level == socket.IPPROTO_IP and ctype in (1, 13) and len(cdata) >= 1:
                    dscp_val = cdata[0] >> 2
            self.captured_dscp.append(dscp_val)
            parsed = parse_response(data)
            qname, off = decode_name(data, 12)
            qtype, qclass = struct.unpack("!HH", data[off:off + 4])
            self.captured.append((qname.lower(), qtype, parsed["ecs"]))
            # Build simple reply
            txid = struct.unpack("!H", data[:2])[0]
            q_bytes = encode_qname(qname) + struct.pack("!HH", qtype, qclass)
            if qtype == 1:
                ecs_ip = parsed["ecs"][0] if parsed["ecs"] else ""
                ans_ip = "198.51.100.11" if ecs_ip == "114.114.114.0" else (
                    "198.51.100.22" if ecs_ip == "119.29.29.0" else "198.51.100.77"
                )
                ans = encode_qname(qname) + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ans_ip)
            else:
                ecs_ip = parsed["ecs"][0] if parsed["ecs"] else ""
                ans_ip6 = "2001:db8::11" if ecs_ip.startswith("240e:") else (
                    "2001:db8::22" if ecs_ip.startswith("2408:") else "2001:db8::77"
                )
                ans = encode_qname(qname) + struct.pack("!HHIH", 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, ans_ip6)
            reply = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + q_bytes + ans
            self.sock.sendto(reply, peer)

    def close(self):
        self.stop_ev.set()
        self.sock.close()


def start_ip_echo_http(reply_text: str, ipv6: bool = False):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            b = reply_text.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *args):
            pass

    if ipv6:
        class HTTPServerV6(http.server.HTTPServer):
            address_family = socket.AF_INET6
        srv = HTTPServerV6(("::1", 0), Handler)
    else:
        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def make_rigel_config(dns_port: int, api_port: int, data_dir: str, extra_upstreams=None, extra_wf_nodes=None):
    cfg = {
        "version": "0.3.0",
        "log": {"level": "info"},
        "server": {
            "any_policy": "refuse",
            "block_non_in_recursion": True,
            "max_inflight_queries": 1024,
            "max_outbound_inflight": 512,
            "bootstrap_dns": [],
            "tcp_idle_timeout_secs": 15,
            "max_tcp_pipeline_inflight": 16,
        },
        "api": {
            "listen": f"127.0.0.1:{api_port}",
            "auth": {"type": "basic", "username": "admin", "password": "testpass"},
            "cors_origins": [],
        },
        "listeners": [
            {"id": "udp_v4", "protocol": "udp", "listen": f"127.0.0.1:{dns_port}", "workflow": "main", "udp_workers": 1},
            {"id": "udp_v6", "protocol": "udp", "listen": f"[::1]:{dns_port}", "workflow": "main", "udp_workers": 1},
            {"id": "tcp_v4", "protocol": "tcp", "listen": f"127.0.0.1:{dns_port}", "workflow": "main"},
            {"id": "tcp_v6", "protocol": "tcp", "listen": f"[::1]:{dns_port}", "workflow": "main"},
        ],
        "resources": {
            "upstreams": extra_upstreams or [],
            "domain_sets": [],
            "ip_sets": [
                {"id": "view_cn_ips", "name": "CN View", "cidrs": ["10.88.0.0/16", "2001:db8:88::/48"]}
            ],
            "adblocks": [],
            "local_dns": [],
            "caches": [],
            "optimizers": [],
            "rate_limits": [],
            "log_stores": [
                {
                    "id": "logs",
                    "name": "Logs",
                    "storage": "sqlite",
                    "sqlite_path": os.path.join(data_dir, "queries.db"),
                    "retention_days": 7,
                    "enable_trace": False,
                }
            ],
        },
        "workflows": [
            {
                "id": "main",
                "name": "Main",
                "is_subflow": False,
                "nodes": extra_wf_nodes
                or [
                    {"id": "entry", "label": "Entry", "config": {"type": "entry", "log_store_id": "logs"}},
                    {
                        "id": "auth",
                        "label": "Auth",
                        "config": {
                            "type": "respond",
                            "mode": "auth_zone",
                            "authoritative_only": True,
                            "view_ip_sets": {"cn": "view_cn_ips"},
                        },
                    },
                ],
                "edges": [{"id": "e1", "from_node": "entry", "from_port": "out", "to_node": "auth"}],
            }
        ],
    }
    return cfg


def main():
    tmp = tempfile.mkdtemp(prefix="rigel-v030-e2e-")
    procs = []
    echo_up = None
    http_v4 = None
    http_v6 = None
    try:
        # ------------------------------------------------------------------
        # Start Primary & Secondary Rigel Instances (Dual-Stack IPv4 + IPv6)
        # ------------------------------------------------------------------
        p_dns = free_port_udp_tcp_pair()
        p_api = free_port_tcp()
        s_dns = free_port_udp_tcp_pair()
        s_api = free_port_tcp()

        p_dir = os.path.join(tmp, "primary")
        s_dir = os.path.join(tmp, "secondary")
        os.makedirs(p_dir)
        os.makedirs(s_dir)

        echo_up = EchoUpstreamUdp()
        http_v4, http_v4_port = start_ip_echo_http("114.114.114.45\n", ipv6=False)
        http_v6, http_v6_port = start_ip_echo_http("240e:390:1234:5600::88\n", ipv6=True)
        http_cu4, http_cu4_port = start_ip_echo_http("119.29.29.45\n", ipv6=False)
        http_cu6, http_cu6_port = start_ip_echo_http("2408:8207:2222:3300::99\n", ipv6=True)

        p_cfg = make_rigel_config(
            p_dns,
            p_api,
            p_dir,
            extra_upstreams=[
                {
                    "id": "up_ecs",
                    "name": "DualStack ECS Upstream",
                    "concurrent": 1,
                    "selection": "prefer_positive",
                    "ecs_refresh_secs": 300,
                    "servers": [
                        {
                            "id": "s1",
                            "addr": f"udp://127.0.0.1:{echo_up.port}",
                            "timeout_secs": 2,
                            "dscp": 14,
                            "ecs_probe_urls_v4": [f"http://127.0.0.1:{http_v4_port}/ip4"],
                            "ecs_probe_urls_v6": [f"http://[::1]:{http_v6_port}/ip6"],
                            "ecs_v4_prefix": 24,
                            "ecs_v6_prefix": 56,
                        }
                    ],
                },
                {
                    "id": "up_public",
                    "name": "Single Public Upstream",
                    "concurrent": 1,
                    "selection": "prefer_positive",
                    "servers": [
                        {
                            "id": "pub1",
                            "addr": f"udp://127.0.0.1:{echo_up.port}",
                            "timeout_secs": 2,
                        }
                    ],
                },
            ],
            extra_wf_nodes=[
                {"id": "entry", "label": "Entry", "config": {"type": "entry", "log_store_id": "logs"}},
                {
                    "id": "sw",
                    "label": "Route",
                    "config": {
                        "type": "switch",
                        "cases": [
                            {
                                "id": "is_auth",
                                "label": "AuthZone",
                                "condition": {"logic": "rule", "field": "qname", "op": "in_auth_zone", "value": ""},
                            },
                            {
                                "id": "is_multi_isp",
                                "label": "MultiISP",
                                "condition": {"logic": "rule", "field": "qname", "op": "suffix", "value": "multi.example"},
                            },
                        ],
                    },
                },
                {
                    "id": "auth",
                    "label": "Auth",
                    "config": {
                        "type": "respond",
                        "mode": "auth_zone",
                        "authoritative_only": True,
                        "view_ip_sets": {"cn": "view_cn_ips"},
                    },
                },
                {
                    "id": "q_multi",
                    "label": "QueryMultiProbe",
                    "config": {
                        "type": "query",
                        "upstreams": [{"upstream_id": "up_public", "weight": 1}],
                        "strategy": "single",
                        "egress_probe_ids": ["probe_ct", "probe_cu"],
                        "apply_probe_egress_binding": True,
                        "aggregate_window_ms": 150,
                        "max_merge_ips": 8,
                    },
                },
                {
                    "id": "q_ecs",
                    "label": "QueryECS",
                    "config": {
                        "type": "query",
                        "upstreams": [{"upstream_id": "up_ecs", "weight": 1}],
                        "strategy": "single",
                    },
                },
                {"id": "pass", "label": "Pass", "config": {"type": "respond", "mode": "passthrough"}},
            ],
        )
        p_cfg["resources"]["egress_probes"] = [
            {
                "id": "probe_ct",
                "name": "CT",
                "enabled": True,
                "dscp": 10,
                "probe_urls_v4": [f"http://127.0.0.1:{http_v4_port}/ip4"],
                "probe_urls_v6": [f"http://[::1]:{http_v6_port}/ip6"],
                "v4_prefix": 24,
                "v6_prefix": 56,
                "refresh_secs": 300,
            },
            {
                "id": "probe_cu",
                "name": "CU",
                "enabled": True,
                "dscp": 12,
                "probe_urls_v4": [f"http://127.0.0.1:{http_cu4_port}/ip4"],
                "probe_urls_v6": [f"http://[::1]:{http_cu6_port}/ip6"],
                "v4_prefix": 24,
                "v6_prefix": 56,
                "refresh_secs": 300,
            },
        ]
        p_cfg["workflows"][0]["edges"] = [
            {"id": "e1", "from_node": "entry", "from_port": "out", "to_node": "sw"},
            {"id": "e2", "from_node": "sw", "from_port": "is_auth", "to_node": "auth"},
            {"id": "e5", "from_node": "sw", "from_port": "is_multi_isp", "to_node": "q_multi"},
            {"id": "e6", "from_node": "q_multi", "from_port": "ok", "to_node": "pass"},
            {"id": "e3", "from_node": "sw", "from_port": "default", "to_node": "q_ecs"},
            {"id": "e4", "from_node": "q_ecs", "from_port": "ok", "to_node": "pass"},
        ]

        s_cfg = make_rigel_config(s_dns, s_api, s_dir)

        p_cfg_path = os.path.join(p_dir, "rigel.json")
        s_cfg_path = os.path.join(s_dir, "rigel.json")
        with open(p_cfg_path, "w") as f:
            json.dump(p_cfg, f)
        with open(s_cfg_path, "w") as f:
            json.dump(s_cfg, f)

        p_proc = subprocess.Popen([RIGEL_BIN, "start", "-c", p_cfg_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        s_proc = subprocess.Popen([RIGEL_BIN, "start", "-c", s_cfg_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        procs.extend([p_proc, s_proc])

        p_base = f"http://127.0.0.1:{p_api}"
        s_base = f"http://127.0.0.1:{s_api}"
        wait_api(p_base)
        wait_api(s_base)
        print(f"[PASS] Primary (DNS:{p_dns} API:{p_api}) & Secondary (DNS:{s_dns} API:{s_api}) started")

        # ------------------------------------------------------------------
        # 1. Configure Shared TSIG Key + Primary Zone + Records via API
        # ------------------------------------------------------------------
        tsig_secret = os.urandom(32)
        tsig_b64 = base64.b64encode(tsig_secret).decode()
        tsig_key = {
            "name": "site-sync.tsig",
            "algorithm": "hmac-sha256",
            "secret_b64": tsig_b64,
            "scope": "both",
        }
        api_req(p_base, "POST", "/api/auth-tsig-keys", tsig_key)
        api_req(s_base, "POST", "/api/auth-tsig-keys", tsig_key)

        p_zone = {
            "id": "z_corp",
            "origin": "corp.internal",
            "kind": "primary",
            "soa_mname": "ns1.corp.internal",
            "soa_rname": "hostmaster.corp.internal",
            "serial": 2026122401,
            "serial_policy": "yyyymmddnn",
            "refresh": 60,
            "retry": 30,
            "expire": 86400,
            "minimum": 120,
            "primary_addrs": [],
            "allow_transfer": ["127.0.0.1/32", "::1/128"],
            "also_notify": [f"[::1]:{s_dns}"],
            "allow_update": ["127.0.0.1/32", "::1/128"],
            "tsig_key_name": "site-sync.tsig",
            "enabled": True,
        }
        api_req(p_base, "POST", "/api/auth-zones", p_zone)

        records = [
            {"zone_id": "z_corp", "name": "@", "rtype": "NS", "ttl": 300, "rdata": "ns1.corp.internal", "view": "default", "weight": 1, "enabled": True, "comment": ""},
            {"zone_id": "z_corp", "name": "ns1", "rtype": "A", "ttl": 300, "rdata": "192.0.2.1", "view": "default", "weight": 1, "enabled": True, "comment": ""},
            {"zone_id": "z_corp", "name": "ns1", "rtype": "AAAA", "ttl": 300, "rdata": "2001:db8::1", "view": "default", "weight": 1, "enabled": True, "comment": ""},
            {"zone_id": "z_corp", "name": "@", "rtype": "ALIAS", "ttl": 60, "rdata": "app.corp.internal", "view": "default", "weight": 1, "enabled": True, "comment": ""},
            {"zone_id": "z_corp", "name": "app", "rtype": "A", "ttl": 60, "rdata": "192.0.2.10", "view": "default", "weight": 1, "enabled": True, "comment": ""},
            {"zone_id": "z_corp", "name": "app", "rtype": "A", "ttl": 60, "rdata": "10.88.1.10", "view": "cn", "weight": 1, "enabled": True, "comment": ""},
            {"zone_id": "z_corp", "name": "app", "rtype": "AAAA", "ttl": 60, "rdata": "2001:db8::10", "view": "default", "weight": 1, "enabled": True, "comment": ""},
            {"zone_id": "z_corp", "name": "app", "rtype": "AAAA", "ttl": 60, "rdata": "2001:db8:88::10", "view": "cn", "weight": 1, "enabled": True, "comment": ""},
            {"zone_id": "z_corp", "name": "www", "rtype": "CNAME", "ttl": 60, "rdata": "app.corp.internal", "view": "default", "weight": 1, "enabled": True, "comment": ""},
            {"zone_id": "z_corp", "name": "a.b", "rtype": "A", "ttl": 60, "rdata": "192.0.2.20", "view": "default", "weight": 1, "enabled": True, "comment": ""},
            {"zone_id": "z_corp", "name": "*", "rtype": "A", "ttl": 60, "rdata": "192.0.2.99", "view": "default", "weight": 1, "enabled": True, "comment": ""},
            {"zone_id": "z_corp", "name": "sub", "rtype": "NS", "ttl": 300, "rdata": "ns1.sub.corp.internal", "view": "default", "weight": 1, "enabled": True, "comment": ""},
            {"zone_id": "z_corp", "name": "ns1.sub", "rtype": "A", "ttl": 300, "rdata": "198.51.100.5", "view": "default", "weight": 1, "enabled": True, "comment": ""},
        ]
        put_res = api_req(p_base, "PUT", "/api/auth-zones/z_corp/records", {"records": records})
        serial1 = put_res["serial"]
        assert serial1 >= 2026122401, put_res
        print(f"[PASS] Primary zone created via REST API (serial={serial1}, count={put_res['count']})")

        # ------------------------------------------------------------------
        # 2. Verify Authoritative Resolution over BOTH IPv4 & IPv6
        # ------------------------------------------------------------------
        for host in ("127.0.0.1", "::1"):
            # Apex ALIAS A -> 192.0.2.10, AA=1, RA=0
            r = parse_response(udp_query(host, p_dns, build_query("corp.internal", 1)))
            assert r["rcode"] == 0 and r["aa"] and not r["ra"], (host, r)
            assert [a["data"] for a in r["answers"]] == ["192.0.2.10"], r

            # In-zone CNAME chase: www -> app -> 192.0.2.10
            r = parse_response(udp_query(host, p_dns, build_query("www.corp.internal", 1)))
            assert r["rcode"] == 0 and r["aa"] and not r["ra"], r
            types = [a["type"] for a in r["answers"]]
            assert types == [5, 1], r

            # ENT: b.corp.internal -> NOERROR, 0 answers, 1 SOA in authority, AA=1
            r = parse_response(udp_query(host, p_dns, build_query("b.corp.internal", 1)))
            assert r["rcode"] == 0 and r["aa"] and len(r["answers"]) == 0 and len(r["authority"]) == 1, r
            assert r["authority"][0]["type"] == 6, r

            # Wildcard: random.corp.internal -> 192.0.2.99, AA=1
            r = parse_response(udp_query(host, p_dns, build_query("random.corp.internal", 1)))
            assert r["rcode"] == 0 and r["aa"] and [a["data"] for a in r["answers"]] == ["192.0.2.99"], r

            # Delegation: web.sub.corp.internal -> AA=0 Referral + NS + Glue A
            r = parse_response(udp_query(host, p_dns, build_query("web.sub.corp.internal", 1)))
            assert r["rcode"] == 0 and (not r["aa"]) and len(r["authority"]) == 1, r
            glue = [a for a in r["additional"] if a["type"] == 1]
            assert len(glue) == 1 and glue[0]["data"] == "198.51.100.5", r

            # GeoDNS View + RFC 7871 ECS Echo (IPv4 & IPv6)
            r_cn4 = parse_response(udp_query(host, p_dns, build_query("app.corp.internal", 1, ecs="10.88.5.0/24")))
            assert [a["data"] for a in r_cn4["answers"]] == ["10.88.1.10"], r_cn4
            assert r_cn4["ecs"] and r_cn4["ecs"][1] == 24 and r_cn4["ecs"][2] == 24, r_cn4

            r_cn6 = parse_response(udp_query(host, p_dns, build_query("app.corp.internal", 28, ecs="2001:db8:88:1::/56")))
            assert [a["data"] for a in r_cn6["answers"]] == ["2001:db8:88::10"], r_cn6
            assert r_cn6["ecs"] and r_cn6["ecs"][1] == 56 and r_cn6["ecs"][2] == 56, r_cn6

        print("[PASS] Authoritative DNS verified over IPv4 & IPv6 (AA/RA, ALIAS, CNAME, ENT, Wildcard, Glue, GeoDNS+ECS)")

        # ------------------------------------------------------------------
        # 3. BIND Zone Export & Revision Rollback
        # ------------------------------------------------------------------
        exported = api_req(p_base, "GET", "/api/auth-zones/z_corp/export")
        assert "$ORIGIN corp.internal." in exported and "192.0.2.10" in exported, exported

        # Update a record, verify change, then rollback to serial1
        mod_records = [dict(x) for x in records]
        for x in mod_records:
            if x["name"] == "app" and x["rtype"] == "A" and x["view"] == "default":
                x["rdata"] = "192.0.2.55"
        put2 = api_req(p_base, "PUT", "/api/auth-zones/z_corp/records", {"records": mod_records})
        assert put2["serial"] > serial1
        r_mod = parse_response(udp_query("127.0.0.1", p_dns, build_query("app.corp.internal", 1)))
        assert [a["data"] for a in r_mod["answers"]] == ["192.0.2.55"], r_mod

        rb = api_req(p_base, "POST", "/api/auth-zones/z_corp/rollback", {"serial": serial1})
        assert rb["serial"] > put2["serial"]
        r_rb = parse_response(udp_query("::1", p_dns, build_query("app.corp.internal", 1)))
        assert [a["data"] for a in r_rb["answers"]] == ["192.0.2.10"], r_rb
        print(f"[PASS] BIND export & revision rollback verified (rolled back to {serial1} -> new serial {rb['serial']})")

        # ------------------------------------------------------------------
        # 4. Primary -> Secondary Replication via IPv6 NOTIFY + TCP AXFR (TSIG)
        # ------------------------------------------------------------------
        s_zone = {
            "id": "z_corp_sec",
            "origin": "corp.internal",
            "kind": "secondary",
            "soa_mname": "ns1.corp.internal",
            "soa_rname": "hostmaster.corp.internal",
            "serial": 0,
            "serial_policy": "yyyymmddnn",
            "refresh": 60,
            "retry": 30,
            "expire": 86400,
            "minimum": 120,
            "primary_addrs": [f"[::1]:{p_dns}"],
            "allow_transfer": [],
            "also_notify": [],
            "allow_update": [],
            "tsig_key_name": "site-sync.tsig",
            "enabled": True,
        }
        api_req(s_base, "POST", "/api/auth-zones", s_zone)
        ref_res = api_req(s_base, "POST", "/api/auth-zones/z_corp_sec/refresh")
        assert ref_res["serial"] == rb["serial"] and ref_res["records"] >= 10, ref_res

        r_sec = parse_response(udp_query("::1", s_dns, build_query("app.corp.internal", 1)))
        assert r_sec["rcode"] == 0 and r_sec["aa"] and [a["data"] for a in r_sec["answers"]] == ["192.0.2.10"], r_sec
        print(f"[PASS] Secondary TCP AXFR over IPv6 with TSIG HMAC-SHA256 verified (serial={ref_res['serial']})")

        # ------------------------------------------------------------------
        # 5. RFC 2136 DNS UPDATE (TSIG auth + Auto-NOTIFY to Secondary!)
        # ------------------------------------------------------------------
        txt_val = b"acme-token-20261224-xyz"
        txt_rdata = bytes([len(txt_val)]) + txt_val
        upd_unsigned = build_rfc2136_update("corp.internal", "_acme-challenge.corp.internal", 16, 1, 60, txt_rdata)
        # Unsigned UPDATE MUST be refused when zone binds a TSIG key!
        r_unauth = parse_response(udp_query("127.0.0.1", p_dns, upd_unsigned))
        assert r_unauth["rcode"] == 5, f"expected REFUSED(5) for unsigned UPDATE, got {r_unauth}"

        upd_signed = sign_tsig_sha256(upd_unsigned, "site-sync.tsig", tsig_secret)
        r_upd = parse_response(udp_query("::1", p_dns, upd_signed))
        assert r_upd["rcode"] == 0, f"expected NOERROR(0) for TSIG UPDATE, got {r_upd}"

        # Query TXT immediately on Primary (IPv4 & IPv6)
        for host in ("127.0.0.1", "::1"):
            r_txt = parse_response(udp_query(host, p_dns, build_query("_acme-challenge.corp.internal", 16)))
            assert r_txt["rcode"] == 0 and [a["data"] for a in r_txt["answers"]] == [txt_val.decode()], r_txt

        # Wait briefly for Primary's automatic NOTIFY -> Secondary AXFR over IPv6!
        synced_txt = False
        for _ in range(30):
            r_sec_txt = parse_response(udp_query("::1", s_dns, build_query("_acme-challenge.corp.internal", 16)))
            if r_sec_txt["rcode"] == 0 and [a["data"] for a in r_sec_txt["answers"]] == [txt_val.decode()]:
                synced_txt = True
                break
            time.sleep(0.15)
        assert synced_txt, "Secondary did not receive automatic NOTIFY -> AXFR update!"

        # Delete the TXT RRset via RFC 2136 (CLASS=ANY(255), TTL=0, RDLEN=0)
        del_upd = build_rfc2136_update("corp.internal", "_acme-challenge.corp.internal", 16, 255, 0, b"", txid=0x55AB)
        r_del = parse_response(udp_query("127.0.0.1", p_dns, sign_tsig_sha256(del_upd, "site-sync.tsig", tsig_secret)))
        assert r_del["rcode"] == 0, r_del
        # Because *.corp.internal A exists, RFC 4592 requires NOERROR/NODATA + SOA for deleted TXT!
        r_gone = parse_response(udp_query("127.0.0.1", p_dns, build_query("_acme-challenge.corp.internal", 16)))
        assert r_gone["rcode"] == 0 and len(r_gone["answers"]) == 0 and len(r_gone["authority"]) == 1, f"expected RFC 4592 NODATA after delete, got {r_gone}"
        print("[PASS] RFC 2136 TSIG UPDATE (add/delete + unauth guard) + automatic IPv6 NOTIFY -> AXFR verified")

        # ------------------------------------------------------------------
        # 6. Dual-Stack Multi-Exit ECS Probe + Wire DSCP Verification
        # ------------------------------------------------------------------
        ref_ecs = api_req(p_base, "POST", "/api/resources/upstreams/up_ecs/egress", {"action": "refresh"})
        st0 = ref_ecs["egress"]["items"][0]
        assert st0["active_v4"] == "114.114.114.0" and st0["active_v4_prefix"] == 24, st0
        assert st0["active_v6"] == "240e:390:1234:5600::" and st0["active_v6_prefix"] == 56, st0

        echo_up.captured.clear()
        echo_up.captured_dscp.clear()
        ra = parse_response(udp_query("127.0.0.1", p_dns, build_query("cdn.test.example", 1)))
        assert [a["data"] for a in ra["answers"]] == ["198.51.100.11"], ra
        raaaa = parse_response(udp_query("::1", p_dns, build_query("cdn.test.example", 28)))
        assert [a["data"] for a in raaaa["answers"]] == ["2001:db8::11"], raaaa

        by_qt = {qt: ecs for (_, qt, ecs) in echo_up.captured}
        assert by_qt.get(1) == ("114.114.114.0", 24, 0), f"A query missing IPv4 ECS: {echo_up.captured}"
        assert by_qt.get(28) == ("240e:390:1234:5600::", 56, 0), f"AAAA query missing IPv6 ECS: {echo_up.captured}"
        assert echo_up.captured_dscp and all(d == 14 for d in echo_up.captured_dscp), (
            f"expected wire DSCP=14 on upstream packets, got {echo_up.captured_dscp}"
        )
        print(f"[PASS] Dual-stack ECS probe + Wire DSCP=14 verified: A -> {by_qt[1]}, AAAA -> {by_qt[28]}")

        # ------------------------------------------------------------------
        # 7. Flow Multi-ISP Egress Probe Fan-out & Merge on SINGLE Upstream + Per-Probe DSCP
        # ------------------------------------------------------------------
        ct_st = api_req(p_base, "POST", "/api/resources/egress-probes/probe_ct/refresh")["status"]
        cu_st = api_req(p_base, "POST", "/api/resources/egress-probes/probe_cu/refresh")["status"]
        assert ct_st["active_v4"] == "114.114.114.0" and cu_st["active_v4"] == "119.29.29.0", (ct_st, cu_st)

        echo_up.captured.clear()
        echo_up.captured_dscp.clear()
        rm4 = parse_response(udp_query("127.0.0.1", p_dns, build_query("edge.multi.example", 1)))
        rm6 = parse_response(udp_query("::1", p_dns, build_query("edge.multi.example", 28)))
        ips4 = {a["data"] for a in rm4["answers"]}
        ips6 = {a["data"] for a in rm6["answers"]}
        assert ips4 == {"198.51.100.11", "198.51.100.22"}, f"expected merged CT+CU A records, got {ips4}"
        assert ips6 == {"2001:db8::11", "2001:db8::22"}, f"expected merged CT+CU AAAA records, got {ips6}"
        assert set(echo_up.captured_dscp) == {10, 12}, f"expected wire DSCPs {{10, 12}}, got {echo_up.captured_dscp}"
        print(f"[PASS] Multi-ISP Flow probe fan-out + merge + per-probe DSCP {{10, 12}} verified: A={sorted(ips4)}, AAAA={sorted(ips6)}")

        print("\nALL 7 RIGEL v0.3.0 DUAL-STACK AUTHORITATIVE, PROBE & DSCP E2E TESTS PASSED!")
    finally:
        for p in procs:
            try:
                p.terminate()
                p.wait(timeout=5)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        if echo_up:
            echo_up.close()
        for srv in (http_v4, http_v6, locals().get("http_cu4"), locals().get("http_cu6")):
            if srv:
                srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()

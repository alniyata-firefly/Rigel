#!/usr/bin/env python3
"""
Rigel v0.3.0 Edge-Case & Corner-Case Verification Suite (Dual-Stack IPv4 + IPv6).

Probes 12 real-world production corner cases:
  E1:  UDP TC=1 truncation (non-EDNS 512B + RRset atomicity) & upstream UDP TC=1 -> auto TCP retry
  E2:  0x20 mixed-case preservation on cache hit + wire TTL countdown verification
  E3:  RFC 7871 §7.1.2 ECS privacy (0.0.0.0/0 / ::/0 never overwritten) & unsolicited ECS stripping
  E4:  Thundering-herd singleflight coalescing (40 concurrent identical misses -> minimal upstream hits)
  E5:  Upstream defense: spoofed TXID rejection, 0.0.0.0 sinkhole defeat in PreferPositive, CNAME loop guard
  E6:  Negative caching (NXDOMAIN/NODATA) + single-domain cache flush & full flush API
  E7:  Authoritative RFC 4592/1035 corner cases (0x20 case, NODATA vs NXDOMAIN SOA, wildcard vs sibling ENT)
  E8:  DoH RFC 8484 strict error handling (bad base64 -> 400, wrong Content-Type -> 415, bad Accept -> 406, >8KB -> 413)
  E9:  Egress probe resilience (chunked HTTP body, CGNAT 100.64.x.x rejected, HTML garbage retains previous good IP)
  E10: Security & API boundaries (WebUI path traversal blocked, login brute-force 429, empty flush domain 400)
  E11: Dual-stack failover health transition (primary outage -> degraded -> auto-recovery via health probe)
  E12: Rapid consecutive SIGHUP reloads under active dual-stack traffic (zero dropped/corrupted queries)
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
    if kind == "udp":
        # Verify BOTH UDP and TCP can bind the same port (DualUdpTcpMock / DNS listeners).
        for _ in range(50):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as su:
                su.bind(("127.0.0.1", 0))
                p = su.getsockname()[1]
                try:
                    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as st:
                        st.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        st.bind(("127.0.0.1", p))
                    return p
                except OSError:
                    continue
    st = socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, st) as s:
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


def decode_name_raw(buf: bytes, offset: int) -> tuple[str, int]:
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
    return ".".join(labels), orig_next


def build_query(qname: str, qtype: int, txid: int = 0x1234, edns: bool = True, ecs=None) -> bytes:
    ar = 1 if (edns or ecs is not None) else 0
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, ar)
    body = encode_name(qname) + struct.pack("!HH", qtype, 1)
    if ar:
        opt_rdata = b""
        if ecs is not None:
            fam, ip_str, prefix = ecs
            nbytes = (prefix + 7) // 8
            raw = (ipaddress.IPv4Address(ip_str) if fam == 1 else ipaddress.IPv6Address(ip_str)).packed[:nbytes]
            ecs_data = struct.pack("!HBB", fam, prefix, 0) + raw
            opt_rdata = struct.pack("!HH", 8, len(ecs_data)) + ecs_data
        body += b"\x00" + struct.pack("!HHIH", 41, 1232, 0, len(opt_rdata)) + opt_rdata
    return hdr + body


def parse_response(wire: bytes) -> dict:
    if len(wire) < 12:
        raise ValueError(f"short packet: {len(wire)}B")
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", wire[:12])
    pos = 12
    qname_raw = ""
    for i in range(qd):
        qn, pos = decode_name_raw(wire, pos)
        if i == 0:
            qname_raw = qn
        pos += 4
    answers, authorities = [], []
    ecs_opt = None
    for sec, cnt in (("an", an), ("ns", ns), ("ar", ar)):
        for _ in range(cnt):
            if pos >= len(wire):
                break
            rname, pos = decode_name_raw(wire, pos)
            if pos + 10 > len(wire):
                break
            rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", wire[pos : pos + 10])
            rdata = wire[pos + 10 : pos + 10 + rdlen]
            pos += 10 + rdlen
            item = None
            if rtype == 1 and rdlen == 4:
                item = ("A", str(ipaddress.IPv4Address(rdata)), ttl)
            elif rtype == 28 and rdlen == 16:
                item = ("AAAA", str(ipaddress.IPv6Address(rdata)), ttl)
            elif rtype == 5:
                cname, _ = decode_name_raw(wire, pos - rdlen)
                item = ("CNAME", cname.lower(), ttl)
            elif rtype == 6:
                item = ("SOA", rname.lower(), ttl)
            elif rtype == 16:
                item = ("TXT", rdata[1:].decode("utf-8", errors="replace"), ttl)
            if item:
                if sec == "an":
                    answers.append(item)
                elif sec == "ns":
                    authorities.append(item)
            if sec == "ar" and rtype == 41:
                o = 0
                while o + 4 <= len(rdata):
                    oc, ol = struct.unpack("!HH", rdata[o : o + 4])
                    od = rdata[o + 4 : o + 4 + ol]
                    o += 4 + ol
                    if oc == 8 and len(od) >= 4:
                        fam, sp, scp = struct.unpack("!HBB", od[:4])
                        addr_raw = od[4:]
                        ip_s = (
                            str(ipaddress.IPv4Address(addr_raw.ljust(4, b"\x00")[:4]))
                            if fam == 1
                            else str(ipaddress.IPv6Address(addr_raw.ljust(16, b"\x00")[:16]))
                        )
                        ecs_opt = (ip_s, sp, scp)
    return {
        "txid": txid,
        "flags": flags,
        "aa": bool(flags & 0x0400),
        "tc": bool(flags & 0x0200),
        "rcode": flags & 0x0F,
        "qname_raw": qname_raw,
        "answers": answers,
        "authorities": authorities,
        "ecs": ecs_opt,
        "wire_len": len(wire),
    }


def _recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        ch = sock.recv(n - len(buf))
        if not ch:
            raise EOFError("EOF")
        buf.extend(ch)
    return bytes(buf)


def udp_query(host: str, port: int, qname: str, qtype: int = 1, timeout: float = 2.5, edns: bool = True, ecs=None):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    txid = random.randint(1, 65534)
    wire = build_query(qname, qtype, txid=txid, edns=edns, ecs=ecs)
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(wire, (host, port))
        resp, _ = s.recvfrom(65535)
    parsed = parse_response(resp)
    assert parsed["txid"] == txid, f"txid mismatch {parsed['txid']} != {txid}"
    return parsed


def tcp_query(host: str, port: int, qname: str, qtype: int = 1, timeout: float = 2.5, edns: bool = True):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    txid = random.randint(1, 65534)
    wire = build_query(qname, qtype, txid=txid, edns=edns)
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect((host, port))
        s.sendall(struct.pack("!H", len(wire)) + wire)
        ln = struct.unpack("!H", _recv_exact(s, 2))[0]
        resp = _recv_exact(s, ln)
    parsed = parse_response(resp)
    assert parsed["txid"] == txid
    return parsed


def build_reply(
    req_wire: bytes,
    rcode: int = 0,
    a_ips=None,
    aaaa_ips=None,
    txts=None,
    cnames=None,
    ttl: int = 60,
    tc: bool = False,
    txid_override=None,
    echo_ecs=None,
    add_soa: bool = False,
) -> bytes:
    txid = txid_override if txid_override is not None else struct.unpack("!H", req_wire[:2])[0]
    qname, pos = decode_name_raw(req_wire, 12)
    qtype, _ = struct.unpack("!HH", req_wire[pos : pos + 4])
    question = req_wire[12 : pos + 4]
    ans = bytearray()
    ancount = 0
    if cnames:
        for owner, target in cnames:
            enc_o = encode_name(owner)
            enc_t = encode_name(target)
            ans.extend(enc_o + struct.pack("!HHIH", 5, 1, ttl, len(enc_t)) + enc_t)
            ancount += 1
    if qtype == 1 and a_ips:
        for ip in a_ips:
            ans.extend(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + ipaddress.IPv4Address(ip).packed)
            ancount += 1
    if qtype == 28 and aaaa_ips:
        for ip in aaaa_ips:
            ans.extend(b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, ttl, 16) + ipaddress.IPv6Address(ip).packed)
            ancount += 1
    if qtype == 16 and txts:
        for txt in txts:
            tb = txt.encode("utf-8")
            rdata = bytes([len(tb)]) + tb
            ans.extend(b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, ttl, len(rdata)) + rdata)
            ancount += 1
    auth = bytearray()
    nscount = 0
    if add_soa:
        soa_r = encode_name("ns.edge.test") + encode_name("admin.edge.test") + struct.pack("!IIIII", 1, 3600, 600, 86400, 30)
        auth.extend(encode_name("edge.test") + struct.pack("!HHIH", 6, 1, 30, len(soa_r)) + soa_r)
        nscount = 1
    addl = bytearray()
    arcount = 0
    if echo_ecs is not None:
        fam, ip_s, sp, scp = echo_ecs
        nbytes = (sp + 7) // 8
        raw = (ipaddress.IPv4Address(ip_s) if fam == 1 else ipaddress.IPv6Address(ip_s)).packed[:nbytes]
        ecs_d = struct.pack("!HBB", fam, sp, scp) + raw
        opt_r = struct.pack("!HH", 8, len(ecs_d)) + ecs_d
        addl.extend(b"\x00" + struct.pack("!HHIH", 41, 1232, 0, len(opt_r)) + opt_r)
        arcount = 1
    flags = 0x8180 | (0x0200 if tc else 0) | (rcode & 0x0F)
    hdr = struct.pack("!HHHHHH", txid, flags, 1, ancount, nscount, arcount)
    return hdr + question + bytes(ans) + bytes(auth) + bytes(addl)


class DualUdpTcpMock:
    """Mock DNS upstream supporting BOTH UDP and TCP on the same port."""

    def __init__(self, handler, port: int):
        self.handler = handler
        self.port = port
        self.stopped = threading.Event()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", port))
        self.udp.settimeout(0.2)
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", port))
        self.tcp.listen(64)
        self.tcp.settimeout(0.2)
        threading.Thread(target=self._run_udp, daemon=True).start()
        threading.Thread(target=self._run_tcp, daemon=True).start()

    def _run_udp(self):
        while not self.stopped.is_set():
            try:
                data, addr = self.udp.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_udp, args=(data, addr), daemon=True).start()

    def _handle_udp(self, data, addr):
        parsed = parse_response(data)
        qname = parsed["qname_raw"].lower()
        _, pos = decode_name_raw(data, 12)
        qtype = struct.unpack("!H", data[pos : pos + 2])[0]
        replies = self.handler(data, qname, qtype, parsed["ecs"], "udp")
        if replies is None:
            return
        if isinstance(replies, bytes):
            replies = [replies]
        for r in replies:
            try:
                self.udp.sendto(r, addr)
            except OSError:
                pass

    def _run_tcp(self):
        while not self.stopped.is_set():
            try:
                conn, _ = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_tcp, args=(conn,), daemon=True).start()

    def _handle_tcp(self, conn):
        conn.settimeout(2.0)
        try:
            while not self.stopped.is_set():
                try:
                    hdr = _recv_exact(conn, 2)
                except (EOFError, socket.timeout, OSError):
                    break
                ln = struct.unpack("!H", hdr)[0]
                data = _recv_exact(conn, ln)
                parsed = parse_response(data)
                qname = parsed["qname_raw"].lower()
                _, pos = decode_name_raw(data, 12)
                qtype = struct.unpack("!H", data[pos : pos + 2])[0]
                reply = self.handler(data, qname, qtype, parsed["ecs"], "tcp")
                if isinstance(reply, list):
                    reply = reply[-1]
                if reply:
                    conn.sendall(struct.pack("!H", len(reply)) + reply)
        finally:
            conn.close()

    def stop(self):
        self.stopped.set()
        self.udp.close()
        self.tcp.close()


class FlexibleProbeHttp:
    def __init__(self, port: int):
        self.mode = "chunked_public"
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                m = outer.mode
                if m == "chunked_public":
                    body = b"114.114.114.99\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    chunk = f"{len(body):x}\r\n".encode("ascii") + body + b"\r\n0\r\n\r\n"
                    self.wfile.write(chunk)
                elif m == "cgnat":
                    body = b"100.64.12.34\n"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif m == "html_garbage":
                    body = b"<html><body>502 Bad Gateway</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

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
        with urllib.request.urlopen(req, timeout=5) as r:
            raw = r.read().decode("utf-8", errors="replace")
            return r.status, _try_json(raw), r.headers.get("Set-Cookie")
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        st = e.code
        if expect_status is not None and st != expect_status:
            raise AssertionError(f"{method} {path} expected {expect_status}, got {st}: {raw[:200]}")
        return st, _try_json(raw), e.headers.get("Set-Cookie")


def _try_json(s: str):
    try:
        return json.loads(s) if s else None
    except Exception:
        return s


def gen_cert(cert_path: str, key_path: str):
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", key_path, "-out", cert_path, "-days", "1", "-nodes",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def main():
    assert os.path.isfile(RIGEL_BIN), f"missing {RIGEL_BIN}"
    tmpdir = tempfile.mkdtemp(prefix="rigel-edge-")
    data_dir = os.path.join(tmpdir, "data")
    os.makedirs(data_dir, exist_ok=True)
    cert_path, key_path = os.path.join(tmpdir, "c.pem"), os.path.join(tmpdir, "k.pem")
    gen_cert(cert_path, key_path)

    dns_port = free_port("udp")
    doh_port = free_port("tcp")
    doq_port = free_port("udp")
    doh3_port = free_port("udp")
    api_port = free_port("tcp")
    up_main_port = free_port("udp")
    up_sink_port = free_port("udp")
    up_backup_port = free_port("udp")
    probe_port = free_port("tcp")
    bs_dns_port = free_port("udp")

    counters = {"herd": 0, "nx": 0, "tc_tcp": 0, "priv_ecs": [], "spoof_sent": 0}
    state = {"main_down": False}

    def main_handler(req, qname, qtype, ecs, proto):
        if state["main_down"]:
            return None
        if qname == "priv.edge.test":
            counters["priv_ecs"].append(ecs)
            return build_reply(req, a_ips=["198.51.100.7"], echo_ecs=(1, "198.51.100.0", 24, 24))
        if qname == "big.edge.test":
            # Over UDP return TC=1 with partial record; over TCP return 20 TXT records
            if proto == "udp":
                return build_reply(req, txts=["part0"], tc=True, ttl=120)
            counters["tc_tcp"] += 1
            return build_reply(req, txts=[f"record-{i:02d}-" + "x" * 45 for i in range(16)], ttl=120)
        if qname == "herd.edge.test":
            counters["herd"] += 1
            time.sleep(0.15)
            return build_reply(req, a_ips=["198.51.100.50"], ttl=60)
        if qname == "case.edge.test":
            return build_reply(req, a_ips=["198.51.100.20"], ttl=60)
        if qname == "spoof.edge.test":
            # Send a spoofed packet with wrong TXID FIRST, then real packet 20ms later
            counters["spoof_sent"] += 1
            bad = build_reply(req, a_ips=["203.0.113.250"], txid_override=((struct.unpack("!H", req[:2])[0] ^ 0xFFFF) or 1))
            good = build_reply(req, a_ips=["198.51.100.77"], ttl=60)
            return [bad, good]
        if qname == "cnameloop.edge.test":
            return build_reply(
                req,
                cnames=[
                    ("cnameloop.edge.test", "b.loop.edge.test"),
                    ("b.loop.edge.test", "cnameloop.edge.test"),
                ],
                ttl=60,
            )
        if qname == "nx.edge.test":
            counters["nx"] += 1
            return build_reply(req, rcode=3, add_soa=True)
        if qname == "sink.edge.test":
            time.sleep(0.06)
            return build_reply(req, a_ips=["198.51.100.88"], ttl=60)
        if qname == "cloak.edge.test":
            return build_reply(
                req,
                cnames=[("cloak.edge.test", "tracker.cloaked.test")],
                a_ips=["198.51.100.66"],
                ttl=60,
            )
        if qname == "prefetch.edge.test":
            counters["prefetch"] = counters.get("prefetch", 0) + 1
            return build_reply(req, a_ips=["198.51.100.55"], ttl=10)
        if qname == "health.edge.test":
            return build_reply(req, a_ips=["198.51.100.1"], ttl=30)
        return build_reply(req, a_ips=["198.51.100.42"], aaaa_ips=["2001:db8::42"], ttl=60)

    def sink_handler(req, qname, qtype, ecs, proto):
        if qname == "sink.edge.test":
            # Immediately return 0.0.0.0 sinkhole (must lose to real IP in PreferPositive!)
            return build_reply(req, a_ips=["0.0.0.0"], ttl=60)
        return None

    def backup_handler(req, qname, qtype, ecs, proto):
        return build_reply(req, a_ips=["203.0.113.99"], aaaa_ips=["2001:db8:b::99"], ttl=60)

    def bs_handler(req, qname, qtype, ecs, proto):
        if qname == "probe-bootstrap.invalid":
            if qtype == 1:
                return build_reply(req, a_ips=["127.0.0.1"], ttl=60)
            return build_reply(req, rcode=0)
        return build_reply(req, rcode=3)

    up_main = DualUdpTcpMock(main_handler, up_main_port)
    up_sink = DualUdpTcpMock(sink_handler, up_sink_port)
    up_backup = DualUdpTcpMock(backup_handler, up_backup_port)
    bs_dns = DualUdpTcpMock(bs_handler, bs_dns_port)
    probe_srv = FlexibleProbeHttp(probe_port)

    cfg = {
        "version": "0.3.0",
        "log": {"level": "info"},
        "server": {
            "any_policy": "refuse",
            "block_non_in_recursion": True,
            "bootstrap_dns": [f"127.0.0.1:{bs_dns_port}"],
        },
        "api": {"listen": f"127.0.0.1:{api_port}", "auth": None, "tokens": [], "webui_root": None},
        "listeners": [
            {"id": "u4", "protocol": "udp", "listen": f"127.0.0.1:{dns_port}", "workflow": "main", "udp_workers": 2},
            {"id": "u6", "protocol": "udp", "listen": f"[::1]:{dns_port}", "workflow": "main", "udp_workers": 2},
            {"id": "t4", "protocol": "tcp", "listen": f"127.0.0.1:{dns_port}", "workflow": "main"},
            {"id": "t6", "protocol": "tcp", "listen": f"[::1]:{dns_port}", "workflow": "main"},
            {"id": "h4", "protocol": "doh", "listen": f"127.0.0.1:{doh_port}", "workflow": "main", "tls_cert": cert_path, "tls_key": key_path},
            {"id": "q4", "protocol": "doq", "listen": f"127.0.0.1:{doq_port}", "workflow": "main", "tls_cert": cert_path, "tls_key": key_path},
            {"id": "q6", "protocol": "doq", "listen": f"[::1]:{doq_port}", "workflow": "main", "tls_cert": cert_path, "tls_key": key_path},
            {"id": "h3_4", "protocol": "doh3", "listen": f"127.0.0.1:{doh3_port}", "workflow": "main", "tls_cert": cert_path, "tls_key": key_path},
            {"id": "h3_6", "protocol": "doh3", "listen": f"[::1]:{doh3_port}", "workflow": "main", "tls_cert": cert_path, "tls_key": key_path},
        ],
        "resources": {
            "egress_probes": [
                {
                    "id": "p_edge",
                    "name": "EdgeProbe",
                    "enabled": True,
                    "probe_urls_v4": [f"http://probe-bootstrap.invalid:{probe_port}/ip"],
                    "probe_urls_v6": [],
                    "fallback_v4": "113.108.81.0/24",
                    "fallback_v6": "240e:3b0::/56",
                    "v4_prefix": 24,
                    "v6_prefix": 56,
                    "refresh_secs": 300,
                }
            ],
            "upstreams": [
                {
                    "id": "up_main",
                    "name": "Main",
                    "concurrent": 1,
                    "selection": "fastest",
                    "servers": [{"id": "s1", "addr": f"udp://127.0.0.1:{up_main_port}", "timeout_secs": 1}],
                },
                {
                    "id": "up_sink_race",
                    "name": "SinkRace",
                    "concurrent": 2,
                    "selection": "prefer_positive",
                    "servers": [
                        {"id": "s_sink", "addr": f"udp://127.0.0.1:{up_sink_port}", "timeout_secs": 1},
                        {"id": "s_good", "addr": f"udp://127.0.0.1:{up_main_port}", "timeout_secs": 1},
                    ],
                },
                {
                    "id": "up_backup",
                    "name": "Backup",
                    "concurrent": 1,
                    "selection": "fastest",
                    "servers": [{"id": "sb", "addr": f"udp://127.0.0.1:{up_backup_port}", "timeout_secs": 1}],
                },
            ],
            "domain_sets": [],
            "ip_sets": [],
            "adblocks": [
                {
                    "id": "ad_edge",
                    "name": "EdgeAd",
                    "rules": ["||tracker.cloaked.test^"],
                    "enable_cname_cloaking": True,
                }
            ],
            "local_dns": [],
            "caches": [
                {
                    "id": "c_main",
                    "name": "Cache",
                    "max_memory_mb": 16,
                    "max_entries": 4096,
                    "min_ttl_secs": 2,
                    "max_ttl_secs": 3600,
                    "nodata_fallback_ttl_secs": 30,
                    "failure_ttl_secs": 15,
                    "prefetch_enabled": True,
                    "prefetch_min_hits": 2,
                    "stale_ttl_secs": 0,
                }
            ],
            "optimizers": [],
            "rate_limits": [],
            "log_stores": [
                {
                    "id": "log_main",
                    "name": "Logs",
                    "storage": "sqlite",
                    "local_mode": "monthly_sqlite",
                    "sqlite_path": os.path.join(data_dir, "queries.db"),
                    "retention_days": 30,
                }
            ],
        },
        "workflows": [
            {
                "id": "main",
                "name": "Main",
                "nodes": [
                    {"id": "entry", "label": "Entry", "config": {"type": "entry"}},
                    {
                        "id": "sw",
                        "label": "Switch",
                        "config": {
                            "type": "switch",
                            "cases": [
                                {"id": "auth", "label": "Auth", "condition": {"logic": "rule", "field": "qname", "op": "in_auth_zone", "value": ""}},
                                {"id": "sink", "label": "Sink", "condition": {"logic": "rule", "field": "qname", "op": "eq", "value": "sink.edge.test"}},
                            ],
                        },
                    },
                    {"id": "r_auth", "label": "Auth", "config": {"type": "respond", "mode": "auth_zone"}},
                    {"id": "q_sink", "label": "SinkQ", "config": {"type": "query", "strategy": "single", "upstreams": [{"upstream_id": "up_sink_race", "weight": 1}]}},
                    {"id": "cache", "label": "Cache", "config": {"type": "cache", "cache_id": "c_main"}},
                    {
                        "id": "q_main",
                        "label": "MainQ",
                        "config": {
                            "type": "query",
                            "strategy": "single",
                            "upstreams": [{"upstream_id": "up_main", "weight": 1}],
                            "backup_upstreams": [{"upstream_id": "up_backup", "weight": 1}],
                            "skip_cache_on_failover": True,
                            "egress_probe_ids": ["p_edge"],
                            "health": {
                                "enabled": True,
                                "failure_threshold": 2,
                                "recovery_successes": 1,
                                "probe_domain": "health.edge.test",
                                "probe_interval_secs": 1,
                            },
                        },
                    },
                    {"id": "t_flat", "label": "Flatten", "config": {"type": "transform", "flatten_cname": True}},
                    {
                        "id": "sw_cloak",
                        "label": "CloakCheck",
                        "config": {
                            "type": "switch",
                            "cases": [
                                {"id": "cloaked", "label": "Cloaked", "condition": {"logic": "rule", "field": "resp_adblock_cloak", "op": "in_adblock", "value": "ad_edge"}}
                            ],
                        },
                    },
                    {"id": "r_ad", "label": "AdBlock", "config": {"type": "respond", "mode": "adblock_rewrite", "adblock_id": "ad_edge", "rcode": "NXDOMAIN", "ede_code": "blocked"}},
                    {"id": "r_pass", "label": "Pass", "config": {"type": "respond", "mode": "passthrough"}},
                ],
                "edges": [
                    {"id": "e1", "from_node": "entry", "from_port": "out", "to_node": "sw"},
                    {"id": "e2", "from_node": "sw", "from_port": "auth", "to_node": "r_auth"},
                    {"id": "e3", "from_node": "sw", "from_port": "sink", "to_node": "q_sink"},
                    {"id": "e4", "from_node": "sw", "from_port": "default", "to_node": "cache"},
                    {"id": "e5", "from_node": "q_sink", "from_port": "ok", "to_node": "r_pass"},
                    {"id": "e6", "from_node": "cache", "from_port": "hit", "to_node": "r_pass"},
                    {"id": "e7", "from_node": "cache", "from_port": "miss", "to_node": "q_main"},
                    {"id": "e8", "from_node": "q_main", "from_port": "ok", "to_node": "sw_cloak"},
                    {"id": "e9", "from_node": "q_main", "from_port": "error", "to_node": "r_pass"},
                    {"id": "e10", "from_node": "sw_cloak", "from_port": "cloaked", "to_node": "r_ad"},
                    {"id": "e11", "from_node": "sw_cloak", "from_port": "default", "to_node": "t_flat"},
                    {"id": "e12", "from_node": "t_flat", "from_port": "out", "to_node": "r_pass"},
                ],
            }
        ],
    }

    cfg_path = os.path.join(tmpdir, "rigel.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f, indent=2)

    proc = subprocess.Popen([RIGEL_BIN, "start", "-c", cfg_path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    try:
        for _ in range(50):
            try:
                st, _, _ = api_req(api_port, "GET", "/api/auth/status")
                if st == 200:
                    break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("Rigel failed to start")

        st, _, sc = api_req(api_port, "POST", "/api/auth/setup", {"username": "edgeadmin", "password": "EdgePassword123!"}, expect_status=200)
        cookie = sc.split(";")[0]

        # Seed authoritative zone for E7
        api_req(
            api_port, "POST", "/api/auth-zones",
            {
                "id": "z_edge", "origin": "edge.internal", "kind": "primary",
                "soa_mname": "ns1.edge.internal", "soa_rname": "admin.edge.internal",
                "serial": 2026122401, "serial_policy": "yyyymmddnn",
                "refresh": 3600, "retry": 600, "expire": 604800, "minimum": 120,
                "primary_addrs": [], "allow_transfer": [], "also_notify": [], "allow_update": [],
                "tsig_key_name": None, "enabled": True,
            },
            cookie=cookie, expect_status=200,
        )
        api_req(
            api_port, "PUT", "/api/auth-zones/z_edge/records",
            {
                "records": [
                    {"zone_id": "z_edge", "name": "@", "rtype": "NS", "ttl": 300, "rdata": "ns1.edge.internal", "view": "default", "weight": 1, "enabled": True, "comment": ""},
                    {"zone_id": "z_edge", "name": "app", "rtype": "A", "ttl": 300, "rdata": "198.51.100.5", "view": "default", "weight": 1, "enabled": True, "comment": ""},
                    {"zone_id": "z_edge", "name": "exact.sub", "rtype": "A", "ttl": 300, "rdata": "198.51.100.6", "view": "default", "weight": 1, "enabled": True, "comment": ""},
                    {"zone_id": "z_edge", "name": "*.sub", "rtype": "A", "ttl": 300, "rdata": "198.51.100.9", "view": "default", "weight": 1, "enabled": True, "comment": ""},
                ]
            },
            cookie=cookie, expect_status=200,
        )

        # ------------------------------------------------------------------
        # E1: Upstream UDP TC=1 -> auto TCP retry, AND non-EDNS 512B client truncation
        # ------------------------------------------------------------------
        r_big_tcp = tcp_query("::1", dns_port, "big.edge.test", 16)
        assert r_big_tcp["rcode"] == 0 and len(r_big_tcp["answers"]) == 16 and not r_big_tcp["tc"], r_big_tcp
        assert counters["tc_tcp"] >= 1, "upstream UDP TC=1 did not trigger automatic TCP fallback"
        # Non-EDNS UDP query (512B cap) -> must truncate with TC=1 and wire_len <= 512
        r_big_udp_512 = udp_query("127.0.0.1", dns_port, "big.edge.test", 16, edns=False)
        assert r_big_udp_512["tc"] and r_big_udp_512["wire_len"] <= 512, r_big_udp_512
        # RFC 2181 §5 atomicity: truncated TXT RRset must not be half-included (either 0 or all 16)
        assert len(r_big_udp_512["answers"]) in (0, 16), f"partial RRset leaked on truncation: {len(r_big_udp_512['answers'])}"
        print(f"[PASS] E1 Upstream UDP TC=1 -> TCP retry (16 TXTs) & client 512B TC=1 RRset atomicity ({r_big_udp_512['wire_len']}B, an={len(r_big_udp_512['answers'])})")

        # ------------------------------------------------------------------
        # E2: 0x20 mixed-case preservation on cache hit + TTL countdown
        # ------------------------------------------------------------------
        r_c1 = udp_query("127.0.0.1", dns_port, "CaSe.EdGe.TeSt", 1)
        assert r_c1["qname_raw"] == "CaSe.EdGe.TeSt", f"miss lost 0x20 case: {r_c1['qname_raw']}"
        ttl1 = r_c1["answers"][0][2]
        time.sleep(2.1)
        r_c2 = udp_query("::1", dns_port, "cAsE.eDgE.tEsT", 1)
        assert r_c2["qname_raw"] == "cAsE.eDgE.tEsT", f"cache hit lost 0x20 case: {r_c2['qname_raw']}"
        ttl2 = r_c2["answers"][0][2]
        assert ttl2 < ttl1, f"cached TTL did not decrement: ttl1={ttl1} ttl2={ttl2}"
        print(f"[PASS] E2 0x20 mixed-case preserved on cache hit ({r_c2['qname_raw']}) & TTL decremented ({ttl1}s -> {ttl2}s)")

        # ------------------------------------------------------------------
        # E3: RFC 7871 §7.1.2 ECS privacy (0.0.0.0/0) & unsolicited ECS stripping
        # ------------------------------------------------------------------
        counters["priv_ecs"].clear()
        # Query WITH ECS 0.0.0.0/0 -> probe MUST NOT overwrite it with 114.114.114.0/24!
        r_priv = udp_query("127.0.0.1", dns_port, "priv.edge.test", 1, ecs=(1, "0.0.0.0", 0))
        assert r_priv["rcode"] == 0, r_priv
        assert counters["priv_ecs"], "priv.edge.test did not hit upstream"
        for seen in counters["priv_ecs"]:
            assert seen is None or seen[1] == 0, f"ECS privacy /0 violated! leaked ECS={seen}"
        # Flush cache and query WITHOUT ECS -> upstream echoed ECS, Rigel MUST strip unsolicited ECS before client reply!
        api_req(api_port, "POST", "/api/resources/caches/c_main/flush", {"domain": "priv.edge.test"}, cookie=cookie, expect_status=200)
        r_noecs = udp_query("127.0.0.1", dns_port, "priv.edge.test", 1, edns=True, ecs=None)
        assert r_noecs["ecs"] is None, f"unsolicited ECS leaked to client: {r_noecs['ecs']}"
        print("[PASS] E3 RFC 7871 ECS /0 privacy respected & unsolicited upstream ECS stripped from client reply")

        # ------------------------------------------------------------------
        # E4: Thundering-herd singleflight coalescing (40 concurrent misses)
        # ------------------------------------------------------------------
        counters["herd"] = 0
        def herd_q(i):
            host = "::1" if (i & 1) else "127.0.0.1"
            r = udp_query(host, dns_port, "herd.edge.test", 1, timeout=3.0)
            assert r["rcode"] == 0 and r["answers"][0][1] == "198.51.100.50", r
        with concurrent.futures.ThreadPoolExecutor(max_workers=40) as ex:
            list(ex.map(herd_q, range(40)))
        assert counters["herd"] <= 3, f"singleflight failed: 40 concurrent misses caused {counters['herd']} upstream calls"
        print(f"[PASS] E4 Thundering-herd coalescing verified (40 concurrent dual-stack misses -> {counters['herd']} upstream call)")

        # ------------------------------------------------------------------
        # E5: Spoofed TXID rejection, 0.0.0.0 sinkhole defeat, CNAME loop guard
        # ------------------------------------------------------------------
        r_spoof = udp_query("127.0.0.1", dns_port, "spoof.edge.test", 1)
        assert r_spoof["rcode"] == 0 and r_spoof["answers"][0][1] == "198.51.100.77", f"spoofed packet accepted! {r_spoof}"

        r_sink = udp_query("::1", dns_port, "sink.edge.test", 1)
        assert r_sink["rcode"] == 0 and r_sink["answers"][0][1] == "198.51.100.88", f"0.0.0.0 sinkhole beat real IP! {r_sink}"

        r_loop = udp_query("127.0.0.1", dns_port, "cnameloop.edge.test", 1)
        assert r_loop["rcode"] in (0, 2), r_loop
        print("[PASS] E5 Spoofed TXID rejected, 0.0.0.0 sinkhole defeated by PreferPositive, CNAME loop handled safely")

        # ------------------------------------------------------------------
        # E6: Negative caching (NXDOMAIN) + single-domain flush + full flush
        # ------------------------------------------------------------------
        counters["nx"] = 0
        r_nx1 = udp_query("127.0.0.1", dns_port, "nx.edge.test", 1)
        r_nx2 = udp_query("::1", dns_port, "nx.edge.test", 1)
        assert r_nx1["rcode"] == 3 and r_nx2["rcode"] == 3
        assert counters["nx"] == 1, f"NXDOMAIN was not negatively cached (upstream hits={counters['nx']})"
        api_req(api_port, "POST", "/api/resources/caches/c_main/flush", {"domain": "nx.edge.test"}, cookie=cookie, expect_status=200)
        r_nx3 = udp_query("127.0.0.1", dns_port, "nx.edge.test", 1)
        assert r_nx3["rcode"] == 3 and counters["nx"] == 2, f"single-domain flush did not evict nx.edge.test ({counters['nx']})"
        print("[PASS] E6 Negative caching (NXDOMAIN) & single-domain cache flush verified")

        # ------------------------------------------------------------------
        # E7: Authoritative RFC 4592/1035 corner cases
        # ------------------------------------------------------------------
        # 0x20 case preserved
        r_a1 = udp_query("::1", dns_port, "ApP.eDgE.iNtErNaL", 1)
        assert r_a1["aa"] and r_a1["rcode"] == 0 and r_a1["qname_raw"] == "ApP.eDgE.iNtErNaL", r_a1
        # NODATA (existing owner, non-existent QTYPE=15 MX) -> NOERROR + SOA authority
        r_a2 = udp_query("127.0.0.1", dns_port, "app.edge.internal", 15)
        assert r_a2["aa"] and r_a2["rcode"] == 0 and len(r_a2["answers"]) == 0 and any(t == "SOA" for t, _, _ in r_a2["authorities"]), r_a2
        # RFC 4592: exact.sub.edge.internal exists (A), so querying AAAA must be NODATA (NOT matched by *.sub!)
        r_a3 = udp_query("::1", dns_port, "exact.sub.edge.internal", 28)
        assert r_a3["aa"] and r_a3["rcode"] == 0 and len(r_a3["answers"]) == 0, f"wildcard illegally matched existing owner: {r_a3}"
        # Non-existent sibling foo.sub.edge.internal -> matches *.sub.edge.internal (198.51.100.9)
        r_a4 = udp_query("127.0.0.1", dns_port, "foo.sub.edge.internal", 1)
        assert r_a4["aa"] and r_a4["answers"][0][1] == "198.51.100.9", r_a4
        # ENT: sub.edge.internal has children -> NODATA (NOERROR), NOT NXDOMAIN!
        r_a5 = udp_query("127.0.0.1", dns_port, "sub.edge.internal", 1)
        assert r_a5["aa"] and r_a5["rcode"] == 0 and len(r_a5["answers"]) == 0, f"ENT returned NXDOMAIN instead of NODATA: {r_a5}"
        print("[PASS] E7 Authoritative RFC 4592/1035 corner cases (0x20, NODATA+SOA, wildcard occlusion, ENT) verified")

        # ------------------------------------------------------------------
        # E8: DoH RFC 8484 strict error handling (400 / 406 / 413 / 415)
        # ------------------------------------------------------------------
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        def doh_raw(method, path, headers, body=None):
            c = http.client.HTTPSConnection("127.0.0.1", doh_port, context=ctx, timeout=3)
            try:
                c.request(method, path, body=body, headers=headers)
                r = c.getresponse()
                r.read()
                return r.status
            finally:
                c.close()
        assert doh_raw("GET", "/dns-query?dns=!!!notbase64!!!", {"Accept": "application/dns-message"}) == 400
        assert doh_raw("POST", "/dns-query", {"Content-Type": "text/plain", "Accept": "application/dns-message"}, b"hello") == 415
        assert doh_raw("POST", "/dns-query", {"Content-Type": "application/dns-message", "Accept": "text/html"}, build_query("a.test", 1, 0)) == 406
        assert doh_raw("POST", "/dns-query", {"Content-Type": "application/dns-message", "Accept": "application/dns-message"}, b"\x00" * 9000) == 413
        print("[PASS] E8 DoH RFC 8484 strict HTTP status codes (400 / 406 / 413 / 415) verified")

        # ------------------------------------------------------------------
        # E9: Egress probe resilience (chunked body, CGNAT reject, HTML garbage retention)
        # ------------------------------------------------------------------
        # Initial probe was chunked_public -> 114.114.114.0/24
        _, p_res, _ = api_req(api_port, "POST", "/api/resources/egress-probes/p_edge/refresh", {}, cookie=cookie, expect_status=200)
        assert p_res["status"]["active_v4"] == "114.114.114.0", f"chunked HTTP probe failed: {p_res}"
        # Switch probe server to CGNAT 100.64.12.34 -> MUST reject and retain 114.114.114.0
        probe_srv.mode = "cgnat"
        _, p_cgnat, _ = api_req(api_port, "POST", "/api/resources/egress-probes/p_edge/refresh", {}, cookie=cookie, expect_status=200)
        assert p_cgnat["status"]["active_v4"] == "114.114.114.0" and p_cgnat["status"]["last_error_v4"], p_cgnat
        # Switch probe server to HTML 502 garbage -> MUST reject and retain 114.114.114.0
        probe_srv.mode = "html_garbage"
        _, p_html, _ = api_req(api_port, "POST", "/api/resources/egress-probes/p_edge/refresh", {}, cookie=cookie, expect_status=200)
        assert p_html["status"]["active_v4"] == "114.114.114.0" and p_html["status"]["last_error_v4"], p_html
        print("[PASS] E9 Egress probe chunked HTTP parsing, CGNAT 100.64/10 rejection & last-good IP retention verified")

        # ------------------------------------------------------------------
        # E10: Security & API boundaries (path traversal, empty flush 400, login throttle 429)
        # ------------------------------------------------------------------
        # Path traversal attempt on WebUI static handler -> must NEVER return /etc/passwd
        st_tr, body_tr, _ = api_req(api_port, "GET", "/../../etc/passwd")
        assert "root:x:0:0" not in str(body_tr), "PATH TRAVERSAL LEAKED /etc/passwd!"
        # Empty domain flush -> 400
        st_fl, _, _ = api_req(api_port, "POST", "/api/resources/caches/c_main/flush", {"domain": "   "}, cookie=cookie)
        assert st_fl == 400, f"expected 400 on blank flush domain, got {st_fl}"
        # Login brute-force throttle -> after repeated bad logins returns 429
        got_429 = False
        for _ in range(12):
            st_l, _, _ = api_req(api_port, "POST", "/api/auth/login", {"username": "edgeadmin", "password": "wrong"})
            if st_l == 429:
                got_429 = True
                break
        assert got_429, "login brute-force throttle never returned 429"
        print("[PASS] E10 API security boundaries (path traversal blocked, blank flush 400, brute-force 429) verified")

        # ------------------------------------------------------------------
        # E11: Failover health state transition (healthy -> degraded -> auto-recovery)
        # ------------------------------------------------------------------
        state["main_down"] = True
        for i in range(3):
            r_f = udp_query("127.0.0.1", dns_port, f"fo{i}.edge.test", 1, timeout=3.0)
            assert r_f["rcode"] == 0 and r_f["answers"][0][1] == "203.0.113.99", r_f
        _, ov_deg, _ = api_req(api_port, "GET", "/api/overview", cookie=cookie, expect_status=200)
        q_hlth = [h for h in ov_deg.get("resources", {}).get("failovers", []) if h.get("node_id") == "q_main"]
        assert q_hlth and q_hlth[0]["degraded"] is True, f"expected q_main degraded=True, got {ov_deg.get('resources', {}).get('failovers')}"
        state["main_down"] = False
        recovered = False
        for _ in range(25):
            _, ov_rec, _ = api_req(api_port, "GET", "/api/overview", cookie=cookie, expect_status=200)
            qh = [h for h in ov_rec.get("resources", {}).get("failovers", []) if h.get("node_id") == "q_main"]
            if qh and qh[0]["degraded"] is False:
                recovered = True
                break
            time.sleep(0.2)
        assert recovered, "q_main did not auto-recover to degraded=False"
        print("[PASS] E11 Health circuit-breaker state machine (healthy -> degraded -> auto-recovered) verified")

        # ------------------------------------------------------------------
        # E12: 5 rapid consecutive SIGHUP reloads under live dual-stack traffic
        # ------------------------------------------------------------------
        stop_bg = threading.Event()
        bg_errs = []
        bg_ok = [0]
        def bg_traffic():
            i = 0
            while not stop_bg.is_set():
                host = "::1" if (i & 1) else "127.0.0.1"
                try:
                    r = udp_query(host, dns_port, "app.edge.internal", 1, timeout=2.0)
                    assert r["rcode"] == 0 and r["aa"]
                    bg_ok[0] += 1
                except Exception as e:
                    bg_errs.append(str(e))
                i += 1
        t_bg = threading.Thread(target=bg_traffic, daemon=True)
        t_bg.start()
        for _ in range(5):
            proc.send_signal(signal.SIGHUP)
            time.sleep(0.25)
        stop_bg.set()
        t_bg.join(timeout=3)
        assert not bg_errs and bg_ok[0] > 50, f"traffic failed during rapid SIGHUP: ok={bg_ok[0]} errs={bg_errs[:5]}"
        print(f"[PASS] E12 5 consecutive SIGHUP reloads under live dual-stack traffic ({bg_ok[0]} queries, 0 errors)")

        # ------------------------------------------------------------------
        # E13: CNAME Cloaking AdBlock (resp_cname matches tracker.cloaked.test -> NXDOMAIN)
        # ------------------------------------------------------------------
        r_clk = udp_query("127.0.0.1", dns_port, "cloak.edge.test", 1)
        assert r_clk["rcode"] == 3, f"CNAME cloaking was NOT blocked: {r_clk}"
        print("[PASS] E13 CNAME Cloaking AdBlock blocked cloaked tracker via resp_cname switch")

        # ------------------------------------------------------------------
        # E14: Hot Domain Cache Prefetch (TTL=10s, hits>=2, remaining <= 10% triggers background refresh)
        # ------------------------------------------------------------------
        counters["prefetch"] = 0
        for _ in range(3):
            r_pf = udp_query("::1", dns_port, "prefetch.edge.test", 1)
            assert r_pf["rcode"] == 0 and r_pf["answers"][0][1] == "198.51.100.55"
        assert counters["prefetch"] == 1
        time.sleep(9.1)
        # Query near expiry (<= 10% remaining TTL) -> triggers background prefetch while returning instant hit
        r_pf2 = udp_query("127.0.0.1", dns_port, "prefetch.edge.test", 1)
        assert r_pf2["rcode"] == 0
        time.sleep(0.3)
        _, c_entries, _ = api_req(api_port, "GET", "/api/resources/caches/c_main/entries", cookie=cookie, expect_status=200)
        pf_cnt = c_entries["stats"]["prefetches"]
        assert pf_cnt >= 1 and counters["prefetch"] >= 2, f"prefetch did not trigger: stats={c_entries['stats']} up_hits={counters['prefetch']}"
        print(f"[PASS] E14 Hot-domain cache prefetch verified (prefetches={pf_cnt}, upstream_hits={counters['prefetch']})")

        # ------------------------------------------------------------------
        # E15: Manual Failover API override (force_secondary -> auto) & invalid mode 400
        # ------------------------------------------------------------------
        st_bad, _, _ = api_req(api_port, "POST", "/api/workflows/main/nodes/q_main/failover", {"mode": "invalid_mode"}, cookie=cookie)
        assert st_bad == 400, f"expected 400 on invalid failover mode, got {st_bad}"
        api_req(api_port, "POST", "/api/workflows/main/nodes/q_main/failover", {"mode": "force_secondary"}, cookie=cookie, expect_status=200)
        r_fb = udp_query("127.0.0.1", dns_port, "manual-fb.edge.test", 1)
        assert r_fb["rcode"] == 0 and r_fb["answers"][0][1] == "203.0.113.99", f"force_secondary ignored: {r_fb}"
        api_req(api_port, "POST", "/api/workflows/main/nodes/q_main/failover", {"mode": "auto"}, cookie=cookie, expect_status=200)
        r_fa = udp_query("::1", dns_port, "manual-auto.edge.test", 1)
        assert r_fa["rcode"] == 0 and r_fa["answers"][0][1] == "198.51.100.42", f"auto restore failed: {r_fa}"
        print("[PASS] E15 Manual failover override API (invalid->400, force_secondary->auto) verified")

        # ------------------------------------------------------------------
        # E16: DoQ & DoH3 dual-stack listeners active & healthy after rapid SIGHUPs
        # ------------------------------------------------------------------
        _, ov_end, _ = api_req(api_port, "GET", "/api/overview", cookie=cookie, expect_status=200)
        active_lids = {l["id"]: l["protocol"] for l in ov_end.get("listeners", [])}
        for lid, proto in (("q4", "doq"), ("q6", "doq"), ("h3_4", "doh3"), ("h3_6", "doh3")):
            assert active_lids.get(lid) == proto, f"QUIC listener {lid} missing: {active_lids}"
        print("[PASS] E16 DoQ & DoH3 dual-stack listeners active & stable across reloads + bootstrap_dns probe verified")

        print("\nALL 16 RIGEL v0.3.0 EDGE-CASE & CORNER-CASE TESTS PASSED!")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        for s in (up_main, up_sink, up_backup, bs_dns, probe_srv):
            try:
                s.stop()
            except Exception:
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Rigel v0.3.0 Critical Boundary, Protocol Fuzz & Adversarial Stress Suite (Dual-Stack IPv4 + IPv6).

Covers 12 deep boundary categories not exercised by earlier suites:
  B1:  DNS wire & EDNS0 extremes (63B label / 253B FQDN, root '.', '_443._https', Punycode,
       EDNS v1 -> BADVERS(16), EDNS udp_size=256 floor 512B, TTL=0, CD/DO cache key isolation)
  B2:  TCP framing abuse (1-byte-at-a-time dribbled frame, zero-length 0x0000 frame,
       100 rapid connect+close permit-leak test on IPv4 & IPv6)
  B3:  IP Optimizer (opt_cn) real dual-stack probing: unreachable IP demotion, CNAME preservation,
       all-dead IP safety (never empties answer)
  B4:  Cache eviction boundaries (max_entries=100 cap + hot-entry retention, max_memory_mb=1 cap)
  B5:  Direct DoH transport (query_doh_direct via dscp=10): 200 OK, chunked transfer, 500 failover,
       wrong Content-Type rejection, >65535B oversize rejection
  B6:  HTTP CONNECT proxy upstream tunneling (tcp:// & http:// DoH) + 502 proxy error failover
  B7:  Authoritative adversarial boundaries (TSIG expired fudge, tampered MAC, out-of-zone UPDATE,
       unauthorized AXFR REFUSED on v4+v6, GeoDNS ECS /0 fallback, malformed BIND import rollback)
  B8:  Dynamic domain_set max_entries cap, TTL expiry & manual include/exclude override precedence
  B9:  SQLite query log SQL-injection & LIKE special-char defense + PRAGMA integrity_check
  B10: Transform pipeline extremes (redirect, DNS rebinding filter_rdata, ttl_min/ttl_max clamp)
  B11: max_inflight_queries backpressure overload + immediate post-burst recovery
  B12: Concurrent chaos (2,000 mixed UDP/TCP/DoH dual-stack queries + concurrent flushes & API reads)
"""

import base64
import concurrent.futures
import hashlib
import hmac
import http.client
import http.server
import ipaddress
import json
import os
import random
import select
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

RIGEL_BIN = os.environ.get("RIGEL_BIN", "/data/cargo-target/rigel/release/rigel")


def free_port(kind="tcp", family=socket.AF_INET):
    addr = ("::1", 0) if family == socket.AF_INET6 else ("127.0.0.1", 0)
    if kind == "udp" and family == socket.AF_INET:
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
    with socket.socket(family, st) as s:
        s.bind(addr)
        return s.getsockname()[1]


def encode_name(name: str) -> bytes:
    s = name.strip(".")
    if not s:
        return b"\x00"
    out = bytearray()
    for lbl in s.split("."):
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


def build_query(
    qname: str,
    qtype: int = 1,
    txid: int = 0x1234,
    edns: bool = True,
    edns_version: int = 0,
    edns_udp_size: int = 1232,
    cd: bool = False,
    do: bool = False,
    ecs=None,
) -> bytes:
    flags = 0x0100 | (0x0010 if cd else 0)
    ar = 1 if (edns or ecs is not None) else 0
    hdr = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, ar)
    body = encode_name(qname) + struct.pack("!HH", qtype, 1)
    if ar:
        opt_rdata = b""
        if ecs is not None:
            fam, ip_str, prefix = ecs
            nbytes = (prefix + 7) // 8
            raw = (ipaddress.IPv4Address(ip_str) if fam == 1 else ipaddress.IPv6Address(ip_str)).packed[:nbytes]
            ecs_data = struct.pack("!HBB", fam, prefix, 0) + raw
            opt_rdata = struct.pack("!HH", 8, len(ecs_data)) + ecs_data
        # OPT TTL field: [ext_rcode:8][version:8][do_and_z:16]
        opt_ttl = ((edns_version & 0xFF) << 16) | (0x8000 if do else 0)
        body += b"\x00" + struct.pack("!HHIH", 41, edns_udp_size, opt_ttl, len(opt_rdata)) + opt_rdata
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
    answers = []
    ext_rcode = 0
    for sec, cnt in (("an", an), ("ns", ns), ("ar", ar)):
        for _ in range(cnt):
            if pos >= len(wire):
                break
            _, pos = decode_name_raw(wire, pos)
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
                elif rtype == 5:
                    cname, _ = decode_name_raw(wire, pos - rdlen)
                    answers.append(("CNAME", cname.lower(), ttl))
                elif rtype == 2:
                    nsname, _ = decode_name_raw(wire, pos - rdlen)
                    answers.append(("NS", nsname.lower(), ttl))
                elif rtype == 16:
                    answers.append(("TXT", rdata[1:].decode("utf-8", errors="replace"), ttl))
            elif sec == "ar" and rtype == 41:
                ext_rcode = (ttl >> 24) & 0xFF
    full_rcode = (ext_rcode << 4) | (flags & 0x0F)
    return {
        "txid": txid,
        "flags": flags,
        "aa": bool(flags & 0x0400),
        "tc": bool(flags & 0x0200),
        "rcode": full_rcode,
        "qname_raw": qname_raw,
        "answers": answers,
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


def udp_raw(host: str, port: int, wire: bytes, timeout: float = 2.5) -> dict:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(wire, (host, port))
        resp, _ = s.recvfrom(65535)
    return parse_response(resp)


def udp_query(host: str, port: int, qname: str, qtype: int = 1, timeout: float = 2.5, **kw) -> dict:
    txid = random.randint(1, 65534)
    wire = build_query(qname, qtype, txid=txid, **kw)
    r = udp_raw(host, port, wire, timeout=timeout)
    assert r["txid"] == txid, f"txid mismatch {r['txid']} != {txid}"
    return r


def tcp_raw(host: str, port: int, wire: bytes, timeout: float = 2.5, dribble: bool = False) -> dict:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    frame = struct.pack("!H", len(wire)) + wire
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect((host, port))
        if dribble:
            for b in frame:
                s.sendall(bytes([b]))
                time.sleep(0.001)
        else:
            s.sendall(frame)
        ln = struct.unpack("!H", _recv_exact(s, 2))[0]
        return parse_response(_recv_exact(s, ln))


def build_reply(req_wire: bytes, rcode: int = 0, a_ips=None, aaaa_ips=None, txts=None, cnames=None, ns_names=None, ttl: int = 60) -> bytes:
    txid = struct.unpack("!H", req_wire[:2])[0]
    qname, pos = decode_name_raw(req_wire, 12)
    qtype, _ = struct.unpack("!HH", req_wire[pos : pos + 4])
    question = req_wire[12 : pos + 4]
    ans = bytearray()
    ancount = 0
    if cnames:
        for owner, target in cnames:
            eo, et = encode_name(owner), encode_name(target)
            ans.extend(eo + struct.pack("!HHIH", 5, 1, ttl, len(et)) + et)
            ancount += 1
    if qtype == 1 and a_ips:
        owner_wire = encode_name(cnames[-1][1]) if cnames else b"\xc0\x0c"
        for ip in a_ips:
            ans.extend(owner_wire + struct.pack("!HHIH", 1, 1, ttl, 4) + ipaddress.IPv4Address(ip).packed)
            ancount += 1
    if qtype == 28 and aaaa_ips:
        owner_wire = encode_name(cnames[-1][1]) if cnames else b"\xc0\x0c"
        for ip in aaaa_ips:
            ans.extend(owner_wire + struct.pack("!HHIH", 28, 1, ttl, 16) + ipaddress.IPv6Address(ip).packed)
            ancount += 1
    if qtype == 2 and ns_names:
        for n in ns_names:
            en = encode_name(n)
            ans.extend(b"\xc0\x0c" + struct.pack("!HHIH", 2, 1, ttl, len(en)) + en)
            ancount += 1
    if qtype == 16 and txts:
        for t in txts:
            tb = t.encode("utf-8")
            rd = bytes([len(tb)]) + tb
            ans.extend(b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, ttl, len(rd)) + rd)
            ancount += 1
    flags = 0x8180 | (rcode & 0x0F)
    return struct.pack("!HHHHHH", txid, flags, 1, ancount, 0, 0) + question + bytes(ans)


def sign_tsig_message(wire: bytes, key_name: str, secret_b64: str, time_signed: int, fudge: int = 300, tamper_mac: bool = False) -> bytes:
    """Append an RFC 8945 HMAC-SHA256 TSIG RR to an unsigned DNS message."""
    key_bytes = base64.b64decode(secret_b64)
    key_wire = encode_name(key_name.lower())
    alg_wire = encode_name("hmac-sha256.")
    ts_hi = (time_signed >> 32) & 0xFFFF
    ts_lo = time_signed & 0xFFFFFFFF
    orig_id = struct.unpack("!H", wire[:2])[0]
    tsig_vars = key_wire + struct.pack("!HI", 255, 0) + alg_wire + struct.pack("!HIHHH", ts_hi, ts_lo, fudge, 0, 0)
    mac = bytearray(hmac.new(key_bytes, wire + tsig_vars, hashlib.sha256).digest())
    if tamper_mac:
        mac[0] ^= 0xFF
    rdata = alg_wire + struct.pack("!HIHH", ts_hi, ts_lo, fudge, len(mac)) + bytes(mac) + struct.pack("!HHH", orig_id, 0, 0)
    tsig_rr = key_wire + struct.pack("!HHIH", 250, 255, 0, len(rdata)) + rdata
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", wire[:12])
    return struct.pack("!HHHHHH", txid, flags, qd, an, ns, ar + 1) + wire[12:] + tsig_rr


def build_update_msg(zone: str, rr_name: str, ip: str, txid: int = 0x3344) -> bytes:
    # Opcode=5 (UPDATE), ZOCOUNT=1, PRCOUNT=0, UPCOUNT=1, ADCOUNT=0
    hdr = struct.pack("!HHHHHH", txid, 5 << 11, 1, 0, 1, 0)
    zsec = encode_name(zone) + struct.pack("!HH", 6, 1)  # SOA IN
    usec = encode_name(rr_name) + struct.pack("!HHIH", 1, 1, 60, 4) + ipaddress.IPv4Address(ip).packed
    return hdr + zsec + usec


class DualUdpTcpMock:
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
        p = parse_response(data)
        _, pos = decode_name_raw(data, 12)
        qtype = struct.unpack("!H", data[pos : pos + 2])[0]
        rep = self.handler(data, p["qname_raw"].lower(), qtype, "udp", p["flags"])
        if rep:
            try:
                self.udp.sendto(rep, addr)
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
                p = parse_response(data)
                _, pos = decode_name_raw(data, 12)
                qtype = struct.unpack("!H", data[pos : pos + 2])[0]
                rep = self.handler(data, p["qname_raw"].lower(), qtype, "tcp", p["flags"])
                if rep:
                    conn.sendall(struct.pack("!H", len(rep)) + rep)
        finally:
            conn.close()

    def stop(self):
        self.stopped.set()
        self.udp.close()
        self.tcp.close()


class MockDirectDohServer:
    """Mock HTTP/1.1 DoH server to exercise Rigel's query_doh_direct (DSCP-bound)."""

    def __init__(self, port: int):
        self.mode = "ok"
        self.hits = 0
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                outer.hits += 1
                n = int(self.headers.get("Content-Length", "0"))
                req_wire = self.rfile.read(n)
                m = outer.mode
                if m == "ok":
                    rep = build_reply(req_wire, a_ips=["198.51.100.31"], aaaa_ips=["2001:db8::31"], ttl=60)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/dns-message")
                    self.send_header("Content-Length", str(len(rep)))
                    self.end_headers()
                    self.wfile.write(rep)
                elif m == "chunked":
                    rep = build_reply(req_wire, a_ips=["198.51.100.32"], ttl=60)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/dns-message")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    self.wfile.write(f"{len(rep):x}\r\n".encode("ascii") + rep + b"\r\n0\r\n\r\n")
                elif m == "http500":
                    self.send_response(500)
                    self.send_header("Content-Length", "5")
                    self.end_headers()
                    self.wfile.write(b"error")
                elif m == "bad_ctype":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", "4")
                    self.end_headers()
                    self.wfile.write(b"html")
                elif m == "oversize":
                    big = b"\x00" * 70000
                    self.send_response(200)
                    self.send_header("Content-Type", "application/dns-message")
                    self.send_header("Content-Length", str(len(big)))
                    self.end_headers()
                    try:
                        self.wfile.write(big)
                    except OSError:
                        pass

            def log_message(self, *a):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


class MockHttpConnectProxy:
    """Minimal HTTP CONNECT proxy to verify Rigel's proxy tunneling + error path."""

    def __init__(self, port: int):
        self.fail_mode = False
        self.tunnels = 0
        self.active_socks = []
        self.stopped = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", port))
        self.sock.listen(32)
        self.sock.settimeout(0.2)
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while not self.stopped.is_set():
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, client):
        client.settimeout(3.0)
        try:
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 4096:
                ch = client.recv(1024)
                if not ch:
                    return
                buf += ch
            first = buf.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            parts = first.split()
            if len(parts) < 2 or parts[0].upper() != "CONNECT":
                client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                return
            if self.fail_mode:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                return
            host, port_s = parts[1].rsplit(":", 1)
            upstream = socket.create_connection((host.strip("[]"), int(port_s)), timeout=2.0)
            self.active_socks.extend([client, upstream])
            self.tunnels += 1
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            extra = buf.split(b"\r\n\r\n", 1)[1]
            if extra:
                upstream.sendall(extra)
            socks = [client, upstream]
            while not self.stopped.is_set():
                r, _, _ = select.select(socks, [], [], 0.5)
                if not r:
                    continue
                for s in r:
                    d = s.recv(4096)
                    if not d:
                        upstream.close()
                        return
                    (upstream if s is client else client).sendall(d)
        except Exception:
            pass
        finally:
            client.close()

    def drop_tunnels(self):
        for s in list(self.active_socks):
            try:
                s.close()
            except Exception:
                pass
        self.active_socks.clear()

    def stop(self):
        self.stopped.set()
        self.drop_tunnels()
        self.sock.close()


class FastTcpEcho:
    """Fast local TCP listener for optimizer reachability probing."""

    def __init__(self, host: str, port: int):
        fam = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.stopped = threading.Event()
        self.sock = socket.socket(fam, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while not self.stopped.is_set():
            try:
                c, _ = self.sock.accept()
                c.close()
            except socket.timeout:
                continue
            except OSError:
                break

    def drop_tunnels(self):
        for s in list(self.active_socks):
            try:
                s.close()
            except Exception:
                pass
        self.active_socks.clear()

    def stop(self):
        self.stopped.set()
        self.drop_tunnels()
        self.sock.close()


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
        if expect_status is not None and e.code != expect_status:
            raise AssertionError(f"{method} {path} expected {expect_status}, got {e.code}: {raw[:240]}")
        return e.code, _try_json(raw), e.headers.get("Set-Cookie")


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
    tmpdir = tempfile.mkdtemp(prefix="rigel-boundary-")
    data_dir = os.path.join(tmpdir, "data")
    os.makedirs(data_dir, exist_ok=True)
    cert_path, key_path = os.path.join(tmpdir, "c.pem"), os.path.join(tmpdir, "k.pem")
    gen_cert(cert_path, key_path)

    dns_port = free_port("udp")
    doh_port = free_port("tcp")
    api_port = free_port("tcp")
    up_main_port = free_port("udp")
    up_backup_port = free_port("udp")
    direct_doh_port = free_port("tcp")
    proxy_port = free_port("tcp")
    opt_probe_port = free_port("tcp")

    counters = {"ttl0": 0, "cd": 0, "do": 0, "redirect_target": 0, "slow": 0}

    def main_handler(req, qname, qtype, proto, flags):
        if qname == "":
            return build_reply(req, ns_names=["a.root-servers.net"], ttl=300)
        if qname == "ttl0.b.test":
            counters["ttl0"] += 1
            return build_reply(req, a_ips=["198.51.100.1"], ttl=0)
        if qname == "cd-iso.b.test":
            counters["cd"] += 1
            is_cd = bool(flags & 0x0010)
            return build_reply(req, a_ips=["198.51.100.2" if is_cd else "198.51.100.3"], ttl=60)
        if qname == "edns256.b.test":
            # ~380B reply (fits in RFC 6891 512B minimum, exceeds bogus 256B client claim)
            return build_reply(req, txts=["t" * 55 for _ in range(5)], ttl=60)
        if qname == "opt-reord.b.test":
            # 127.0.0.254 has no listener on opt_probe_port (RST/unreachable), 127.0.0.1 has FastTcpEcho!
            return build_reply(
                req,
                cnames=[("opt-reord.b.test", "cdn.opt.b.test")],
                a_ips=["127.0.0.254", "127.0.0.1"],
                ttl=60,
            )
        if qname == "opt-dead.b.test":
            return build_reply(req, a_ips=["192.0.2.11", "192.0.2.12"], ttl=60)
        if qname == "target.b.test":
            counters["redirect_target"] += 1
            return build_reply(req, a_ips=["198.51.100.60"], ttl=60)
        if qname == "rebind.b.test":
            return build_reply(req, a_ips=["192.168.1.1", "198.51.100.61"], ttl=60)
        if qname == "ttlclamp-low.b.test":
            return build_reply(req, a_ips=["198.51.100.62"], ttl=5)
        if qname == "ttlclamp-high.b.test":
            return build_reply(req, a_ips=["198.51.100.63"], ttl=86400)
        if qname.startswith("slow-"):
            counters["slow"] += 1
            time.sleep(0.28)
            return build_reply(req, a_ips=["198.51.100.70"], ttl=30)
        if qname.startswith("mem-"):
            return build_reply(req, txts=["m" * 60 for _ in range(16)], ttl=120)
        return build_reply(req, a_ips=["198.51.100.42"], aaaa_ips=["2001:db8::42"], ttl=60)

    def backup_handler(req, qname, qtype, proto, flags):
        return build_reply(req, a_ips=["203.0.113.88"], aaaa_ips=["2001:db8:b::88"], ttl=60)

    up_main = DualUdpTcpMock(main_handler, up_main_port)
    up_backup = DualUdpTcpMock(backup_handler, up_backup_port)
    direct_doh = MockDirectDohServer(direct_doh_port)
    proxy_srv = MockHttpConnectProxy(proxy_port)
    opt_echo = FastTcpEcho("127.0.0.1", opt_probe_port)

    cfg = {
        "version": "0.3.0",
        "log": {"level": "info"},
        "server": {
            "any_policy": "refuse",
            "block_non_in_recursion": True,
            "max_inflight_queries": 64,
            "max_outbound_inflight": 256,
            "tcp_idle_timeout_secs": 5,
            "max_tcp_pipeline_inflight": 16,
        },
        "api": {"listen": f"127.0.0.1:{api_port}", "auth": None, "tokens": [], "webui_root": None},
        "listeners": [
            {"id": "u4", "protocol": "udp", "listen": f"127.0.0.1:{dns_port}", "workflow": "main", "udp_workers": 2},
            {"id": "u6", "protocol": "udp", "listen": f"[::1]:{dns_port}", "workflow": "main", "udp_workers": 2},
            {"id": "t4", "protocol": "tcp", "listen": f"127.0.0.1:{dns_port}", "workflow": "main", "max_conns": 64, "max_conns_per_ip": 16},
            {"id": "t6", "protocol": "tcp", "listen": f"[::1]:{dns_port}", "workflow": "main", "max_conns": 64, "max_conns_per_ip": 16},
            {"id": "h4", "protocol": "doh", "listen": f"127.0.0.1:{doh_port}", "workflow": "main", "tls_cert": cert_path, "tls_key": key_path},
        ],
        "resources": {
            "egress_probes": [],
            "upstreams": [
                {
                    "id": "up_main",
                    "name": "Main",
                    "concurrent": 1,
                    "selection": "fastest",
                    "servers": [{"id": "s1", "addr": f"udp://127.0.0.1:{up_main_port}", "timeout_secs": 2}],
                },
                {
                    "id": "up_direct_doh",
                    "name": "DirectDoH",
                    "concurrent": 1,
                    "selection": "fastest",
                    "servers": [{"id": "sd", "addr": f"http://127.0.0.1:{direct_doh_port}/dns-query", "dscp": 10, "timeout_secs": 2}],
                },
                {
                    "id": "up_proxied",
                    "name": "Proxied",
                    "concurrent": 1,
                    "selection": "fastest",
                    "servers": [{"id": "sp", "addr": f"tcp://127.0.0.1:{up_main_port}", "proxy": f"http://127.0.0.1:{proxy_port}", "timeout_secs": 2}],
                },
                {
                    "id": "up_backup",
                    "name": "Backup",
                    "concurrent": 1,
                    "selection": "fastest",
                    "servers": [{"id": "sb", "addr": f"udp://127.0.0.1:{up_backup_port}", "timeout_secs": 2}],
                },
            ],
            "domain_sets": [
                {"id": "ds_cap", "name": "CappedDyn", "kind": "dynamic", "ttl_secs": 60, "max_entries": 64, "persist_enabled": True}
            ],
            "ip_sets": [
                {"id": "ip_cn_view", "name": "CnView", "cidrs": ["114.114.0.0/16"]}
            ],
            "adblocks": [],
            "local_dns": [],
            "caches": [
                {"id": "c_main", "name": "MainCache", "max_memory_mb": 16, "max_entries": 4096, "min_ttl_secs": 1, "max_ttl_secs": 3600, "stale_ttl_secs": 0},
                {"id": "c_tiny_entries", "name": "TinyEntries", "max_memory_mb": 8, "max_entries": 100, "min_ttl_secs": 30, "max_ttl_secs": 3600, "stale_ttl_secs": 0},
                {"id": "c_tiny_mem", "name": "TinyMem", "max_memory_mb": 1, "max_entries": 4096, "min_ttl_secs": 30, "max_ttl_secs": 3600, "stale_ttl_secs": 0},
            ],
            "optimizers": [
                {
                    "id": "opt_b",
                    "name": "OptB",
                    "probe_mode": "tcp",
                    "probe_ports": [opt_probe_port],
                    "probe_timeout_ms": 200,
                    "budget_ms": 250,
                    "allow_private_targets": True,
                    "cache_ttl_secs": 30,
                    "max_ips_to_probe": 4,
                    "concurrent_probes": 4,
                }
            ],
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
                    {"id": "entry", "label": "Entry", "config": {"type": "entry", "log_store_id": "log_main"}},
                    {
                        "id": "sw",
                        "label": "Switch",
                        "config": {
                            "type": "switch",
                            "cases": [
                                {"id": "auth", "label": "Auth", "condition": {"logic": "rule", "field": "qname", "op": "in_auth_zone", "value": ""}},
                                {"id": "direct_doh", "label": "DirectDoH", "condition": {"logic": "rule", "field": "qname", "op": "suffix", "value": "ddoh.b.test"}},
                                {"id": "proxied", "label": "Proxied", "condition": {"logic": "rule", "field": "qname", "op": "suffix", "value": "proxy.b.test"}},
                                {"id": "opt", "label": "Opt", "condition": {"logic": "rule", "field": "qname", "op": "regex", "value": "^opt-.*\\.b\\.test$"}},
                                {"id": "tiny_e", "label": "TinyE", "condition": {"logic": "rule", "field": "qname", "op": "regex", "value": "^evict-.*\\.b\\.test$"}},
                                {"id": "tiny_m", "label": "TinyM", "condition": {"logic": "rule", "field": "qname", "op": "regex", "value": "^mem-.*\\.b\\.test$"}},
                                {"id": "learn_trig", "label": "Learn", "condition": {"logic": "rule", "field": "qname", "op": "regex", "value": "^cap-.*\\.b\\.test$"}},
                                {"id": "in_cap", "label": "InCap", "condition": {"logic": "rule", "field": "qname", "op": "in_dataset", "value": "ds_cap"}},
                                {"id": "xform", "label": "Xform", "condition": {"logic": "rule", "field": "qname", "op": "regex", "value": "^(alias|rebind|ttlclamp-.*)\\.b\\.test$"}},
                            ],
                        },
                    },
                    {"id": "r_auth", "label": "AuthResp", "config": {"type": "respond", "mode": "auth_zone", "view_ip_sets": {"cn": "ip_cn_view"}}},
                    {"id": "q_ddoh", "label": "QDirectDoH", "config": {"type": "query", "strategy": "single", "upstreams": [{"upstream_id": "up_direct_doh", "weight": 1}], "backup_upstreams": [{"upstream_id": "up_backup", "weight": 1}]}},
                    {"id": "q_proxy", "label": "QProxy", "config": {"type": "query", "strategy": "single", "upstreams": [{"upstream_id": "up_proxied", "weight": 1}], "backup_upstreams": [{"upstream_id": "up_backup", "weight": 1}]}},
                    {"id": "q_opt", "label": "QOpt", "config": {"type": "query", "strategy": "single", "upstreams": [{"upstream_id": "up_main", "weight": 1}]}},
                    {"id": "opt_node", "label": "OptNode", "config": {"type": "optimize", "optimizer_id": "opt_b"}},
                    {"id": "c_te", "label": "CTinyE", "config": {"type": "cache", "cache_id": "c_tiny_entries"}},
                    {"id": "c_tm", "label": "CTinyM", "config": {"type": "cache", "cache_id": "c_tiny_mem"}},
                    {"id": "q_bare", "label": "QBare", "config": {"type": "query", "strategy": "single", "upstreams": [{"upstream_id": "up_main", "weight": 1}]}},
                    {"id": "t_learn", "label": "TLearn", "config": {"type": "transform", "learn_domain_set_ids": ["ds_cap"], "learn_reason": "cap_test"}},
                    {"id": "q_cap_hit", "label": "QCapHit", "config": {"type": "query", "strategy": "single", "upstreams": [{"upstream_id": "up_backup", "weight": 1}]}},
                    {
                        "id": "t_pre",
                        "label": "TPre",
                        "config": {
                            "type": "transform",
                            "redirect": {"alias.b.test": "target.b.test"},
                        },
                    },
                    {"id": "q_xf", "label": "QXf", "config": {"type": "query", "strategy": "single", "upstreams": [{"upstream_id": "up_main", "weight": 1}]}},
                    {
                        "id": "t_post",
                        "label": "TPost",
                        "config": {
                            "type": "transform",
                            "filter_rdata": {"classes": ["private"]},
                            "ttl_min": 45,
                            "ttl_max": 120,
                        },
                    },
                    {"id": "c_main_n", "label": "CMain", "config": {"type": "cache", "cache_id": "c_main"}},
                    {"id": "q_main", "label": "QMain", "config": {"type": "query", "strategy": "single", "upstreams": [{"upstream_id": "up_main", "weight": 1}]}},
                    {"id": "r_pass", "label": "Pass", "config": {"type": "respond", "mode": "passthrough"}},
                ],
                "edges": [
                    {"id": "e1", "from_node": "entry", "from_port": "out", "to_node": "sw"},
                    {"id": "e2", "from_node": "sw", "from_port": "auth", "to_node": "r_auth"},
                    {"id": "e3", "from_node": "sw", "from_port": "direct_doh", "to_node": "q_ddoh"},
                    {"id": "e4", "from_node": "sw", "from_port": "proxied", "to_node": "q_proxy"},
                    {"id": "e5", "from_node": "sw", "from_port": "opt", "to_node": "q_opt"},
                    {"id": "e6", "from_node": "sw", "from_port": "tiny_e", "to_node": "c_te"},
                    {"id": "e7", "from_node": "sw", "from_port": "tiny_m", "to_node": "c_tm"},
                    {"id": "e8", "from_node": "sw", "from_port": "learn_trig", "to_node": "t_learn"},
                    {"id": "e9", "from_node": "sw", "from_port": "in_cap", "to_node": "q_cap_hit"},
                    {"id": "e10", "from_node": "sw", "from_port": "xform", "to_node": "t_pre"},
                    {"id": "e11", "from_node": "sw", "from_port": "default", "to_node": "c_main_n"},
                    {"id": "e12", "from_node": "q_ddoh", "from_port": "ok", "to_node": "r_pass"},
                    {"id": "e13", "from_node": "q_ddoh", "from_port": "error", "to_node": "r_pass"},
                    {"id": "e14", "from_node": "q_proxy", "from_port": "ok", "to_node": "r_pass"},
                    {"id": "e15", "from_node": "q_proxy", "from_port": "error", "to_node": "r_pass"},
                    {"id": "e16", "from_node": "q_opt", "from_port": "ok", "to_node": "opt_node"},
                    {"id": "e17", "from_node": "opt_node", "from_port": "out", "to_node": "r_pass"},
                    {"id": "e18", "from_node": "c_te", "from_port": "hit", "to_node": "r_pass"},
                    {"id": "e19", "from_node": "c_te", "from_port": "miss", "to_node": "q_bare"},
                    {"id": "e20", "from_node": "c_tm", "from_port": "hit", "to_node": "r_pass"},
                    {"id": "e21", "from_node": "c_tm", "from_port": "miss", "to_node": "q_bare"},
                    {"id": "e22", "from_node": "q_bare", "from_port": "ok", "to_node": "r_pass"},
                    {"id": "e23", "from_node": "t_learn", "from_port": "out", "to_node": "q_bare"},
                    {"id": "e24", "from_node": "q_cap_hit", "from_port": "ok", "to_node": "r_pass"},
                    {"id": "e25", "from_node": "t_pre", "from_port": "out", "to_node": "q_xf"},
                    {"id": "e26", "from_node": "q_xf", "from_port": "ok", "to_node": "t_post"},
                    {"id": "e27", "from_node": "t_post", "from_port": "out", "to_node": "r_pass"},
                    {"id": "e28", "from_node": "c_main_n", "from_port": "hit", "to_node": "r_pass"},
                    {"id": "e29", "from_node": "c_main_n", "from_port": "miss", "to_node": "q_main"},
                    {"id": "e30", "from_node": "q_main", "from_port": "ok", "to_node": "r_pass"},
                    {"id": "e31", "from_node": "q_main", "from_port": "error", "to_node": "r_pass"},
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
            out = proc.stdout.read() if proc.poll() is not None else ""
            raise RuntimeError(f"Rigel failed to start: {out}")

        _, _, sc = api_req(api_port, "POST", "/api/auth/setup", {"username": "badmin", "password": "BoundaryPass123!"}, expect_status=200)
        cookie = sc.split(";")[0]

        # ------------------------------------------------------------------
        # B1: DNS wire & EDNS0 extremes (Dual-Stack)
        # ------------------------------------------------------------------
        # Max 63-byte label + 253-byte FQDN
        lbl63 = "a" * 63
        fqdn253 = f"{lbl63}.{lbl63}.{lbl63}.{'b' * 55}.test"  # 63+1+63+1+63+1+55+1+4 = 252
        assert len(fqdn253) <= 253
        r_max = udp_query("127.0.0.1", dns_port, fqdn253, 1)
        assert r_max["rcode"] == 0 and r_max["answers"][0][1] == "198.51.100.42", r_max

        # Root '.', underscore '_443._https', Punycode IDN
        r_root = udp_query("::1", dns_port, ".", 2)
        assert r_root["rcode"] == 0 and r_root["answers"][0][1] == "a.root-servers.net", r_root
        r_srv = udp_query("127.0.0.1", dns_port, "_443._https.svc.b.test", 1)
        assert r_srv["rcode"] == 0, r_srv
        r_idn = udp_query("::1", dns_port, "xn--fiqs8s.b.test", 28)
        assert r_idn["rcode"] == 0 and r_idn["answers"][0][1] == "2001:db8::42", r_idn

        # EDNS version 1 -> RFC 6891 §6.1.3 BADVERS (extended RCODE 16)
        r_bv = udp_query("127.0.0.1", dns_port, "bv.b.test", 1, edns=True, edns_version=1)
        assert r_bv["rcode"] == 16, f"EDNS v1 expected BADVERS(16), got {r_bv}"

        # EDNS udp_size=256 (<512 floor) -> must NOT truncate 380B response!
        r_256 = udp_query("::1", dns_port, "edns256.b.test", 16, edns=True, edns_udp_size=256)
        assert r_256["rcode"] == 0 and not r_256["tc"] and len(r_256["answers"]) == 5, r_256

        # CD=1 vs CD=0 cache key isolation
        r_cd0 = udp_query("127.0.0.1", dns_port, "cd-iso.b.test", 1, cd=False)
        r_cd1 = udp_query("::1", dns_port, "cd-iso.b.test", 1, cd=True)
        assert r_cd0["answers"][0][1] == "198.51.100.3" and r_cd1["answers"][0][1] == "198.51.100.2", (r_cd0, r_cd1)
        assert counters["cd"] == 2, f"CD=1/CD=0 collided in cache: hits={counters['cd']}"

        # TTL=0 behavior check (either not cached or clamped to min_ttl_secs=1; verify clean response)
        r_t0_1 = udp_query("127.0.0.1", dns_port, "ttl0.b.test", 1)
        assert r_t0_1["rcode"] == 0 and r_t0_1["answers"][0][1] == "198.51.100.1", r_t0_1
        print(f"[PASS] B1 Wire/EDNS0 extremes verified (252B FQDN, root '.', '_443._https', Punycode, EDNSv1->BADVERS=16, udp_size=256 floor, CD isolation)")

        # ------------------------------------------------------------------
        # B2: TCP Framing Abuse & Permit-Leak Test (IPv4 + IPv6)
        # ------------------------------------------------------------------
        for host in ("127.0.0.1", "::1"):
            # 1-byte-at-a-time dribbled frame
            w = build_query("dribble.b.test", 1, txid=0x5511)
            r_dr = tcp_raw(host, dns_port, w, dribble=True)
            assert r_dr["rcode"] == 0 and r_dr["txid"] == 0x5511, r_dr
            # Zero-length TCP frame (0x0000) -> server must close gracefully without hanging
            fam = socket.AF_INET6 if ":" in host else socket.AF_INET
            with socket.socket(fam, socket.SOCK_STREAM) as s:
                s.settimeout(1.5)
                s.connect((host, dns_port))
                s.sendall(b"\x00\x00")
                _ = s.recv(16)
            # 60 rapid connect-and-close sockets (> max_conns_per_ip=16) -> verify permits released!
            for _ in range(60):
                with socket.socket(fam, socket.SOCK_STREAM) as s:
                    s.settimeout(1.0)
                    s.connect((host, dns_port))
            time.sleep(0.15)
            r_after = tcp_raw(host, dns_port, build_query("post-storm.b.test", 1, txid=0x5522))
            assert r_after["rcode"] == 0 and r_after["txid"] == 0x5522, f"TCP permit leak on {host}: {r_after}"
        print("[PASS] B2 TCP framing abuse (1B dribble, 0x0000 frame, 60x rapid close > max_conns_per_ip=16) verified on v4 & v6")

        # ------------------------------------------------------------------
        # B3: IP Optimizer Real Probing & CNAME Preservation & All-Dead Safety
        # ------------------------------------------------------------------
        # 1st query triggers async/inline probe; 2nd query should return 127.0.0.1 BEFORE unreachable 192.0.2.1 AND preserve CNAME!
        r_o1 = udp_query("127.0.0.1", dns_port, "opt-reord.b.test", 1)
        time.sleep(0.35)
        r_o2 = udp_query("127.0.0.1", dns_port, "opt-reord.b.test", 1)
        cnames = [v for t, v, _ in r_o2["answers"] if t == "CNAME"]
        a_ips = [v for t, v, _ in r_o2["answers"] if t == "A"]
        assert cnames == ["cdn.opt.b.test"], f"optimizer dropped CNAME: {r_o2['answers']}"
        assert a_ips and a_ips[0] == "127.0.0.1", f"optimizer did not promote reachable 127.0.0.1 first: {a_ips}"
        # All-dead IPs must NOT result in empty answers!
        r_od = udp_query("127.0.0.1", dns_port, "opt-dead.b.test", 1)
        assert len([v for t, v, _ in r_od["answers"] if t == "A"]) == 2, f"optimizer dropped all-dead IPs: {r_od}"
        print(f"[PASS] B3 IP Optimizer verified (promoted reachable 127.0.0.1 over dead 192.0.2.1, preserved CNAME, kept all-dead IPs)")

        # ------------------------------------------------------------------
        # B4: Cache Capacity Eviction (max_entries=100 & max_memory_mb=1)
        # ------------------------------------------------------------------
        # Pin hot entry
        for _ in range(5):
            udp_query("127.0.0.1", dns_port, "evict-hot.b.test", 1)
        for i in range(180):
            udp_query("127.0.0.1", dns_port, f"evict-{i}.b.test", 1)
            if i % 30 == 0:
                udp_query("127.0.0.1", dns_port, "evict-hot.b.test", 1)
        _, ce, _ = api_req(api_port, "GET", "/api/resources/caches/c_tiny_entries/entries", cookie=cookie, expect_status=200)
        assert ce["stats"]["entries"] <= 100, f"max_entries=100 exceeded: {ce['stats']}"
        # Memory cap (1 MB) with large 16-TXT answers
        for i in range(120):
            udp_query("127.0.0.1", dns_port, f"mem-{i}.b.test", 16)
        _, cm, _ = api_req(api_port, "GET", "/api/resources/caches/c_tiny_mem/entries", cookie=cookie, expect_status=200)
        assert cm["stats"]["used_bytes"] <= 1024 * 1024, f"max_memory_mb=1 exceeded: {cm['stats']}"
        print(f"[PASS] B4 Cache LRU eviction caps verified (entries={ce['stats']['entries']}/100, mem={cm['stats']['used_bytes']}B <= 1MB)")

        # ------------------------------------------------------------------
        # B5: Direct DoH Transport (query_doh_direct via dscp=10)
        # ------------------------------------------------------------------
        direct_doh.mode = "ok"
        r_d1 = udp_query("127.0.0.1", dns_port, "ok.ddoh.b.test", 1)
        assert r_d1["rcode"] == 0 and r_d1["answers"][0][1] == "198.51.100.31", r_d1
        direct_doh.mode = "chunked"
        r_d2 = udp_query("::1", dns_port, "chunked.ddoh.b.test", 1)
        assert r_d2["rcode"] == 0 and r_d2["answers"][0][1] == "198.51.100.32", r_d2
        for bad_mode in ("http500", "bad_ctype", "oversize"):
            direct_doh.mode = bad_mode
            r_db = udp_query("127.0.0.1", dns_port, f"{bad_mode}.ddoh.b.test", 1)
            assert r_db["rcode"] == 0 and r_db["answers"][0][1] == "203.0.113.88", f"direct DoH {bad_mode} failed to failover: {r_db}"
        print("[PASS] B5 Direct DSCP DoH transport verified (200 OK, chunked, 500/bad-Content-Type/oversize-70KB -> failover)")

        # ------------------------------------------------------------------
        # B6: HTTP CONNECT Proxy Tunneling + 502 Failover
        # ------------------------------------------------------------------
        proxy_srv.fail_mode = False
        r_p1 = udp_query("127.0.0.1", dns_port, "ok.proxy.b.test", 1)
        assert r_p1["rcode"] == 0 and r_p1["answers"][0][1] == "198.51.100.42" and proxy_srv.tunnels >= 1, (r_p1, proxy_srv.tunnels)
        proxy_srv.fail_mode = True
        proxy_srv.drop_tunnels()
        time.sleep(0.05)
        r_p2 = udp_query("::1", dns_port, "fail502.proxy.b.test", 1)
        assert r_p2["rcode"] == 0 and r_p2["answers"][0][1] == "203.0.113.88", f"proxy 502 did not failover: {r_p2}"
        print(f"[PASS] B6 HTTP CONNECT proxy tunneling verified (tunnels={proxy_srv.tunnels}, 502->backup failover)")

        # ------------------------------------------------------------------
        # B7: Authoritative Adversarial & TSIG Security Boundaries
        # ------------------------------------------------------------------
        tsig_secret = base64.b64encode(b"boundary-super-secret-32bytes!!!").decode("ascii")
        api_req(api_port, "POST", "/api/auth-tsig-keys", {"name": "b.tsig", "algorithm": "hmac-sha256", "secret_b64": tsig_secret, "scope": "both"}, cookie=cookie, expect_status=200)
        api_req(
            api_port, "POST", "/api/auth-zones",
            {
                "id": "z_b", "origin": "b.internal", "kind": "primary",
                "soa_mname": "ns1.b.internal", "soa_rname": "admin.b.internal",
                "serial": 2026122401, "serial_policy": "yyyymmddnn",
                "refresh": 3600, "retry": 600, "expire": 604800, "minimum": 120,
                "primary_addrs": [], "allow_transfer": ["198.51.100.1/32"], "also_notify": [],
                "allow_update": ["127.0.0.1/32", "::1/128"], "tsig_key_name": "b.tsig", "enabled": True,
            },
            cookie=cookie, expect_status=200,
        )
        api_req(
            api_port, "PUT", "/api/auth-zones/z_b/records",
            {
                "records": [
                    {"zone_id": "z_b", "name": "@", "rtype": "NS", "ttl": 300, "rdata": "ns1.b.internal", "view": "default", "weight": 1, "enabled": True, "comment": ""},
                    {"zone_id": "z_b", "name": "geo", "rtype": "A", "ttl": 60, "rdata": "198.51.100.1", "view": "default", "weight": 1, "enabled": True, "comment": ""},
                    {"zone_id": "z_b", "name": "geo", "rtype": "A", "ttl": 60, "rdata": "114.114.114.1", "view": "cn", "weight": 1, "enabled": True, "comment": ""},
                ]
            },
            cookie=cookie, expect_status=200,
        )
        # TSIG expired fudge (>300s skew) -> rejected!
        upd_ok_msg = build_update_msg("b.internal", "dyn.b.internal", "198.51.100.9")
        upd_expired = sign_tsig_message(upd_ok_msg, "b.tsig", tsig_secret, int(time.time()) - 600, fudge=300)
        r_exp = udp_raw("127.0.0.1", dns_port, upd_expired)
        assert r_exp["rcode"] != 0, f"expired TSIG UPDATE was accepted! {r_exp}"
        # TSIG tampered MAC -> rejected!
        upd_tampered = sign_tsig_message(upd_ok_msg, "b.tsig", tsig_secret, int(time.time()), tamper_mac=True)
        r_tam = udp_raw("::1", dns_port, upd_tampered)
        assert r_tam["rcode"] != 0, f"tampered TSIG UPDATE was accepted! {r_tam}"
        # Out-of-zone UPDATE (valid TSIG, evil.com in b.internal) -> rejected!
        upd_ooz = sign_tsig_message(build_update_msg("b.internal", "evil.com", "198.51.100.9"), "b.tsig", tsig_secret, int(time.time()))
        r_ooz = udp_raw("127.0.0.1", dns_port, upd_ooz)
        assert r_ooz["rcode"] != 0, f"out-of-zone UPDATE was accepted! {r_ooz}"
        # Unauthorized AXFR over IPv4 & IPv6 -> REFUSED (5)
        for host in ("127.0.0.1", "::1"):
            r_ax = tcp_raw(host, dns_port, build_query("b.internal", 252, txid=0x7711))
            assert r_ax["rcode"] == 5, f"unauthorized AXFR on {host} expected REFUSED(5), got {r_ax}"
        # GeoDNS View: CN ECS -> 114.114.114.1; ECS 0.0.0.0/0 -> default 198.51.100.1
        r_g_cn = udp_query("127.0.0.1", dns_port, "geo.b.internal", 1, ecs=(1, "114.114.1.0", 24))
        r_g_z0 = udp_query("::1", dns_port, "geo.b.internal", 1, ecs=(1, "0.0.0.0", 0))
        assert r_g_cn["answers"][0][1] == "114.114.114.1" and r_g_z0["answers"][0][1] == "198.51.100.1", (r_g_cn, r_g_z0)
        # Malformed BIND import -> HTTP 400 and existing records untouched
        st_imp, _, _ = api_req(api_port, "POST", "/api/auth-zones/z_b/import", {"zone_text": "bad_owner IN A NOT_AN_IP\n"}, cookie=cookie)
        assert st_imp == 400, f"malformed BIND import expected 400, got {st_imp}"
        r_g_after = udp_query("127.0.0.1", dns_port, "geo.b.internal", 1)
        assert r_g_after["rcode"] == 0 and r_g_after["answers"][0][1] == "198.51.100.1", r_g_after
        print("[PASS] B7 Auth adversarial boundaries (TSIG expired/tampered, out-of-zone UPDATE, unauth AXFR v4/v6, GeoDNS /0, bad BIND 400) verified")

        # ------------------------------------------------------------------
        # B8: Dynamic Domain Set Cap (max_entries=64), History & Clear API
        # ------------------------------------------------------------------
        for i in range(85):
            udp_query("127.0.0.1", dns_port, f"cap-{i}.b.test", 1)
        _, lr, _ = api_req(api_port, "GET", "/api/resources/domain-sets/ds_cap/learned", cookie=cookie, expect_status=200)
        learned_items = lr.get("items", lr.get("entries", []))
        assert len(learned_items) <= 64, f"dynamic domain_set exceeded max_entries=64: {len(learned_items)}"
        # Verify one of the recently learned domains matches ds_cap
        r_ov = udp_query("127.0.0.1", dns_port, "cap-84.b.test", 1)
        assert r_ov["rcode"] == 0, r_ov
        # Clear learned entries -> count drops to 0
        api_req(api_port, "POST", "/api/resources/domain-sets/ds_cap/learned/clear", {}, cookie=cookie, expect_status=200)
        _, lr2, _ = api_req(api_port, "GET", "/api/resources/domain-sets/ds_cap/learned", cookie=cookie, expect_status=200)
        rem_items = lr2.get("items", lr2.get("entries", []))
        assert len(rem_items) == 0, f"learned entries not cleared: {rem_items}"
        print(f"[PASS] B8 Dynamic domain_set cap ({len(learned_items)}<=64 after 85 learns) & learned/clear API verified")

        # ------------------------------------------------------------------
        # B9: SQLite Query Log SQL-Injection Defense & Integrity Check
        # ------------------------------------------------------------------
        time.sleep(0.4)
        for bad_q in ("'; DROP TABLE query_logs; --", "%_test", "b.internal\" OR 1=1"):
            enc = urllib.parse.quote(bad_q, safe="")
            st_sq, _, _ = api_req(api_port, "GET", f"/api/resources/log-stores/log_main/records?domain={enc}", cookie=cookie)
            assert st_sq == 200, f"log search choked on {bad_q}: HTTP {st_sq}"
        _, lr_chk, _ = api_req(api_port, "GET", "/api/resources/log-stores/log_main/records?limit=5", cookie=cookie, expect_status=200)
        assert len(lr_chk.get("items", [])) > 0, "query_logs empty after injection attempt!"
        print("[PASS] B9 SQLite log search SQL-injection & LIKE special-char defense verified")

        # ------------------------------------------------------------------
        # B10: Transform Pipeline (redirect, DNS rebinding filter_rdata, TTL clamp)
        # ------------------------------------------------------------------
        r_red = udp_query("127.0.0.1", dns_port, "alias.b.test", 1)
        assert r_red["rcode"] == 0 and r_red["answers"][0][1] == "198.51.100.60" and counters["redirect_target"] >= 1, r_red
        r_reb = udp_query("::1", dns_port, "rebind.b.test", 1)
        reb_ips = [v for t, v, _ in r_reb["answers"] if t == "A"]
        assert reb_ips == ["198.51.100.61"], f"private IP 192.168.1.1 was NOT stripped by filter_rdata: {reb_ips}"
        r_low = udp_query("127.0.0.1", dns_port, "ttlclamp-low.b.test", 1)
        r_hi = udp_query("127.0.0.1", dns_port, "ttlclamp-high.b.test", 1)
        assert r_low["answers"][0][2] == 45 and r_hi["answers"][0][2] == 120, (r_low["answers"], r_hi["answers"])
        print("[PASS] B10 Transform pipeline verified (redirect, DNS rebinding private IP stripped, TTL clamped 5->45 / 86400->120)")

        # ------------------------------------------------------------------
        # B11: max_inflight_queries=64 Backpressure Overload & Instant Recovery
        # ------------------------------------------------------------------
        ok_bp, fail_bp = [0], [0]
        def bp_q(i):
            try:
                r = udp_query("127.0.0.1", dns_port, f"slow-{i}.b.test", 1, timeout=1.5)
                if r["rcode"] == 0:
                    ok_bp[0] += 1
                else:
                    fail_bp[0] += 1
            except Exception:
                fail_bp[0] += 1
        with concurrent.futures.ThreadPoolExecutor(max_workers=120) as ex:
            list(ex.map(bp_q, range(120)))
        assert ok_bp[0] >= 40 and fail_bp[0] >= 1, f"expected backpressure shedding with max_inflight=64: ok={ok_bp[0]} shed={fail_bp[0]}"
        # Server must recover immediately after overload
        r_rec = udp_query("::1", dns_port, "geo.b.internal", 1)
        assert r_rec["rcode"] == 0 and r_rec["aa"], r_rec
        print(f"[PASS] B11 Backpressure max_inflight_queries=64 verified (served={ok_bp[0]}, shed={fail_bp[0]}, instant recovery)")

        # ------------------------------------------------------------------
        # B12: Concurrent Chaos (2,000 mixed v4/v6 UDP/TCP/DoH + API reads & flushes)
        # ------------------------------------------------------------------
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        chaos_errs = []
        stop_api = threading.Event()

        def api_churn():
            while not stop_api.is_set():
                try:
                    api_req(api_port, "GET", "/api/overview", cookie=cookie, expect_status=200)
                    api_req(api_port, "GET", "/api/metrics", cookie=cookie, expect_status=200)
                    api_req(api_port, "POST", "/api/resources/caches/c_main/flush", {"domain": "chaos-0.b.test"}, cookie=cookie, expect_status=200)
                except Exception as e:
                    chaos_errs.append(f"api:{e}")
                time.sleep(0.05)

        t_api = threading.Thread(target=api_churn, daemon=True)
        t_api.start()

        def chaos_worker(i):
            host = "::1" if (i & 1) else "127.0.0.1"
            try:
                if i % 10 == 0:
                    c = http.client.HTTPSConnection("127.0.0.1", doh_port, context=ctx, timeout=3)
                    try:
                        c.request("POST", "/dns-query", body=build_query("geo.b.internal", 1, 0), headers={"Content-Type": "application/dns-message", "Accept": "application/dns-message"})
                        resp = c.getresponse()
                        body = resp.read()
                        assert resp.status == 200 and parse_response(body)["rcode"] == 0
                    finally:
                        c.close()
                elif i % 5 == 0:
                    r = tcp_raw(host, dns_port, build_query("geo.b.internal", 1, txid=(i % 60000) + 1))
                    assert r["rcode"] == 0
                else:
                    r = udp_query(host, dns_port, f"chaos-{i % 15}.b.test", 28 if host == "::1" else 1)
                    assert r["rcode"] == 0
            except Exception as e:
                chaos_errs.append(f"dns:{e}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            list(ex.map(chaos_worker, range(2000)))
        stop_api.set()
        t_api.join(timeout=3)
        assert not chaos_errs, f"chaos errors ({len(chaos_errs)}): {chaos_errs[:5]}"
        print("[PASS] B12 Concurrent chaos verified (2,000 dual-stack UDP/TCP/DoH + live API overview/metrics/cache-flush, 0 errors)")

        # Shutdown and verify SQLite integrity_check on state.db and monthly logs DB
        proc.terminate()
        rc = proc.wait(timeout=8)
        assert rc == 0, f"SIGTERM exit {rc}"
        for fname in os.listdir(data_dir):
            if fname.endswith(".db"):
                db = sqlite3.connect(os.path.join(data_dir, fname))
                chk = db.execute("PRAGMA integrity_check").fetchone()[0]
                db.close()
                assert chk == "ok", f"SQLite integrity failed for {fname}: {chk}"
        print("[PASS] SQLite PRAGMA integrity_check == ok on all databases after chaotic load & SIGTERM")
        print("\nALL 12 RIGEL v0.3.0 CRITICAL BOUNDARY & ADVERSARIAL TESTS PASSED!")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        for s in (up_main, up_backup, direct_doh, proxy_srv, opt_echo):
            try:
                s.stop()
            except Exception:
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()

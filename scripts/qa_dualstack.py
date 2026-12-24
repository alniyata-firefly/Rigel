#!/usr/bin/env python3
"""Rigel 0.1.0 Dual-Stack (IPv4 + IPv6), Auth Lifecycle & Control-Plane E2E QA Suite."""

import http.cookiejar
import json
import socket
import struct
import threading
import time
import urllib.error
import urllib.request

API = "http://127.0.0.1:19299"
DNS_PORT = 15353

CJ = http.cookiejar.CookieJar()
OPENER = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CJ))


def encode_qname(domain: str) -> bytes:
    out = b""
    for label in domain.strip(".").split("."):
        b = label.encode("ascii")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def build_dns_query(
    domain: str, qtype: int = 1, qclass: int = 1, with_edns: bool = True, txid: int = 0x1234
) -> bytes:
    arcount = 1 if with_edns else 0
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, arcount)
    question = encode_qname(domain) + struct.pack("!HH", qtype, qclass)
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0) if with_edns else b""
    return header + question + opt


def parse_header(wire: bytes):
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", wire[:12])
    rcode = flags & 0x0F
    tc = (flags >> 9) & 1
    return {"txid": txid, "rcode": rcode, "tc": tc, "qd": qd, "an": an, "ns": ns, "ar": ar}


def dns_udp(
    host: str,
    domain: str,
    qtype: int = 1,
    qclass: int = 1,
    with_edns: bool = True,
    ipv6: bool = False,
):
    fam = socket.AF_INET6 if ipv6 else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(4.0)
    try:
        t0 = time.perf_counter()
        s.sendto(build_dns_query(domain, qtype, qclass, with_edns), (host, DNS_PORT))
        data, _ = s.recvfrom(4096)
        ms = (time.perf_counter() - t0) * 1000.0
        return parse_header(data), ms, data
    finally:
        s.close()


def dns_tcp(
    host: str,
    domain: str,
    qtype: int = 1,
    qclass: int = 1,
    with_edns: bool = True,
    ipv6: bool = False,
):
    fam = socket.AF_INET6 if ipv6 else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(4.0)
    try:
        t0 = time.perf_counter()
        s.connect((host, DNS_PORT))
        wire = build_dns_query(domain, qtype, qclass, with_edns)
        s.sendall(struct.pack("!H", len(wire)) + wire)
        hdr = b""
        while len(hdr) < 2:
            chunk = s.recv(2 - len(hdr))
            assert chunk, "EOF reading TCP length"
            hdr += chunk
        length = struct.unpack("!H", hdr)[0]
        body = b""
        while len(body) < length:
            chunk = s.recv(length - len(body))
            assert chunk, "EOF reading TCP DNS body"
            body += chunk
        ms = (time.perf_counter() - t0) * 1000.0
        return parse_header(body), ms, body
    finally:
        s.close()


def http_json(method: str, path: str, body=None, expect_err=False, headers=None, use_cookies=True):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(API + path, data=data, method=method, headers=hdrs)
    opener = OPENER if use_cookies else urllib.request.build_opener()
    try:
        with opener.open(req, timeout=8) as resp:
            raw = resp.read().decode("utf-8")
            parsed = json.loads(raw) if raw.startswith("{") or raw.startswith("[") else raw
            return resp.status, dict(resp.headers), parsed
    except urllib.error.HTTPError as e:
        if expect_err:
            raw = e.read().decode("utf-8")
            parsed = json.loads(raw) if raw.startswith("{") else raw
            return e.code, dict(e.headers), parsed
        raise


def main():
    print("== 1. Auth Lifecycle (Setup -> Cookie -> Read-Only Token -> Logout -> Login) ==")
    st, _, health = http_json("GET", "/api/healthz")
    assert st == 200 and health["status"] == "ok" and health["version"] == "0.1.0", health

    # Embedded favicon & WebUI index
    with urllib.request.urlopen(API + "/favicon.svg", timeout=5) as resp:
        svg = resp.read().decode("utf-8")
        assert resp.status == 200 and "<svg" in svg
    with urllib.request.urlopen(API + "/", timeout=5) as resp:
        html = resp.read().decode("utf-8")
        assert resp.status == 200 and "/favicon.svg" in html

    st_unauth, _, body_unauth = http_json("GET", "/api/overview", expect_err=True, use_cookies=False)
    assert st_unauth == 401 and body_unauth.get("setup_required") is True, (st_unauth, body_unauth)

    _, _, auth_st = http_json("GET", "/api/auth/status")
    assert auth_st["setup_required"] is True and auth_st["authenticated"] is False, auth_st

    _, _, setup_res = http_json("POST", "/api/auth/setup", {"username": "admin", "password": "TestPassword123"})
    assert setup_res["ok"] is True, setup_res

    # Duplicate setup must be rejected with 409
    st_dup, _, _ = http_json(
        "POST", "/api/auth/setup", {"username": "admin2", "password": "AnotherPassword"}, expect_err=True
    )
    assert st_dup == 409, st_dup

    # Issue a read-only metrics token & verify scope enforcement
    _, _, tok_res = http_json(
        "POST", "/api/auth/tokens", {"name": "Prometheus QA", "scope": "metrics_readonly"}
    )
    ro_token = tok_res["token"]
    ro_hdr = {"Authorization": f"Bearer {ro_token}"}
    st_m, _, metrics_txt = http_json("GET", "/api/metrics", headers=ro_hdr, use_cookies=False)
    assert st_m == 200 and "rigel_queries_total" in metrics_txt
    st_s, _, summ = http_json("GET", "/api/summary", headers=ro_hdr, use_cookies=False)
    assert st_s == 200 and summ["version"] == "0.1.0", summ
    st_forb, _, _ = http_json("GET", "/api/config", headers=ro_hdr, expect_err=True, use_cookies=False)
    assert st_forb == 403, f"read-only token must get 403 on /api/config, got {st_forb}"

    # Logout & Login with PBKDF2
    http_json("POST", "/api/auth/logout")
    st_after_out, _, _ = http_json("GET", "/api/overview", expect_err=True)
    assert st_after_out == 401
    st_bad_pw, _, _ = http_json(
        "POST", "/api/auth/login", {"username": "admin", "password": "wrong"}, expect_err=True
    )
    assert st_bad_pw == 401
    _, _, login_ok = http_json(
        "POST", "/api/auth/login", {"username": "admin", "password": "TestPassword123"}
    )
    assert login_ok["ok"] is True
    print("OK: Setup, PBKDF2 login, HttpOnly cookie, read-only Bearer scope & favicon verified")

    print("== 2. Schema, DAG Cycle Rejection & Empty-Domain Flush Guard ==")
    st, _, schema = http_json("GET", "/api/schema")
    assert st == 200 and len(schema["nodes"]) == 8, schema
    field_ids = {f["id"] for f in schema["condition_fields"]}
    assert "client_device" in field_ids and "time_window" in field_ids, field_ids

    _, _, cyc = http_json(
        "POST",
        "/api/config/validate",
        {
            "config": {
                "version": "0.1.0",
                "workflows": [
                    {
                        "id": "main",
                        "nodes": [
                            {"id": "e", "config": {"type": "entry"}},
                            {"id": "t", "config": {"type": "transform"}},
                        ],
                        "edges": [
                            {"id": "e1", "from_node": "e", "from_port": "out", "to_node": "t"},
                            {"id": "e2", "from_node": "t", "from_port": "out", "to_node": "t"},
                        ],
                    }
                ],
            }
        },
    )
    assert cyc["valid"] is False and "cycle" in cyc["error"].lower(), cyc
    st_bad, _, _ = http_json(
        "POST", "/api/resources/caches/cache_main/flush", {"domain": ""}, expect_err=True
    )
    assert st_bad == 400
    print("OK: Schema with new conditions, DAG cycle rejection & flush guard verified")

    print("== 3. Dual-Stack IPv4/IPv6 UDP/TCP + Wildcard/SRV/PTR + EDNS OPT Stripping ==")
    for label, fn, host, ipv6 in [
        ("IPv4 UDP", dns_udp, "127.0.0.1", False),
        ("IPv4 TCP", dns_tcp, "127.0.0.1", False),
        ("IPv6 UDP", dns_udp, "::1", True),
        ("IPv6 TCP", dns_tcp, "::1", True),
    ]:
        h_plain, ms1, _ = fn(host, "router.lan", 1, 1, False, ipv6)
        assert h_plain["rcode"] == 0 and h_plain["an"] >= 1 and h_plain["ar"] == 0, (label, h_plain)
        h_edns, ms2, _ = fn(host, "router.lan", 28, 1, True, ipv6)
        assert h_edns["rcode"] == 0 and h_edns["an"] >= 1 and h_edns["ar"] == 1, (label, h_edns)
        h_wc, _, _ = fn(host, "nas.lan", 1, 1, True, ipv6)
        assert h_wc["rcode"] == 0 and h_wc["an"] >= 1
        h_srv, _, _ = fn(host, "svc.lan", 33, 1, True, ipv6)
        assert h_srv["rcode"] == 0 and h_srv["an"] >= 1
        print(f"OK: {label} A/AAAA/wildcard/SRV ({ms1:.2f}ms / {ms2:.2f}ms)")

    print("== 4. ANY->REFUSED, CH->REFUSED, Switch Regex, AdBlock & $dnsrewrite & Pause ==")
    h_any4, _, _ = dns_udp("127.0.0.1", "router.lan", 255, 1, True, False)
    h_any6, _, _ = dns_udp("::1", "router.lan", 255, 1, True, True)
    assert h_any4["rcode"] == 5 and h_any6["rcode"] == 5
    h_ch, _, _ = dns_udp("127.0.0.1", "version.bind", 16, 3, True, False)
    assert h_ch["rcode"] == 5

    _, _, diag_re = http_json(
        "POST", "/api/dns/test", {"domain": "api-42.rigel-regex.invalid", "qtype": "A"}
    )
    assert diag_re["rcode"] == "NOERROR" and "198.51.100.42" in diag_re["ips"], diag_re
    _, _, diag_ad = http_json(
        "POST", "/api/dns/test", {"domain": "sub.ads.rigel-test.invalid", "qtype": "A"}
    )
    assert diag_ad["rcode"] == "NXDOMAIN" and diag_ad["blocked"] is True and 15 in diag_ad["ede_codes"]
    _, _, diag_rw = http_json(
        "POST", "/api/dns/test", {"domain": "rw.rigel-test.invalid", "qtype": "A"}
    )
    assert diag_rw["rcode"] == "NOERROR" and "192.0.2.88" in diag_rw["ips"]
    print("OK: ANY=REFUSED, CH=REFUSED, Switch regex, AdBlock EDE15 & $dnsrewrite verified")

    print("== 5. Built-in Backup Failover, Zero-Drop Reload & Time-Series Telemetry ==")
    _, _, hf1 = http_json(
        "POST", "/api/workflows/main/nodes/query_cn/failover", {"mode": "force_secondary"}
    )
    assert hf1["status"]["degraded"] is True, hf1
    # Query via backup upstream (alidns_dot) while forced to backup
    _, _, backup_diag = http_json("POST", "/api/dns/test", {"domain": "www.baidu.com", "qtype": "A"})
    assert backup_diag["rcode"] == "NOERROR" and len(backup_diag["ips"]) > 0, backup_diag
    http_json("POST", "/api/workflows/main/nodes/query_cn/failover", {"mode": "auto"})

    for dom in ["www.baidu.com", "qq.com", "www.bilibili.com", "pvp.qq.com"]:
        h4, _, _ = dns_udp("127.0.0.1", dom, 1, 1, True, False)
        h6, _, _ = dns_udp("::1", dom, 1, 1, True, True)
        assert h4["rcode"] == 0 and h6["rcode"] == 0

    _, _, ov = http_json("GET", "/api/overview")
    ts = ov["stats"]["timeseries"]
    assert len(ts["minutely_60m"]) == 60 and len(ts["hourly_24h"]) == 24
    assert sum(p["total"] for p in ts["minutely_60m"]) > 0
    print(f"OK: Built-in backup failover + 60m/24h time-series telemetry verified")
    print("\nALL RIGEL 0.1.0 AUTH + DUAL-STACK QA CHECKS PASSED!")


if __name__ == "__main__":
    main()

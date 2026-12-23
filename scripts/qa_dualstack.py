#!/usr/bin/env python3
"""Rigel v1.0 Dual-Stack (IPv4 + IPv6) & Control-Plane E2E QA Suite."""

import json
import socket
import struct
import threading
import time
import urllib.error
import urllib.request

API = "http://127.0.0.1:19299"
DNS_PORT = 15353


def encode_qname(domain: str) -> bytes:
    out = b""
    for label in domain.strip(".").split("."):
        b = label.encode("ascii")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def build_dns_query(domain: str, qtype: int = 1, with_edns: bool = True, txid: int = 0x1234) -> bytes:
    arcount = 1 if with_edns else 0
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, arcount)
    question = encode_qname(domain) + struct.pack("!HH", qtype, 1)
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0) if with_edns else b""
    return header + question + opt


def parse_header(wire: bytes):
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", wire[:12])
    rcode = flags & 0x0F
    tc = (flags >> 9) & 1
    return {"txid": txid, "rcode": rcode, "tc": tc, "qd": qd, "an": an, "ns": ns, "ar": ar}


def dns_udp(host: str, domain: str, qtype: int = 1, with_edns: bool = True, ipv6: bool = False):
    fam = socket.AF_INET6 if ipv6 else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(4.0)
    try:
        t0 = time.perf_counter()
        s.sendto(build_dns_query(domain, qtype, with_edns), (host, DNS_PORT))
        data, _ = s.recvfrom(4096)
        ms = (time.perf_counter() - t0) * 1000.0
        return parse_header(data), ms, data
    finally:
        s.close()


def dns_tcp(host: str, domain: str, qtype: int = 1, with_edns: bool = True, ipv6: bool = False):
    fam = socket.AF_INET6 if ipv6 else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(4.0)
    try:
        t0 = time.perf_counter()
        s.connect((host, DNS_PORT))
        wire = build_dns_query(domain, qtype, with_edns)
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


def http_json(method: str, path: str, body=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        API + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=6) as resp:
        return resp.status, dict(resp.headers), json.loads(resp.read().decode("utf-8"))


def main():
    print("== 1. Health & Embedded WebUI Check ==")
    st, _, health = http_json("GET", "/api/healthz")
    assert st == 200 and health["status"] == "ok", health
    req = urllib.request.Request(API + "/")
    with urllib.request.urlopen(req, timeout=5) as resp:
        html = resp.read().decode("utf-8")
        cc = resp.headers.get("Cache-Control", "")
        assert resp.status == 200 and "<title>Rigel</title>" in html, html[:200]
        assert "no-cache" in cc, f"expected no-cache on index.html, got {cc}"
    print(f"OK: healthz={health['version']}, embedded index.html Cache-Control={cc}")

    print("== 2. Catalog & Cycle Validation Check ==")
    _, _, cat = http_json("GET", "/api/catalog")
    ids = {p["id"] for p in cat["plugins"]}
    for must in [
        "domain_set", "dynamic_domain_set", "domain_classifier", "domain_group",
        "adguard_rule", "cname_cloaking", "resp_ip_class", "health_state", "any_match",
        "sequence", "forward", "race_merge", "cache", "health_fallback",
        "ip_selector", "smart_dualstack", "query_recorder", "local_discovery",
    ]:
        assert must in ids, f"missing plugin in catalog: {must}"
    # Ensure NO RouterOS plugins exist
    for forbidden in ["ros_address_list", "ros_route", "ros_dhcp_hosts"]:
        assert forbidden not in ids, f"forbidden RouterOS plugin present: {forbidden}"
    _, _, cyc = http_json(
        "POST",
        "/api/config/validate",
        {
            "config": {
                "plugins": [
                    {"tag": "a", "type": "sequence", "args": [{"exec": "$b"}]},
                    {"tag": "b", "type": "sequence", "args": [{"exec": "$a"}]},
                ]
            }
        },
    )
    assert cyc["valid"] is False and "circular" in cyc["error"], cyc
    print(f"OK: catalog has {len(ids)} atomic plugins, RouterOS excluded, cycle validation rejected")

    print("== 3. Dual-Stack IPv4 + IPv6 UDP/TCP & RFC 6891 OPT Stripping ==")
    for label, fn, host, ipv6 in [
        ("IPv4 UDP", dns_udp, "127.0.0.1", False),
        ("IPv4 TCP", dns_tcp, "127.0.0.1", False),
        ("IPv6 UDP", dns_udp, "::1", True),
        ("IPv6 TCP", dns_tcp, "::1", True),
    ]:
        h_plain, ms1, _ = fn(host, "router.lan", 1, False, ipv6)
        assert h_plain["rcode"] == 0 and h_plain["an"] >= 1, (label, h_plain)
        assert h_plain["ar"] == 0, f"{label}: non-EDNS client received OPT record! {h_plain}"
        h_edns, ms2, _ = fn(host, "router.lan", 1, True, ipv6)
        assert h_edns["rcode"] == 0 and h_edns["ar"] == 1, f"{label}: EDNS client missing OPT! {h_edns}"
        print(f"OK: {label} router.lan non-EDNS(AR=0, {ms1:.2f}ms) + EDNS(AR=1, {ms2:.2f}ms)")

    print("== 4. AdGuard Block + Exception + Reverse PTR ==")
    h_blk, _, _ = dns_udp("127.0.0.1", "sub.ads.rigel-test.invalid", 1, True, False)
    assert h_blk["rcode"] == 3, f"expected NXDOMAIN (3), got {h_blk}"
    h_ptr, _, _ = dns_udp("::1", "1.2.0.10.in-addr.arpa", 12, True, True)
    assert h_ptr["rcode"] == 0 and h_ptr["an"] >= 1, h_ptr
    _, _, diag = http_json("POST", "/api/dns/test", {"domain": "sub.ads.rigel-test.invalid", "qtype": "A"})
    assert diag["blocked"] is True and 15 in diag["ede_codes"], diag
    print(f"OK: AdGuard blocked with NXDOMAIN + EDE {diag['ede_codes']}, PTR resolved over IPv6")

    print("== 5. Zero-Downtime Reload Under Load & Failover Mode Preservation ==")
    _, _, hf1 = http_json("POST", "/api/plugins/foreign_safe/health", {"mode": "force_secondary"})
    assert hf1["mode"] == "force_secondary" and hf1["degraded"] is True, hf1

    errors = []
    stop_flag = False

    def worker():
        while not stop_flag:
            try:
                h, _, _ = dns_udp("127.0.0.1", "router.lan", 1, True, False)
                if h["rcode"] != 0:
                    errors.append(f"bad rcode {h}")
            except Exception as exc:
                errors.append(str(exc))

    t = threading.Thread(target=worker)
    t.start()
    time.sleep(0.15)
    _, _, rel = http_json("POST", "/api/reload")
    assert rel["ok"] is True, rel
    time.sleep(0.2)
    stop_flag = True
    t.join()
    assert not errors, f"errors during hot reload: {errors[:5]}"

    _, _, hf2 = http_json("GET", "/api/plugins/foreign_safe/health")
    assert hf2["mode"] == "force_secondary", f"failover mode lost across reload: {hf2}"
    # Restore to auto
    http_json("POST", "/api/plugins/foreign_safe/health", {"mode": "auto"})
    print("OK: zero-downtime hot reload with 0 dropped queries and preserved failover state")

    print("== 6. SSE Live Event Stream Check ==")
    got_sse = []

    def read_sse():
        req = urllib.request.Request(API + "/api/plugins/recorder/stream")
        with urllib.request.urlopen(req, timeout=5) as resp:
            event_name = None
            for raw in resp:
                line = raw.decode("utf-8", errors="ignore").strip()
                if line.startswith("event:"):
                    event_name = line.split(":", 1)[1].strip()
                elif line.startswith("data:") and event_name == "record":
                    got_sse.append(json.loads(line.split(":", 1)[1].strip()))
                    break

    sse_t = threading.Thread(target=read_sse)
    sse_t.start()
    time.sleep(0.2)
    dns_udp("127.0.0.1", "sse-check.lan", 1, True, False)
    sse_t.join(timeout=4)
    assert got_sse and got_sse[0]["domain"] == "sse-check.lan", got_sse
    print(f"OK: SSE event: record received live for {got_sse[0]['domain']}")

    print("== 7. Real Business Domains Dual-Stack Resolution ==")
    for dom in ["www.baidu.com", "qq.com", "bilibili.com", "pvp.qq.com"]:
        h4, ms4, _ = dns_udp("127.0.0.1", dom, 1, True, False)
        h6, ms6, _ = dns_udp("::1", dom, 28, True, True)
        print(f"  {dom}: A(v4) rcode={h4['rcode']} an={h4['an']} {ms4:.1f}ms | AAAA(v6) rcode={h6['rcode']} an={h6['an']} {ms6:.1f}ms")

    print("ALL RIGEL V1.0 DUAL-STACK QA CHECKS PASSED")


if __name__ == "__main__":
    main()

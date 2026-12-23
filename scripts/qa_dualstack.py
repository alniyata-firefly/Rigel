#!/usr/bin/env python3
"""Rigel 0.1.0 Dual-Stack (IPv4 + IPv6) & Control-Plane E2E QA + Benchmark Suite."""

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


def http_json(method: str, path: str, body=None, expect_err=False):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        API + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return resp.status, dict(resp.headers), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if expect_err:
            return e.code, dict(e.headers), json.loads(e.read().decode("utf-8"))
        raise


def main():
    print("== 1. Health, Summary, Schema & Embedded WebUI ==")
    st, _, health = http_json("GET", "/api/healthz")
    assert st == 200 and health["status"] == "ok" and health["version"] == "0.1.0", health

    st, _, summ = http_json("GET", "/api/summary")
    assert st == 200 and summ["version"] == "0.1.0" and "cache_hit_rate" in summ, summ

    st, _, schema = http_json("GET", "/api/schema")
    assert st == 200 and len(schema["nodes"]) == 8, schema
    field_ids = {f["id"] for f in schema["condition_fields"]}
    assert "qname" in field_ids and "resp_asn" in field_ids, field_ids

    with urllib.request.urlopen(API + "/", timeout=5) as resp:
        html = resp.read().decode("utf-8")
        cc = resp.headers.get("Cache-Control", "")
        assert resp.status == 200 and "<title>Rigel</title>" in html
        assert "no-cache" in cc
    print(f"OK: version={health['version']}, 8 DAG nodes, HA summary & embedded WebUI ready")

    print("== 2. DAG Cycle Rejection & Flush Empty-Domain Guard ==")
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

    st_bad, _, err_bad = http_json(
        "POST", "/api/resources/caches/cache_main/flush", {"domain": ""}, expect_err=True
    )
    assert st_bad == 400, (st_bad, err_bad)
    print("OK: DAG cycle rejected; empty-string cache flush rejected with 400")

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
        assert h_wc["rcode"] == 0 and h_wc["an"] >= 1, (label, h_wc)
        h_srv, _, _ = fn(host, "svc.lan", 33, 1, True, ipv6)
        assert h_srv["rcode"] == 0 and h_srv["an"] >= 1, (label, h_srv)
        print(f"OK: {label} A/AAAA/wildcard/SRV ({ms1:.2f}ms / {ms2:.2f}ms)")

    h_ptr, _, _ = dns_udp("::1", "1.2.0.192.in-addr.arpa", 12, 1, True, True)
    assert h_ptr["rcode"] == 0 and h_ptr["an"] >= 1, h_ptr

    print("== 4. ANY->REFUSED, CH->REFUSED, Switch Regex, AdBlock & $dnsrewrite & Pause ==")
    h_any4, _, _ = dns_udp("127.0.0.1", "router.lan", 255, 1, True, False)
    h_any6, _, _ = dns_udp("::1", "router.lan", 255, 1, True, True)
    assert h_any4["rcode"] == 5 and h_any6["rcode"] == 5, (h_any4, h_any6)

    h_ch, _, _ = dns_udp("127.0.0.1", "version.bind", 16, 3, True, False)
    assert h_ch["rcode"] == 5, h_ch

    _, _, diag_re = http_json(
        "POST", "/api/dns/test", {"domain": "api-42.rigel-regex.invalid", "qtype": "A"}
    )
    assert diag_re["rcode"] == "NOERROR" and "198.51.100.42" in diag_re["ips"], diag_re
    assert len(diag_re["trace"]) >= 3, diag_re

    _, _, diag_ad = http_json(
        "POST", "/api/dns/test", {"domain": "sub.ads.rigel-test.invalid", "qtype": "A"}
    )
    assert diag_ad["rcode"] == "NXDOMAIN" and diag_ad["blocked"] is True and 15 in diag_ad["ede_codes"], diag_ad

    _, _, diag_rw = http_json(
        "POST", "/api/dns/test", {"domain": "rw.rigel-test.invalid", "qtype": "A"}
    )
    assert diag_rw["rcode"] == "NOERROR" and "192.0.2.88" in diag_rw["ips"], diag_rw

    # Temporary AdBlock pause & resume
    _, _, p1 = http_json("POST", "/api/resources/adblocks/ad_main/pause", {"duration_secs": 300})
    assert p1["paused_remaining_secs"] > 200, p1
    _, _, diag_paused = http_json(
        "POST", "/api/dns/test", {"domain": "sub.ads.rigel-test.invalid", "qtype": "A"}
    )
    assert diag_paused["blocked"] is False, diag_paused
    _, _, p0 = http_json("POST", "/api/resources/adblocks/ad_main/pause", {"duration_secs": 0})
    assert p0["paused_remaining_secs"] == 0, p0
    print("OK: ANY=REFUSED, CH=REFUSED, Switch regex, AdBlock EDE15, $dnsrewrite, pause/resume verified")

    print("== 5. Strict Cache Expiry (Zero Serve-Stale) & Live Reload Preservation ==")
    _, _, t1 = http_json("POST", "/api/dns/test", {"domain": "ttl1.rigel-cache.invalid", "qtype": "A"})
    assert t1["cache_hit"] is False and "203.0.113.1" in t1["ips"], t1
    _, _, t2 = http_json("POST", "/api/dns/test", {"domain": "ttl1.rigel-cache.invalid", "qtype": "A"})
    assert t2["cache_hit"] is True, t2
    time.sleep(1.3)
    _, _, t3 = http_json("POST", "/api/dns/test", {"domain": "ttl1.rigel-cache.invalid", "qtype": "A"})
    assert t3["cache_hit"] is False, f"serve-stale violation! {t3}"
    print("OK: strict TTL expiry verified (zero serve-stale)")

    print("== 6. Zero-Downtime Reload Under Dual-Stack Load & Failover Stash Preservation ==")
    _, _, hf1 = http_json(
        "POST", "/api/workflows/main/nodes/query_cn/failover", {"mode": "force_secondary"}
    )
    assert hf1["status"]["mode"] == "force_secondary" and hf1["status"]["degraded"] is True, hf1

    errors = []
    stop_flag = False

    def worker(ipv6: bool):
        host = "::1" if ipv6 else "127.0.0.1"
        while not stop_flag:
            try:
                h, _, _ = dns_udp(host, "router.lan", 1, 1, True, ipv6)
                if h["rcode"] != 0:
                    errors.append(f"bad rcode {h}")
            except Exception as exc:
                errors.append(str(exc))

    threads = [threading.Thread(target=worker, args=(i % 2 == 1,)) for i in range(4)]
    for t in threads:
        t.start()
    time.sleep(0.15)
    _, _, rel = http_json("POST", "/api/reload")
    assert rel["ok"] is True, rel
    time.sleep(0.2)
    stop_flag = True
    for t in threads:
        t.join()
    assert not errors, f"errors during hot reload: {errors[:5]}"

    _, _, ov = http_json("GET", "/api/overview")
    f_state = next(f for f in ov["resources"]["failovers"] if f["key"] == "main:query_cn")
    assert f_state["mode"] == "force_secondary" and f_state["degraded"] is True, f_state
    http_json("POST", "/api/workflows/main/nodes/query_cn/failover", {"mode": "auto"})
    print("OK: 0 drops across IPv4/IPv6 reload; failover mode preserved across reload")

    print("== 7. Real Business Domains (baidu / qq / bilibili / pvp.qq.com) + SQLite History ==")
    for dom in ["www.baidu.com", "qq.com", "www.bilibili.com", "pvp.qq.com"]:
        h4, ms4, _ = dns_udp("127.0.0.1", dom, 1, 1, True, False)
        h6, ms6, _ = dns_udp("::1", dom, 1, 1, True, True)
        assert h4["rcode"] == 0 and h4["an"] >= 1, (dom, h4)
        assert h6["rcode"] == 0 and h6["an"] >= 1, (dom, h6)
        print(f"OK: {dom} IPv4={ms4:.2f}ms (miss/upstream) -> IPv6={ms6:.2f}ms (cached)")

    time.sleep(0.6)
    _, _, page = http_json("GET", "/api/resources/log-stores/logs_main/records?source=sqlite&limit=20")
    assert len(page["items"]) > 0, page
    assert all(it["rcode"] in ("NOERROR", "NXDOMAIN", "REFUSED", "SERVFAIL", "DROPPED") for it in page["items"]), page["items"][:3]
    assert any((it.get("device_name") or "").startswith("localhost-v") for it in page["items"]), page["items"][:3]
    _, _, ov_chk = http_json("GET", "/api/overview")
    assert "NOERROR" in ov_chk["stats"]["rcode_counts"], ov_chk["stats"]["rcode_counts"]
    assert any((c.get("label") or "").startswith("localhost-v") for c in ov_chk["stats"]["top_clients"]), ov_chk["stats"]["top_clients"]
    print(f"OK: SQLite WAL returned {len(page['items'])} records with canonical RCODEs & LAN device_name tags")

    print("== 8. Dual-Stack 8-Thread Cached QPS Benchmark (2s) ==")
    # Warm cache for benchmark domain
    dns_udp("127.0.0.1", "www.baidu.com", 1, 1, True, False)
    counts = [0] * 8
    bench_errors = []
    deadline = time.perf_counter() + 2.0

    def bench_worker(idx: int):
        ipv6 = idx % 2 == 1
        fam = socket.AF_INET6 if ipv6 else socket.AF_INET
        host = "::1" if ipv6 else "127.0.0.1"
        pkt = build_dns_query("www.baidu.com", 1, 1, True, 0x2000 + idx)
        s = socket.socket(fam, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        local = 0
        try:
            while time.perf_counter() < deadline:
                s.sendto(pkt, (host, DNS_PORT))
                data, _ = s.recvfrom(2048)
                if (struct.unpack("!H", data[2:4])[0] & 0x0F) == 0:
                    local += 1
                else:
                    bench_errors.append("non-zero rcode")
        except Exception as e:
            bench_errors.append(str(e))
        finally:
            s.close()
        counts[idx] = local

    t0 = time.perf_counter()
    bthreads = [threading.Thread(target=bench_worker, args=(i,)) for i in range(8)]
    for t in bthreads:
        t.start()
    for t in bthreads:
        t.join()
    elapsed = time.perf_counter() - t0
    total_q = sum(counts)
    qps = total_q / elapsed
    assert not bench_errors, bench_errors[:5]
    print(f"OK: 8-thread dual-stack cached benchmark: {total_q} queries in {elapsed:.2f}s = {qps:,.0f} QPS")
    print("\nALL RIGEL 0.1.0 DUAL-STACK QA CHECKS PASSED!")


if __name__ == "__main__":
    main()

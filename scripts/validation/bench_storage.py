#!/usr/bin/env python3
"""
1,000,000-row SQLite Storage Benchmark for Rigel v0.2.0:
Verifies compact monthly log schema (`logs-YYYY-MM.db` + `rev_domain` B-Tree suffix index)
and `state.db` (`stats_hourly` + `domain_route_chain` partial index) query latency and disk footprint.
"""

import os
import shutil
import socket
import sqlite3
import tempfile
import time

ROWS = int(os.environ.get("BENCH_ROWS", "1000000"))
DOMAINS = [
    ("api.bilibili.com", "com.bilibili.api"),
    ("upos-sz-mirrorcos.bilivideo.com", "com.bilivideo.upos-sz-mirrorcos"),
    ("cgi.connect.qq.com", "com.qq.connect.cgi"),
    ("pvp.qq.com", "com.qq.pvp"),
    ("www.baidu.com", "com.baidu.www"),
    ("gh.example.org", "org.example.gh"),
    ("cdn.cloudflare.net", "net.cloudflare.cdn"),
    ("dns.google", "google.dns"),
    ("rare-target.sub.example.net", "net.example.sub.rare-target"),
]


def main():
    tmpdir = tempfile.mkdtemp(prefix="rigel-storage-bench-")
    try:
        state_path = os.path.join(tmpdir, "state.db")
        log_path = os.path.join(tmpdir, "logs-2026-12.db")

        sconn = sqlite3.connect(state_path)
        sconn.executescript(
            """
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            CREATE TABLE stats_hourly (
              bucket_hour_ms INTEGER PRIMARY KEY,
              total INTEGER NOT NULL,
              cache_hits INTEGER NOT NULL,
              blocked INTEGER NOT NULL,
              errors INTEGER NOT NULL,
              latency_sum_ms REAL NOT NULL
            );
            CREATE TABLE domain_route_chain (
              id INTEGER PRIMARY KEY,
              set_id TEXT NOT NULL,
              domain TEXT NOT NULL,
              rev_domain TEXT NOT NULL,
              route_state TEXT NOT NULL,
              reason TEXT NOT NULL,
              valid_from INTEGER NOT NULL,
              valid_to INTEGER,
              expire_at INTEGER NOT NULL,
              last_seen INTEGER NOT NULL,
              hits INTEGER NOT NULL DEFAULT 1
            );
            CREATE UNIQUE INDEX idx_route_active_uniq ON domain_route_chain(set_id, domain) WHERE valid_to IS NULL;
            CREATE INDEX idx_route_active_exp ON domain_route_chain(set_id, expire_at) WHERE valid_to IS NULL;
            """
        )
        base_hr = 1_760_000_000_000
        # 90 days * 24 hours = 2160 rows in stats_hourly
        sconn.executemany(
            "INSERT INTO stats_hourly VALUES (?, ?, ?, ?, ?, ?)",
            [(base_hr + i * 3_600_000, 12000, 9600, 800, 12, 18500.0) for i in range(2160)],
        )
        # 20,000 active learned routes + 40,000 historical closed routes
        route_rows = []
        for i in range(20000):
            d = f"host{i}.example.org"
            r = f"org.example.host{i}"
            route_rows.append(("ds_learned_global", d, r, "active", "cn_non_cn_ip", base_hr, None, base_hr + 86_400_000, base_hr, 10))
            route_rows.append(("ds_learned_global", d, r, "switched", "old_reason", base_hr - 10000, base_hr, base_hr + 1000, base_hr, 3))
            route_rows.append(("ds_learned_global", d, r, "expired", "older", base_hr - 20000, base_hr - 10000, base_hr, base_hr, 2))
        sconn.executemany(
            "INSERT INTO domain_route_chain (set_id, domain, rev_domain, route_state, reason, valid_from, valid_to, expire_at, last_seen, hits) VALUES (?,?,?,?,?,?,?,?,?,?)",
            route_rows,
        )
        sconn.commit()

        lconn = sqlite3.connect(log_path)
        lconn.executescript(
            """
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            PRAGMA cache_size=-65536;
            CREATE TABLE query_logs (
              id INTEGER PRIMARY KEY,
              ts_ms INTEGER NOT NULL,
              client_ip BLOB NOT NULL,
              device_name TEXT,
              proto_code INTEGER NOT NULL,
              listener_id TEXT NOT NULL,
              domain TEXT NOT NULL,
              rev_domain TEXT NOT NULL,
              qtype_u16 INTEGER NOT NULL,
              rcode_u8 INTEGER NOT NULL,
              answers TEXT NOT NULL,
              upstream TEXT,
              route TEXT,
              flags INTEGER NOT NULL,
              latency_ms REAL NOT NULL,
              trace_blob BLOB
            );
            CREATE INDEX idx_ql_ts ON query_logs(ts_ms DESC);
            CREATE INDEX idx_ql_rev_dom_ts ON query_logs(rev_domain, ts_ms DESC);
            CREATE INDEX idx_ql_client_ts ON query_logs(client_ip, ts_ms DESC);
            """
        )

        t_ins0 = time.perf_counter()
        ips = [
            socket.inet_pton(socket.AF_INET, f"192.0.2.{(i % 200) + 1}")
            if i % 2 == 0
            else socket.inet_pton(socket.AF_INET6, f"2001:db8::{(i % 200) + 1:x}")
            for i in range(256)
        ]
        batch = []
        n_dom = len(DOMAINS) - 1
        for i in range(ROWS):
            # Make rare-target appear only 50 times in 1M rows to stress index selectivity!
            dom, rev = DOMAINS[-1] if (i % 20000 == 7) else DOMAINS[i % n_dom]
            batch.append((
                base_hr + i * 25,
                ips[i & 255],
                None,
                1,
                "dns_udp",
                dom,
                rev,
                1 if (i & 1) == 0 else 28,
                0,
                "223.5.5.10",
                "up_cn",
                "cn",
                1,
                0.45,
                None,
            ))
            if len(batch) >= 50000:
                lconn.executemany(
                    "INSERT INTO query_logs (ts_ms, client_ip, device_name, proto_code, listener_id, domain, rev_domain, qtype_u16, rcode_u8, answers, upstream, route, flags, latency_ms, trace_blob) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    batch,
                )
                lconn.commit()
                batch.clear()
        if batch:
            lconn.executemany(
                "INSERT INTO query_logs (ts_ms, client_ip, device_name, proto_code, listener_id, domain, rev_domain, qtype_u16, rcode_u8, answers, upstream, route, flags, latency_ms, trace_blob) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                batch,
            )
            lconn.commit()
        ins_secs = time.perf_counter() - t_ins0
        lconn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        sconn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

        # Benchmark 1: 30d trend rollup from state.db stats_hourly
        t0 = time.perf_counter()
        rows_30d = sconn.execute(
            "SELECT bucket_hour_ms, total, cache_hits, blocked, errors, latency_sum_ms FROM stats_hourly WHERE bucket_hour_ms >= ? ORDER BY bucket_hour_ms ASC",
            (base_hr + (2160 - 720) * 3_600_000,),
        ).fetchall()
        ms_30d = (time.perf_counter() - t0) * 1000.0

        # Benchmark 2: Active route restore via partial index (20k active out of 60k total)
        t0 = time.perf_counter()
        active_routes = sconn.execute(
            "SELECT domain, reason, expire_at, hits FROM domain_route_chain WHERE set_id = 'ds_learned_global' AND valid_to IS NULL AND expire_at > ?",
            (base_hr,),
        ).fetchall()
        ms_restore = (time.perf_counter() - t0) * 1000.0

        # Benchmark 3: Rare suffix search on 1,000,000 rows using rev_domain B-Tree index
        t0 = time.perf_counter()
        rare_hits = lconn.execute(
            "SELECT id, ts_ms, domain FROM query_logs WHERE rev_domain = 'net.example.sub.rare-target' OR (rev_domain >= 'net.example.sub.' AND rev_domain < 'net.example.sub/') ORDER BY ts_ms DESC LIMIT 50"
        ).fetchall()
        ms_suffix = (time.perf_counter() - t0) * 1000.0

        # Benchmark 4: Exact IPv6 client search via binary BLOB index on 1,000,000 rows
        v6_blob = socket.inet_pton(socket.AF_INET6, "2001:db8::2")
        t0 = time.perf_counter()
        v6_hits = lconn.execute(
            "SELECT id, ts_ms, domain FROM query_logs WHERE client_ip = ? ORDER BY ts_ms DESC LIMIT 50",
            (v6_blob,),
        ).fetchall()
        ms_v6 = (time.perf_counter() - t0) * 1000.0

        log_mb = os.path.getsize(log_path) / (1024 * 1024)
        state_mb = os.path.getsize(state_path) / (1024 * 1024)

        # Benchmark 5: Month file unlink retention
        lconn.close()
        sconn.close()
        t0 = time.perf_counter()
        os.remove(log_path)
        ms_unlink = (time.perf_counter() - t0) * 1000.0

        assert len(rows_30d) == 720
        assert len(active_routes) == 20000
        assert len(rare_hits) == 50
        assert len(v6_hits) == 50

        print(f"BENCHMARK ({ROWS:,} query_logs + 60,000 route_chain + 2,160 stats_hourly):")
        print(f"  Bulk ingest {ROWS:,} rows   : {ins_secs:.2f}s ({ROWS / ins_secs:,.0f} rows/s)")
        print(f"  Disk size (compact)         : logs={log_mb:.1f} MiB ({log_mb * 1024 * 1024 / ROWS:.0f} B/row), state.db={state_mb:.1f} MiB")
        print(f"  30d trend (stats_hourly)    : {ms_30d:.2f} ms")
        print(f"  Restore 20k active routes   : {ms_restore:.2f} ms")
        print(f"  Rare suffix search (1M rows): {ms_suffix:.2f} ms (hits={len(rare_hits)})")
        print(f"  IPv6 BLOB client search (1M): {ms_v6:.2f} ms (hits={len(v6_hits)})")
        print(f"  Expire whole month (unlink) : {ms_unlink:.2f} ms")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()

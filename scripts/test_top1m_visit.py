#!/usr/bin/env python3
"""
Visit 100 random domains from the Top 1,000,000 domain list through CheckProxy.

Usage:
  python test_top1m_visit.py
  python test_top1m_visit.py --count 100 --concurrency 20 --timeout 10
  python test_top1m_visit.py --mode direct-pool
"""

import argparse
import concurrent.futures
import io
import json
import os
import random
import ssl
import time
import urllib.error
import urllib.request
import zipfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(SCRIPT_DIR)
DEFAULT_CACHE = os.path.join(BASE_DIR, "data", "top-1m.csv")

TOP1M_SOURCES = [
    "https://tranco-list.eu/top-1m.csv.zip",
    "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip",
]


def ensure_top1m_csv(cache_path):
    if os.path.isfile(cache_path) and os.path.getsize(cache_path) > 100_000:
        return cache_path

    os.makedirs(os.path.dirname(cache_path), exist_ok=True)
    last_err = None
    for url in TOP1M_SOURCES:
        try:
            print("[*] Downloading Top 1M domains from: {}".format(url))
            req = urllib.request.Request(url, headers={"User-Agent": "CheckProxy-Test/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                zip_bytes = resp.read()
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                csv_name = next(n for n in zf.namelist() if n.endswith(".csv"))
                with zf.open(csv_name) as src, open(cache_path, "wb") as dst:
                    dst.write(src.read())
            print("[+] Saved Top 1M list to: {}".format(cache_path))
            return cache_path
        except Exception as ex:
            last_err = ex
            print("[!] Failed {}: {}".format(url, ex))

    raise RuntimeError("Could not download Top 1M domain list: {}".format(last_err))


def load_random_domains(csv_path, count):
    domains = []
    with open(csv_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or "," not in line:
                continue
            _, domain = line.split(",", 1)
            domain = domain.strip()
            if domain:
                domains.append(domain)
    if len(domains) < count:
        raise ValueError("Not enough domains in {}: {}".format(csv_path, len(domains)))
    return random.sample(domains, count)


def fetch_working_proxies(web_url, limit=200):
    url = "{}/api/proxies?tier=working&limit={}".format(web_url.rstrip("/"), limit)
    with urllib.request.urlopen(url, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    items = data.get("items") if isinstance(data, dict) else data
    proxies = []
    for p in items or []:
        proto = (p.get("protocol") or "http").lower()
        host = p.get("host")
        port = p.get("port")
        if host and port and proto in ("http", "https"):
            proxies.append("{}://{}:{}".format(proto, host, port))
    return proxies


def visit_domain(domain, proxy_url, timeout_sec):
    target_url = "https://{}/".format(domain)
    fallback_url = "http://{}/".format(domain)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    proxy_handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    https_handler = urllib.request.HTTPSHandler(context=ctx)
    opener = urllib.request.build_opener(proxy_handler, https_handler)

    start = time.time()
    for url in (target_url, fallback_url):
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CheckProxyTest/1.0"},
            )
            with opener.open(req, timeout=timeout_sec) as resp:
                body = resp.read(512)
                ms = int((time.time() - start) * 1000)
                return {
                    "domain": domain,
                    "url": url,
                    "proxy": proxy_url,
                    "ok": True,
                    "status": resp.getcode(),
                    "bytes": len(body),
                    "ms": ms,
                    "error": None,
                }
        except urllib.error.HTTPError as he:
            ms = int((time.time() - start) * 1000)
            return {
                "domain": domain,
                "url": url,
                "proxy": proxy_url,
                "ok": True,
                "status": he.code,
                "bytes": 0,
                "ms": ms,
                "error": None,
            }
        except Exception as ex:
            last_err = str(ex)

    ms = int((time.time() - start) * 1000)
    return {
        "domain": domain,
        "url": target_url,
        "proxy": proxy_url,
        "ok": False,
        "status": 0,
        "bytes": 0,
        "ms": ms,
        "error": last_err,
    }


def main():
    parser = argparse.ArgumentParser(description="Visit random Top-1M domains via CheckProxy pool.")
    parser.add_argument("--count", type=int, default=100, help="Number of random domains to visit (default: 100)")
    parser.add_argument("--concurrency", type=int, default=20, help="Concurrent workers (default: 20)")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout in seconds (default: 10)")
    parser.add_argument("--router", default="http://127.0.0.1:8888", help="CheckProxy HTTP router URL")
    parser.add_argument("--web", default="http://127.0.0.1:5050", help="CheckProxy Web UI API URL")
    parser.add_argument("--mode", choices=["router", "direct-pool"], default="router",
                        help="router: route via CheckProxy HTTP router; direct-pool: pick random working proxies from API")
    parser.add_argument("--cache", default=DEFAULT_CACHE, help="Path to cached top-1m.csv")
    parser.add_argument("--out", default="", help="Optional JSON report output path")
    args = parser.parse_args()

    csv_path = ensure_top1m_csv(args.cache)
    domains = load_random_domains(csv_path, args.count)
    print("[*] Selected {} random domains from Top 1M.".format(len(domains)))

    if args.mode == "direct-pool":
        pool_proxies = fetch_working_proxies(args.web, limit=max(args.count, 200))
        if not pool_proxies:
            raise RuntimeError("No working HTTP/HTTPS proxies found in pool at {}".format(args.web))
        print("[*] Mode: direct-pool ({} working HTTP proxies loaded)".format(len(pool_proxies)))
        assignments = [(d, random.choice(pool_proxies)) for d in domains]
    else:
        print("[*] Mode: router ({})".format(args.router))
        assignments = [(d, args.router) for d in domains]

    t0 = time.time()
    results = []
    ok_count = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        future_map = {
            ex.submit(visit_domain, d, p, args.timeout): d for d, p in assignments
        }
        for idx, fut in enumerate(concurrent.futures.as_completed(future_map), 1):
            res = fut.result()
            results.append(res)
            if res["ok"]:
                ok_count += 1
                print("[{:3d}/{}] OK   HTTP {:3d} {:5d}ms  {}".format(
                    idx, len(domains), res["status"], res["ms"], res["domain"]))
            else:
                err_short = (res["error"] or "")[:60]
                print("[{:3d}/{}] FAIL          {:5d}ms  {} ({})".format(
                    idx, len(domains), res["ms"], res["domain"], err_short))

    elapsed = time.time() - t0
    latencies = [r["ms"] for r in results if r["ok"]]
    avg_ms = int(sum(latencies) / len(latencies)) if latencies else 0

    print("\n=== Summary ===")
    print("Visited: {} | Success: {} | Failed: {} | Success Rate: {:.1f}%".format(
        len(results), ok_count, len(results) - ok_count, (ok_count * 100.0 / len(results))))
    print("Avg Latency (OK): {} ms | Total Elapsed: {:.1f}s".format(avg_ms, elapsed))

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump({"elapsedSec": round(elapsed, 2), "ok": ok_count, "total": len(results), "results": results}, f, indent=2)
        print("[+] Report saved to: {}".format(args.out))


if __name__ == "__main__":
    main()

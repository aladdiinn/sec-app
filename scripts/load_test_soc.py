#!/usr/bin/env python3
"""
Standalone Benchmark & Burst-Test CLI for BSMART SOC (Zero external packages required).

Usage examples (run against staging / local container):
  python scripts/load_test_soc.py --url http://127.0.0.1:8001 --mode smoke --requests 200 --concurrency 20
  python scripts/load_test_soc.py --url http://127.0.0.1:8001 --mode rate-limit-events --requests 65 --concurrency 10
  python scripts/load_test_soc.py --url http://127.0.0.1:8001 --mode concurrency-shed --requests 35 --concurrency 35
  python scripts/load_test_soc.py --url http://127.0.0.1:8001 --mode mixed --requests 300 --concurrency 25
"""

import argparse
import concurrent.futures
import json
import ssl
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter


def _is_local_target(url: str) -> bool:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1", "0.0.0.0") or host.startswith("127.")


def _percentile(sorted_vals, pct: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return sorted_vals[f]
    return sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)


def _send_one(url: str, path: str, method: str, payload: bytes | None, headers: dict, timeout: float, ctx):
    req = urllib.request.Request(f"{url.rstrip('/')}{path}", data=payload, method=method, headers=headers)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            _ = resp.read()
            return resp.status, (time.perf_counter() - t0) * 1000.0, None
    except urllib.error.HTTPError as e:
        try:
            _ = e.read()
        except Exception:
            pass
        return e.code, (time.perf_counter() - t0) * 1000.0, None
    except Exception as e:
        return 0, (time.perf_counter() - t0) * 1000.0, str(e)


def run_benchmark(args):
    if args.mode in ("rate-limit-events", "concurrency-shed") and not _is_local_target(args.url):
        if not args.yes_allow_remote:
            print(
                f"[SAFETY BLOCK] '{args.mode}' triggers 429/503 quarantine limits and must NOT run against remote/prod URL ({args.url}) without --yes-allow-remote.",
                file=sys.stderr,
            )
            return 2

    ctx = ssl._create_unverified_context()
    counts = Counter()
    latencies = []
    errors = []

    def build_job(idx: int):
        if args.mode == "smoke":
            return "/api/version", "GET", None, {}
        if args.mode == "mixed":
            paths = ["/api/version", "/api/agent/version-manifest", "/login"]
            return paths[idx % len(paths)], "GET", None, {}
        if args.mode == "rate-limit-events":
            body = json.dumps({"token": args.token, "events": []}).encode("utf-8")
            hdrs = {"Content-Type": "application/json", "X-Forwarded-For": args.xff_ip}
            return "/api/app/events", "POST", body, hdrs
        if args.mode == "concurrency-shed":
            body = json.dumps({"token": args.token, "events": [{"line": f"10.0.0.1 GET /load?i={idx} HTTP/1.1 200"}]}).encode("utf-8")
            ip = f"10.99.{(idx // 250) % 250}.{(idx % 250) + 1}"
            hdrs = {"Content-Type": "application/json", "X-Forwarded-For": ip}
            return "/api/app/events", "POST", body, hdrs
        raise ValueError(f"Unsupported mode: {args.mode}")

    print(f"==> Target: {args.url} | Mode: {args.mode} | Requests: {args.requests} | Concurrency: {args.concurrency}")
    started = time.perf_counter()

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as pool:
        futures = []
        for idx in range(args.requests):
            path, method, payload, hdrs = build_job(idx)
            futures.append(pool.submit(_send_one, args.url, path, method, payload, hdrs, args.timeout, ctx))
        for fut in concurrent.futures.as_completed(futures):
            code, ms, err = fut.result()
            counts[code] += 1
            latencies.append(ms)
            if err and len(errors) < 5:
                errors.append(err)

    elapsed = max(0.001, time.perf_counter() - started)
    lat_sorted = sorted(latencies)
    rps = args.requests / elapsed

    print("-" * 64)
    print(f"Elapsed     : {elapsed:.2f}s | Throughput: {rps:.1f} req/s")
    print(f"Status Codes: {dict(sorted(counts.items(), key=lambda kv: kv[0]))}")
    if lat_sorted:
        print(
            f"Latency (ms): min={lat_sorted[0]:.1f} | avg={statistics.mean(lat_sorted):.1f} | "
            f"p50={_percentile(lat_sorted, 50):.1f} | p95={_percentile(lat_sorted, 95):.1f} | "
            f"p99={_percentile(lat_sorted, 99):.1f} | max={lat_sorted[-1]:.1f}"
        )
    if errors:
        print(f"Sample Network Errors ({counts.get(0, 0)} total): {errors}")
    print("-" * 64)

    has_5xx = any(500 <= code <= 599 and code != 503 for code in counts)
    if args.fail_on_5xx and (has_5xx or counts.get(0, 0) > 0):
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description="BSMART SOC Load & Rate-Limit Benchmark CLI")
    parser.add_argument("--url", default="http://127.0.0.1:8001", help="Target SOC base URL (default: http://127.0.0.1:8001)")
    parser.add_argument("--mode", choices=["smoke", "mixed", "rate-limit-events", "concurrency-shed"], default="smoke")
    parser.add_argument("--requests", type=int, default=100, help="Total requests to send")
    parser.add_argument("--concurrency", type=int, default=20, help="Parallel worker threads")
    parser.add_argument("--token", default="staging-bench-token", help="Enrollment token for event ingestion modes")
    parser.add_argument("--xff-ip", default="198.51.100.77", help="Simulated X-Forwarded-For IP for rate-limit testing")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds")
    parser.add_argument("--yes-allow-remote", action="store_true", help="Allow running flood/shed tests against non-localhost URLs")
    parser.add_argument("--fail-on-5xx", action="store_true", help="Exit 1 on unexpected 5xx or transport errors")
    args = parser.parse_args()
    sys.exit(run_benchmark(args))


if __name__ == "__main__":
    main()

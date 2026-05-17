#!/usr/bin/env python3
"""
Нагрузочный тест DoS — сценарий для зачёта: сначала app, потом nginx.

  python scripts/load_test.py demo

Или по отдельности:
  python scripts/load_test.py --mode app --attack-ips 1 --per-ip 12 --delay 0
  python scripts/load_test.py --mode nginx --requests 80 --attack-ips 1
"""
import argparse
import concurrent.futures
import json
import random
import sys
import time
import urllib.error
import urllib.request

ATTACKER_IP_POOL = [f"203.0.113.{n}" for n in (50, 51, 52, 53, 54)]


def get_attack_ips(count: int) -> list[str]:
    count = max(1, min(count, len(ATTACKER_IP_POOL)))
    return ATTACKER_IP_POOL[:count]


def hit(url: str, fake_ip: str | None) -> tuple[int, float, str | None, str]:
    start = time.perf_counter()
    marker = None
    headers = {}
    if fake_ip:
        headers["X-Forwarded-For"] = fake_ip

    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            code = resp.getcode()
            body = resp.read().decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as e:
        code = e.code
        body = e.read().decode("utf-8", errors="ignore")
    except Exception:
        code = 0
        body = ""

    if "DOS_BLOCKED_140" in body:
        try:
            marker = json.loads(body).get("marker")
        except json.JSONDecodeError:
            marker = "DOS_BLOCKED_140"

    elapsed = (time.perf_counter() - start) * 1000
    return code, elapsed, marker, fake_ip or "real"


def run_parallel(url: str, requests_count: int, workers: int, attack_ips: list[str]) -> None:
    ok = blocked_nginx = blocked_app = 0
    ip_cycle = [random.choice(attack_ips) for _ in range(requests_count)]

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(hit, url, ip) for ip in ip_cycle]
        for f in concurrent.futures.as_completed(futures):
            code, ms, marker, ip = f.result()
            if code == 200:
                ok += 1
            elif code in (429, 503):
                if marker == "DOS_BLOCKED_140":
                    blocked_app += 1
                else:
                    blocked_nginx += 1
            tag = f" marker={marker}" if marker else ""
            print(f"ip={ip} code={code} time_ms={ms:.1f}{tag}")

    print(
        f"\n[nginx] Итого: OK={ok}, "
        f"блокировка на границе(429)={blocked_nginx}, "
        f"дошло до Flask(маркер)={blocked_app}"
    )
    print(f"Пул IP: {', '.join(attack_ips)}")


def run_app_limit(url: str, attack_ips: list[str], per_ip: int, delay: float) -> None:
    ok = blocked = 0
    n = 0
    for ip in attack_ips:
        print(f"\n--- [Flask] IP {ip}, {per_ip} запросов (лимит ~5 за 10 с) ---")
        for _ in range(per_ip):
            n += 1
            code, ms, marker, _ = hit(url, ip)
            tag = f" marker={marker}" if marker else ""
            print(f"[{n}] ip={ip} code={code} time_ms={ms:.1f}{tag}")
            if code == 200:
                ok += 1
            elif code == 429:
                blocked += 1
            if delay > 0:
                time.sleep(delay)

    print(f"\n[Flask] Итого: OK={ok}, blocked(429)={blocked}")
    if blocked:
        print("Есть маркер DOS_BLOCKED_140 — сервис безопасности в контейнере app.")


def run_demo() -> None:
    print("=" * 60)
    print("ШАГ 1/2: Flask (:5000) — сервис безопасности + маркер")
    print("=" * 60)
    run_app_limit(
        "http://localhost:5000/api/health",
        ["203.0.113.50"],
        per_ip=12,
        delay=0,
    )
    print("\n" + "=" * 60)
    print("ШАГ 2/2: nginx (:8080) — первая линия защиты")
    print("=" * 60)
    time.sleep(1)
    run_parallel(
        "http://localhost:8080/api/health",
        requests_count=80,
        workers=20,
        attack_ips=["203.0.113.50"],
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "command",
        nargs="?",
        default="test",
        choices=["test", "demo"],
        help="demo = app, затем nginx",
    )
    parser.add_argument("--mode", choices=["nginx", "app"], default="nginx")
    parser.add_argument("--requests", type=int, default=80)
    parser.add_argument("--workers", type=int, default=20)
    parser.add_argument("--attack-ips", type=int, default=1)
    parser.add_argument("--per-ip", type=int, default=12)
    parser.add_argument("--delay", type=float, default=0.0)
    parser.add_argument("--url", default=None)
    parser.add_argument("--no-fake-ip", action="store_true")
    args = parser.parse_args()

    if args.command == "demo":
        run_demo()
        return

    attack_ips = [] if args.no_fake_ip else get_attack_ips(args.attack_ips)

    if args.url:
        url = args.url
    elif args.mode == "app":
        url = "http://localhost:5000/api/health"
    else:
        url = "http://localhost:8080/api/health"

    print(f"Режим: {args.mode}, URL: {url}")
    if attack_ips:
        print(f"Пул IP: {', '.join(attack_ips)}\n")

    if args.mode == "app":
        if not attack_ips:
            print("Для app укажите поддельные IP (без --no-fake-ip)")
            sys.exit(1)
        run_app_limit(url, attack_ips, args.per_ip, args.delay)
    else:
        if not attack_ips:
            print("Для nginx нужны поддельные IP")
            sys.exit(1)
        run_parallel(url, args.requests, args.workers, attack_ips)


if __name__ == "__main__":
    main()

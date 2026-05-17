#!/usr/bin/env python3
"""
Генерация тестового набора HTTP-запросов для проверки алгоритма
интеллектуальной обработки и сервиса защиты от DoS (п.9 ТЗ).
Запуск: python data/generate_dataset.py
"""
import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

OUTPUT = Path(__file__).parent / "test_traffic.csv"
random.seed(19)

ENDPOINTS = ["/", "/login", "/api/health", "/api/metrics", "/analytics/"]
IPS_NORMAL = [f"10.0.0.{i}" for i in range(2, 12)]
IPS_ATTACK = ["203.0.113.50", "203.0.113.51"]

rows = []
base_time = datetime.utcnow() - timedelta(hours=2)

for i in range(400):
    t = base_time + timedelta(seconds=i * 5)
    ip = random.choice(IPS_NORMAL)
    rows.append(
        {
            "timestamp": t.isoformat(),
            "client_ip": ip,
            "endpoint": random.choice(ENDPOINTS),
            "method": random.choice(["GET", "POST"]),
            "response_code": random.choice([200, 200, 302]),
            "response_time_ms": round(random.uniform(20, 120), 2),
            "blocked": False,
            "label": "normal",
        }
    )

for i in range(150):
    t = base_time + timedelta(seconds=2000 + i)
    ip = random.choice(IPS_ATTACK)
    rows.append(
        {
            "timestamp": t.isoformat(),
            "client_ip": ip,
            "endpoint": "/api/metrics",
            "method": "POST",
            "response_code": random.choice([429, 429, 200]),
            "response_time_ms": round(random.uniform(5, 40), 2),
            "blocked": random.choice([True, True, False]),
            "label": "dos_candidate",
        }
    )

with OUTPUT.open("w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=rows[0].keys())
    writer.writeheader()
    writer.writerows(rows)

print(f"Сгенерировано {len(rows)} записей -> {OUTPUT}")

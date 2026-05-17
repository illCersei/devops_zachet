#!/usr/bin/env python3
"""Импорт CSV в БД через API/приложение (для демонстрации п.10)."""
import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import create_app
from app.extensions import db
from app.models import RequestLog

CSV_PATH = Path(__file__).resolve().parents[1] / "data" / "test_traffic.csv"


def main():
    app = create_app()
    with app.app_context():
        with CSV_PATH.open(encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                log = RequestLog(
                    client_ip=row["client_ip"],
                    endpoint=row["endpoint"],
                    method=row["method"],
                    response_code=int(row["response_code"]),
                    response_time_ms=float(row["response_time_ms"]),
                    blocked=row["blocked"].lower() == "true",
                    block_reason="imported_dos" if row["blocked"].lower() == "true" else None,
                )
                db.session.add(log)
        db.session.commit()
        print(f"Импортировано записей: {RequestLog.query.count()}")


if __name__ == "__main__":
    main()

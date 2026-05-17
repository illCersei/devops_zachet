#!/usr/bin/env python3
"""
Очистка данных в PostgreSQL.

Примеры:
  docker compose exec app python scripts/clear_db.py
  docker compose exec app python scripts/clear_db.py --users
  python scripts/clear_db.py   # локально, если настроен DATABASE_URL
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import create_app, dos_service
from app.extensions import db
from app.models import RequestLog, SecurityEvent, User


def main():
    parser = argparse.ArgumentParser(description="Очистка таблиц CloudSaaS Monitor")
    parser.add_argument(
        "--users",
        action="store_true",
        help="Также удалить всех пользователей (users)",
    )
    parser.add_argument(
        "--keep-users",
        action="store_true",
        help="Явно оставить пользователей (по умолчанию)",
    )
    args = parser.parse_args()

    app = create_app()
    with app.app_context():
        n_logs = RequestLog.query.delete()
        n_events = SecurityEvent.query.delete()
        n_users = 0
        if args.users and not args.keep_users:
            n_users = User.query.delete()

        db.session.commit()

        if dos_service:
            cleared = dos_service.clear_blocks()
            print(f"Сброшено блокировок в памяти (DoS): {cleared}")

        print(f"Удалено request_logs: {n_logs}")
        print(f"Удалено security_events: {n_events}")
        if n_users:
            print(f"Удалено users: {n_users}")
        else:
            print("Таблица users: без изменений")
        print("Готово.")


if __name__ == "__main__":
    main()

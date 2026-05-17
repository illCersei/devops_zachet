# CloudSaaS Monitor — вариант 19 (DoS, УБИ 140)

SaaS-платформа мониторинга облачных ресурсов с паттерном защиты от отказа в обслуживании (УБИ 140).

**Тема:** разработка паттерна безопасности при угрозе «отказ в обслуживании» в контейнерной инфраструктуре.

---

## Требования

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (запущен)
- Python 3.10+ (для скриптов на хосте)
- kubectl (опционально, для п.7–8 ТЗ)

---

## Архитектура

```
Браузер → nginx:8080 → Flask:5000 → PostgreSQL
                              ↑
                         pgAdmin:5050
```

| Контейнер | Имя | Порт | Назначение |
|-----------|-----|------|------------|
| nginx | dos_nginx | **8080** | Прокси, `limit_req` |
| Flask | dos_flask | 5000 (внутр.) | Приложение, `DosProtectionService` |
| PostgreSQL | dos_postgres | — | БД |
| pgAdmin | dos_pgadmin | **5050** | Администрирование БД |

---

## 1. Запуск и остановка

```powershell
cd c:\Users\Cersei\Documents\stdy\devops

# Сборка и запуск (4 контейнера)
docker compose up --build -d

# Статус
docker compose ps

# Логи приложения
docker compose logs -f app

# Остановка
docker compose down

# Остановка + удаление тома БД (полный сброс PostgreSQL)
docker compose down -v
```

**После `up`:**

| Сервис | URL | Учётные данные |
|--------|-----|----------------|
| Сайт | http://localhost:8080 | регистрация на сайте |
| pgAdmin | http://localhost:5050 | `admin@fa.ru` / `admin` |
| API health | http://localhost:8080/api/health | — |

**pgAdmin → подключение к БД:** Host `db`, Port `5432`, DB `cloudsaas`, User `clouduser`, Password `cloudpass`.

---

## 2. Работа с сайтом

1. http://localhost:8080 → **Регистрация** (ФИО ≥ 3 символов, пароль ≥ 6).
2. **Вход** → **Профиль**.
3. **Аналитика** — таблица, график, ML (нужны данные в `request_logs`, см. ниже).

---

## 3. Очистка базы данных

Скрипт `scripts/clear_db.py` удаляет логи и события безопасности, сбрасывает блокировки DoS в памяти Flask.

```powershell
# Очистить логи и security_events (пользователей оставить)
docker compose exec app python scripts/clear_db.py

# Очистить всё, включая зарегистрированных пользователей
docker compose exec app python scripts/clear_db.py --users
```

**Дополнительно** — сброс блокировок без очистки БД:

```powershell
curl -X POST http://localhost:8080/api/security/unblock
```

**Полный сброс** (БД + том Docker):

```powershell
docker compose down -v
docker compose up --build -d
```

---

## 4. Тестовые данные (п.9–10 ТЗ)

```powershell
# Сгенерировать CSV (550 записей)
python data\generate_dataset.py

# Импорт в PostgreSQL
docker compose exec app python scripts/import_dataset.py

# Обновить страницу «Аналитика» в браузере
```

После импорта на http://localhost:8080/analytics/ — таблица и графики.

---

## 5. Тест защиты от DoS (п.10 ТЗ)

Поддельные IP `203.0.113.50–54` — ваш браузер не блокируется.

### Рекомендуемый сценарий: app → nginx

```powershell
python scripts\load_test.py demo
```

- **Шаг 1** — Flask `:5000`: маркер `DOS_BLOCKED_140` в ответе 429.
- **Шаг 2** — nginx `:8080`: массовые 429 на границе.

### По отдельности

```powershell
# Сервис безопасности Flask (порт 5000)
python scripts\load_test.py --mode app --attack-ips 1 --per-ip 12 --delay 0

# nginx (порт 8080)
python scripts\load_test.py --mode nginx --requests 80 --attack-ips 1 --workers 20
```

| Параметр | Описание |
|----------|----------|
| `--attack-ips N` | Сколько IP из пула 50–54 (1–5) |
| `--per-ip N` | Запросов подряд с каждого IP (режим app) |
| `--delay 0` | Без паузы — быстрее срабатывает лимит |
| `--no-fake-ip` | Атака с вашего IP (можете заблокировать себя) |

**Проверка API:**

```powershell
curl http://localhost:8080/api/health
curl http://localhost:8080/api/security/events
curl http://localhost:8080/api/logs/recent
```

---

## 6. Kubernetes (п.7–8 ТЗ)

**Сначала соберите образ** (иначе `ErrImageNeverPull`):

```powershell
docker build -t cloudsaas-app:1.0 .

kubectl apply -f config.yaml
kubectl get pods
kubectl get svc cloudsaas-service
```

Если Pod уже создан без образа:

```powershell
docker build -t cloudsaas-app:1.0 .
kubectl delete pod cloudsaas-dos-pod
kubectl apply -f config.yaml
kubectl get pods
```

Ожидаемо: `READY 4/4`, `STATUS Running`.

Доступ: NodePort **30080** (см. `kubectl get svc`).

---

## 7. Документы для сдачи

| Файл | Назначение |
|------|------------|
| [TZ.md](TZ.md) | Техническое задание (п.1) |
| [report/OTCHET.md](report/OTCHET.md) | Отчёт — вставить ФИО и группу |
| [PROMPT_PREZENTACIYA.md](PROMPT_PREZENTACIYA.md) | Промпт для 17 слайдов |

---

## 8. Структура проекта

```
devops/
├── app/                    # Flask-приложение
│   ├── security/           # DosProtectionService
│   └── services/           # ML-аналитика
├── nginx/default.conf
├── scripts/
│   ├── load_test.py        # Нагрузочный тест
│   ├── clear_db.py         # Очистка БД
│   └── import_dataset.py   # Импорт CSV
├── data/generate_dataset.py
├── docker-compose.yml
├── config.yaml             # Kubernetes
└── Dockerfile
```

---

## 9. Частые проблемы

| Проблема | Решение |
|----------|---------|
| Сайт отдаёт 429 | `docker compose restart app nginx` или `curl -X POST http://localhost:8080/api/security/unblock` |
| `load_test` все 200 в режиме app | `docker compose up --build -d`, затем `--per-ip 12 --delay 0` |
| Пустая аналитика | `generate_dataset.py` + `import_dataset.py` |
| Порт занят | В `docker-compose.yml` сменить `8080:80` на `8888:80` |
| Ошибка сборки apt | Уже убран из Dockerfile; пересоберите: `docker compose build --no-cache app` |

---

## 10. Шпаргалка команд (копировать)

```powershell
cd c:\Users\Cersei\Documents\stdy\devops

docker compose up --build -d
docker compose ps

python data\generate_dataset.py
docker compose exec app python scripts/import_dataset.py

python scripts\load_test.py demo

docker compose exec app python scripts/clear_db.py

docker compose logs -f app
docker compose down
docker compose down -v
```

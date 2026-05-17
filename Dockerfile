FROM python:3.11-slim

WORKDIR /app

# psycopg2-binary, numpy, pandas, sklearn, matplotlib — готовые wheels,
# apt-get не нужен (избегаем сбоев зеркал Debian 502)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV FLASK_APP=wsgi.py
EXPOSE 5000

# 1 worker — общий счётчик rate limit (иначе лимит «размазывается» по процессам)
CMD ["gunicorn", "-b", "0.0.0.0:5000", "-w", "1", "--threads", "4", "wsgi:application"]

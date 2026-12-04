# SecWatch for OPNsense — non-root, read-only-friendly image.
# No secrets are baked in: all configuration arrives via environment variables.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    DB_PATH=/data/app.db

RUN groupadd --gid 10001 app \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin app

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Application code.
COPY app/ app/

# Writable state (sqlite DB) lives on a volume owned by the
# app user, so the rest of the filesystem can run read-only (see compose).
RUN mkdir -p /data && chown -R 10001:10001 /data
VOLUME /data

USER 10001:10001

EXPOSE 8080

# urllib is stdlib — no curl dependency in the slim image.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"]

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
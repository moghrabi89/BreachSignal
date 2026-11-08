FROM codenotary/immuclient:1.11.1 AS immuclient

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    BREACHSIGNAL_DB_PATH=/data/breachsignal.db \
    AUDIT_LOG_PATH=/data/audit.jsonl \
    HOST=0.0.0.0 \
    PORT=8000

WORKDIR /app

COPY --from=immuclient /app/immuclient /usr/local/bin/immuclient

RUN groupadd --gid 10001 breachsignal \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin breachsignal \
    && mkdir -p /data \
    && chown -R 10001:10001 /data

COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY backend/ ./backend/
COPY frontend/ ./frontend/
COPY run_server.py ./

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4)"

CMD ["uvicorn", "backend.asgi:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]


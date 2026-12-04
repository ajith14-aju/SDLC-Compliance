# Multi-stage, non-root, read-only-filesystem compatible Engine image
FROM python:3.12-slim AS builder
WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY engine/pyproject.toml /build/engine/pyproject.toml
COPY engine/app /build/engine/app
RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir /build/engine

FROM python:3.12-slim AS runtime
WORKDIR /app

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin sdlc

COPY --from=builder /opt/venv /opt/venv
COPY engine/app /app/engine/app
COPY catalog /app/catalog

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app/engine" \
    PYTHONDONTWRITEBYTECODE="1" \
    PYTHONUNBUFFERED="1" \
    TMPDIR="/tmp"

EXPOSE 8000
USER 10001

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/v1/health', timeout=2)"]

CMD ["python", "-m", "uvicorn", "app.main:app", "--app-dir", "/app/engine", "--host", "0.0.0.0", "--port", "8000"]

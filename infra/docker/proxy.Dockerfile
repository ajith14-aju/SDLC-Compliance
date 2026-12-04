# Client-side Model B Forward Proxy (TLS 1.3 mTLS + Redaction + Egress Gate)
FROM python:3.12-slim AS builder
WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY engine/pyproject.toml /build/engine/pyproject.toml
COPY engine/app /build/engine/app
RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir /build/engine

FROM python:3.12-slim AS runtime
WORKDIR /app

RUN useradd --create-home --uid 10002 --shell /usr/sbin/nologin sdlc-proxy

COPY --from=builder /opt/venv /opt/venv
COPY engine/app /app/engine/app

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH="/app/engine" \
    PYTHONDONTWRITEBYTECODE="1" \
    PYTHONUNBUFFERED="1"

USER 10002
ENTRYPOINT ["python", "-c", "import app.egress.proxy as p; print('Model B Forward Proxy ready:', p.ModelBForwardProxyClient.__name__)"]

# Multi-stage Dockerfile for Web-Sentinel v5.0
# Default builds the lightweight zero-dependency core.
# To bundle optional extras: docker build --build-arg EXTRAS="yaml,http2" -t web-sentinel .
FROM python:3.12-slim AS builder

ARG EXTRAS=""
WORKDIR /src
COPY pyproject.toml MANIFEST.in README.md LICENSE sentinel.py ./
COPY core ./core
COPY modules ./modules
COPY templates ./templates
COPY webui ./webui

RUN pip install --no-cache-dir --upgrade pip setuptools wheel \
    && if [ -n "$EXTRAS" ]; then \
         pip install --no-cache-dir --prefix=/install ".[${EXTRAS}]"; \
       else \
         pip install --no-cache-dir --prefix=/install .; \
       fi

FROM python:3.12-slim

LABEL org.opencontainers.image.title="Web-Sentinel" \
      org.opencontainers.image.description="Modular Web/API Security Audit & Recon Platform" \
      org.opencontainers.image.source="https://github.com/anggalabs/web-sentinel" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN useradd --create-home --shell /bin/sh sentinel \
    && mkdir -p /data/reports \
    && chown -R sentinel:sentinel /data

COPY --from=builder /install /usr/local

USER sentinel
WORKDIR /data

EXPOSE 8765
ENTRYPOINT ["web-sentinel"]
CMD ["--help"]

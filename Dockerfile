# syntax=docker/dockerfile:1

# --- Stage 1: Build virtual environment ---
FROM ghcr.io/astral-sh/uv:python3.13-bookworm-slim@sha256:531f855bda2c73cd6ef67d56b733b357cea384185b3022bd09f05e002cd144ca AS builder

WORKDIR /app

# Enable bytecode compilation
ENV UV_COMPILE_BYTECODE=1

# Copy files required to install dependencies
COPY pyproject.toml uv.lock README.md ./

# Install runtime dependencies in a cached layer
RUN uv sync --locked --no-dev --no-install-project

# Copy source code
COPY src/ ./src

# Install the project itself
RUN uv sync --locked --no-dev --no-editable


# --- Stage 2: Final minimal runtime ---
FROM python:3.13-slim-bookworm@sha256:e7eb637a371cde6969075753238611dfda78dc9eeea4b5790708ebf4f1addee7 AS runtime

LABEL org.opencontainers.image.title="impersonate-proxy" \
      org.opencontainers.image.description="HTTP/HTTPS proxy that impersonates browser TLS fingerprints using curl_cffi" \
      org.opencontainers.image.vendor="PSA Intelligence Pte Ltd" \
      org.opencontainers.image.source="https://github.com/psaintelligence/impersonate-proxy" \
      org.opencontainers.image.documentation="https://psaintelligence.github.io/impersonate-proxy/" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

# Copy the compiled virtual environment from the builder
COPY --from=builder /app/.venv /app/.venv

# Healthcheck script (local /healthz + end-to-end Microsoft connectivity probe)
COPY --chmod=0644 docker/healthcheck.py /app/healthcheck.py

# Add virtual environment bin directory to PATH
ENV PATH="/app/.venv/bin:${PATH}"

# Define default configuration environments
ENV IMPERSONATE_PROXY_HOST="0.0.0.0"
ENV IMPERSONATE_PROXY_PORT="8899"
ENV IMPERSONATE_PROXY_CA_DIR="/home/impersonate/.config/impersonate-proxy"
ENV IMPERSONATE_PROXY_IMPERSONATE="chrome"
ENV IMPERSONATE_PROXY_DEBUG="false"

# Run as a dedicated non-root numeric UID/GID (10001:10001); pre-create the CA
# dirs the image and docker-compose.yml may mount volumes on so they stay writable.
RUN groupadd --gid 10001 impersonate \
    && useradd --no-log-init --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin impersonate \
    && mkdir -p /home/impersonate/.config/impersonate-proxy /certs \
    && chown -R 10001:10001 /home/impersonate /certs

# Expose proxy port
EXPOSE 8899

# Persistent volume for CA files
VOLUME ["/home/impersonate/.config/impersonate-proxy"]

# Verify local /healthz liveness and optional end-to-end proxying
# (set IMPERSONATE_PROXY_HEALTHCHECK_URL="" for zero-egress air-gapped deployments)
HEALTHCHECK --interval=30s --timeout=15s --start-period=10s --retries=3 \
    CMD ["python", "/app/healthcheck.py"]

USER 10001:10001

# Run the proxy CLI
ENTRYPOINT ["impersonate-proxy"]

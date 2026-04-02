# ── ButterFence Cloud — Backend Dockerfile ─────────────────────────────────────
# Target: AWS App Runner / ECS / any container host
# Exposes: port 8000 (HTTP)
# ──────────────────────────────────────────────────────────────────────────────

# ── Stage 1: Build deps in a slim build image ──────────────────────────────────
FROM python:3.11-slim AS builder

WORKDIR /build

# System packages needed to compile psycopg2 + cryptography wheels
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    libssl-dev \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy only the files needed for dependency resolution first (layer cache)
COPY pyproject.toml README.md ./
COPY src/ ./src/

# Install all production extras into a user-local site-packages we can copy
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir --prefix=/install ".[api,cloud]"


# ── Stage 2: Lean runtime image ────────────────────────────────────────────────
FROM python:3.11-slim AS runtime

LABEL maintainer="ButterFence <team@butterfence.com>"
LABEL org.opencontainers.image.description="ButterFence Cloud — AWS security scanner API"

# Runtime system packages only (libpq for psycopg2)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    && rm -rf /var/lib/apt/lists/*

# Non-root user for security
RUN addgroup --system bf && adduser --system --ingroup bf bf

WORKDIR /app

# Copy installed packages from builder
COPY --from=builder /install /usr/local

# Copy source code
COPY --from=builder /build/src ./src
COPY --from=builder /build/pyproject.toml .

# Make sure our package is importable
ENV PYTHONPATH=/app/src

# ── Runtime environment defaults (override via App Runner env vars) ────────────
# Never hard-code secrets here — pass them at deploy time!
ENV LLM_PROVIDER=bedrock
ENV BEDROCK_MODEL_ID=us.meta.llama3-3-70b-instruct-v1:0
ENV AWS_DEFAULT_REGION=us-east-1
# PORT is injected dynamically by Render at runtime — do not hardcode it
ENV PORT=10000

# Switch to non-root
USER bf

EXPOSE 10000

# Health-check (Render also runs its own HTTP health checks separately)
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:${PORT:-10000}/health')"

# Shell form (not exec form) so $PORT is expanded by the shell at runtime
CMD python -m uvicorn butterfence.api:app \
    --host 0.0.0.0 \
    --port ${PORT:-10000} \
    --workers 2 \
    --log-level info

# Breachcomber: one image for the dashboard server and the scheduled updater.
#   docker compose up -d        (see README "Deploying with Docker")

# --- frontend ---------------------------------------------------------------
FROM node:22.23.3-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# --- app ----------------------------------------------------------------------
FROM python:3.14.7-slim AS app
COPY --from=ghcr.io/astral-sh/uv:0.12.15 /uv /bin/uv

# wamerican: the dictionary word list entity resolution uses to skip everyday words
# ("Target", "Island") when matching victim names in headlines.
RUN apt-get update \
 && apt-get install -y --no-install-recommends wamerican \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 1000 breachcomber

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    PATH=/app/.venv/bin:$PATH \
    BREACHCOMBER_ROOT=/app \
    BREACHCOMBER_DATA=/app/data \
    TLDEXTRACT_CACHE=/tmp/tldextract \
    PYTHONUNBUFFERED=1

# Dependencies first, so code changes don't reinstall them.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --extra llm --no-install-project
COPY src/ src/
RUN uv sync --frozen --no-dev --extra llm --no-editable

COPY reference/ reference/
COPY scripts/ scripts/
COPY breachcomber.toml ./
COPY --from=web /web/dist web/dist

RUN mkdir -p /app/data && chown -R breachcomber:breachcomber /app/data
USER breachcomber
VOLUME ["/app/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/meta', timeout=4)"

CMD ["breachcomber", "serve", "--host", "0.0.0.0", "--port", "8000"]

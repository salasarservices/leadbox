# syntax=docker/dockerfile:1
# Build from the repository root:  docker build -f backend/Dockerfile -t leadbox .

# --- web stage: build the React app ----------------------------------------------------------
FROM node:24-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY frontend/ ./
RUN npm run build

# --- build stage: install Python dependencies into an isolated virtualenv --------------------
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
COPY backend/requirements.txt .
RUN pip install -r requirements.txt

# --- runtime stage: small image, no build tools, non-root user -------------------------------
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PATH="/opt/venv/bin:$PATH" \
    LEADBOX_API_PREFIX=/api LEADBOX_STATIC_DIR=/srv/static
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin leadbox
COPY --from=build /opt/venv /opt/venv
WORKDIR /srv
COPY backend/app ./app
COPY backend/migration ./migration
COPY backend/alembic ./alembic
COPY backend/alembic.ini ./alembic.ini
COPY --from=web /web/dist ./static
USER 10001
EXPOSE 8080
# Cloud Run sets $PORT; trust the proxy headers it adds so client IPs reach the audit log.
CMD ["sh", "-c", "exec uvicorn app.server:server --host 0.0.0.0 --port ${PORT:-8080} --proxy-headers --forwarded-allow-ips='*' --no-server-header"]

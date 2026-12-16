# syntax=docker/dockerfile:1
# --- build stage: install dependencies into an isolated virtualenv --------------------------
FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
COPY requirements.txt .
RUN pip install -r requirements.txt

# --- runtime stage: small image, no build tools, non-root user ------------------------------
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PATH="/opt/venv/bin:$PATH"
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin leadbox
COPY --from=build /opt/venv /opt/venv
WORKDIR /srv
COPY app ./app
COPY migration ./migration
COPY alembic ./alembic
COPY alembic.ini ./alembic.ini
USER 10001
EXPOSE 8080
# Cloud Run sets $PORT; trust the proxy headers it adds so client IPs reach the audit log.
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --proxy-headers --forwarded-allow-ips='*' --no-server-header"]

FROM python:3.12-slim@sha256:090ba77e2958f6af52a5341f788b50b032dd4ca28377d2893dcf1ecbdfdfe203
LABEL maintainer="SENTINEL Team"
LABEL description="SENTINEL alert service — threat alerting and notification dispatch"

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r sentinel && useradd -r -g sentinel -d /app -s /sbin/nologin sentinel

WORKDIR /app

COPY auth_middleware.py observability.py metrics.py resilience.py tenant_middleware.py ./
COPY audit_logger.py audit_merkle.py secret_crypto.py ./
COPY integrations/ integrations/
COPY _lib/ _lib/

COPY alert-service/requirements.lock .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir --require-hashes -r requirements.lock

COPY alert-service/ alert-service/

RUN chown -R sentinel:sentinel /app
USER sentinel

WORKDIR /app/alert-service

ENV PYTHONUNBUFFERED=1
EXPOSE 5002

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:5002/health || exit 1

# How many processes serve requests. gunicorn and uvicorn both read this.
ENV WEB_CONCURRENCY=4

CMD ["gunicorn", "app:app", "-b", "0.0.0.0:5002", "-k", "gevent", "--timeout", "120", "--access-logfile", "-"]

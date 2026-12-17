# Restricted scanner image: no secrets, no database clients, non-root runtime.
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY . ./scanner

RUN groupadd --gid 10001 scanner \
    && useradd --uid 10001 --gid scanner --create-home --shell /usr/sbin/nologin scanner \
    && chown -R scanner:scanner /app

USER 10001:10001
EXPOSE 8002

# Compose overrides this for the egress-proxy service.
CMD ["python", "-m", "scanner.workers.worker"]

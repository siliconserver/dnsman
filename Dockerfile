# DNSman container image
FROM python:3.13-slim

ARG VERSION=dev
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data \
    DNSMAN_VERSION=${VERSION}

# iputils-ping for the optional ping scan
RUN apt-get update \
 && apt-get install -y --no-install-recommends iputils-ping \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 1000 --home /app dnsman \
 && mkdir -p /data && chown dnsman /data

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app

USER dnsman
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz').status == 200 else 1)"

# Traefik sets X-Forwarded-*; trust it so client IPs (login throttling) are correct.
CMD ["uvicorn", "app.main:app_factory", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
LABEL org.opencontainers.image.source="https://github.com/siliconserver/dnsman" \
      org.opencontainers.image.description="DNSman - manage local DNS and DHCP of a Pi-hole v6" \
      org.opencontainers.image.licenses="MIT"

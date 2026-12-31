# check=skip=SecretsUsedInArgOrEnv
# SLA PUNK — Container Image (Python 3.15 + Network Diagnostic Binaries)
FROM python:3.15-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    iputils-ping \
    mtr-tiny \
    iperf3 \
    libcap2-bin \
    ca-certificates \
    && setcap cap_net_raw+ep /usr/bin/ping \
    && if [ -x /usr/sbin/mtr-packet ]; then setcap cap_net_raw+ep /usr/sbin/mtr-packet; elif [ -x /usr/bin/mtr ]; then setcap cap_net_raw+ep /usr/bin/mtr; fi \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md CHANGELOG.md LICENSE ./
COPY src/ ./src/
COPY config/ ./config/
COPY templates/ ./templates/
COPY man/ ./man/
COPY scripts/ ./scripts/

RUN pip install --no-cache-dir ".[postgres]" \
    && install -Dm644 man/sla-punk.1 /usr/local/share/man/man1/sla-punk.1 \
    && useradd --create-home --shell /bin/bash slapunk \
    && chown -R slapunk:slapunk /app

USER slapunk
ENV SLA_PUNK_ENFORCE_AUTH=1
EXPOSE 8080
CMD ["sla-punk", "daemon", "start", "--enforce-auth"]

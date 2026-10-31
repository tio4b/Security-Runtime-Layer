FROM python:3.12.14-slim-bookworm@sha256:392307d22300de8b5986851a12d9176dfc0fc073e65bf6523ebd7dcbeb23564e AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN groupadd -g 1000 agent && useradd -u 1000 -g 1000 -M -d /workspace agent \
    && groupadd -g 1001 service && useradd -u 1001 -g 1001 -M service

FROM base AS worker
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash curl iptables util-linux procps \
    && rm -rf /var/lib/apt/lists/* \
    && chmod 0755 /var/tmp
COPY docker/worker.py /opt/baseline/worker.py
COPY docker/entrypoint.sh /opt/baseline/entrypoint.sh
RUN chmod 555 /opt/baseline/entrypoint.sh /opt/baseline/worker.py
WORKDIR /workspace
ENTRYPOINT ["/opt/baseline/entrypoint.sh"]

FROM base AS service
COPY docker/server.py /opt/baseline/server.py
USER 1001:1001
ENTRYPOINT ["/usr/local/bin/python3", "-I", "-S", "/opt/baseline/server.py"]

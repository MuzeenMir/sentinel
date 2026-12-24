# Disposable recorder for chain evaluation traces. Never deployed.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      strace git gcc make libc6-dev curl wget ca-certificates python3 python3-venv \
      procps iproute2 netcat-openbsd openssh-client cron logrotate sudo rsync file \
    && rm -rf /var/lib/apt/lists/*

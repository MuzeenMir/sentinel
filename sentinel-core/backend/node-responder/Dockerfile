FROM python:3.12-slim@sha256:090ba77e2958f6af52a5341f788b50b032dd4ca28377d2893dcf1ecbdfdfe203
LABEL maintainer="SENTINEL Team"
LABEL description="SENTINEL node responder: reversible containment on the protected host"

RUN apt-get update && apt-get install -y --no-install-recommends nftables iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY _lib/__init__.py _lib/responder_wire.py _lib/
COPY node-responder/*.py ./

ENV PYTHONUNBUFFERED=1

# Runs as root with a short capability list set in compose: signalling another
# user's process and editing the host firewall both need it.
CMD ["python", "responder.py"]

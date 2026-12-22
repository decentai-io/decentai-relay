# The DecentAI relay (docs/protocol.md, docs/running.md).
#
#   docker build -t decentai-relay .
#   docker run ... decentai-relay
#
# Python's standard library and PyCA cryptography, which makes issuers and passes and reads a pass once TLS checked
# it. It runs as a user of its own (10001), reads the issuers it trusts from /issuers, serves its ACME challenges from
# /data/acme, and listens on 443 and 80: Docker lets a container's user bind those (its default
# net.ipv4.ip_unprivileged_port_start=0), with no capability. It keeps nothing of its own. Python 3.13 or later: the
# relay reads the path that TLS checked a node's certificate by.
FROM python:3.14-alpine

RUN pip install --no-cache-dir cryptography==46.0.3 \
    && addgroup -S -g 10001 relay \
    && adduser -S -D -H -u 10001 -G relay relay \
    && mkdir -p /data/acme /issuers \
    && chown -R relay:relay /data

WORKDIR /relay
COPY relay ./relay

# PYTHONPATH: the relay is found from any working directory, as when `relay pass` runs in a directory of the operator's
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/relay
# 8443: the peer port, used only at a relay of several machines, and open to its machines alone
EXPOSE 443 80 8443
USER relay
ENTRYPOINT ["python3", "-m", "relay"]

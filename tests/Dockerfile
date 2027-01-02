# Test clients for tests/compose.yaml (stage `tests`) and tests/compose.performance.yaml (stage
# `performance-tests`).
FROM rust:latest AS builder
WORKDIR /worker
COPY . .
RUN cargo build --release --bin tun2proxy-bin

FROM debian:stable-slim AS tests
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-requests iproute2 udhcpc kmod socat \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /worker/target/release/tun2proxy-bin /usr/bin/tun2proxy-bin
COPY tests/tests.py /tests/tests.py
ENV TOOL_PATH=/usr/bin/tun2proxy-bin
CMD ["python3", "-u", "/tests/tests.py", "-v"]

FROM ghcr.io/xjasonlyu/tun2socks:v2.7.0 AS tun2socks
FROM ghcr.io/heiher/hev-socks5-tunnel:2.21.0 AS hev-socks5-tunnel

FROM tests AS performance-tests
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=tun2socks /usr/bin/tun2socks /usr/bin/tun2socks
COPY --from=hev-socks5-tunnel /usr/bin/hev-socks5-tunnel /usr/bin/hev-socks5-tunnel
# Unlike the statically linked tun2socks, hev-socks5-tunnel needs the C library of its image.
COPY --from=hev-socks5-tunnel /lib/ld-musl-*.so.1 /lib/
COPY tests/performance.py /tests/performance.py
CMD ["python3", "-u", "/tests/performance.py"]

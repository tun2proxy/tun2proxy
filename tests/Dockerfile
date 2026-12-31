# Test client for tests/compose.yaml.
FROM rust:latest AS builder
WORKDIR /worker
COPY . .
RUN cargo build --release --bin tun2proxy-bin

FROM debian:stable-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-requests iproute2 udhcpc kmod socat \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /worker/target/release/tun2proxy-bin /usr/bin/tun2proxy-bin
COPY tests/tests.py /tests/tests.py
ENV TOOL_PATH=/usr/bin/tun2proxy-bin
CMD ["python3", "-u", "/tests/tests.py", "-v"]

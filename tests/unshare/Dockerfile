FROM rust:latest AS builder
WORKDIR /worker
COPY . .
RUN cargo build --release --bin tun2proxy-bin

FROM debian:stable-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /worker/target/release/tun2proxy-bin /usr/bin/tun2proxy-bin
COPY tests/unshare/test.sh /test.sh
ENTRYPOINT ["/test.sh"]

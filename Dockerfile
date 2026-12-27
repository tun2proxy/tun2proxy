####################################################################################################
# This is a multi-stage Dockerfile.
# Build with `docker buildx build -t <image-tag> --target <stage> .`
# For example, to build the Alpine-based image while naming it tun2proxy, run:
# `docker buildx build -t tun2proxy --target tun2proxy-alpine .`
####################################################################################################

####################################################################################################
## glibc builder
####################################################################################################
FROM rust:latest AS glibc-builder

    WORKDIR /worker
    COPY ./ .
    RUN cargo build --release

####################################################################################################
## musl builder
####################################################################################################
FROM rust:latest AS musl-builder

    # The C compiler is for the feature mimalloc.
    RUN apt-get update && apt-get install -y --no-install-recommends musl-tools

    WORKDIR /worker
    COPY ./ .
    RUN ARCH=$(rustc -vV | sed -nE 's/host:\s*([^-]+).*/\1/p') \
        && rustup target add "$ARCH-unknown-linux-musl" \
        && cargo build --release --features mimalloc --target "$ARCH-unknown-linux-musl"

    RUN mkdir -p etc tmp \
        && touch etc/resolv.conf \
        && chmod 777 tmp \
        && chmod +t tmp

####################################################################################################
## Alpine image
####################################################################################################
FROM alpine:latest AS tun2proxy-alpine

    COPY --from=musl-builder /worker/target/*/release/tun2proxy-bin /usr/bin/tun2proxy-bin

    ENTRYPOINT ["/usr/bin/tun2proxy-bin", "--setup"]

####################################################################################################
## Ubuntu image
####################################################################################################
FROM ubuntu:latest AS tun2proxy-ubuntu

    COPY --from=glibc-builder /worker/target/release/tun2proxy-bin /usr/bin/tun2proxy-bin

    ENTRYPOINT ["/usr/bin/tun2proxy-bin", "--setup"]

####################################################################################################
## OS-less image (default)
####################################################################################################
FROM scratch AS tun2proxy-scratch

    COPY --from=musl-builder ./tmp /tmp
    COPY --from=musl-builder ./etc /etc
    COPY --from=musl-builder /worker/target/*/release/tun2proxy-bin /usr/bin/tun2proxy-bin

    ENTRYPOINT ["/usr/bin/tun2proxy-bin", "--setup"]

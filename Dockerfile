# syntax=docker/dockerfile:1.7

ARG RUST_VERSION=1.88
FROM rust:${RUST_VERSION}-bookworm AS builder

WORKDIR /src

# Install C build tooling required by aws-lc-sys / cmake
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake perl pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Build optional headless image with:
#   docker build --build-arg CARGO_ARGS="--no-default-features" -t iway:headless .
ARG CARGO_ARGS=""
ARG IWAY_GIT_COMMIT=""

COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY benches ./benches
COPY tests ./tests

ENV IWAY_GIT_COMMIT=${IWAY_GIT_COMMIT}
RUN cargo build --release --locked ${CARGO_ARGS}

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system iway \
    && useradd --system --gid iway --no-create-home --shell /usr/sbin/nologin iway \
    && mkdir -p /opt/iway /etc/iway /var/log/iway \
    && chown -R iway:iway /opt/iway /etc/iway /var/log/iway

COPY --from=builder --chown=iway:iway /src/target/release/iway /opt/iway/iway
COPY --chown=iway:iway config.toml /etc/iway/config.toml

USER iway
WORKDIR /etc/iway

ENV IWAY_LOG_DIR=/var/log/iway
ENV RUST_LOG=info

EXPOSE 443/tcp 443/udp 9090/tcp

ENTRYPOINT ["/opt/iway/iway"]
CMD ["/etc/iway/config.toml"]

# syntax=docker/dockerfile:1.7

ARG RUST_VERSION=1.97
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
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked ${CARGO_ARGS} \
    && install -Dm0755 /src/target/release/iway /out/iway

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system iway \
    && useradd --system --gid iway --no-create-home --shell /usr/sbin/nologin iway \
    && mkdir -p /opt/iway /etc/iway /var/log/iway \
    && chown root:root /opt/iway \
    && chmod 0755 /opt/iway \
    && chown iway:iway /etc/iway /var/log/iway \
    && chmod 0700 /etc/iway /var/log/iway

# Keep the binary root-owned and read-only to the runtime user so an immutable container
# image cannot be modified in place. Mount your real config at /etc/iway/config.toml (ro).
COPY --from=builder --chown=root:root --chmod=0755 /out/iway /opt/iway/iway

USER iway
WORKDIR /etc/iway

# In containers, run directly as PID 1 without the Unix supervisor and log compactly to stdout
# (avoiding duplicate overlayfs log files). Override with IWAY_LOG_DIR=/var/log/iway if needed.
ENV IWAY_NO_SUPERVISOR=1
ENV IWAY_LOG_DIR=none
ENV RUST_LOG=info

EXPOSE 443/tcp 443/udp 9090/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/opt/iway/iway", "--version"]

ENTRYPOINT ["/opt/iway/iway"]
CMD ["/etc/iway/config.toml"]

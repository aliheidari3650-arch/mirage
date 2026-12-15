# syntax=docker/dockerfile:1

# TODO(owner): Pin base images by digest once the digests can be verified, e.g.
#   FROM rust:1-slim-bookworm@sha256:<verified-digest> AS builder
#   FROM debian:bookworm-slim@sha256:<verified-digest> AS runner
# Digests are deliberately not invented here (no offline source was available).

# ---- Build stage -----------------------------------------------------------
# Use a glibc (Debian) toolchain: boring-sys needs cmake/clang/llvm/perl/go/nasm,
# and musl introduces friction with jemalloc and BoringSSL.
FROM rust:1-slim-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        clang \
        llvm \
        libclang-dev \
        linux-libc-dev \
        perl \
        golang \
        nasm \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/turbo-build
COPY . .

# Build only the server binary (no workspace-wide feature flags).
ARG FEATURES=jemalloc,offload
RUN cargo build --release -p turbo-vpn --bin turbo --no-default-features --features "${FEATURES}"

# ---- Runtime stage ---------------------------------------------------------
FROM debian:bookworm-slim AS runner

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

# Non-root user owning its config and data directories. Mount a server.toml at
# /etc/turbo/server.toml (or override CMD) at runtime.
# /etc/mirage is kept owned by turbo:turbo for legacy bind-mount compatibility.
RUN groupadd --system turbo \
    && useradd --system --gid turbo --home-dir /var/lib/turbo turbo \
    && mkdir -p /etc/turbo /var/lib/turbo /usr/srv/turbo /etc/mirage \
    && chown -R turbo:turbo /etc/turbo /var/lib/turbo /usr/srv/turbo /etc/mirage

COPY --from=builder /tmp/turbo-build/target/release/turbo /usr/local/bin/turbo

# The binary stays root:root 0755.
RUN chown root:root /usr/local/bin/turbo && chmod 0755 /usr/local/bin/turbo

# Runtime capability requirements:
#   cap_net_admin      - create/manage the TUN interface (tun-rs).
#   cap_net_bind_service - bind the privileged port 443 as a non-root user.
# Grant file capabilities to the turbo binary only. Never setcap busybox/sh.
RUN setcap 'cap_net_admin,cap_net_bind_service+ep' /usr/local/bin/turbo

# Back-compat wrapper for legacy invocations (no setcap on the wrapper).
RUN printf '%s\n' \
    '#!/bin/sh' \
    "echo \"WARNING: '/usr/local/bin/mirage' is deprecated; use '/usr/local/bin/turbo' instead (wrapper will be removed in Turbo 1.0.0).\" >&2" \
    'exec /usr/local/bin/turbo "$@"' \
    > /usr/local/bin/mirage \
    && chown root:root /usr/local/bin/mirage \
    && chmod 0755 /usr/local/bin/mirage

USER turbo
WORKDIR /var/lib/turbo

EXPOSE 443/tcp 443/udp

ENTRYPOINT ["/usr/local/bin/turbo"]
CMD ["server", "--config", "/etc/turbo/server.toml"]

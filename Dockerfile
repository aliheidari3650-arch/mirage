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

WORKDIR /tmp/mirage-build
COPY . .

# Build only the server binary (no workspace-wide feature flags).
ARG FEATURES=jemalloc,offload
RUN cargo build --release -p mirage --bin mirage --no-default-features --features "${FEATURES}"

# ---- Runtime stage ---------------------------------------------------------
FROM debian:bookworm-slim AS runner

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

# Non-root user owning its config and data directories. Mount a server.toml at
# /etc/mirage/server.toml (or override CMD) at runtime.
RUN groupadd --system mirage \
    && useradd --system --gid mirage --home-dir /var/lib/mirage mirage \
    && mkdir -p /etc/mirage /var/lib/mirage /usr/srv/mirage \
    && chown -R mirage:mirage /etc/mirage /var/lib/mirage /usr/srv/mirage

COPY --from=builder /tmp/mirage-build/target/release/mirage /usr/local/bin/mirage

# The binary stays root:root 0755.
RUN chown root:root /usr/local/bin/mirage && chmod 0755 /usr/local/bin/mirage

# Runtime capability requirements:
#   cap_net_admin      - create/manage the TUN interface (tun-rs).
#   cap_net_bind_service - bind the privileged port 443 as a non-root user.
# Grant file capabilities to the mirage binary only. Never setcap busybox/sh.
RUN setcap 'cap_net_admin,cap_net_bind_service+ep' /usr/local/bin/mirage

USER mirage
WORKDIR /var/lib/mirage

EXPOSE 443/tcp 443/udp

ENTRYPOINT ["/usr/local/bin/mirage"]
CMD ["server", "--config", "/etc/mirage/server.toml"]

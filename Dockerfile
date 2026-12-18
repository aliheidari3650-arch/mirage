# syntax=docker/dockerfile:1

# Base images are pinned by multi-arch index digest (tag kept for readability).
# Resolved 2026-12-15 from Docker Hub. To refresh, re-resolve the digest of each
# tag (e.g. `docker buildx imagetools inspect rust:1-slim-bookworm`) and update
# both lines; consider Dependabot or Renovate to automate this.

# ---- Build stage -----------------------------------------------------------
# Use a glibc (Debian) toolchain: boring-sys needs cmake/clang/llvm/perl/go/nasm,
# and musl introduces friction with jemalloc and BoringSSL.
FROM rust:1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        clang \
        git \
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
RUN cargo build --release --locked -p turbo-vpn --bin turbo --no-default-features --features "${FEATURES}"

# ---- Runtime stage ---------------------------------------------------------
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runner

LABEL org.opencontainers.image.title="Turbo VPN" \
      org.opencontainers.image.description="Stealth Layer-3 VPN written in Rust with BoringSSL camouflage" \
      org.opencontainers.image.source="https://github.com/aliheidari3650-arch/mirage" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

# Non-root service user. Config directories (/etc/turbo and the legacy
# /etc/mirage, which the binary falls back to) are root-owned and group-readable
# by turbo (root:turbo 0750): the server only reads config, so a compromised
# process cannot plant or alter it. Only the state/data dirs are turbo-owned.
# Mount a server.toml at /etc/turbo/server.toml (or override CMD) at runtime;
# mounted files must be readable by group turbo (or world).
RUN groupadd --system turbo \
    && useradd --system --gid turbo --home-dir /var/lib/turbo turbo \
    && mkdir -p /etc/turbo /etc/mirage /var/lib/turbo /usr/srv/turbo \
    && chown root:turbo /etc/turbo /etc/mirage \
    && chmod 0750 /etc/turbo /etc/mirage \
    && chown -R turbo:turbo /var/lib/turbo /usr/srv/turbo

COPY --from=builder /tmp/turbo-build/target/release/turbo /usr/local/bin/turbo

# The binary stays root:root 0755.
RUN chown root:root /usr/local/bin/turbo && chmod 0755 /usr/local/bin/turbo

# Runtime capability requirements:
#   cap_net_admin      - create/manage the TUN interface (tun-rs).
#   cap_net_bind_service - bind the privileged port 443 as a non-root user.
# Grant file capabilities to the turbo binary only, then purge libcap2-bin so
# setcap is not left inside the runtime image.
# Note: when running with `--security-opt=no-new-privileges:true`, Linux
# suppresses file capabilities; pass `--cap-add=NET_ADMIN --cap-add=NET_BIND_SERVICE`
# with ambient capabilities or omit `no-new-privileges` if relying on file caps.
RUN setcap 'cap_net_admin,cap_net_bind_service+ep' /usr/local/bin/turbo \
    && apt-get purge -y --auto-remove libcap2-bin \
    && rm -rf /var/lib/apt/lists/*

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

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/bin/sh", "-c", "test -r /proc/1/cmdline && grep -q turbo /proc/1/cmdline"]

ENTRYPOINT ["/usr/local/bin/turbo"]
CMD ["server", "--config", "/etc/turbo/server.toml"]

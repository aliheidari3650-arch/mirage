#!/bin/sh
set -eu
# Build the GUI/daemon binaries with explicit features (mirrors release.yaml).
# Blanket feature flags are intentionally avoided: they silently pull in unrelated features.
if [ -z "${SKIP_BUILD:-}" ]; then
    cargo build --release --locked -p turbo-vpn-gui --features turbo-vpn/jemalloc,turbo-vpn/offload --bin turbo-client-gui --bin turbo-client-daemon
fi

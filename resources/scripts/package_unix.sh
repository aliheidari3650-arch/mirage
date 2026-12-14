#!/bin/sh
# Build the GUI/daemon binaries with explicit features (mirrors release.yaml).
# Blanket feature flags are intentionally avoided: they silently pull in unrelated features.
if [ -z "$SKIP_BUILD" ]; then
    cargo build --release -p mirage-gui --features mirage/jemalloc,mirage/offload --bin mirage-client-gui --bin mirage-client-daemon
fi

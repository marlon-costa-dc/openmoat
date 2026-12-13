#!/usr/bin/env bash
# What CI's version, lint and test checks run (.github/workflows/ci.yml), for before a push.
set -euo pipefail
cd "$(dirname "$0")/../.."
python3 -I scripts/ci/test_check_versions.py
python3 -I scripts/ci/check-versions.py
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked

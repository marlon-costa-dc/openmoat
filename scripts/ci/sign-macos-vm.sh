#!/usr/bin/env bash
# Signs the macOS release binaries (`openmoat`, `moat`) with the entitlement
# Virtualization.framework requires, `com.apple.security.virtualization`, so
# `openmoat run --isolate` can start its Linux guest (ADR-146). The signature
# is ad hoc (`-`): the entitlement is not one Apple restricts to identified
# developers. Runs on the release's macOS runner after `dist build`, which has
# already archived the binaries: each `*apple-darwin.tar.xz` in
# target/distrib is unpacked, signed, checked, packed again, and its
# `.sha256` file rewritten. Exits non-zero on any failure, so an unsigned
# binary is never published.
set -euo pipefail

entitlements="crates/openmoat-cli/macos/openmoat.entitlements"
shopt -s nullglob
archives=(target/distrib/*apple-darwin.tar.xz)
if [ "${#archives[@]}" -eq 0 ]; then
    echo "no macOS archive in target/distrib" >&2
    exit 1
fi
for archive in "${archives[@]}"; do
    work="$(mktemp -d)"
    tar -xJf "$archive" -C "$work"
    top="$(basename "$archive" .tar.xz)"
    for binary in openmoat moat; do
        path="$work/$top/$binary"
        codesign --force --sign - --entitlements "$entitlements" "$path"
        codesign --verify --strict "$path"
        codesign -d --entitlements - "$path" 2>/dev/null | grep -q "com.apple.security.virtualization"
    done
    tar -cJf "$archive" -C "$work" "$top"
    (cd target/distrib && shasum -a 256 "$(basename "$archive")" > "$(basename "$archive").sha256")
    rm -rf "$work"
    echo "signed $archive"
done

#!/usr/bin/env bash
# Boots the image scripts/vm/build-image.sh made, through OpenMoat's own
# end-to-end test `a_named_image_boots_and_the_agent_runs_in_the_guest`
# (crates/openmoat-cli/tests/e2e/run_vm.rs). The test installs OpenMoat in a
# throwaway home, pins the image in that home's policy, signs a copy of the
# binary with the Virtualization entitlement, and runs
# `openmoat run --vm -- sh -c …`: it passes when the command ran on Linux,
# wrote a file in the project, and could not read the project's `.env`.
# Run it in your own terminal (the hypervisor is not reachable from inside
# a command sandbox):
#
#   scripts/vm/boot-test.sh <image folder>
#
# OPENMOAT_TEST_VM_MEMORY_MIB (default 512) sets the guest's memory;
# BOOT_TIMEOUT_SECS (default 300) how long the boot test may take once built.
set -euo pipefail

die() {
    printf 'boot-test: %s\n' "$*" >&2
    exit 1
}

[ "$#" -eq 1 ] || {
    printf 'usage: scripts/vm/boot-test.sh <image folder>\n' >&2
    exit 64
}
[ "$(uname -s)" = Darwin ] || die "the VM boundary is built on macOS only"
images="$(cd "$1" && pwd -P)"
kernel="$images/vmlinuz"
rootfs="$images/rootfs.ext4"
[ -f "$kernel" ] || die "no kernel at $kernel; run scripts/vm/build-image.sh $images first"
[ -f "$rootfs" ] || die "no root image at $rootfs; run scripts/vm/build-image.sh $images first"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
repo="$(cd "$script_dir/../.." && pwd -P)"
entitlements="$repo/crates/openmoat-cli/macos/openmoat.entitlements"
[ -f "$entitlements" ] || die "no entitlements file at $entitlements"
memory="${OPENMOAT_TEST_VM_MEMORY_MIB:-512}"
timeout="${BOOT_TIMEOUT_SECS:-300}"
log="$images/boot-test.log"
test_name="run_vm::macos::a_named_image_boots_and_the_agent_runs_in_the_guest"

sysctl -n kern.hv_support 2>/dev/null | grep -qx 1 ||
    die "this Mac reports no hardware virtualisation (sysctl kern.hv_support is not 1)"

cd "$repo"
# The tests make their own throwaway homes; these variables would point them at
# your real agent and OpenMoat folders instead.
unset MOAT_HOME OPENMOAT_HOME CLAUDE_CONFIG_DIR CODEX_HOME GEMINI_CLI_HOME COPILOT_HOME PI_CODING_AGENT_DIR

# 1. The macOS build, and a signed copy of it. The test signs its own copy the
#    same way; this one shows early whether codesign accepts the entitlement.
printf '== Building OpenMoat for this Mac (debug, as the tests use it)\n'
cargo build -p openmoat --bin openmoat
mkdir -p "$images/bin"
signed="$images/bin/openmoat"
cp "$repo/target/debug/openmoat" "$signed"
codesign --force --sign - --entitlements "$entitlements" "$signed"
codesign --verify --strict "$signed"
codesign -d --entitlements - "$signed" 2>/dev/null | grep -q "com.apple.security.virtualization" ||
    die "the signed copy does not carry com.apple.security.virtualization"
printf 'ok: %s is signed with the Virtualization entitlement\n' "$signed"

# 2. Build the end-to-end tests first, so the time limit covers the boot only.
printf '\n== Building the end-to-end tests\n'
cargo test -p openmoat --test e2e --no-run

printf '\n== Booting (memory %s MiB, 1 CPU; at most %s s); log: %s\n' "$memory" "$timeout" "$log"
OPENMOAT_TEST_VM_KERNEL="$kernel" \
    OPENMOAT_TEST_VM_ROOTFS="$rootfs" \
    OPENMOAT_TEST_VM_MEMORY_MIB="$memory" \
    cargo test -p openmoat --test e2e -- --exact "$test_name" --nocapture >"$log" 2>&1 &
runner=$!
waited=0
while kill -0 "$runner" 2>/dev/null; do
    if [ "$waited" -ge "$timeout" ]; then
        kill "$runner" 2>/dev/null || true
        pkill -f "openmoat-signed run --vm" 2>/dev/null || true
        printf '\nFAIL: no result after %s s; the guest may be stuck at boot.\n' "$timeout"
        printf 'Log: %s (the guest console is in the test output when it ends)\n' "$log"
        exit 1
    fi
    sleep 5
    waited=$((waited + 5))
done
status=0
wait "$runner" || status=$?

if [ "$status" -eq 0 ] && grep -q "test result: ok. 1 passed" "$log" && ! grep -q "skipped: no guest image" "$log"; then
    printf '\nPASS: the guest booted, the command ran on Linux, wrote in the project, and could not read .env.\n'
    printf 'Log: %s\n' "$log"
    printf 'To try it by hand: merge %s into ~/.moat/policy.yaml, run `openmoat doctor --accept`,\n' "$images/sandbox-vm.yaml"
    printf 'sign your installed openmoat as docs/SANDBOX.md says, then, in a project: openmoat run --vm -- sh\n'
    exit 0
fi
printf '\nFAIL (exit %s). The last lines of the log:\n\n' "$status"
tail -n 40 "$log"
printf '\nFull log: %s\n' "$log"
exit 1

#!/usr/bin/env bash
# Builds a reference guest image for OpenMoat's VM boundary on macOS (ADR-146,
# a preview): a Linux kernel and an ext4 root image that `openmoat run --vm`
# (or `--isolate`) on an Intel Mac can boot. Run it in your own terminal:
#
#   scripts/vm/build-image.sh <output folder>        build everything
#   scripts/vm/build-image.sh --check [<folder>]     check tools and pins only
#
# It never installs anything: when a tool is missing it prints the command to
# install it and stops. It downloads two files from pinned addresses and stops
# if either one's SHA-256 is not the pinned value. It needs no root and no
# container or Linux VM.
#
# What it makes in the output folder:
#   vmlinuz        the kernel (a bzImage), from Kata Containers' release
#   kernel.config  that kernel's build configuration, checked below
#   rootfs.ext4    Alpine Linux's minimal root folder, plus OpenMoat's Linux
#                  build at /usr/lib/openmoat/openmoat
#   sandbox-vm.yaml  the `sandbox.vm` block for your policy, with both digests
#   downloads/     the two downloaded archives; work/  the staging folder
set -euo pipefail

# ---------------------------------------------------------------------------
# Pins. Change a pin only together with its source.
# ---------------------------------------------------------------------------

# The kernel: Kata Containers 4.4.0's guest archive for amd64. It holds Kata's
# standard guest kernel (Linux 6.18.62, versions.yaml `assets.kernel.version`)
# as vmlinuz-*, vmlinux-* and config-*, and a root image this script does not
# use. Release: https://github.com/kata-containers/kata-containers/releases/tag/4.4.0
# Digest: GitHub's `digest` of the asset in
# https://api.github.com/repos/kata-containers/kata-containers/releases/tags/4.4.0
KATA_URL="https://github.com/kata-containers/kata-containers/releases/download/4.4.0/kata-static-substrate-4.4.0-amd64.tar.zst"
KATA_SHA256="9f2596cd3aecf524be06036b6edf4991a8978b41a071f8676b3efd2c23d078a7"

# The root folder: Alpine Linux 3.24.4 minirootfs, x86_64.
# Source and digest: https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml
# and the .sha256 file beside the archive.
ALPINE_URL="https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-minirootfs-3.24.4-x86_64.tar.gz"
ALPINE_SHA256="cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012"

# Zig, the C compiler and linker cargo-zigbuild uses (printed as an install
# step only, never downloaded by this script). 0.13.0 is the newest release
# that still runs on macOS 11 and 12; 0.15 and 0.16 need macOS 13.
# Source and digest: https://ziglang.org/download/index.json ("0.13.0", "x86_64-macos")
ZIG_URL="https://ziglang.org/download/0.13.0/zig-macos-x86_64-0.13.0.tar.xz"
ZIG_SHA256="8b06ed1091b2269b700b3b07f8e3be3b833000841bae5aa6a09b1a8b4773effd"

TARGET="x86_64-unknown-linux-musl"
# The guest's settings in the printed policy block.
MEMORY_MIB=512
CPUS=1

# What the kernel must have built in (=y): ADR-146 §4 and the init's needs
# (crates/openmoat-cli/src/commands/run/linux/guest/sys.rs). The virtio entropy
# driver is not on the list: the init never reads /dev/hwrng, and Linux 6.x seeds its
# random generator at boot from RDRAND and its jitter source without it.
REQUIRED_CONFIG=(
    CONFIG_VIRTIO_PCI        # how the Mac's virtual devices appear on Intel
    CONFIG_VIRTIO_BLK        # the root image, /dev/vda
    CONFIG_EXT4_FS           # its file system
    CONFIG_VIRTIO_CONSOLE    # the console, hvc0
    CONFIG_VSOCKETS          # vsock, the guest's only way to the host
    CONFIG_VIRTIO_VSOCKETS
    CONFIG_FUSE_FS           # virtiofs, the shared folders
    CONFIG_VIRTIO_FS
    CONFIG_SECURITY_LANDLOCK # the agent's file and network rules
    CONFIG_SECCOMP           # the agent's system-call filter
    CONFIG_SECCOMP_FILTER
    CONFIG_DEVTMPFS          # /dev, mounted by the kernel and the init
    CONFIG_DEVTMPFS_MOUNT
    CONFIG_TMPFS             # the init's new root, /tmp and /run
    CONFIG_UNIX98_PTYS       # /dev/pts
    CONFIG_PROC_FS
    CONFIG_SYSFS
    CONFIG_INET              # loopback, where the proxy's port is served
)
# Landlock ABI 4 (TCP port rules) needs Linux 6.7 or later.
MIN_KERNEL_MAJOR=6
MIN_KERNEL_MINOR=7

# ---------------------------------------------------------------------------

say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
die() {
    printf 'build-image: %s\n' "$*" >&2
    exit 1
}

usage() {
    say "usage: scripts/vm/build-image.sh <output folder>"
    say "       scripts/vm/build-image.sh --check [<output folder>]"
}

check_only=0
out_arg=""
for arg in "$@"; do
    case "$arg" in
        --check) check_only=1 ;;
        -h | --help)
            usage
            exit 0
            ;;
        -*) die "unknown option $arg" ;;
        *)
            [ -z "$out_arg" ] || die "one output folder only"
            out_arg="$arg"
            ;;
    esac
done
if [ "$check_only" -eq 0 ] && [ -z "$out_arg" ]; then
    usage >&2
    exit 64
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
repo="$(cd "$script_dir/../.." && pwd -P)"
[ -f "$repo/crates/openmoat-cli/Cargo.toml" ] || die "cannot find the repository above $script_dir"

# ---------------------------------------------------------------------------
# 1. Tools
# ---------------------------------------------------------------------------

missing=()
need() { missing+=("$1"); }

check_pin() {
    local name="$1" url="$2" sha="$3"
    [[ "$url" == https://* ]] || die "pin $name: not an https address: $url"
    [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || die "pin $name: not a SHA-256: $sha"
}

check_tools() {
    step "Checking tools"
    [ "$(uname -s)" = Darwin ] || die "this recipe is for macOS"
    if [ "$(uname -m)" != x86_64 ]; then
        say "note: this Mac is $(uname -m); the pinned kernel and build are x86_64 (Intel)."
        say "      An Apple silicon Mac needs an arm64 kernel and the aarch64 target instead."
    fi
    for tool in curl shasum tar dd du find file; do
        command -v "$tool" >/dev/null 2>&1 || die "$tool is missing (it is part of macOS)"
    done

    if command -v zstd >/dev/null 2>&1; then
        say "ok: zstd ($(command -v zstd))"
    else
        need "zstd (unpacks the kernel archive):
    brew install zstd"
    fi

    E2FS_SBIN="${E2FSPROGS_SBIN:-}"
    if [ -z "$E2FS_SBIN" ] && command -v brew >/dev/null 2>&1; then
        E2FS_SBIN="$(brew --prefix e2fsprogs 2>/dev/null || true)/sbin"
    fi
    if [ -n "$E2FS_SBIN" ] && [ -x "$E2FS_SBIN/mke2fs" ] && [ -x "$E2FS_SBIN/debugfs" ] &&
        [ -x "$E2FS_SBIN/e2fsck" ]; then
        say "ok: e2fsprogs ($E2FS_SBIN; $("$E2FS_SBIN/mke2fs" -V 2>&1 | head -n 1))"
    else
        need "e2fsprogs (makes the ext4 root image without root). Homebrew keeps it out of
PATH (it is keg-only); this script finds it with \`brew --prefix e2fsprogs\`, or set
E2FSPROGS_SBIN to its sbin folder. On an Intel Mac Homebrew builds it from source
(a few minutes):
    brew install e2fsprogs"
    fi

    ZIG_BIN="${ZIG:-}"
    [ -n "$ZIG_BIN" ] || ZIG_BIN="$(command -v zig 2>/dev/null || true)"
    if [ -n "$ZIG_BIN" ] && [ -x "$ZIG_BIN" ]; then
        say "ok: zig $("$ZIG_BIN" version) ($ZIG_BIN)"
    else
        need "zig (the C compiler and linker for the Linux build: OpenMoat links SQLite
and ring, which are C). Homebrew has no Intel bottle for zig and would build LLVM from
source for hours, and zig 0.15 or later needs macOS 13, so take zig 0.13.0 from
ziglang.org (about 50 MB; 300 MB unpacked):
    mkdir -p ~/.local/share/openmoat-tools && cd ~/.local/share/openmoat-tools
    curl -fLO $ZIG_URL
    echo '$ZIG_SHA256  $(basename "$ZIG_URL")' | shasum -a 256 -c
    tar -xf $(basename "$ZIG_URL")
    export ZIG=~/.local/share/openmoat-tools/$(basename "$ZIG_URL" .tar.xz)/zig
(then run this script again from the same terminal; ZIG names the zig to use)"
    fi

    if command -v cargo-zigbuild >/dev/null 2>&1; then
        say "ok: cargo-zigbuild ($(cargo-zigbuild --version 2>/dev/null || echo present))"
    else
        need "cargo-zigbuild (has cargo link through zig):
    cargo install --locked cargo-zigbuild"
    fi

    command -v rustup >/dev/null 2>&1 || die "rustup is missing: https://rustup.rs"
    # The repository pins its toolchain (rust-toolchain.toml); the target must
    # be added to that one, so ask from inside the repository.
    local installed
    installed="$(cd "$repo" && rustup target list --installed 2>/dev/null || true)"
    local has_target=0
    case $'\n'"$installed"$'\n' in *$'\n'"$TARGET"$'\n'*) has_target=1 ;; esac
    if [ "$has_target" -eq 1 ]; then
        say "ok: rust target $TARGET"
    else
        need "the Rust target $TARGET, for the repository's own toolchain:
    cd $repo && rustup target add $TARGET"
    fi

    check_pin kernel "$KATA_URL" "$KATA_SHA256"
    check_pin alpine "$ALPINE_URL" "$ALPINE_SHA256"
    check_pin zig "$ZIG_URL" "$ZIG_SHA256"
    say "ok: pins"
    say "    kernel  $KATA_URL"
    say "            sha256 $KATA_SHA256"
    say "    rootfs  $ALPINE_URL"
    say "            sha256 $ALPINE_SHA256"

    if [ "${#missing[@]}" -gt 0 ]; then
        say ""
        say "Missing; install with the commands below, then run this script again:"
        for item in "${missing[@]}"; do
            say ""
            say "- $item"
        done
        return 1
    fi
    return 0
}

if ! check_tools; then
    exit 1
fi

if [ "$check_only" -eq 1 ]; then
    if [ -n "$out_arg" ]; then
        for pair in "$(basename "$KATA_URL") $KATA_SHA256" "$(basename "$ALPINE_URL") $ALPINE_SHA256"; do
            file="$out_arg/downloads/${pair%% *}"
            if [ -f "$file" ]; then
                if [ "$(shasum -a 256 "$file" | cut -d' ' -f1)" = "${pair##* }" ]; then
                    say "ok: $file matches its pin"
                else
                    die "$file does not match its pin; delete it and run the build"
                fi
            fi
        done
    fi
    say ""
    say "check passed: nothing was downloaded or built"
    exit 0
fi

mkdir -p "$out_arg"
out="$(cd "$out_arg" && pwd -P)"
case "$out" in
    *"'"* | *" "*) die "the output folder's path may not hold a quote or a space: $out" ;;
esac
downloads="$out/downloads"
work="$out/work"
mkdir -p "$downloads" "$work"

# ---------------------------------------------------------------------------
# 2. Downloads, each checked against its pin
# ---------------------------------------------------------------------------

sha256_of() { shasum -a 256 "$1" | cut -d' ' -f1; }

fetch() {
    local url="$1" sha="$2" file
    file="$downloads/$(basename "$url")"
    if [ -f "$file" ] && [ "$(sha256_of "$file")" = "$sha" ]; then
        say "have $(basename "$file") (sha256 matches)" >&2
    else
        say "downloading $url" >&2
        rm -f "$file.part"
        curl --fail --location --proto '=https' --tlsv1.2 --retry 3 --output "$file.part" "$url"
        local got
        got="$(sha256_of "$file.part")"
        if [ "$got" != "$sha" ]; then
            rm -f "$file.part"
            die "$(basename "$url"): sha256 is $got, the pin is $sha; nothing was built"
        fi
        mv "$file.part" "$file"
        say "ok: sha256 $sha" >&2
    fi
    printf '%s\n' "$file"
}

step "Downloading the kernel archive and the Alpine root folder"
kata_archive="$(fetch "$KATA_URL" "$KATA_SHA256")"
alpine_archive="$(fetch "$ALPINE_URL" "$ALPINE_SHA256")"

# ---------------------------------------------------------------------------
# 3. The kernel, and the check that it has everything built in
# ---------------------------------------------------------------------------

step "Unpacking the kernel and checking its configuration"
kernel_dir="$work/kernel"
rm -rf "$kernel_dir"
mkdir -p "$kernel_dir"
zstd -dc "$kata_archive" |
    tar -xf - -C "$kernel_dir" --include '*/vmlinuz-*' --include '*/config-*'
kernel_file() { find "$kernel_dir" -type f -name "$1" ! -name '*.container'; }
vmlinuz_found="$(kernel_file 'vmlinuz-*')"
config_found="$(kernel_file 'config-*')"
[ -n "$vmlinuz_found" ] || die "the kernel archive holds no vmlinuz-*; the pin's layout changed"
[ -n "$config_found" ] || die "the kernel archive holds no config-*; the kernel cannot be checked, so nothing was built"
[ "$(printf '%s\n' "$vmlinuz_found" | wc -l | tr -d ' ')" = 1 ] || die "more than one kernel in the archive: $vmlinuz_found"
[ "$(printf '%s\n' "$config_found" | wc -l | tr -d ' ')" = 1 ] || die "more than one kernel configuration in the archive: $config_found"

config="$out/kernel.config"
cp "$config_found" "$config"
lacking=()
for option in "${REQUIRED_CONFIG[@]}"; do
    grep -qx "$option=y" "$config" || lacking+=("$option")
done
# Landlock built in is not enough: it must be in the kernel's list of active
# security modules (CONFIG_LSM), or be named with lsm= on the command line.
lsm_line="$(grep '^CONFIG_LSM=' "$config" || true)"
case "$lsm_line" in
    *landlock*) ;;
    *) lacking+=("landlock in CONFIG_LSM (found: ${lsm_line:-none})") ;;
esac
version_line="$(grep -m1 -E '^# Linux/[a-z0-9_]+ [0-9]+\.[0-9]+' "$config" || true)"
kernel_version="$(printf '%s\n' "$version_line" | sed -E 's/^# Linux\/[a-z0-9_]+ ([0-9]+\.[0-9]+[^ ]*).*/\1/')"
major="${kernel_version%%.*}"
minor="${kernel_version#*.}"
minor="${minor%%[!0-9]*}"
if ! [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] || [ "$major" -lt "$MIN_KERNEL_MAJOR" ] ||
    { [ "$major" -eq "$MIN_KERNEL_MAJOR" ] && [ "$minor" -lt "$MIN_KERNEL_MINOR" ]; }; then
    lacking+=("Linux $MIN_KERNEL_MAJOR.$MIN_KERNEL_MINOR or later (found: ${kernel_version:-unknown})")
fi
if [ "${#lacking[@]}" -gt 0 ]; then
    say "The pinned kernel lacks what the guest's init relies on:" >&2
    for item in "${lacking[@]}"; do say "  - $item" >&2; done
    die "no image was built: OpenMoat does not boot a guest without these (ADR-146 §4)"
fi
say "ok: Linux $kernel_version, with each of: ${REQUIRED_CONFIG[*]}"
say "ok: $lsm_line"

kernel="$out/vmlinuz"
cp "$vmlinuz_found" "$kernel"
# A bzImage carries "HdrS" at byte 0x202 (the Linux x86 boot protocol).
[ "$(dd if="$kernel" bs=1 skip=514 count=4 2>/dev/null)" = "HdrS" ] ||
    die "$kernel is not an x86 bzImage; nothing was built"
say "ok: $kernel is an x86 bzImage"

# ---------------------------------------------------------------------------
# 4. OpenMoat's Linux build, static, from this repository
# ---------------------------------------------------------------------------

step "Building OpenMoat for Linux ($TARGET, release); the first build takes a while"
(
    cd "$repo"
    CARGO_ZIGBUILD_ZIG_PATH="$ZIG_BIN" cargo zigbuild --release --locked \
        -p openmoat --bin openmoat --target "$TARGET"
)
linux_bin="$repo/target/$TARGET/release/openmoat"
[ -f "$linux_bin" ] || die "the build made no $linux_bin"
described="$(file -b "$linux_bin")"
say "built: $described"
case "$described" in
    *ELF*x86-64*) ;;
    *) die "$linux_bin is not an x86-64 Linux program" ;;
esac
case "$described" in
    *interpreter*) die "$linux_bin needs a dynamic loader; the guest's init must be static" ;;
esac

# ---------------------------------------------------------------------------
# 5. The root folder
# ---------------------------------------------------------------------------

step "Assembling the root folder"
# macOS's disk ignores letter case by default: two names that differ only in
# case would land on one file. Refuse rather than build a different tree.
clashes="$(tar -tzf "$alpine_archive" | sed 's#/$##' | LC_ALL=C tr '[:upper:]' '[:lower:]' | sort | uniq -d)"
[ -z "$clashes" ] || die "the Alpine archive has names that differ only in case: $clashes"
# Device files cannot be made without root; the kernel's /dev covers them.
devices="$(tar -tvzf "$alpine_archive" | grep -E '^[bcp]' || true)"
[ -z "$devices" ] || die "the Alpine archive holds device files, which need root: $devices"

root="$work/root"
rm -rf "$root"
mkdir -p "$root"
tar -xpzf "$alpine_archive" -C "$root"
# -L: Alpine's /bin/sh is a link to /bin/busybox, a path only the guest has.
[ -L "$root/bin/sh" ] || [ -f "$root/bin/sh" ] || die "the Alpine root folder has no /bin/sh"

mkdir -p "$root/usr/lib/openmoat" "$root/usr/local/bin" \
    "$root/run" "$root/tmp" "$root/proc" "$root/sys" "$root/dev"
cp "$linux_bin" "$root/usr/lib/openmoat/openmoat"
chmod 0755 "$root/usr/lib/openmoat/openmoat"
chmod 1777 "$root/tmp"
ln -sf /usr/lib/openmoat/openmoat "$root/usr/local/bin/openmoat"
ln -sf /usr/lib/openmoat/openmoat "$root/usr/local/bin/moat"

# ---------------------------------------------------------------------------
# 6. The ext4 image, every file owned by root
# ---------------------------------------------------------------------------

step "Making rootfs.ext4"
content_kib="$(du -sk "$root" | cut -f1)"
# The content, a quarter more for the file system's own tables, and 64 MiB.
size_mib=$((content_kib / 1024 * 5 / 4 + 64))
rootfs="$out/rootfs.ext4"
rm -f "$rootfs"
dd if=/dev/null of="$rootfs" bs=1048576 seek="$size_mib" 2>/dev/null
# -O ^has_journal: the image is attached read-only, so a journal is dead weight.
# root_owner=0:0: the top folder is root's. no_copy_xattrs: macOS's own file
# attributes stay out.
"$E2FS_SBIN/mke2fs" -q -F -t ext4 -L openmoat-root -O ^has_journal -b 4096 -i 8192 \
    -E root_owner=0:0,no_copy_xattrs -d "$root" "$rootfs"

# mke2fs copies each file's owner from the folder: yours, not root's. debugfs
# edits the image in place and sets every one to root (user 0, group 0); it
# also adds /dev/console for the kernel's first messages to the init.
commands="$work/debugfs-owners.txt"
(
    cd "$root"
    find . -mindepth 1
) | while IFS= read -r path; do
    path="${path#.}"
    case "$path" in
        *[[:space:]\"\\]*) die "a name debugfs cannot take: $path" ;;
    esac
    printf 'set_inode_field %s uid 0\nset_inode_field %s gid 0\n' "$path" "$path"
done >"$commands"
# debugfs links mknod's name into its current folder as given, slashes and
# all: a name with a slash makes Linux refuse to list the folder (EIO). So the
# node is made by its own name, from /dev.
printf 'cd /dev\nmknod console c 5 1\ncd /\nset_inode_field /dev/console mode 020600\nset_inode_field /dev/console uid 0\nset_inode_field /dev/console gid 0\n' >>"$commands"
debug_log="$work/debugfs.log"
"$E2FS_SBIN/debugfs" -w -f "$commands" "$rootfs" >"$debug_log" 2>&1
# debugfs echoes each command as "debugfs: …" and prints its banner as
# "debugfs 1.47…", and mknod reports the inode it took; any other line is a
# complaint.
complaints="$(grep -v -e '^debugfs' -e '^Allocated inode: ' "$debug_log" || true)"
if [ -n "$complaints" ]; then
    printf '%s\n' "$complaints" | head -n 20 >&2
    die "debugfs could not set an owner (log: $debug_log)"
fi
for path in / /bin/busybox /etc/passwd /usr/lib/openmoat/openmoat /dev/console; do
    stat_out="$("$E2FS_SBIN/debugfs" -R "stat $path" "$rootfs" 2>/dev/null)"
    printf '%s\n' "$stat_out" | grep -Eq 'User: +0 +Group: +0' ||
        die "$path in the image is not owned by root"
done
"$E2FS_SBIN/e2fsck" -f -n "$rootfs" >"$work/e2fsck.log" 2>&1 ||
    die "e2fsck found a problem in the image (log: $work/e2fsck.log)"
say "ok: $rootfs ($size_mib MiB), every file root's, e2fsck clean"

# ---------------------------------------------------------------------------
# 7. The policy block
# ---------------------------------------------------------------------------

step "Your policy's sandbox.vm block"
kernel_sha="$(sha256_of "$kernel")"
rootfs_sha="$(sha256_of "$rootfs")"
snippet="$out/sandbox-vm.yaml"
cat >"$snippet" <<EOF
sandbox:
  vm:
    memory_mib: $MEMORY_MIB
    cpus: $CPUS
    image:
      kernel: { path: '$kernel', sha256: '$kernel_sha' }
      rootfs: { path: '$rootfs', sha256: '$rootfs_sha' }
EOF
cat "$snippet"
say ""
say "Saved as $snippet. Merge it into the sandbox: section of ~/.moat/policy.yaml"
say "and accept the change with \`openmoat doctor --accept\`, or first run the boot test:"
say "    scripts/vm/boot-test.sh $out"
say "Do not change either file afterwards: its digest would no longer match and the run refuses."

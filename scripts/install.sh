#!/bin/sh
# Install OpenMoat on macOS or Linux, then offer to run `openmoat init`.
#
#   curl --proto '=https' --tlsv1.2 -LsSf https://raw.githubusercontent.com/crocodile-labs/openmoat/main/scripts/install.sh | sh
#
# What it does, in order (docs/INSTALL.md "Install"):
#   1. Downloads the release archive for this system and its `.sha256`, checks
#      the archive's SHA-256 (with sha256sum, shasum or openssl; with none of
#      them, or on a mismatch, it stops and installs nothing). The checksum
#      comes from the same release as the archive, so it catches a damaged
#      download, not a changed release. When the GitHub CLI (`gh`) is installed
#      and signed in, it also checks the release's build attestation: that
#      crocodile-labs/openmoat's release workflow built and signed this exact
#      archive (`gh attestation verify`); if that fails, it stops and installs
#      nothing. Without `gh` it says that only the checksum was checked.
#      Then it puts `openmoat` and `moat` in ~/.cargo/bin (or $CARGO_HOME/bin).
#   2. Changes no shell startup file unless you answer yes: then it adds one
#      `export PATH=…` line to your shell's startup file. Without a person at a
#      terminal it changes none and prints the line to add yourself.
#   3. Asks whether to run `openmoat init` now (Enter is yes). `init` asks again,
#      per agent, before it changes anything, and `openmoat uninstall` undoes it.
#      Without a person at a terminal it runs nothing and prints the command.
#
# Options (after `sh -s --` when piped):
#   --no-init          do not offer to run `openmoat init`
#   --no-modify-path   do not offer to change shell startup files
#   --require-attestation
#                      install only after the build attestation is verified:
#                      without a signed-in `gh`, stop before downloading
# Environment:
#   OPENMOAT_VERSION=0.30.0            install that release instead of the latest one
#   OPENMOAT_REQUIRE_ATTESTATION=1     the same as --require-attestation
#
# POSIX sh. Installs nothing else and needs no root.
set -eu

repo="https://github.com/crocodile-labs/openmoat/releases"
# Who must have built and signed the archive: the `host` job of release.yml
# attests every release file with actions/attest-build-provenance, on a
# GitHub-hosted runner.
attest_repo="crocodile-labs/openmoat"
attest_workflow="crocodile-labs/openmoat/.github/workflows/release.yml"
offer_init=1
offer_path=1
require_attestation=0
case "${OPENMOAT_REQUIRE_ATTESTATION:-}" in
    "" | 0) ;;
    *) require_attestation=1 ;;
esac

for arg in "$@"; do
    case "$arg" in
        --no-init) offer_init=0 ;;
        --no-modify-path) offer_path=0 ;;
        --require-attestation) require_attestation=1 ;;
        -h | --help)
            echo "usage: install.sh [--no-init] [--no-modify-path] [--require-attestation]"
            echo "  --no-init              do not offer to run openmoat init"
            echo "  --no-modify-path       do not offer to change shell startup files"
            echo "  --require-attestation  install only after gh verifies the build attestation"
            echo "  OPENMOAT_VERSION=0.30.0 installs that release instead of the latest"
            echo "  OPENMOAT_REQUIRE_ATTESTATION=1 is the same as --require-attestation"
            exit 0
            ;;
        *)
            echo "openmoat install: unknown option $arg (try --help)" >&2
            exit 64
            ;;
    esac
done

say() { printf '%s\n' "$*"; }
fail() {
    printf 'openmoat install: %s\n' "$*" >&2
    exit 1
}

case "$(uname -s)" in
    Darwin | Linux) ;;
    *) fail "this script is for macOS and Linux; on Windows use scripts/install.ps1 (docs/INSTALL.md)" ;;
esac

if [ -n "${OPENMOAT_VERSION:-}" ]; then
    case "$OPENMOAT_VERSION" in
        *[!0-9A-Za-z.-]* | "") fail "OPENMOAT_VERSION must look like 0.30.0" ;;
    esac
    base="$repo/download/v${OPENMOAT_VERSION#v}"
else
    base="$repo/latest/download"
fi

# The release build for this system. Linux gets the static (musl) build, which
# runs on any distribution; a Mac running this shell under Rosetta gets the
# Apple silicon build.
os=$(uname -s)
arch=$(uname -m)
if [ "$os" = Darwin ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
    arch=arm64
fi
case "$os/$arch" in
    Darwin/arm64 | Darwin/aarch64) target=aarch64-apple-darwin ;;
    Darwin/x86_64) target=x86_64-apple-darwin ;;
    Linux/x86_64 | Linux/amd64) target=x86_64-unknown-linux-musl ;;
    Linux/aarch64 | Linux/arm64) target=aarch64-unknown-linux-musl ;;
    *) fail "no release build for $os on $arch; build from source (docs/INSTALL.md)" ;;
esac
archive="openmoat-$target.tar.xz"
url="$base/$archive"

# Can this machine check the build attestation? It needs the GitHub CLI, new
# enough to have `gh attestation verify` with --signer-workflow, and signed in
# to github.com (the attestations are read through GitHub's API). Every gh call
# reads /dev/null: under `curl | sh` the shell's stdin is the rest of this script.
gh_missing=
if ! command -v gh >/dev/null 2>&1; then
    gh_missing="the GitHub CLI (gh) is not installed"
elif ! gh attestation verify --help </dev/null 2>/dev/null | grep -q -- '--signer-workflow'; then
    gh_missing="this gh has no \`gh attestation verify --signer-workflow\` (update gh)"
elif ! gh auth status --hostname github.com </dev/null >/dev/null 2>&1; then
    gh_missing="gh is not signed in to github.com (run gh auth login)"
fi
if [ -n "$gh_missing" ] && [ "$require_attestation" = 1 ]; then
    fail "the build attestation is required (--require-attestation or OPENMOAT_REQUIRE_ATTESTATION), but $gh_missing; nothing was downloaded or installed"
fi

# A person can answer only through the terminal: under `curl | sh` the script's
# own stdin is the download, so questions are read from /dev/tty. In CI, a
# container without a terminal or an agent's tool call, /dev/tty cannot be
# opened and nothing is asked.
if (: </dev/tty) 2>/dev/null; then
    person=1
else
    person=0
fi

# ask QUESTION DEFAULT(y|n): 0 for yes, 1 for no.
ask() {
    if [ "$2" = y ]; then hint='[Y/n]'; else hint='[y/N]'; fi
    printf '%s %s ' "$1" "$hint" >/dev/tty
    answer=
    IFS= read -r answer </dev/tty || answer=
    case "$answer" in
        [Yy] | [Yy][Ee][Ss]) return 0 ;;
        "") [ "$2" = y ] ;;
        *) return 1 ;;
    esac
}

# Where the binaries go: $OPENMOAT_INSTALL_DIR/bin when set, else
# $CARGO_HOME/bin, else ~/.cargo/bin (where `cargo install` puts them too).
if [ -n "${OPENMOAT_INSTALL_DIR:-}" ]; then
    dir="$OPENMOAT_INSTALL_DIR/bin"
else
    dir="${CARGO_HOME:-$HOME/.cargo}/bin"
fi
bin="$dir/openmoat"
case ":$PATH:" in
    *":$dir:"*) on_path=1 ;;
    *) on_path=0 ;;
esac

# The one startup file a PATH line goes in: the one the person's login shell reads.
case "${SHELL##*/}" in
    zsh) rc="$HOME/.zshrc" ;;
    bash) if [ "$os" = Darwin ]; then rc="$HOME/.bash_profile"; else rc="$HOME/.bashrc"; fi ;;
    *) rc="$HOME/.profile" ;;
esac
# Written as $HOME/… when the folder is in the home, so the line stays right.
case "$dir" in
    "$HOME"/*) path_dir="\$HOME/${dir#"$HOME"/}" ;;
    *) path_dir=$dir ;;
esac
path_line="export PATH=\"$path_dir:\$PATH\""

# Only a person's yes changes a startup file.
modify_path=0
if [ "$on_path" = 0 ] && [ "$offer_path" = 1 ] && [ "$person" = 1 ]; then
    say "OpenMoat installs into $dir, which is not on your PATH."
    if ask "Add it to PATH in $rc?" y; then
        modify_path=1
    fi
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/openmoat-install.XXXXXX") || fail "cannot make a temporary folder"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM

# fetch URL FILE
fetch() {
    if command -v curl >/dev/null 2>&1; then
        curl --proto '=https' --tlsv1.2 -fsSL -o "$2" "$1" || fail "download failed: $1"
    elif command -v wget >/dev/null 2>&1; then
        wget --https-only -q -O "$2" "$1" || fail "download failed: $1"
    else
        fail "needs curl or wget"
    fi
}

# sha256 FILE: the file's SHA-256 in hex, with whichever tool this system has.
sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d ' ' -f 1
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 -r "$1" | cut -d ' ' -f 1
    else
        fail "cannot check the download: needs sha256sum, shasum or openssl; nothing was installed"
    fi
}

say "Downloading $url"
fetch "$url" "$tmp/$archive"
fetch "$url.sha256" "$tmp/$archive.sha256"
want=$(cut -d ' ' -f 1 <"$tmp/$archive.sha256" | tr 'A-F' 'a-f')
got=$(sha256 "$tmp/$archive")
case "$want" in
    "" | *[!0-9a-f]*) fail "the release's checksum file is not a SHA-256; nothing was installed" ;;
esac
[ "$got" = "$want" ] || fail "the download's SHA-256 is $got, the release says $want; nothing was installed"
say "Checked: SHA-256 $got"

# The checksum above came from the same release as the archive. The build
# attestation is signed outside the release (Sigstore, through GitHub's API), so
# a release whose files were swapped together with their .sha256 fails here.
if [ -z "$gh_missing" ]; then
    if GH_HOST=github.com gh attestation verify "$tmp/$archive" --repo "$attest_repo" \
        --signer-workflow "$attest_workflow" --deny-self-hosted-runners </dev/null >"$tmp/attestation.log" 2>&1; then
        say "Checked: build attestation, signed by $attest_workflow"
    else
        cat "$tmp/attestation.log" >&2
        fail "$archive has no valid build attestation from $attest_workflow (gh's output is above; if gh could not reach GitHub, try again); nothing was installed"
    fi
else
    if [ -n "${OPENMOAT_VERSION:-}" ]; then tag=" v${OPENMOAT_VERSION#v}"; else tag=; fi
    say "Not checked: the build attestation, because $gh_missing."
    say "  Only the SHA-256 was checked. It comes from the same release as the archive, so it"
    say "  catches a damaged download, not a release whose files were replaced. To check the"
    say "  attestation by hand (docs/INSTALL.md \"What each install path verifies\"):"
    say "    gh release download$tag --repo $attest_repo --pattern $archive"
    say "    gh attestation verify $archive --repo $attest_repo --signer-workflow $attest_workflow --deny-self-hosted-runners"
    say "  With gh installed and signed in, this script checks it itself; --require-attestation"
    say "  makes it stop instead when it cannot."
fi

mkdir "$tmp/x"
tar -xJf "$tmp/$archive" -C "$tmp/x" 2>/dev/null ||
    fail "cannot unpack $archive (tar needs xz support); nothing was installed"
mkdir -p "$dir" || fail "cannot make $dir"
for name in openmoat moat; do
    found_bin=$(find "$tmp/x" -type f -name "$name" | head -n 1)
    [ -n "$found_bin" ] || fail "$archive has no $name; nothing more was installed"
    # Copied beside the target, then renamed over it: an agent never runs half a binary.
    cp "$found_bin" "$dir/.$name.new" && chmod 0755 "$dir/.$name.new" &&
        mv -f "$dir/.$name.new" "$dir/$name" || fail "cannot write $dir/$name"
done

if [ "$modify_path" = 1 ] && ! grep -qsF "$path_line" "$rc"; then
    printf '\n# OpenMoat (scripts/install.sh)\n%s\n' "$path_line" >>"$rc" || fail "cannot write $rc"
    say "Added to $rc: $path_line"
fi

[ -x "$bin" ] || fail "expected $bin after the install, but it is not there"
say ""
say "Installed: $("$bin" --version 2>/dev/null || echo "$bin")"

# Two installs (Homebrew and this one, say) leave the hooks on whichever binary
# `openmoat init` ran from last; say which one a new shell would start.
found=$(command -v openmoat 2>/dev/null || true)
if [ -n "$found" ] && [ "$found" != "$bin" ]; then
    say "Note: $found comes first on your PATH. Keep one install (docs/INSTALL.md \"Upgrading\")."
fi

if [ "$on_path" = 0 ] && [ "$modify_path" = 0 ]; then
    say ""
    say "$dir is not on your PATH. To add it for this shell:"
    say "    export PATH=\"$dir:\$PATH\""
elif [ "$on_path" = 0 ]; then
    say ""
    say "A new shell finds \`openmoat\` on its PATH; until you open one, use $bin."
fi

if [ "$offer_init" = 1 ] && [ "$person" = 1 ]; then
    say ""
    say "Next, \`openmoat init\` writes the default policy to ~/.moat, then asks before it"
    say "protects each agent it finds. It backs up every file first; \`openmoat uninstall\` undoes it."
    if ask "Run openmoat init now?" y; then
        say ""
        rm -rf "$tmp"
        exec "$bin" init </dev/tty
    fi
fi

say ""
say "Next: run this in your own terminal (not from inside an agent):"
if [ "$on_path" = 1 ] && [ "$found" = "$bin" ]; then
    say "    openmoat init"
else
    say "    $bin init"
fi

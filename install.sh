#!/usr/bin/env bash
# 5GPN-X one-click installer (Go era).
#
# Installs 5GPN-X on a fresh Linux server with a single command:
#
#   curl -fsSL https://raw.githubusercontent.com/Xiuyixx/5GPN-X/main/install.sh | sudo bash
#
# Unattended (no prompts), pass the DoT domain (and optionally the
# ACME contact address) on the sudo command line:
#
#   curl -fsSL https://raw.githubusercontent.com/Xiuyixx/5GPN-X/main/install.sh \
#     | sudo DOMAIN=dns.example.com EMAIL=admin@example.com bash
#
# How it works (no Go toolchain is needed before running it):
#   1. Downloads the prebuilt 5gpn-ctl for this machine's CPU arch
#      from the pinned GitHub Release, verifies its SHA256 against
#      the release checksums file, and uses it only to bootstrap
#      (launch the installer). The installer itself installs the Go
#      toolchain and builds 5gpn-go from source, as it always has.
#   2. Fetches the source tree for the same release into
#      /opt/5gpn-source (git clone when git is present, otherwise
#      the GitHub source tarball for the tag), because the installer
#      builds from the source tree and never fetches it itself.
#   3. Runs the installer (5gpn-ctl with no arguments) with
#      PGW_COMMIT set to the pinned release commit, so the install
#      records exactly the commit it was built from.
#
# Re-running on a server that already has a complete install is
# refused: run `sudo /opt/5gpn/bin/5gpn-ctl --upgrade` instead.
# A failed first install (no complete runtime yet) may be retried
# by re-running this script; the installer keeps the previous input.
#
# This is NOT the old shell installer: no mosdns, no mihomo, no
# sniproxy, no web panel, no ad blocking. It only bootstraps the Go
# installer (internal/install) that the repository already ships.
set -euo pipefail

# --- Pinned release -------------------------------------------------------
# Bump VERSION and COMMIT together when cutting a new release:
# COMMIT is the full 40-hex SHA the tag v$VERSION points to
# (git ls-remote origin "refs/tags/v$VERSION"). The source tree and
# the prebuilt binaries both come from this exact commit, so the
# installed-commit marker the installer writes always matches what
# was built. Do NOT follow "latest": the self-update backend keys
# off tags, and latest can move under the user.
VERSION="1.2.1"
COMMIT="ef69352e31e52786f5135a826787cbbe810ed291"
REPO="Xiuyixx/5GPN-X"

SRC_DIR="${PGW_SRC_DIR:-/opt/5gpn-source}"
RUNTIME_DIR="/opt/5gpn"
CONFIG_PATH="$RUNTIME_DIR/etc/5gpn-go.json"

die() {
	printf 'install.sh: error: %s\n' "$*" >&2
	exit 1
}

info() {
	printf 'install.sh: %s\n' "$*"
}

# download <url> <dest>: curl first, wget as fallback.
download() {
	local url="$1" dest="$2"
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --retry 2 -o "$dest" "$url" || die "download failed: $url"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$dest" "$url" || die "download failed: $url"
	else
		die "neither curl nor wget is installed; install one and retry"
	fi
}

# --- Preconditions --------------------------------------------------------
[ "$(id -u)" = "0" ] || die "run as root (e.g. pipe into 'sudo bash')"

case "$(uname -m)" in
	x86_64|amd64) ARCH="amd64" ;;
	aarch64|arm64) ARCH="arm64" ;;
	*) die "unsupported CPU architecture '$(uname -m)'; only amd64 and arm64 are supported" ;;
esac

# Tools this script itself needs (the installer installs the rest).
# curl/wget are checked in download(); tar + gzip extract both
# tarballs and sha256sum verifies the release checksum.
for tool in tar gzip sha256sum; do
	command -v "$tool" >/dev/null 2>&1 || die "required tool '$tool' is not installed; install it and retry"
done

# An already-installed server must be upgraded, not re-installed:
# the installer would keep the config, but this script is the
# fresh-install entry point, so refuse rather than guess.
if [ -s "$RUNTIME_DIR/.installed-commit" ] || [ -f "$CONFIG_PATH" ]; then
	die "5GPN-X is already installed on this server; upgrade it instead: sudo /opt/5gpn/bin/5gpn-ctl --upgrade"
fi

# DOMAIN is required for an unattended install. When a terminal is
# attached the installer prompts for it (it reads /dev/tty), so only
# fail when there is no terminal to prompt on.
if [ -z "${DOMAIN:-}" ] && [ ! -e /dev/tty ]; then
	die "DOMAIN is not set and there is no terminal to prompt on; re-run with DOMAIN set, e.g.: curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sudo DOMAIN=dns.example.com bash"
fi
if [ -z "${DOMAIN:-}" ]; then
	info "DOMAIN is not set; the installer will prompt for it."
fi

WORK="$(mktemp -d /tmp/5gpn-install-XXXXXX)"
cleanup() {
	rm -rf "$WORK"
}
trap cleanup EXIT

# --- Source tree ----------------------------------------------------------
# The installer builds 5gpn-go (and re-builds 5gpn-ctl) from the
# source tree and never fetches it, so the script must provide it.
if [ -f "$SRC_DIR/go.mod" ]; then
	if [ -d "$SRC_DIR/.git" ] && command -v git >/dev/null 2>&1; then
		HEAD="$(git -C "$SRC_DIR" rev-parse HEAD 2>/dev/null || true)"
		if [ "$HEAD" = "$COMMIT" ]; then
			info "source tree already at $COMMIT; reusing $SRC_DIR"
		else
			die "source directory $SRC_DIR exists but is at commit ${HEAD:-unknown}, not the pinned release commit $COMMIT; remove it (or set PGW_SRC_DIR to another path) and re-run"
		fi
	else
		die "source directory $SRC_DIR exists but is not a git checkout at the pinned release commit $COMMIT; remove it (or set PGW_SRC_DIR to another path) and re-run"
	fi
else
	if [ -e "$SRC_DIR" ]; then
		die "source directory $SRC_DIR exists but has no go.mod; remove it (or set PGW_SRC_DIR to another path) and re-run"
	fi
	info "fetching source for v$VERSION into $SRC_DIR"
	if command -v git >/dev/null 2>&1; then
		git -c advice.detachedHead=false clone --quiet --depth 1 --branch "v$VERSION" "https://github.com/$REPO.git" "$SRC_DIR" \
			|| die "git clone failed"
		HEAD="$(git -C "$SRC_DIR" rev-parse HEAD)" || die "could not read the cloned commit"
		[ "$HEAD" = "$COMMIT" ] || die "cloned source is at $HEAD, not the pinned release commit $COMMIT; the tag may have moved"
	else
		SRC_TGZ="$WORK/source.tar.gz"
		download "https://codeload.github.com/$REPO/tar.gz/refs/tags/v$VERSION" "$SRC_TGZ"
		tar -xzf "$SRC_TGZ" -C "$WORK" || die "could not extract the source tarball"
		# codeload extracts to <repo>-<version>/ (no .git inside).
		mv "$WORK/5GPN-X-$VERSION" "$SRC_DIR" || die "could not place the source tree at $SRC_DIR"
	fi
fi
[ -f "$SRC_DIR/go.mod" ] || die "source tree at $SRC_DIR has no go.mod after fetch"

# --- Prebuilt 5gpn-ctl bootstrap ------------------------------------------
# Only 5gpn-ctl is needed here: it launches the installer, which
# installs the Go toolchain and builds 5gpn-go (and re-builds
# 5gpn-ctl) from the source tree. The prebuilt 5gpn-go in the
# tarball is deliberately not installed.
TARBALL="5gpn-x-$VERSION-linux-$ARCH.tar.gz"
CHECKSUMS="5gpn-x-$VERSION-checksums.txt"
BASE_URL="https://github.com/$REPO/releases/download/v$VERSION"
info "downloading $TARBALL"
download "$BASE_URL/$TARBALL" "$WORK/$TARBALL"
download "$BASE_URL/$CHECKSUMS" "$WORK/$CHECKSUMS"

# Verify the tarball SHA256 against the release checksums file
# (sha256sum format: "<hex>  <name>"), the same rule the Go
# self-update backend (internal/install/updater.go) enforces.
WANT="$(awk -v name="$TARBALL" '$2 == name { print $1 }' "$WORK/$CHECKSUMS")"
[ -n "$WANT" ] || die "checksums file has no entry for $TARBALL"
GOT="$(sha256sum "$WORK/$TARBALL" | awk '{ print $1 }')"
# Compare case-insensitively, like the updater does.
[ "$(printf '%s' "$GOT" | tr '[:upper:]' '[:lower:]')" = "$(printf '%s' "$WANT" | tr '[:upper:]' '[:lower:]')" ] \
	|| die "SHA256 mismatch for $TARBALL: got $GOT, want $WANT"

tar -xzf "$WORK/$TARBALL" -C "$WORK" || die "could not extract $TARBALL"
[ -x "$WORK/5gpn-ctl" ] || die "release tarball did not contain an executable 5gpn-ctl"

# --- Run the installer ----------------------------------------------------
info "starting the 5GPN-X installer (version $VERSION, commit $COMMIT)"
# DOMAIN / EMAIL pass through from this script's environment;
# PGW_COMMIT pins the installed-commit marker to the release the
# source tree and the bootstrap binary came from.
# (RC is captured with || so `set -e` does not exit before the
# failure message below can print.)
RC=0
DOMAIN="${DOMAIN:-}" EMAIL="${EMAIL:-}" \
	PGW_COMMIT="$COMMIT" PGW_SRC_DIR="$SRC_DIR" \
	"$WORK/5gpn-ctl" || RC=$?
if [ "$RC" -ne 0 ]; then
	die "installer exited with status $RC; see /var/log/5gpn-install.log (a failed first install can be retried by re-running this script)"
fi
info "install finished; manage it with: sudo /opt/5gpn/bin/5gpn-ctl --status"
exit 0

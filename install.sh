#!/usr/bin/env bash
# 5GPN-X one-click installer (Go era).
#
# Installs 5GPN-X on a fresh Linux server with a single command:
#
#   curl -fsSL https://raw.githubusercontent.com/Xiuyixx/5GPN-X/main/install.sh | sudo bash
#
# Interactive (like 5gpn-next): the script asks for each piece of
# install information on the terminal — domain, certificate email,
# landing-node link, Telegram Bot token and admin IDs — reading from
# /dev/tty so it works even when piped in via `curl | bash` (stdin
# is the script itself). Anything already set in the environment
# is used as-is and not asked again.
#
# Unattended (no prompts), pass the values on the sudo command line:
#
#   curl -fsSL https://raw.githubusercontent.com/Xiuyixx/5GPN-X/main/install.sh \
#     | sudo DOMAIN=dns.example.com EMAIL=admin@example.com bash
#
# Non-interactive (no terminal, or FGPN_NONINTERACTIVE=1): prompts
# are skipped; DOMAIN must be set in the environment or the script
# fails with a clear message.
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

# ask <var> <prompt> [default] [silent]
#   $1 variable name, $2 prompt text, $3 default value ("" = none),
#   $4 "silent" to read without echo (for secrets).
# Precedence: environment variable > non-interactive default >
# interactive read from /dev/tty. Prints the value on stdout.
# Reading from /dev/tty (not stdin) is what makes this work when
# the script is piped in via `curl | bash`: stdin is the script
# itself, the terminal is /dev/tty. (5gpn-next ask().)
ask() {
	local __var=$1 __prompt=$2 __default=${3:-} __silent=${4:-} __val
	__val="${!__var:-}"
	if [ -n "$__val" ]; then
		printf '%s' "$__val"
		return 0
	fi
	if [ "$NONINTERACTIVE" = "1" ]; then
		printf '%s' "$__default"
		return 0
	fi
	if [ -n "$__default" ]; then
		__prompt="$__prompt [$__default]"
	fi
	if [ "$__silent" = "silent" ]; then
		read -r -s -p "  $__prompt: " __val </dev/tty || true
		printf '\n' >&2
	else
		read -r -p "  $__prompt: " __val </dev/tty || true
	fi
	printf '%s' "${__val:-$__default}"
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

# --- Interactive inputs (5gpn-next style) ---------------------------------
# Non-interactive when FGPN_NONINTERACTIVE=1, or when there is no
# terminal to prompt on (/dev/tty cannot be opened). A piped
# `curl | bash` run still has a terminal, so it stays interactive.
if [ "${FGPN_NONINTERACTIVE:-0}" = "1" ]; then
	NONINTERACTIVE=1
elif exec 9</dev/tty 2>/dev/null; then
	exec 9<&-
	NONINTERACTIVE=0
else
	NONINTERACTIVE=1
fi

# Collect the install inputs, in order. Environment variables win
# over prompts; in non-interactive mode the prompts are skipped and
# only the environment is used. Collected here (reading /dev/tty),
# not in the installer: the installer's stdin is this script when
# piped in, so it could never prompt.
info "安装信息（可留空的项会注明；Ctrl+C 随时退出）"

# DOMAIN is required. Re-prompt until a plausible domain is entered
# (the installer re-validates it against DNS afterwards). A bad
# environment value is cleared so the next round prompts instead
# of returning the same bad value forever.
while :; do
	DOMAIN="$(ask DOMAIN "网关域名（需已 A 记录指向本机）")"
	if [ -z "$DOMAIN" ]; then
		if [ "$NONINTERACTIVE" = "1" ]; then
			die "DOMAIN is not set; run interactively or re-run with DOMAIN set, e.g.: curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sudo DOMAIN=dns.example.com bash"
		fi
		info "域名不能为空，请重新输入。"
		continue
	fi
	if ! printf '%s' "$DOMAIN" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)+$'; then
		if [ "$NONINTERACTIVE" = "1" ]; then
			die "DOMAIN '$DOMAIN' 不是有效的完整域名（如 dns.example.com）"
		fi
		info "无效域名，请输入形如 dns.example.com 的完整域名。"
		DOMAIN=""
		continue
	fi
	break
done
# Lowercase, like the installer does.
DOMAIN="$(printf '%s' "$DOMAIN" | tr '[:upper:]' '[:lower:]')"

# Domain pre-flight (5gpn-next style): it must resolve, and ideally
# to this machine. The installer re-validates it; this is only an
# early warning so a typo fails before the download and build.
PUBIP="$(curl -fsS --max-time 10 https://api.ipify.org 2>/dev/null || true)"
RESOLVED=""
LOOKUP_TRIED=0
if command -v getent >/dev/null 2>&1; then
	LOOKUP_TRIED=1
	RESOLVED="$(getent ahostsv4 "$DOMAIN" 2>/dev/null | awk 'NR==1{print $1}')"
elif command -v dig >/dev/null 2>&1; then
	LOOKUP_TRIED=1
	RESOLVED="$(dig +short A "$DOMAIN" 2>/dev/null | head -1)"
fi
if [ "$LOOKUP_TRIED" = "1" ] && [ -z "$RESOLVED" ]; then
	die "域名 $DOMAIN 无法解析。请先添加 A 记录指向本机（Cloudflare 须用「仅 DNS / 灰云」）"
fi
if [ -n "$RESOLVED" ]; then
	if [ -n "$PUBIP" ] && [ "$RESOLVED" != "$PUBIP" ]; then
		info "警告：域名解析到 $RESOLVED，与本机公网 IP $PUBIP 不一致（Cloudflare 须关闭橙云代理，证书签发需要）"
		if [ "$NONINTERACTIVE" = "1" ]; then
			info "非交互模式，继续安装（安装器会再次验证域名解析）"
		else
			printf '  仍要继续？[y/N]: ' >&2
			read -r yn </dev/tty || true
			case "${yn:-N}" in
				y|Y) ;;
				*) die "已取消" ;;
			esac
		fi
	else
		info "域名 $DOMAIN → $RESOLVED"
	fi
else
	info "本机无 getent/dig，跳过域名解析预检；安装器会再次验证"
fi

EMAIL="$(ask EMAIL "证书邮箱（可留空，用于接收证书到期提醒）")"

PGW_NODE="$(ask PGW_NODE "落地节点链接（可留空，装完后也可在 Bot 里添加）")"

# The Bot token is a secret: read it silently (no echo) and never
# print it — only a masked confirmation.
TG_BOT_TOKEN="$(ask TG_BOT_TOKEN "Telegram Bot Token（可留空跳过，装完后也可在 Bot 里配置）" "" silent)"
TG_ADMIN_IDS=""
if [ -n "$TG_BOT_TOKEN" ]; then
	info "Bot Token 已填写（已隐藏显示）"
	TG_ADMIN_IDS="$(ask TG_ADMIN_IDS "你的 Telegram 数字 ID（多个用英文逗号分隔）")"
	if [ -z "$TG_ADMIN_IDS" ]; then
		info "未填写管理员 ID，Bot 不会响应任何人，已跳过 Bot 配置"
		TG_BOT_TOKEN=""
	fi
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
# DOMAIN / EMAIL / PGW_NODE / TG_BOT_TOKEN / TG_ADMIN_IDS pass
# through from this script's environment (collected above, or set
# by the caller); PGW_COMMIT pins the installed-commit marker to
# the release the source tree and the bootstrap binary came from.
# The token is passed by environment, never on the command line
# (so it does not show in the process list).
# (RC is captured with || so `set -e` does not exit before the
# failure message below can print.)
RC=0
DOMAIN="$DOMAIN" EMAIL="${EMAIL:-}" PGW_NODE="${PGW_NODE:-}" \
	TG_BOT_TOKEN="${TG_BOT_TOKEN:-}" TG_ADMIN_IDS="${TG_ADMIN_IDS:-}" \
	PGW_COMMIT="$COMMIT" PGW_SRC_DIR="$SRC_DIR" \
	"$WORK/5gpn-ctl" || RC=$?
if [ "$RC" -ne 0 ]; then
	die "installer exited with status $RC; see /var/log/5gpn-install.log (a failed first install can be retried by re-running this script)"
fi
info "install finished; manage it with: sudo /opt/5gpn/bin/5gpn-ctl --status"
exit 0

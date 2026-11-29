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
# is the script itself). Each question is a block on its own lines
# (step header, explanation, `>` marker), printed on stderr, so
# the prompt text and the typed input never share a line; the token
# is silenced with stty and never shown, every answer is confirmed,
# and a summary is shown before the install starts. Anything
# already set in the environment is used as-is and not asked again.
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

# --- Interactive prompts (block style) -------------------------------------
# Every question is a block on the terminal, never an inline prompt
# printed by the read builtin: a blank line, a step header, the
# question and a short explanation on their own lines, then a `>`
# marker on its own line. The prompt text and the typed input never
# share a line, so on a small phone screen it is always clear where
# you are and what to type. All prompt output goes to stderr (the
# terminal even when piped); only the collected value is printed on
# stdout, so it can be captured with $(...). Secrets are silenced
# with stty, not with the read builtin's silent flag: echo is
# disabled before the read and restored after, and the EXIT trap
# restores it on every exit path.

# restore_echo: re-enable terminal echo (used while reading the Bot
# token). Installed on EXIT so a Ctrl+C or error during the silent
# read never leaves the terminal without echo.
restore_echo() {
	tty_stty echo
}

# tty_stty <args>: run stty on /dev/tty, silently doing nothing when
# there is no terminal. The subshell keeps a failed /dev/tty open
# from ever printing an error: the redirect is attempted only after
# stderr is already /dev/null inside the subshell. (A plain
# `stty ... </dev/tty 2>/dev/null` does NOT suppress it — the open
# fails before the 2>/dev/null takes effect.)
tty_stty() {
	( stty "$@" </dev/tty ) 2>/dev/null || true
}
trap restore_echo EXIT

# prompt_block <step> <total> <title> <detail>
#   Prints one question block on the terminal (stderr).
prompt_block() {
	local step="$1" total="$2" title="$3" detail="$4"
	printf '\n[%s/%s] %s\n' "$step" "$total" "$title" >&2
	printf '  %s\n' "$detail" >&2
	printf '>\n' >&2
}

# read_line [silent]
#   Reads one line from /dev/tty (plain read, no -p). With "silent",
#   terminal echo is disabled with stty (not the read builtin's
#   silent flag) and restored afterwards; echo is also restored by
#   the EXIT trap. The value is returned in READ_LINE_VALUE, NOT on
#   stdout: reading from /dev/tty inside a command-substitution
#   subshell blocks forever under sudo's use_pty on the GitHub
#   runner (CI #696/#698/#700/#702 — a direct read in the main
#   shell works, a substitution-wrapped read never returns), so
#   callers must call this as a plain statement and read
#   READ_LINE_VALUE, never capture it with $(...).
read_line() {
	local val=""
	if [ "${1:-}" = "silent" ]; then
		tty_stty -echo
		read -r val </dev/tty || true
		tty_stty echo
		printf '\n' >&2
	else
		read -r val </dev/tty || true
	fi
	READ_LINE_VALUE="$val"
}

# confirm_line <title> <value> [empty_note] [silent]
#   Prints the confirmation for one answer (stderr). A secret is
#   never shown — only "已填写（已隐藏）". An empty optional answer
#   is confirmed explicitly as "未填" so the user sees what was
#   skipped.
confirm_line() {
	local title="$1" value="$2" empty_note="${3:-}" silent="${4:-}"
	if [ -n "$value" ]; then
		if [ "$silent" = "silent" ]; then
			printf '✓ %s：已填写（已隐藏）\n' "$title" >&2
		else
			printf '✓ %s：%s\n' "$title" "$value" >&2
		fi
	elif [ -n "$empty_note" ]; then
		printf '✓ %s：未填（%s）\n' "$title" "$empty_note" >&2
	else
		printf '✓ %s：未填\n' "$title" >&2
	fi
}

# ask_block <step> <total> <var> <title> <detail> [default] [silent] [empty_note]
#   Asks one question as a block and returns the value in
#   ASK_BLOCK_VALUE (not on stdout — same reason as read_line:
#   the interactive read must run in the main shell, never inside
#   a command substitution). Precedence: environment variable >
#   non-interactive default > interactive read from /dev/tty. An
#   environment value is used as-is and only confirmed, never
#   re-asked.
ask_block() {
	local step="$1" total="$2" var="$3" title="$4" detail="$5"
	local default="${6:-}" silent="${7:-}" empty_note="${8:-}" val
	val="${!var:-}"
	if [ -n "$val" ]; then
		confirm_line "$title" "$val" "" "$silent"
		ASK_BLOCK_VALUE="$val"
		return 0
	fi
	if [ "$NONINTERACTIVE" = "1" ]; then
		confirm_line "$title" "$default" "$empty_note" "$silent"
		ASK_BLOCK_VALUE="$default"
		return 0
	fi
	prompt_block "$step" "$total" "$title" "$detail"
	read_line "$silent"
	val="$READ_LINE_VALUE"
	confirm_line "$title" "${val:-$default}" "$empty_note" "$silent"
	ASK_BLOCK_VALUE="${val:-$default}"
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
# NOTE: never probe /dev/tty with an exec redirect (opening it on
# a numbered fd in this shell and silencing the error): exec with
# no command applies its redirections to this shell, so that would
# redirect stderr to /dev/null for the rest of the script and
# swallow every prompt. The probe below runs in a subshell, so it
# cannot touch this shell's fds at all.
if [ "${FGPN_NONINTERACTIVE:-0}" = "1" ]; then
	NONINTERACTIVE=1
elif ( exec </dev/tty ) 2>/dev/null; then
	NONINTERACTIVE=0
else
	NONINTERACTIVE=1
fi

# Collect the install inputs, in order. Environment variables win
# over prompts; in non-interactive mode the prompts are skipped and
# only the environment is used. Collected here (reading /dev/tty),
# not in the installer: the installer's stdin is this script when
# piped in, so it could never prompt.
info "5GPN-X 一键安装：下面逐项问你 5 个安装信息（可留空的项会注明；Ctrl+C 随时退出）"

# DOMAIN is required. Re-prompt until a plausible domain is entered
# (the installer re-validates it against DNS afterwards). A bad
# environment value is cleared so the next round prompts instead
# of returning the same bad value forever. The confirmation is
# printed only once a valid domain is accepted, so an invalid
# entry is never confirmed as if it were good.
while :; do
	if [ -z "${DOMAIN:-}" ]; then
		if [ "$NONINTERACTIVE" = "1" ]; then
			die "DOMAIN is not set; run interactively or re-run with DOMAIN set, e.g.: curl -fsSL https://raw.githubusercontent.com/$REPO/main/install.sh | sudo DOMAIN=dns.example.com bash"
		fi
		prompt_block 1 5 "网关域名" "需已 A 记录指向本机（必填）"
		read_line
		DOMAIN="$READ_LINE_VALUE"
		if [ -z "$DOMAIN" ]; then
			printf '域名不能为空，请重新输入。\n' >&2
			continue
		fi
	fi
	if ! printf '%s' "$DOMAIN" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)+$'; then
		if [ "$NONINTERACTIVE" = "1" ]; then
			die "DOMAIN '$DOMAIN' 不是有效的完整域名（如 dns.example.com）"
		fi
		printf '无效域名，请输入形如 dns.example.com 的完整域名。\n' >&2
		DOMAIN=""
		continue
	fi
	break
done
# Lowercase, like the installer does.
DOMAIN="$(printf '%s' "$DOMAIN" | tr '[:upper:]' '[:lower:]')"
confirm_line "域名" "$DOMAIN"

# Domain pre-flight (5gpn-next style): it must resolve, and ideally
# to this machine. The installer re-validates it; this is only an
# early warning so a typo fails before the download and build.
# Both network probes are hard-bounded (curl --max-time, `timeout`
# on the resolver) so a slow network can never stall the install:
# on a resolver timeout we cannot tell whether the domain resolves,
# so we warn and continue (the installer re-validates DNS anyway)
# instead of dying. A lookup that completes with no answer still
# dies early — the domain has no A record yet. (CI run #696: the
# unbounded getent hung the pty test for 40s+ on the runner.)
PUBIP="$(curl -fsS --max-time 10 https://api.ipify.org 2>/dev/null || true)"
RESOLVED=""
LOOKUP_TRIED=0
LOOKUP_TIMED_OUT=0
LOOKUP_OUT="$(mktemp)"
if command -v getent >/dev/null 2>&1; then
	LOOKUP_TRIED=1
	if command -v timeout >/dev/null 2>&1; then
		LOOKUP_RC=0
		timeout 10 getent ahostsv4 "$DOMAIN" >"$LOOKUP_OUT" 2>/dev/null || LOOKUP_RC=$?
		if [ "$LOOKUP_RC" = "124" ]; then
			LOOKUP_TIMED_OUT=1
		fi
	else
		getent ahostsv4 "$DOMAIN" >"$LOOKUP_OUT" 2>/dev/null || true
	fi
	RESOLVED="$(awk 'NR==1{print $1}' "$LOOKUP_OUT")"
elif command -v dig >/dev/null 2>&1; then
	LOOKUP_TRIED=1
	if command -v timeout >/dev/null 2>&1; then
		LOOKUP_RC=0
		timeout 10 dig +short A "$DOMAIN" >"$LOOKUP_OUT" 2>/dev/null || LOOKUP_RC=$?
		if [ "$LOOKUP_RC" = "124" ]; then
			LOOKUP_TIMED_OUT=1
		fi
	else
		dig +short A "$DOMAIN" >"$LOOKUP_OUT" 2>/dev/null || true
	fi
	RESOLVED="$(head -1 "$LOOKUP_OUT")"
fi
rm -f "$LOOKUP_OUT"
if [ "$LOOKUP_TIMED_OUT" = "1" ]; then
	info "域名解析预检超时（解析器 10 秒无响应），跳过预检；安装器会再次验证域名解析"
elif [ "$LOOKUP_TRIED" = "1" ] && [ -z "$RESOLVED" ]; then
	die "域名 $DOMAIN 无法解析。请先添加 A 记录指向本机（Cloudflare 须用「仅 DNS / 灰云」）"
elif [ -n "$RESOLVED" ]; then
	if [ -n "$PUBIP" ] && [ "$RESOLVED" != "$PUBIP" ]; then
		if [ "$NONINTERACTIVE" = "1" ]; then
			info "警告：域名解析到 $RESOLVED，与本机公网 IP $PUBIP 不一致（Cloudflare 须关闭橙云代理，证书签发需要）；非交互模式，继续安装（安装器会再次验证域名解析）"
		else
			printf '\n域名解析警告\n' >&2
			printf '  域名 %s 解析到 %s，与本机公网 IP %s 不一致\n' "$DOMAIN" "$RESOLVED" "$PUBIP" >&2
			printf '  （Cloudflare 须关闭橙云代理，证书签发需要）\n' >&2
			printf '  仍要继续？[y/N]\n' >&2
			printf '>\n' >&2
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

ask_block 2 5 EMAIL "证书邮箱" "用于接收证书到期提醒（可留空）" "" "" "将用 admin@$DOMAIN"
EMAIL="$ASK_BLOCK_VALUE"

ask_block 3 5 PGW_NODE "落地节点链接" "装完后将添加为 node1 出口（可留空，装完后也可在 Bot 里添加）" "" "" ""
PGW_NODE="$ASK_BLOCK_VALUE"

# The Bot token is a secret: read it silently (stty, never echoed)
# and never print it — only a masked confirmation.
ask_block 4 5 TG_BOT_TOKEN "Telegram Bot Token" "用于接收通知、管理网关（可留空跳过；输入时不显示）" "" "silent" "将跳过 Bot 配置"
TG_BOT_TOKEN="$ASK_BLOCK_VALUE"

# The admin ID is the Bot's allow-list: without it the Bot answers
# nobody. If a token was given but the ID is empty, do not silently
# drop the token — re-prompt with the explanation, then ask
# explicitly whether to skip the Bot (default No: a bare Enter goes
# back to asking for the ID). Only a clear `y` discards the token.
TG_ADMIN_IDS=""
if [ -n "$TG_BOT_TOKEN" ]; then
	if [ "$NONINTERACTIVE" = "1" ]; then
		ask_block 5 5 TG_ADMIN_IDS "Telegram 管理员 ID" "你的 Telegram 数字 ID（不是用户名）" "" "" ""
		TG_ADMIN_IDS="$ASK_BLOCK_VALUE"
		if [ -z "$TG_ADMIN_IDS" ]; then
			info "未填写管理员 ID，Bot 不会响应任何人，已跳过 Bot 配置"
			TG_BOT_TOKEN=""
		fi
	else
		ADMIN_DETAIL="你的 Telegram 数字 ID（不是用户名）。获取方法：给 @userinfobot 发 /id，或问 @getmyid_bot"
		ADMIN_EXPLAINED=0
		while :; do
			ask_block 5 5 TG_ADMIN_IDS "Telegram 管理员 ID" "$ADMIN_DETAIL"
			TG_ADMIN_IDS="$ASK_BLOCK_VALUE"
			[ -n "$TG_ADMIN_IDS" ] && break
			if [ "$ADMIN_EXPLAINED" = "0" ]; then
				ADMIN_DETAIL="没有管理员 ID，Bot 不会响应任何人。请填写你的 Telegram 数字 ID（给 @userinfobot 发 /id 获取）"
				ADMIN_EXPLAINED=1
				continue
			fi
			printf '\n确认跳过 Bot 配置\n' >&2
			printf '  已填写 Bot Token，但没有管理员 ID，Bot 将无法使用。\n' >&2
			printf '  确认丢弃 Token 并跳过 Bot 配置？[y/N]\n' >&2
			printf '>\n' >&2
			read -r yn </dev/tty || true
			case "${yn:-N}" in
				y|Y)
					info "已跳过 Bot 配置（Bot Token 已丢弃）"
					TG_BOT_TOKEN=""
					TG_ADMIN_IDS=""
					break
					;;
			esac
		done
	fi
fi

# --- Summary: show everything collected, then one Enter to start. -----
if [ "$NONINTERACTIVE" = "0" ]; then
	printf '\n================ 安装信息确认 ================\n' >&2
	printf '  域名：%s\n' "$DOMAIN" >&2
	if [ -n "$EMAIL" ]; then
		printf '  证书邮箱：%s\n' "$EMAIL" >&2
	else
		printf '  证书邮箱：未填（将用 admin@%s）\n' "$DOMAIN" >&2
	fi
	if [ -n "$PGW_NODE" ]; then
		printf '  落地节点：%s\n' "$PGW_NODE" >&2
	else
		printf '  落地节点：未填\n' >&2
	fi
	if [ -n "$TG_BOT_TOKEN" ]; then
		printf '  Bot Token：已填写（已隐藏）\n' >&2
		printf '  管理员 ID：%s\n' "$TG_ADMIN_IDS" >&2
	else
		printf '  Bot：未配置\n' >&2
	fi
	printf '==============================================\n' >&2
	printf '按回车开始安装，Ctrl+C 取消\n' >&2
	printf '>\n' >&2
	read -r _confirm </dev/tty || true
fi

WORK="$(mktemp -d /tmp/5gpn-install-XXXXXX)"
cleanup() {
	rm -rf "$WORK"
}
trap 'cleanup; restore_echo' EXIT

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

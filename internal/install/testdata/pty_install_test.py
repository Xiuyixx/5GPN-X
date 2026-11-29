#!/usr/bin/env python3
"""Real pty test for install.sh's interactive prompts.

Drives the real install.sh exactly like the user does — the script
fed on stdin through a pipe (like `curl | bash`), stdout/stderr on
a pty, /dev/tty = the pty via TIOCSCTTY — and asserts on the
TERMINAL output:

  (a) every step header [1/4]..[4/4] appears,
  (b) the Bot token IS echoed as typed (input is visible, so a typo
      can be spotted) and IS shown in the pre-install summary, but
      NEVER appears in a per-answer confirmation line — that shows
      only "已填写（已隐藏）",
  (c) each confirmation line appears,
  (d) the summary block appears,
  (e) the collected values are the ones fed in, and no prompt line
      shares a line with the typed input.

The script is stopped right after the prompts: PGW_SRC_DIR points
at a temp dir holding a dummy go.mod (no .git checkout), so the
script dies at the source-tree check before any download or
install. Two scenarios run:

  A: domain, email, token, admin ID, Enter at summary.
  B: same, but empty admin ID twice, then 'y' at the explicit
     skip-Bot confirm, then Enter at summary.

Exit 0 when every assertion passes, 1 otherwise, 42 when the
environment cannot run the script as root (no sudo) — the caller
treats 42 as "skip".

Usage: pty_install_test.py <path-to-install.sh>

The token below is FAKE (TESTTOKEN) — never a real credential.
"""

import fcntl
import os
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time

INSTALL_SH = sys.argv[1]
TOKEN = "8238028007:TESTTOKEN-PTy-0123456789abcdef"
ADMIN_ID = "123456789"
DOMAIN = "example.com"
EMAIL = "cert@example.com"

SKIP = 42


def check_root():
    """Return the argv to run bash as root, or None to skip."""
    if os.geteuid() == 0:
        return ["bash"]
    r = subprocess.run(["sudo", "-n", "true"], capture_output=True)
    if r.returncode == 0:
        return ["sudo", "-n", "bash"]
    return None


class Term:
    """A pty master with a growing output buffer and a read cursor."""

    def __init__(self, master):
        self.master = master
        self.buf = b""
        self.pos = 0

    def read_until(self, markers, timeout=40):
        """Wait until one of markers (str) appears after the cursor.
        Returns the index of the matched marker, or None on
        timeout/EOF."""
        needles = [m.encode() for m in markers]
        deadline = time.time() + timeout
        while True:
            for i, n in enumerate(needles):
                j = self.buf.find(n, self.pos)
                if j >= 0:
                    self.pos = j + len(n)
                    return i
            if time.time() >= deadline:
                return None
            r, _, _ = select.select([self.master], [], [], 0.2)
            if not r:
                continue
            try:
                chunk = os.read(self.master, 65536)
            except OSError:
                return None
            if not chunk:
                return None
            self.buf += chunk

    def send(self, s):
        os.write(self.master, s.encode())
        time.sleep(0.4)

    def drain(self, timeout=1):
        deadline = time.time() + timeout
        while time.time() < deadline:
            r, _, _ = select.select([self.master], [], [], 0.2)
            if not r:
                continue
            try:
                chunk = os.read(self.master, 65536)
            except OSError:
                return
            if not chunk:
                return
            self.buf += chunk

    @property
    def text(self):
        return self.buf.decode(errors="replace")


def run_script(argv, env, script_bytes):
    """Start bash with the script on stdin (pipe) and a pty as the
    terminal. Returns (proc, term, master)."""
    master, slave = pty.openpty()
    # A phone-sized terminal is narrow; 80x24 is a safe stand-in.
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))

    def preexec():
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

    # sudo strips the environment (env_reset), so a variable the
    # script must see has to be passed as a VAR=value argument to
    # sudo itself — otherwise PGW_SRC_DIR never reaches install.sh
    # and the script tries to fetch the source instead of dying at
    # the source-tree check (CI #705).
    if argv and argv[0] == "sudo" and "PGW_SRC_DIR" in env:
        argv = argv[:2] + ["PGW_SRC_DIR=" + env["PGW_SRC_DIR"]] + argv[2:]

    rpipe, wpipe = os.pipe()
    proc = subprocess.Popen(
        argv, stdin=rpipe, stdout=slave, stderr=slave,
        preexec_fn=preexec, close_fds=True, env=env,
    )
    os.close(rpipe)
    os.close(slave)
    os.write(wpipe, script_bytes)
    os.close(wpipe)
    return proc, Term(master), master


def finish(proc, term, master):
    """Wait for the script to exit (it should die at the source
    check) and drain the terminal. Returns the exit code."""
    try:
        rc = proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = proc.wait()
    term.drain(timeout=1)
    os.close(master)
    return rc


def drive_common(term):
    """Feed domain/email/token; the DNS pre-flight may
    ask 'still continue?' — answer y when it does. Returns an error
    string, or None. Leaves the terminal at the [4/4] admin-ID
    prompt."""
    if term.read_until(["[1/4]"]) is None:
        return "timeout waiting for [1/4] domain prompt"
    term.send(DOMAIN + "\n")
    got = term.read_until(["[2/4]", "仍要继续"])
    if got is None:
        return "timeout waiting for [2/4] email prompt (or DNS confirm)"
    if got == 1:
        term.send("y\n")
        if term.read_until(["[2/4]"]) is None:
            return "timeout waiting for [2/4] after DNS confirm"
    term.send(EMAIL + "\n")
    if term.read_until(["[3/4]"]) is None:
        return "timeout waiting for [3/4] token prompt"
    term.send(TOKEN + "\n")
    if term.read_until(["[4/4]"]) is None:
        return "timeout waiting for [4/4] admin-ID prompt"
    return None


def scenario_a(term):
    """Full flow: admin ID given."""
    err = drive_common(term)
    if err:
        return err
    term.send(ADMIN_ID + "\n")
    if term.read_until(["按回车开始安装"]) is None:
        return "timeout waiting for summary confirm"
    term.send("\n")
    return None


def scenario_b(term):
    """Admin ID left empty twice, then explicit skip with 'y'."""
    err = drive_common(term)
    if err:
        return err
    term.send("\n")  # empty admin ID
    if term.read_until(["[4/4]"]) is None:
        return "timeout waiting for [4/4] admin-ID re-prompt"
    term.send("\n")  # empty again
    if term.read_until(["确认跳过 Bot 配置"]) is None:
        return "timeout waiting for skip-Bot confirm"
    term.send("y\n")
    if term.read_until(["按回车开始安装"]) is None:
        return "timeout waiting for summary confirm"
    term.send("\n")
    return None


def check_no_shared_line(text, detail, value, what):
    """No terminal line may hold both the prompt detail and the
    typed value: the prompt and the input never share a line."""
    for line in text.splitlines():
        if detail in line and value in line:
            return f"{what}: prompt and input share a line: {line!r}"
    return None


def check_scenario_a(text, rc):
    errs = []
    for h in ("[1/4]", "[2/4]", "[3/4]", "[4/4]"):
        if h not in text:
            errs.append(f"step header {h} missing from terminal")
    # The token is typed visibly now, so it IS echoed once as input;
    # and the pre-install summary shows it too (user asked
    # 2026-11-29), so it can be checked before the install starts.
    # But the per-answer confirmation line must still mask it.
    if TOKEN not in text:
        errs.append("token was not echoed on the terminal (input should be visible)")
    for line in text.splitlines():
        if TOKEN in line and line.strip().startswith("✓"):
            errs.append(f"TOKEN in a confirmation line: {line!r}")
    for want in (
        "✓ 域名：example.com",
        "✓ 证书邮箱：cert@example.com",
        "✓ Telegram Bot Token：已填写（已隐藏）",
        "✓ Telegram 管理员 ID：123456789",
        "安装信息确认",
        "Bot Token：" + TOKEN,
        "管理员 ID：123456789",
    ):
        if want not in text:
            errs.append(f"missing from terminal: {want!r}")
    for detail, value, what in (
        ("需已 A 记录指向本机", DOMAIN, "domain"),
        ("用于接收证书到期提醒", EMAIL, "email"),
        ("你的 Telegram 数字 ID", ADMIN_ID, "admin ID"),
    ):
        e = check_no_shared_line(text, detail, value, what)
        if e:
            errs.append(e)
    if sum(1 for line in text.splitlines() if line.strip() == ">") < 5:
        errs.append("fewer than 5 standalone '>' input markers")
    if "not a git checkout" not in text:
        errs.append("script did not stop at the source-tree check")
    if rc == 0:
        errs.append("script exited 0; expected it to die at the source check")
    return errs


def check_scenario_b(text, rc):
    errs = []
    if text.count("[4/4]") < 2:
        errs.append("admin-ID prompt did not re-appear (no re-prompt)")
    if TOKEN not in text:
        errs.append("token was not echoed on the terminal (input should be visible)")
    for line in text.splitlines():
        if TOKEN in line and line.strip().startswith("✓"):
            errs.append(f"TOKEN in a confirmation line: {line!r}")
    for want in (
        "没有管理员 ID，Bot 不会响应任何人",
        "确认跳过 Bot 配置",
        "Bot：未配置",
        "安装信息确认",
    ):
        if want not in text:
            errs.append(f"missing from terminal: {want!r}")
    if "not a git checkout" not in text:
        errs.append("script did not stop at the source-tree check")
    if rc == 0:
        errs.append("script exited 0; expected it to die at the source check")
    return errs


def main():
    argv = check_root()
    if argv is None:
        print("SKIP: need root (or passwordless sudo) to run install.sh")
        return SKIP
    if os.path.exists("/opt/5gpn/.installed-commit") or os.path.exists(
        "/opt/5gpn/etc/5gpn-go.json"
    ):
        print("FAIL: /opt/5gpn already has a complete install; refusing to run")
        return 1
    with open(INSTALL_SH, "rb") as f:
        script_bytes = f.read()

    # PGW_SRC_DIR with a dummy go.mod (no .git): the script dies at
    # the source-tree check right after the prompts, before any
    # download or install.
    src_dir = tempfile.mkdtemp(prefix="pty-src-")
    with open(os.path.join(src_dir, "go.mod"), "w") as f:
        f.write("module example.com/fake\n\ngo 1.23\n")
    env = dict(os.environ)
    env["PGW_SRC_DIR"] = src_dir

    failures = []
    for name, scenario, check in (
        ("A (admin ID given)", scenario_a, check_scenario_a),
        ("B (admin ID skipped)", scenario_b, check_scenario_b),
    ):
        proc, term, master = run_script(argv, env, script_bytes)
        err = scenario(term)
        rc = finish(proc, term, master)
        if err:
            print(f"[{name}] DRIVE FAILED: {err}")
            print("--- terminal output ---")
            print(term.text)
            failures.append(f"{name}: drive failed: {err}")
            continue
        errs = check(term.text, rc)
        if errs:
            print(f"[{name}] ASSERTIONS FAILED:")
            for e in errs:
                print(f"  - {e}")
            print("--- terminal output ---")
            print(term.text)
            failures.extend(f"{name}: {e}" for e in errs)
        else:
            print(f"[{name}] PASS")

    if failures:
        print(f"FAIL: {len(failures)} problem(s)")
        return 1
    print("PASS: both scenarios")
    return 0


if __name__ == "__main__":
    sys.exit(main())

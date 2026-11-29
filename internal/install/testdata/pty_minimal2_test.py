#!/usr/bin/env python3
"""Second isolation for the CI pty stall (#696/#698/#700).

The first minimal test (pty_minimal_test.py) passed on CI: a direct
`read` + grep + tr works under the pty + sudo path. But the full
install.sh still stalls after the domain is typed, before the
confirmation. The one thing the first test did NOT replicate is the
exact domain-loop shape: read_line as a FUNCTION called in command
substitution `$(...)`, prompt_block before it, confirm_line after it,
and the `trap restore_echo EXIT` + stty helpers. This test copies those
functions verbatim from install.sh and marks each step, so the CI log
shows whether the stall is in $(read_line), in confirm_line, or later.

Exit 0 = all markers seen. Exit 1 = stalled. Exit 42 = skipped.
"""
import os
import pty
import select
import subprocess
import sys
import time
import fcntl
import termios

SCRIPT = b"""#!/bin/bash
tty_stty() { ( stty "$@" </dev/tty ) 2>/dev/null || true; }
restore_echo() { tty_stty echo; }
trap restore_echo EXIT
read_line() {
    local val=""
    if [ "${1:-}" = "silent" ]; then
        tty_stty -echo
        read -r val </dev/tty || true
        tty_stty echo
        printf '\\n' >&2
    else
        read -r val </dev/tty || true
    fi
    printf '%s' "$val"
}
confirm_line() {
    local title="$1" value="$2"
    printf 'CHECK %s:%s\\n' "$title" "$value" >&2
}
prompt_block() {
    printf '\\n[%s/%s] %s\\n' "$1" "$2" "$3" >&2
    printf '  %s\\n' "$4" >&2
    printf '>\\n' >&2
}
echo MARKER-A
prompt_block 1 5 "domain" "enter a domain"
DOMAIN="$(read_line)"
echo "READ-DONE DOMAIN=$DOMAIN"
confirm_line "domain" "$DOMAIN"
echo MARKER-B
"""


def check_root():
    if os.geteuid() == 0:
        return ["bash"]
    try:
        subprocess.run(["sudo", "-n", "true"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("SKIP: need root or passwordless sudo", file=sys.stderr)
        return None
    return ["sudo", "-n", "bash"]


def main():
    argv = check_root()
    if argv is None:
        return 42
    master, slave = pty.openpty()

    def preexec():
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

    rpipe, wpipe = os.pipe()
    proc = subprocess.Popen(argv, stdin=rpipe, stdout=slave, stderr=slave,
                            preexec_fn=preexec, close_fds=True)
    os.close(rpipe)
    os.close(slave)
    os.write(wpipe, SCRIPT)
    os.close(wpipe)

    buf = bytearray()

    def wait_for(marker, timeout=30):
        end = time.time() + timeout
        needle = marker.encode()
        while True:
            if needle in buf:
                return True
            if time.time() >= end:
                return False
            r, _, _ = select.select([master], [], [], 0.2)
            if r:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    return False
                if not chunk:
                    return False
                buf.extend(chunk)

    ok_a = wait_for("MARKER-A")
    print("MARKER-A seen:", ok_a)
    if ok_a:
        os.write(master, b"example.com\n")
    ok_read = wait_for("READ-DONE")
    print("READ-DONE seen:", ok_read)
    ok_check = wait_for("CHECK domain:example.com")
    print("CHECK seen:", ok_check)
    ok_b = wait_for("MARKER-B")
    print("MARKER-B seen:", ok_b)
    print("--- terminal output ---")
    print(buf.decode(errors="replace"))
    try:
        rc = proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = proc.wait()
    print("exit:", rc)
    return 0 if (ok_a and ok_read and ok_check and ok_b and rc == 0) else 1


if __name__ == "__main__":
    sys.exit(main())

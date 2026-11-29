#!/usr/bin/env python3
"""Minimal isolation for the CI pty stall (#696/#698).

Drives a tiny script through the exact same path as the real pty test
(script on stdin via a pipe, pty as the terminal, sudo -n bash when not
root), doing the same steps as install.sh's domain loop: read from
/dev/tty, grep validation, tr lowercasing. Each step prints a marker,
so the CI log shows exactly which step blocks.

Exit 0 = all markers seen. Exit 1 = stalled (prints the terminal
output). Exit 42 = skipped (no python3 pty / no root / no sudo).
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
echo MARKER-A
read -r val </dev/tty || true
echo "READ-DONE val=$val"
if ! printf '%s' "$val" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)+$'; then echo GREP-FAIL; exit 3; fi
echo GREP-OK
val="$(printf '%s' "$val" | tr '[:upper:]' '[:lower:]')"
echo "TR-DONE val=$val"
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
    ok_grep = wait_for("GREP-OK")
    print("GREP-OK seen:", ok_grep)
    ok_tr = wait_for("TR-DONE")
    print("TR-DONE seen:", ok_tr)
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
    return 0 if (ok_a and ok_read and ok_grep and ok_tr and ok_b and rc == 0) else 1


if __name__ == "__main__":
    sys.exit(main())

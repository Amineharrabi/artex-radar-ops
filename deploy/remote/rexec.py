#!/usr/bin/env python3
"""Minimal paramiko-based remote exec/upload helper for deploying to a VM.

Connection comes from the environment (never argv, so secrets stay out of the
process list / shell history):
    RHOST   target host/IP                 (required)
    RUSER   ssh user           (default: ubuntu)
    RPASS   password           (optional; used for first login)
    RKEY    path to private key(optional; preferred if present)
    RPORT   ssh port           (default: 22)

Usage:
    python rexec.py run "<command>"            # run, stream output, exit code
    python rexec.py put <local> <remote>       # sftp upload
    python rexec.py install-key <pubkey-file>  # append to ~/.ssh/authorized_keys
    python rexec.py probe                       # os / python / ram / disk / docker
"""
from __future__ import annotations

import os
import sys

import paramiko


def connect() -> paramiko.SSHClient:
    host = os.environ["RHOST"]
    user = os.environ.get("RUSER", "ubuntu")
    port = int(os.environ.get("RPORT", "22"))
    key = os.environ.get("RKEY")
    pwd = os.environ.get("RPASS")
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # first-contact VM
    kwargs = dict(hostname=host, port=port, username=user, timeout=25,
                  allow_agent=False, look_for_keys=False)
    if key and os.path.isfile(key):
        c.connect(pkey=paramiko.Ed25519Key.from_private_key_file(key), **kwargs)
    elif pwd:
        c.connect(password=pwd, **kwargs)
    else:
        raise SystemExit("no RKEY file and no RPASS set")
    return c


def run(c: paramiko.SSHClient, cmd: str, *, sudo: bool = False) -> int:
    rsudo = os.environ.get("RSUDO")
    feed_pw = False
    if sudo and os.environ.get("RUSER", "ubuntu") != "root":
        if rsudo:
            cmd = "sudo -S -p '' bash -lc " + _shq(cmd)
            feed_pw = True
        else:
            cmd = "sudo -n bash -lc " + _shq(cmd)
    else:
        cmd = "bash -lc " + _shq(cmd)
    stdin, stdout, stderr = c.exec_command(cmd, get_pty=False, timeout=None)
    if feed_pw:
        stdin.write(rsudo + "\n")
        stdin.flush()
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    rc = stdout.channel.recv_exit_status()
    if out:
        sys.stdout.write(out)
    if err:
        sys.stderr.write(err)
    return rc


def _shq(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def put(c: paramiko.SSHClient, local: str, remote: str) -> None:
    sftp = c.open_sftp()
    try:
        sftp.put(local, remote)
    finally:
        sftp.close()


def install_key(c: paramiko.SSHClient, pubfile: str) -> int:
    pub = open(pubfile, "r", encoding="utf-8").read().strip()
    cmd = (
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
        f"grep -qxF {_shq(pub)} ~/.ssh/authorized_keys 2>/dev/null || "
        f"echo {_shq(pub)} >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && "
        "echo key-installed"
    )
    return run(c, cmd)


PROBE = r"""
echo "== os ==";      . /etc/os-release 2>/dev/null; echo "$PRETTY_NAME"
echo "== python ==";  for p in python3 python3.13 python3.12; do command -v $p >/dev/null && echo "$p -> $($p --version 2>&1)"; done
echo "== ram ==";     free -h | awk '/Mem:/{print "total "$2" used "$3" free "$4}'
echo "== swap ==";    swapon --show || echo "no swap"
echo "== disk ==";    df -h / | awk 'NR==2{print "size "$2" used "$3" avail "$4" ("$5")"}'
echo "== docker ==";  command -v docker && docker --version || echo "no docker"
echo "== whoami =="; id -un; sudo -n true 2>/dev/null && echo "sudo: passwordless" || echo "sudo: needs password/none"
"""


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    action = sys.argv[1]
    c = connect()
    try:
        if action == "run":
            return run(c, sys.argv[2], sudo=("--sudo" in sys.argv))
        if action == "put":
            put(c, sys.argv[2], sys.argv[3])
            print(f"uploaded {sys.argv[2]} -> {sys.argv[3]}")
            return 0
        if action == "install-key":
            return install_key(c, sys.argv[2])
        if action == "probe":
            return run(c, PROBE)
        print(f"unknown action: {action}")
        return 2
    finally:
        c.close()


if __name__ == "__main__":
    raise SystemExit(main())

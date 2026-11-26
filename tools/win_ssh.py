#!/usr/bin/env python3
"""Paramiko-based SSH helper for the lab Windows machines.

The local macOS ssh fails with "No user exists for uid 501" in the sandboxed
shell (DirectoryServices unreachable), so we go through paramiko directly.

Usage:
  python3 tools/win_ssh.py [-H ring1-amd|ring1-win] run "command"
  python3 tools/win_ssh.py [-H name] put <local> <remote>
  python3 tools/win_ssh.py [-H name] get <remote> <local>
  python3 tools/win_ssh.py [-H name] ls <remote-dir>

Default host: ring1-amd.
"""
import sys
import os
import socket
import stat
import paramiko

HOSTS = {
    "ring1-amd": {
        "candidates": ["192.168.0.21"],
        "user": "yo",
        "key": "~/.ssh/ring1_amd_ed25519",
    },
    "ring1-win": {
        "candidates": ["192.168.0.18", "100.106.133.51"],
        "user": "yo",
        "key": "~/.ssh/ring1_windows_ed25519",
    },
}
DEFAULT = "ring1-amd"


def connect(name):
    cfg = HOSTS[name]
    key = os.path.expanduser(cfg["key"])
    last_err = None
    for host in cfg["candidates"]:
        try:
            sock = socket.create_connection((host, 22), timeout=8)
            sock.close()
        except OSError as e:
            last_err = e
            continue
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(
                hostname=host,
                port=22,
                username=cfg["user"],
                key_filename=key,
                look_for_keys=False,
                allow_agent=False,
                timeout=10,
                banner_timeout=15,
                auth_timeout=15,
            )
            return client
        except Exception as e:  # noqa: BLE001
            last_err = e
            client = None
    raise SystemExit(f"SSH connect failed for {name}: {last_err}")


def run(client, cmd, timeout=900):
    stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    out = stdout.read().decode("utf-8", "replace")
    err = stderr.read().decode("utf-8", "replace")
    rc = stdout.channel.recv_exit_status()
    return rc, out, err


def main():
    args = sys.argv[1:]
    name = DEFAULT
    if args and args[0] == "-H":
        name = args[1]
        args = args[2:]
    if not args:
        print(__doc__)
        return 1
    client = connect(name)
    try:
        op = args[0]
        if op == "run":
            rc, out, err = run(client, args[1])
            if out:
                sys.stdout.write(out)
            if err:
                sys.stderr.write(err)
            return rc
        if op == "get":
            sftp = client.open_sftp()
            sftp.get(args[1], args[2])
            sftp.close()
            return 0
        if op == "put":
            sftp = client.open_sftp()
            sftp.put(args[1], args[2])
            sftp.close()
            return 0
        if op == "ls":
            sftp = client.open_sftp()
            entries = []
            try:
                for attr in sftp.listdir_attr(args[1]):
                    kind = "d" if stat.S_ISDIR(attr.st_mode) else "-"
                    entries.append(f"{kind} {attr.st_size:>12} {attr.filename}")
            finally:
                sftp.close()
            print("\n".join(entries))
            return 0
        print(f"unknown op {op}")
        return 2
    finally:
        client.close()


if __name__ == "__main__":
    sys.exit(main())

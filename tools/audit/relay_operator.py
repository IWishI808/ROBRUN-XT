#!/usr/bin/env python3
"""Minimal RingX relay operator: list agents, select by hostname, run commands.

Works against the deployed relay (AGENTS/selection protocol only; no LIST/AUDIT).
"""
import argparse
import os
import socket
import struct
import sys

MSG_CMD = 0x01
MSG_UPLOAD = 0x02
MSG_DOWNLOAD = 0x03


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def read_line(s):
    buf = b""
    while True:
        c = s.recv(1)
        if not c:
            raise ConnectionError("connection closed")
        if c == b"\n":
            return buf.decode("utf-8", errors="replace").strip()
        buf += c


def open_auth(host, port, psk):
    import hashlib
    s = socket.create_connection((host, port), timeout=15)
    nonce = recv_exact(s, 16)
    s.sendall(hashlib.sha256(psk.encode() + nonce).digest())
    return s


def list_agents(host, port, psk):
    s = open_auth(host, port, psk)
    first = read_line(s)
    if not first.startswith("AGENTS"):
        s.close()
        return first, []
    count = int(first.split()[1])
    agents = [read_line(s) for _ in range(count)]
    read_line(s)  # SELECT prompt
    s.close()
    return first, agents


def select(host, port, psk, target, index=None):
    s = open_auth(host, port, psk)
    first = read_line(s)
    if not first.startswith("AGENTS"):
        s.close()
        raise RuntimeError(f"relay: {first}")
    count = int(first.split()[1])
    agents = [read_line(s) for _ in range(count)]
    read_line(s)
    if index is not None:
        pick = index
    else:
        matches = []
        for i, line in enumerate(agents, 1):
            # format: "<n>. <hostname> (<addr>)" or "<n>. <hostname>"
            name = line.split(". ", 1)[-1]
            name = name.split(" (", 1)[0].strip()
            if name.upper() == target.upper():
                matches.append(i)
        if not matches:
            s.close()
            raise RuntimeError(f"{target} not in agent list")
        pick = matches[0]
    s.sendall(f"{pick}\n".encode())
    ack = read_line(s)
    if ack != "OK":
        s.close()
        raise RuntimeError(f"selection failed: {ack}")
    s.settimeout(180)
    return s, agents


def send_cmd(s, cmd):
    payload = cmd.encode("utf-8")
    s.sendall(struct.pack("<BI", MSG_CMD, len(payload)) + payload)
    ln = struct.unpack("<I", recv_exact(s, 4))[0]
    return recv_exact(s, ln).decode("utf-8", errors="replace") if ln else ""


def upload(s, local, remote):
    data = open(local, "rb").read()
    pb = remote.encode()
    s.sendall(struct.pack("<BI", MSG_UPLOAD, 4 + len(pb) + 8 + len(data)) +
              struct.pack("<I", len(pb)) + pb + struct.pack("<Q", len(data)) + data)
    ln = struct.unpack("<I", recv_exact(s, 4))[0]
    return recv_exact(s, ln).decode("utf-8", errors="replace") if ln else ""


def download(s, remote, local):
    pb = remote.encode()
    s.sendall(struct.pack("<BI", MSG_DOWNLOAD, len(pb)) + pb)
    ok = recv_exact(s, 1)[0]
    if ok != 0:
        ln = struct.unpack("<I", recv_exact(s, 4))[0]
        err = recv_exact(s, ln).decode("utf-8", errors="replace")
        raise RuntimeError(f"download failed for {remote}: {err}")
    size = struct.unpack("<Q", recv_exact(s, 8))[0]
    os.makedirs(os.path.dirname(os.path.abspath(local)) or ".", exist_ok=True)
    got = 0
    with open(local, "wb") as f:
        while got < size:
            chunk = s.recv(min(1 << 20, size - got))
            if not chunk:
                raise ConnectionError("connection lost")
            f.write(chunk)
            got += len(chunk)
    return f"OK {got} bytes -> {local}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="ringx.cc")
    ap.add_argument("--port", type=int, default=13337)
    ap.add_argument("--psk", default="ringxcc")
    ap.add_argument("--target", default="DESKTOP-90G0637")
    ap.add_argument("--index", type=int)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--cmd", action="append", default=[])
    ap.add_argument("--upload", nargs=2, action="append", default=[], metavar=("LOCAL", "REMOTE"))
    ap.add_argument("--download", nargs=2, action="append", default=[], metavar=("REMOTE", "LOCAL"))
    a = ap.parse_args()

    if a.list:
        first, agents = list_agents(a.host, a.port, a.psk)
        print(first)
        for line in agents:
            print(" ", line)
        return

    import time
    last = None
    for attempt in range(30):
        try:
            s, agents = select(a.host, a.port, a.psk, a.target, a.index)
            break
        except RuntimeError as exc:
            last = exc
            time.sleep(4)
    else:
        raise last
    try:
        for local, remote in a.upload:
            print(f"[upload] {local} -> {remote}: {upload(s, local, remote)}")
        for cmd in a.cmd:
            print(f"\n===== {cmd[:120]} =====")
            print(send_cmd(s, cmd).rstrip())
        for remote, local in a.download:
            print(f"[download] {remote}: {download(s, remote, local)}")
    finally:
        s.close()


if __name__ == "__main__":
    main()

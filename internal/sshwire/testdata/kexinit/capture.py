#!/usr/bin/env python3
"""Record what an SSH server sends before key exchange.

Connects, reads the identification string, answers with one of its own and
reads exactly one binary packet, the server's SSH_MSG_KEXINIT. Nothing else is
sent. Two files are written:

  NAME.bin   every byte the server sent, unmodified
  NAME.json  the same data decoded by this script, which shares no code with
             the Go parser the tests compare it against

usage: capture.py HOST PORT NAME     record from a live server
       capture.py --decode NAME      rewrite NAME.json from NAME.bin
"""
import json
import socket
import struct
import sys

FIELDS = [
    "kex_algorithms",
    "server_host_key_algorithms",
    "encryption_algorithms_client_to_server",
    "encryption_algorithms_server_to_client",
    "mac_algorithms_client_to_server",
    "mac_algorithms_server_to_client",
    "compression_algorithms_client_to_server",
    "compression_algorithms_server_to_client",
    "languages_client_to_server",
    "languages_server_to_client",
]


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("closed after %d of %d bytes" % (len(buf), n))
        buf += chunk
    return buf


def record(host, port):
    with socket.create_connection((host, port), timeout=10) as sock:
        raw = b""
        line = b""
        while True:
            ch = sock.recv(1)
            if not ch:
                raise EOFError("closed before the identification string")
            raw += ch
            line += ch
            if ch == b"\n":
                if line.startswith(b"SSH-"):
                    break
                line = b""
        sock.sendall(b"SSH-2.0-kexdoctor_capture\r\n")
        head = recv_exact(sock, 4)
        (n,) = struct.unpack(">I", head)
        if n > 256 * 1024:
            raise ValueError("packet length %d" % n)
        return raw + head + recv_exact(sock, n)


def decode(raw):
    off = 0
    while True:
        end = raw.index(b"\n", off) + 1
        if raw[off:end].startswith(b"SSH-"):
            break
        off = end
    out = {"banner": raw[off:end].rstrip(b"\r\n").decode("ascii")}
    (n,) = struct.unpack(">I", raw[end:end + 4])
    padding = raw[end + 4]
    payload = raw[end + 5:end + 4 + n - padding]
    if payload[0] != 20:
        raise ValueError("message %d is not SSH_MSG_KEXINIT" % payload[0])
    p = 17
    for name in FIELDS:
        (size,) = struct.unpack(">I", payload[p:p + 4])
        p += 4
        text = payload[p:p + size].decode("ascii")
        p += size
        out[name] = text.split(",") if text else []
    out["first_kex_packet_follows"] = bool(payload[p])
    return out


def main(argv):
    if len(argv) == 3 and argv[1] == "--decode":
        name = argv[2]
        raw = open(name + ".bin", "rb").read()
    elif len(argv) == 4:
        name = argv[3]
        raw = record(argv[1], int(argv[2]))
        with open(name + ".bin", "wb") as f:
            f.write(raw)
    else:
        sys.exit(__doc__)
    with open(name + ".json", "w") as f:
        json.dump(decode(raw), f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main(sys.argv)

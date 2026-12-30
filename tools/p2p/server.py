"""Single-pair rendezvous service. No DTLS termination or packet forwarding."""
import argparse
import hmac
from pathlib import Path
import socket
import struct
import time


def serve(sock, key):
    pending = {}
    while True:
        data, address = sock.recvfrom(128)
        if len(data) != 49 or data[:1] not in (b"C", b"V"):
            continue
        if not hmac.compare_digest(data[17:], hmac.digest(key, data[:17], "sha256")):
            continue
        now = time.monotonic()
        pending[data[:1]] = (now, data[:17], address)
        if len(pending) < 2 or any(now - item[0] > 3 for item in pending.values()):
            continue
        for role, other in [(b"C", b"V"), (b"V", b"C")]:
            _, request, destination = pending[role]
            host, port = pending[other][2]
            body = request + socket.inet_aton(host) + struct.pack("!H", port)
            try:
                sock.sendto(body + hmac.digest(key, body, "sha256"), destination)
            except OSError:
                # Peers re-register when a local routing error drops a reply.
                continue
        pending.clear()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("key", type=Path)
    parser.add_argument("--port", type=int, default=45800)
    args = parser.parse_args()
    key = args.key.read_bytes()
    if len(key) != 32 or not 1 <= args.port <= 65535:
        parser.error("expected server pairing file and valid port")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", args.port))
        serve(sock, key)

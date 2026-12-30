"""Provision one camera offline. Keep the media key off the coordinator."""
import argparse
from getpass import getpass
from ipaddress import IPv4Address
import os
from pathlib import Path
import secrets


def byte_list(data):
    return "{" + ", ".join(map(str, data)) + "}"


def c_literal(data):
    return '"' + "".join(f"\\x{value:02x}" for value in data) + '"'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("address", type=IPv4Address)
    parser.add_argument("--port", type=int, default=45800)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or args.address.is_multicast or args.address.is_unspecified:
        parser.error("expected a unicast IPv4 address and valid UDP port")
    ssid = input("2.4 GHz SSID: ").encode()
    password = getpass("WPA2 passphrase: ").encode()
    if not 1 <= len(ssid) <= 32 or not 8 <= len(password) <= 63 or b"\0" in ssid + password:
        parser.error("SSID must be 1-32 bytes and passphrase 8-63 bytes, without NUL")
    registration = secrets.token_bytes(32)
    psk = secrets.token_bytes(32)
    config = f'{{"{args.address}", {args.port}, {byte_list(registration)}, {byte_list(psk)}}}'
    header = Path(__file__).resolve().parents[2] / "project/app/p2p_local.h"
    outputs = {
        header: (f"#define P2P_CONFIG {config}\n#define P2P_SSID {c_literal(ssid)}\n"
                 f"#define P2P_PASSWORD {c_literal(password)}\n").encode(),
        Path("server.p2p-key"): registration,
        Path("viewer.p2p-key"): registration + psk,
    }
    if any(path.exists() for path in outputs):
        parser.error("move existing pairing files before generating another set")
    created = []
    try:
        for path, data in outputs.items():
            fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            created.append(path)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
    except OSError:
        for path in created:
            path.unlink()
        raise


if __name__ == "__main__":
    main()

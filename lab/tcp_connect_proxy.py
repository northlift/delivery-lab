#!/usr/bin/env python3
"""Minimal HTTP CONNECT proxy for the lab rootless Docker daemon.

The rootless daemon runs outside the container bridge namespace, so it cannot
dial the static registry address directly. This proxy rewrites the lab registry
address to the host-loopback published port and forwards other CONNECT targets
unchanged so image pulls keep working.
"""
import argparse
import select
import socket
import threading


def parse_connect(header: bytes):
    line = header.split(b"\r\n", 1)[0].decode("latin-1")
    parts = line.split()
    if len(parts) != 3 or parts[0].upper() != "CONNECT":
        return None
    host, sep, port = parts[1].rpartition(":")
    if not sep or not host or not port.isdigit():
        return None
    return host, int(port)


def relay(a: socket.socket, b: socket.socket):
    sockets = [a, b]
    try:
        while True:
            readable, _, _ = select.select(sockets, [], [], 60)
            if not readable:
                continue
            for sock in readable:
                data = sock.recv(65536)
                if not data:
                    return
                other = b if sock is a else a
                other.sendall(data)
    except OSError:
        pass
    finally:
        for sock in (a, b):
            try:
                sock.close()
            except OSError:
                pass


def handle(client: socket.socket, registry: str, registry_port: int, target_host: str, target_port: int):
    try:
        client.settimeout(10)
        header = b""
        while b"\r\n\r\n" not in header and len(header) < 16384:
            chunk = client.recv(4096)
            if not chunk:
                client.close()
                return
            header += chunk
        if b"\r\n\r\n" not in header:
            client.close()
            return
        parsed = parse_connect(header)
        if parsed is None:
            client.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            client.close()
            return
        host, port = parsed
        if host == registry and port == registry_port:
            connect_host, connect_port = target_host, target_port
        else:
            connect_host, connect_port = host, port
        try:
            upstream = socket.create_connection((connect_host, connect_port), timeout=15)
        except OSError:
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            client.close()
            return
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        client.settimeout(None)
        upstream.settimeout(None)
        relay(client, upstream)
    except OSError:
        try:
            client.close()
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", default="127.0.0.1:15444")
    parser.add_argument("--registry", default="172.30.250.10:5443")
    parser.add_argument("--registry-target", default="127.0.0.1:15443")
    args = parser.parse_args()
    listen_host, listen_port = args.listen.rsplit(":", 1)
    registry_host, registry_port = args.registry.rsplit(":", 1)
    target_host, target_port = args.registry_target.rsplit(":", 1)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((listen_host, int(listen_port)))
    server.listen(128)
    while True:
        client, _ = server.accept()
        threading.Thread(
            target=handle,
            args=(client, registry_host, int(registry_port), target_host, int(target_port)),
            daemon=True,
        ).start()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Small TCP forwarder used inside the lab BuildKit namespace."""
import argparse
import select
import socket
import threading


def serve_client(src, target_host, target_port, connect_timeout=15):
    try:
        dst = socket.create_connection((target_host, target_port), timeout=connect_timeout)
        dst.settimeout(None)
    except OSError:
        src.close()
        return
    try:
        sockets = [src, dst]
        while True:
            readable, _, _ = select.select(sockets, [], [], 30)
            if not readable:
                continue
            for sock in readable:
                data = sock.recv(65536)
                if not data:
                    return
                other = dst if sock is src else src
                other.sendall(data)
    except OSError:
        pass
    finally:
        for sock in (src, dst):
            try:
                sock.close()
            except OSError:
                pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", default="172.30.250.10:5443")
    parser.add_argument("--target", default="10.0.2.2:15443")
    args = parser.parse_args()
    host, port = args.listen.rsplit(":", 1)
    target_host, target_port = args.target.rsplit(":", 1)
    target_port = int(target_port)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, int(port)))
    server.listen(64)
    while True:
        client, _ = server.accept()
        threading.Thread(target=serve_client, args=(client, target_host, target_port),
                         daemon=True).start()


if __name__ == "__main__":
    main()

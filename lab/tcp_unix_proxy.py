#!/usr/bin/env python3
"""Small TCP-to-unix-socket proxy for the lab-only BuildKit listener."""
import argparse
import socket
import threading


def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(conn, unix_path, connect_timeout=5):
    try:
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        upstream.settimeout(connect_timeout)
        upstream.connect(unix_path)
        upstream.settimeout(None)
    except OSError:
        conn.close()
        return
    t = threading.Thread(target=pipe, args=(conn, upstream), daemon=True)
    t.start()
    pipe(upstream, conn)
    t.join(timeout=1)
    conn.close()
    upstream.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--unix", required=True)
    parser.add_argument("--listen", default="0.0.0.0:1234")
    args = parser.parse_args()
    host, port = args.listen.rsplit(":", 1)
    server = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, int(port)))
    server.listen(64)
    while True:
        conn, _ = server.accept()
        threading.Thread(target=handle, args=(conn, args.unix), daemon=True).start()


if __name__ == "__main__":
    main()

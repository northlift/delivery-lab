import fcntl
import json
import os
import shutil
import socket
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]


class LabGuards(unittest.TestCase):
    def test_doctor_fails_closed_with_structured_reason(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["NORTHLIFT_LAB_NEWUIDMAP"] = str(Path(tmp) / "missing-newuidmap")
            env["NORTHLIFT_LAB_CACHE"] = str(Path(tmp) / "cache")
            proc = subprocess.run(
                [sys.executable, str(ROOT / "lab" / "labctl.py"), "doctor", "--json"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60, env=env)
        self.assertEqual(proc.returncode, 77, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["schema"], 1)
        self.assertEqual(payload["status"], "blocked")
        self.assertTrue(any("newuidmap" in reason for reason in payload["blocked_reasons"]))
        checks = {item["name"]: item for item in payload["checks"]}
        self.assertEqual(checks["newuidmap"]["status"], "blocked")
        self.assertEqual(checks["lab_assets"]["status"], "ok")

    def test_engine_paths_include_standard_sbin_dirs(self):
        import sys as _sys
        _sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "ci")]
        from lab import labctl
        path_parts = labctl.ENGINE_PATH.split(":")
        self.assertEqual(path_parts[0], str(labctl.ENGINE_BIN))
        for directory in ("/usr/local/sbin", "/usr/sbin", "/sbin"):
            self.assertIn(directory, path_parts)
        env = labctl.docker_env(Path("/tmp/run"))
        self.assertEqual(env["PATH"], labctl.ENGINE_PATH)
        wrapper = labctl.buildkit_wrapper_text(Path("/tmp/run"))
        self.assertNotIn("/usr/bin/ip", wrapper)
        self.assertIn("\nip addr add ", wrapper)
        self.assertIn("\nip link set lo up\n", wrapper)

    def test_tcp_unix_proxy_keeps_idle_connection_after_connect_timeout(self):
        sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "ci")]
        from lab import tcp_unix_proxy
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "upstream.sock")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(path)
            listener.listen(1)
            def serve():
                conn, _ = listener.accept()
                time.sleep(0.4)
                conn.sendall(b"late")
                conn.close()
                listener.close()
            server = threading.Thread(target=serve, daemon=True)
            server.start()
            proxy_side, client_side = socket.socketpair()
            proxy = threading.Thread(
                target=tcp_unix_proxy.handle, args=(proxy_side, path, 0.1), daemon=True)
            proxy.start()
            client_side.settimeout(2)
            self.assertEqual(client_side.recv(16), b"late")
            client_side.close()
            proxy.join(timeout=2)
            server.join(timeout=2)

    def test_tcp_forward_keeps_idle_connection_after_connect_timeout(self):
        sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "ci")]
        from lab import tcp_forward
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        def serve():
            conn, _ = listener.accept()
            time.sleep(0.4)
            conn.sendall(b"late")
            conn.close()
            listener.close()
        server = threading.Thread(target=serve, daemon=True)
        server.start()
        proxy_side, client_side = socket.socketpair()
        proxy = threading.Thread(
            target=tcp_forward.serve_client,
            args=(proxy_side, "127.0.0.1", port, 0.1), daemon=True)
        proxy.start()
        client_side.settimeout(2)
        self.assertEqual(client_side.recv(16), b"late")
        client_side.close()
        proxy.join(timeout=2)
        server.join(timeout=2)

    def test_purge_tree_removes_readonly_directory(self):
        sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "ci")]
        from lab import labctl
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "cache"
            target.mkdir()
            (target / "file").write_text("x", encoding="utf-8")
            target.chmod(0o500)
            labctl.purge_tree(target)
            self.assertFalse(target.exists())

    def test_purge_tree_removes_nested_cache(self):
        import sys as _sys
        _sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "ci")]
        from lab import labctl
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "cache"
            (target / "nested" / "deeper").mkdir(parents=True)
            (target / "nested" / "deeper" / "file").write_text("x", encoding="utf-8")
            (target / "nested" / "deeper" / "file").chmod(0o600)
            labctl.purge_tree(target)
            self.assertFalse(target.exists())



    def test_teardown_protects_caller_process_ancestors(self):
        import sys as _sys
        _sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "ci")]
        from lab import labctl
        protected = labctl.protected_pids()
        self.assertIn(os.getpid(), protected)
        self.assertIn(os.getppid(), protected)

    def test_pgid_identity_guard_uses_run_marker(self):
        import sys as _sys
        _sys.path[:0] = [str(ROOT), str(ROOT / "tools"), str(ROOT / "ci")]
        from lab import labctl
        marker = Path(tempfile.mkdtemp(prefix="lab-marker-")) / "r-deadbeef"
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(10)", str(marker)],
            start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.2)
            self.assertTrue(labctl.pgid_matches_run(proc.pid, marker))
            self.assertFalse(labctl.pgid_matches_run(proc.pid, marker.with_name("r-other")))
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            shutil.rmtree(marker.parent, ignore_errors=True)

    def test_engine_lock_guard_releases_when_holder_exits(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "engine.lock"
            fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            holder = subprocess.Popen(
                [sys.executable, str(ROOT / "lab" / "engine_lock.py")],
                pass_fds=(fd,), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            os.close(fd)
            try:
                time.sleep(0.2)
                probe = os.open(lock_path, os.O_RDWR)
                try:
                    with self.assertRaises(BlockingIOError):
                        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(probe)
                holder.terminate()
                holder.wait(timeout=5)
            finally:
                if holder.poll() is None:
                    holder.kill()
                    holder.wait(timeout=5)
            probe = os.open(lock_path, os.O_RDWR)
            try:
                fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(probe, fcntl.LOCK_UN)
            finally:
                os.close(probe)


if __name__ == "__main__":
    unittest.main()

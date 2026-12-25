"""Run the example's real offline CLI."""
import subprocess
import sys

run = subprocess.run([sys.executable, "example.py"], capture_output=True, timeout=10, check=True)
if run.stdout != b"Northlift example\n":
    raise SystemExit("unexpected fixture output")

#!/usr/bin/env python3
"""Hold an inherited engine.lock flock until terminated."""
import signal
import time

signal.signal(signal.SIGTERM, lambda *_: raise_system_exit())
signal.signal(signal.SIGINT, lambda *_: raise_system_exit())


def raise_system_exit():
    raise SystemExit(0)


while True:
    time.sleep(3600)

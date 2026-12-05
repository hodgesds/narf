#!/usr/bin/env python3
"""Screendumps of the gate VM's display for run-greeter.sh.

Polls the gate's serial logs. When a line holding --marker appears (the
logged-in shell prints it once the greeter report is complete), it takes
`greeter.png` and `greeter.ppm` over QMP, and `greeter-later.png` a few
seconds afterwards. Until then it takes `periodic/<seconds>.png` every
--every seconds, so a boot that never reaches the marker still shows where
the display stopped. QEMU starts a new QMP socket for every boot (a retried
boot included), so every screendump opens its own connection.
"""

import argparse
import glob
import json
import os
import socket
import sys
import time


def qmp(path, command, arguments=None):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(30)
    sock.connect(path)
    stream = sock.makefile("rwb")

    def call(name, args=None):
        msg = {"execute": name}
        if args:
            msg["arguments"] = args
        stream.write(json.dumps(msg).encode() + b"\n")
        stream.flush()
        while True:
            line = stream.readline()
            if not line:
                raise OSError("QMP connection closed")
            reply = json.loads(line)
            if "return" in reply or "error" in reply:
                return reply

    try:
        json.loads(stream.readline())  # greeting
        call("qmp_capabilities")
        return call(command, arguments)
    finally:
        sock.close()


def screendump(path, out, fmt):
    reply = qmp(path, "screendump", {"filename": out, "format": fmt})
    if "error" in reply:
        raise OSError(reply["error"].get("desc", "screendump failed"))


def marker_seen(pattern, marker):
    for log in glob.glob(pattern):
        try:
            with open(log, "rb") as f:
                if marker.encode() in f.read():
                    return log
        except OSError:
            pass
    return None


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--qmp", required=True)
    p.add_argument("--serial-glob", required=True)
    p.add_argument("--marker", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--every", type=int, default=30)
    p.add_argument("--deadline", type=int, default=3600)
    a = p.parse_args()
    periodic = os.path.join(a.out, "periodic")
    os.makedirs(periodic, exist_ok=True)
    start = time.monotonic()
    last = -a.every
    while time.monotonic() - start < a.deadline:
        now = time.monotonic() - start
        log = marker_seen(a.serial_glob, a.marker)
        if log and os.path.exists(a.qmp):
            try:
                screendump(a.qmp, os.path.join(a.out, "greeter.png"), "png")
                screendump(a.qmp, os.path.join(a.out, "greeter.ppm"), "ppm")
                time.sleep(8)
                screendump(a.qmp, os.path.join(a.out, "greeter-later.png"), "png")
            except OSError as e:
                print(f"qmp-screendump: {e}", file=sys.stderr)
                time.sleep(2)
                continue
            print(f"qmp-screendump: greeter screendump at {now:.0f}s ({log})")
            return 0
        if now - last >= a.every and os.path.exists(a.qmp):
            last = now
            try:
                screendump(a.qmp, os.path.join(periodic, f"{int(now):05d}.png"), "png")
            except OSError:
                pass
        time.sleep(1)
    print("qmp-screendump: marker never seen", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())

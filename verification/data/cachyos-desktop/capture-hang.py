#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: 2026 NARF contributors
# Linux procfs, epoll and process interface credits: LICENSES.md#linux-kernel-credits.
# Extends NARF verification/data/cachyos-desktop/collect-desktop.py and consumes
# filesystem/src/procfs/pid_ext.rs at 84787f2e98da,
# https://github.com/hodgesds/narf.

"""Save existing Chromium/compositor waits and socket state without launching apps."""

import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

PROC = Path("/proc")
NETWORK_SERVICE = b"--utility-sub-type=network.mojom.NetworkService"
SYSTEM_FILES = (
    "uptime", "stat", "meminfo", "interrupts", "softirqs", "loadavg",
    "pressure/cpu", "pressure/memory", "pressure/io",
    "net/sockstat", "net/sockstat6", "net/snmp", "net/snmp6", "net/netstat",
    "net/tcp", "net/tcp6", "net/udp", "net/udp6", "net/unix",
    "sys/kernel/watchdog", "sys/kernel/watchdog_thresh",
    "sys/kernel/hung_task_timeout_secs", "sys/kernel/nmi_watchdog",
    "sys/kernel/softlockup_panic", "sys/kernel/hardlockup_panic",
)


def read(path, limit=65536):
    try:
        with path.open("rb") as source:
            data = source.read(limit + 1)
        return {"text": data[:limit].decode(errors="replace"), "truncated": len(data) > limit}
    except OSError as error:
        return {"error": str(error), "errno": error.errno}


def role(path):
    """Classify command lines without storing URLs or profile arguments."""
    try:
        comm = (path / "comm").read_text().strip()
        if comm in ("kwin_wayland", "kwin_x11", "Xorg"):
            return "compositor"
        if comm not in ("chromium", "chrome"):
            return None
        with (path / "cmdline").open("rb") as source:
            args = source.read(16384)
        # Chromium can rewrite argv into one space-separated process title.
        flags = dict(re.findall(
            rb"(?:^|[\x00 \t])--(type|utility-sub-type)=([A-Za-z0-9_.-]+)(?=$|[\x00 \t])",
            args,
        ))
        if flags.get(b"utility-sub-type") == b"network.mojom.NetworkService":
            return "network-service"
        if flags.get(b"type") == b"gpu-process":
            return "gpu-process"
        if flags.get(b"type") == b"renderer":
            return "renderer"
        if b"type" not in flags:
            return "browser"
        return "browser-helper"
    except OSError:
        return None


def selected(uid, pids):
    if pids:
        return [(pid, "requested") for pid in sorted(set(pids))]
    priorities = {name: index for index, name in enumerate(
        ("network-service", "browser", "gpu-process", "compositor", "browser-helper", "renderer")
    )}
    found = []
    for path in PROC.iterdir():
        if not path.name.isdecimal():
            continue
        try:
            if path.stat().st_uid != uid:
                continue
        except OSError:
            continue
        kind = role(path)
        if kind:
            found.append((int(path.name), kind))
    return sorted(found, key=lambda item: (priorities[item[1]], item[0]))[:24]


def process_snapshot(pid, kind):
    path = PROC / str(pid)
    data = {"pid": pid, "role": kind, "threads": {}, "ipc_fds": {}}
    for name in ("status", "stat", "limits", "schedstat"):
        data[name] = read(path / name, 16384)
    try:
        threads = sorted((p for p in (path / "task").iterdir() if p.name.isdecimal()), key=lambda p: int(p.name))
        data["threads_truncated"] = len(threads) > 128
        for thread in threads[:128]:
            data["threads"][thread.name] = {
                name: read(thread / name, 8192)
                for name in ("comm", "stat", "schedstat", "wchan", "syscall", "stack")
            }
    except OSError as error:
        data["threads_error"] = str(error)
    try:
        fds = sorted((p for p in (path / "fd").iterdir() if p.name.isdecimal()), key=lambda p: int(p.name))
        data["fds_truncated"] = len(fds) > 512
        for fd in fds[:512]:
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            # Store only kernel IPC handles; omit every regular-file path.
            if target.startswith(("socket:[", "pipe:[", "anon_inode:")):
                data["ipc_fds"][fd.name] = {
                    "kind": target, "fdinfo": read(path / "fdinfo" / fd.name, 16384),
                }
    except OSError as error:
        data["fds_error"] = str(error)
    data["stat_after"] = read(path / "stat", 8192)
    return data


def snapshot(uid, pids):
    data = {"started_monotonic": time.monotonic(), "system": {}, "processes": []}
    for name in SYSTEM_FILES:
        data["system"][name] = read(PROC / name)
    for pid, kind in selected(uid, pids):
        data["processes"].append(process_snapshot(pid, kind))
    data["finished_monotonic"] = time.monotonic()
    json.dump(data, sys.stdout, indent=2)
    sys.stdout.write("\n")


def bounded(output, label, args, seconds):
    result = {"command": args, "timeout_seconds": seconds}
    with (output / (label + ".out")).open("w") as out, (output / (label + ".err")).open("w") as err:
        try:
            process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=out, stderr=err, start_new_session=True)
        except OSError as error:
            result["error"] = str(error)
            return result
        try:
            process.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            result["timed_out"] = True
        finally:
            if process.poll() is None:
                for sig in (signal.SIGTERM, signal.SIGKILL):
                    try:
                        os.killpg(process.pid, sig)
                    except ProcessLookupError:
                        pass
                    try:
                        process.wait(timeout=1)
                        break
                    except subprocess.TimeoutExpired:
                        continue
            result["exit_code"] = process.poll()
    return result


def positive(value):
    value = int(value)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-parent", type=Path)
    parser.add_argument("--uid", type=int)
    parser.add_argument("--pid", type=positive, action="append", default=[])
    parser.add_argument("--samples", type=int, choices=(1, 2, 3), default=2)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.uid is None:
        args.uid = int(os.environ.get("SUDO_UID", os.getuid()))
    if args.worker:
        snapshot(args.uid, args.pid)
        return
    os.umask(0o077)
    parent = args.output_parent or Path(__file__).resolve().parents[3] / "target/desktop-repro"
    parent.mkdir(parents=True, exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix="kernel-hang-", dir=parent)).resolve()
    report = {
        "kernel": list(os.uname()), "uid": args.uid, "privileged": os.geteuid() == 0,
        "boot_id": read(PROC / "sys/kernel/random/boot_id"), "cmdline": read(PROC / "cmdline"),
        "scope": "Existing process waits, kernel IPC descriptors and network counters; no browser launch or profile/cache access.",
        "steps": [],
    }

    def save():
        with (output / "report.json").open("w") as target:
            json.dump(report, target, indent=2)
            target.write("\n")
            target.flush()
            os.fsync(target.fileno())

    print("kernel hang evidence:", output, flush=True)
    save()
    for index in range(args.samples):
        label = "snapshot-" + str(index + 1)
        worker = [sys.executable, str(Path(__file__).resolve()), "--worker", "--uid", str(args.uid)]
        for pid in args.pid:
            worker += ["--pid", str(pid)]
        result = bounded(output, label, worker, 20)
        report["steps"].append({"name": label, **result})
        save()
        print(label, "saved" if result.get("exit_code") == 0 else "incomplete", flush=True)
        if index + 1 < args.samples:
            time.sleep(2)
    for label, command in (
        ("kernel-journal", ["journalctl", "-k", "-b", "--no-pager", "-n", "400", "-o", "short-monotonic"]),
        ("routes", ["ip", "route", "show", "table", "all"]),
        ("sockets", ["ss", "-tuanpem"]),
    ):
        report["steps"].append({"name": label, **bounded(output, label, command, 8)})
        save()
    if report["privileged"] and args.uid != 0:
        # Give the invoking desktop user ownership of only our new evidence.
        for path in output.iterdir():
            os.chown(path, args.uid, -1)
        os.chown(output, args.uid, -1)
    print("saved kernel hang evidence:", output, flush=True)


if __name__ == "__main__":
    main()

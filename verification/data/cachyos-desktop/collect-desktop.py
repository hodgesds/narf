#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: 2026 NARF contributors
# Linux ALSA, procfs and desktop interface credits: LICENSES.md#linux-kernel-credits.
# Extends NARF's verification/data/cachyos-desktop/desktop-check.sh and
# verification/data/pipewire-compat/README.md at b06c6897718,
# https://github.com/hodgesds/narf.

"""Collect a live desktop's browser, portal and silent-playback evidence."""

import argparse
import glob
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import tempfile
import time
import urllib.request


def stop(process):
    """Bound the lifetime of the probe and its helper processes."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        pass
    # The parent may have exited before one of its children.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=3)


def command(output, name, arguments, timeout=8):
    result = {"command": arguments}
    with (output / (name + ".out")).open("w") as out:
        with (output / (name + ".err")).open("w") as err:
            try:
                process = subprocess.Popen(
                    arguments, stdout=out, stderr=err, start_new_session=True
                )
            except OSError as error:
                result["error"] = str(error)
                return result
            try:
                result["exit_code"] = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                result["timed_out"] = True
            finally:
                stop(process)
    return result


def pcm_snapshot():
    result = {}
    patterns = ["/proc/asound/cards", "/proc/asound/pcm"]
    patterns += ["/proc/asound/card*/pcm*/sub*/" + name
                 for name in ("status", "hw_params", "sw_params")]
    for pattern in patterns:
        for name in sorted(glob.glob(pattern)):
            try:
                result[name] = Path(name).read_text()
            except OSError as error:
                result[name] = str(error)
    return result


def browser_probe(output, browser, name, software, headless):
    profile = output / ("profile-" + name)
    fixture = output / "canvas.html"
    expected = {
        fixture.as_uri(): "NARF-DESKTOP-JS-CANVAS-PASS",
        "http://example.com/?narf_probe=http": "Example Domain",
        "https://example.com/?narf_probe=https": "Example Domain",
    }
    arguments = [
        browser, "--no-first-run", "--no-default-browser-check",
        "--enable-logging=stderr", "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1", "--window-size=960,640",
        "--user-data-dir=" + str(profile),
        "--log-net-log=" + str(output / (name + "-netlog.json")),
    ]
    if headless:
        arguments.append("--headless")
    if software:
        arguments.append("--disable-gpu")
    # Headless Chromium accepts one initial target. Open the other tabs
    # through its debugging endpoint once startup has completed.
    arguments.append(next(iter(expected)))
    opened = set(arguments[-1:])
    result = {"command": arguments, "headless": headless, "pages": []}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with (output / (name + ".out")).open("w") as out:
        with (output / (name + ".err")).open("w") as err:
            try:
                process = subprocess.Popen(
                    arguments, stdout=out, stderr=err, start_new_session=True
                )
            except OSError as error:
                result["error"] = str(error)
                return result
            deadline = time.monotonic() + 35
            try:
                while process.poll() is None and time.monotonic() < deadline:
                    try:
                        port = int((profile / "DevToolsActivePort").read_text().splitlines()[0])
                        for url in expected.keys() - opened:
                            request = urllib.request.Request(
                                "http://127.0.0.1:%d/json/new?%s" % (port, url), method="PUT"
                            )
                            with opener.open(request, timeout=1) as response:
                                json.load(response)
                            opened.add(url)
                        with opener.open("http://127.0.0.1:%d/json/list" % port, timeout=1) as response:
                            targets = json.load(response)
                        result["pages"] = [
                            {key: page.get(key) for key in ("type", "url", "title")}
                            for page in targets if page.get("type") == "page"
                        ]
                        # Keep the HTTP/HTTPS tabs distinct even when the browser
                        # upgrades HTTP. Only the HTTP tab permits that redirect.
                        if all(any(page.get("url") in (url, url.replace("http://", "https://", 1))
                                   and page.get("title") == title
                                   for page in result["pages"])
                               for url, title in expected.items()):
                            result["passed"] = True
                            break
                    except (OSError, ValueError, IndexError):
                        pass
                    time.sleep(0.25)
                result.setdefault("passed", False)
                result["exit_before_cleanup"] = process.poll()
            finally:
                stop(process)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-parent", type=Path)
    parser.add_argument("--probe-browser", action="store_true",
                        help="open clean diagnostic browser tabs for at most 35 seconds")
    parser.add_argument("--software-comparison", action="store_true",
                        help="also repeat the browser probe with --disable-gpu")
    parser.add_argument("--headless", action="store_true",
                        help="probe without windows; this does not validate desktop presentation")
    parser.add_argument("--browser", default="/usr/lib/chromium/chromium")
    args = parser.parse_args()
    if args.output_parent is None:
        parents = Path(__file__).resolve().parents
        repository = parents[3] if len(parents) > 3 else Path.cwd()
        args.output_parent = repository / "target/desktop-repro"
    if os.geteuid() == 0:
        parser.error("run as the logged-in desktop user")
    if args.software_comparison and not args.probe_browser:
        parser.error("--software-comparison requires --probe-browser")
    if args.probe_browser and not args.headless and not (
        os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY")
    ):
        parser.error("run the browser probe from a desktop terminal, or use --headless")
    os.umask(0o077)
    args.output_parent.mkdir(parents=True, exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix="live-desktop-", dir=args.output_parent)).resolve()
    print("desktop evidence:", output, flush=True)
    result = {"commands": {}, "browser": {}}
    result["pcm_before"] = pcm_snapshot()
    result["sound_nodes"] = {}
    for name in sorted(glob.glob("/dev/snd/*")):
        entry = os.stat(name)
        result["sound_nodes"][name] = {
            "uid": entry.st_uid, "gid": entry.st_gid, "mode": stat.filemode(entry.st_mode),
            "readable": os.access(name, os.R_OK), "writable": os.access(name, os.W_OK),
        }
    for name in ("cmdline", "sys/kernel/random/boot_id"):
        try:
            result[name] = (Path("/proc") / name).read_text().strip()
        except OSError as error:
            result[name] = str(error)
    probes = {
        "kernel": ["uname", "-a"],
        "identity": ["id"],
        "wpctl-status": ["wpctl", "status", "-n"],
        "wpctl-sink": ["wpctl", "inspect", "@DEFAULT_AUDIO_SINK@"],
        "wpctl-volume": ["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"],
        "pulse-info": ["pactl", "info"],
        "pulse-sinks": ["pactl", "list", "sinks"],
        "pulse-inputs": ["pactl", "list", "sink-inputs"],
        "pulse-cards": ["pactl", "list", "cards"],
        "addresses": ["ip", "address", "show"],
        "routes": ["ip", "route", "show", "table", "all"],
        "dns": ["getent", "ahosts", "example.com"],
        "portal": ["busctl", "--user", "get-property", "org.freedesktop.portal.Desktop",
                   "/org/freedesktop/portal/desktop", "org.freedesktop.portal.OpenURI", "version"],
        "services": ["journalctl", "--user", "-b", "--no-pager", "-n", "300",
                     "-u", "pipewire.service", "-u", "pipewire-pulse.service",
                     "-u", "wireplumber.service", "-u", "xdg-desktop-portal.service",
                     "-u", "plasma-xdg-desktop-portal-kde.service"],
    }
    for name, arguments in probes.items():
        result["commands"][name] = command(output, name, arguments)
        print("collected:", name, flush=True)
    time.sleep(1)
    result["pcm_after"] = pcm_snapshot()
    for name in sorted(glob.glob("/proc/asound/card*/id")):
        card = Path(name).parent.name.removeprefix("card")
        result["commands"]["mixer-" + card] = command(
            output, "mixer-" + card, ["amixer", "-c", card, "contents"]
        )
    (output / "report.json").write_text(json.dumps(result, indent=2) + "\n")
    if args.probe_browser:
        (output / "canvas.html").write_text("""<!doctype html><title>WAITING</title>
<body>WAITING<script>
try {
  const c = document.createElement('canvas'); c.width = c.height = 8;
  const ctx = c.getContext('2d'); ctx.fillStyle = '#00ff00'; ctx.fillRect(0, 0, 8, 8);
  const ok = Array.from(ctx.getImageData(3, 3, 1, 1).data).join(',') === '0,255,0,255';
  document.title = document.body.textContent = ok
    ? 'NARF-DESKTOP-JS-CANVAS-PASS' : 'NARF-DESKTOP-JS-CANVAS-FAIL';
} catch(e) { document.title = document.body.textContent = String(e); }
</script></body>""")
        modes = [("chromium-native", False)]
        if args.software_comparison:
            modes.append(("chromium-software", True))
        for name, software in modes:
            print("probing:", name, flush=True)
            result["browser"][name] = browser_probe(output, args.browser, name, software, args.headless)
            (output / "report.json").write_text(json.dumps(result, indent=2) + "\n")
            print(name, "PASS" if result["browser"][name].get("passed") else "INCOMPLETE", flush=True)
    print("saved desktop evidence:", output, flush=True)


if __name__ == "__main__":
    main()

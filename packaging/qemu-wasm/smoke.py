#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

"""Boot a freshly staged directory in Chromium and exercise the guest PTY."""

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import shutil
import statistics
from threading import Thread
import time

from playwright.sync_api import expect, sync_playwright

# Milliseconds from a key to its echo. With the serial line on the guest's
# slowed clock it is about 200.
ECHO_LIMIT = 100
# Commands to type in a row. An emulator that loses wakeups goes deaf after 20
# to 100 of them in most runs.
COMMANDS = 200


def check_input(page, terminal):
    """Time from a key to its echo, which the guest's serial line sets."""
    times = []
    for key in "abcdefghij":
        before = terminal.inner_text()
        started = time.monotonic()
        page.keyboard.press(key)
        page.wait_for_function("before => document.querySelector('.xterm-rows').innerText !== before",
                               arg=before, polling=5, timeout=60000)
        times.append(1000 * (time.monotonic() - started))
        page.wait_for_timeout(100)
    page.keyboard.press("Control+u")
    typical = statistics.median(times)
    print(f"a key's echo takes {typical:.0f} ms", flush=True)
    if typical > ECHO_LIMIT:
        raise RuntimeError(f"typing lags, {typical:.0f} ms to an echo")


def keep_typing(page):
    """Type command after command, each once the last has answered."""
    slowest = 0
    for number in range(COMMANDS):
        # Of changing length, so that keys and output meet differently.
        page.keyboard.type(f"echo {'x' * (number % 17)} N-{number}-$((40+2))\n")
        started = time.monotonic()
        page.wait_for_function(
            "answer => document.querySelector('.xterm-rows').innerText.includes(answer)",
            arg=f"N-{number}-42", polling=20, timeout=60000)
        slowest = max(slowest, time.monotonic() - started)
    print(f"{COMMANDS} more commands answered, the slowest in {slowest:.1f} s", flush=True)


def smoke(site, chromium, timeout):
    handler = partial(SimpleHTTPRequestHandler, directory=str(site.resolve()))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(executable_path=chromium, headless=True)
                page = browser.new_page()
                page.on("pageerror", lambda exc: print(exc, flush=True))
                # No isolation headers on the server. The first visit should
                # install the service worker and reload, as on a static host.
                page.goto(f"http://127.0.0.1:{server.server_port}/", wait_until="commit")
                expect(page.locator("#status")).to_have_text("BusyBox shell ready", timeout=timeout)
                if not page.evaluate("window.crossOriginIsolated"):
                    raise RuntimeError("missing isolation")
                terminal = page.locator(".xterm-rows")
                expect(terminal).to_contain_text("narf / #", timeout=timeout)
                print("BusyBox prompt visible, testing keyboard input", flush=True)
                page.locator(".xterm-helper-textarea").focus()
                # Let xterm answer ash's initial cursor-position query.
                page.wait_for_timeout(2000)
                check_input(page, terminal)
                page.keyboard.type("echo NARF-$((6*7)); uname -r", delay=55)
                page.keyboard.press("Enter")
                expect(terminal).to_contain_text("NARF-42", timeout=timeout)
                # The typed text does not contain the answer. Check the
                # kernel identity in the response after the evaluated marker.
                output = terminal.inner_text().split("NARF-42", 1)[1]
                if "-narf" not in output:
                    page.wait_for_function(
                        """() => document.querySelector('.xterm-rows').innerText
                           .split('NARF-42').at(-1).includes('-narf')""",
                        timeout=timeout,
                    )
                # Let the input queue drain. A second, slowly typed command
                # exercises nonblocking reads between individual keystrokes.
                page.wait_for_timeout(3000)
                page.keyboard.type("cd /tmp && echo AGAIN-$((23+19))", delay=100)
                page.keyboard.press("Enter")
                expect(terminal).to_contain_text("AGAIN-42", timeout=timeout)
                expect(terminal).to_contain_text("narf /tmp #", timeout=timeout)
                # A program that the shell starts through its link, after Ctrl+C has thrown
                # away a line.
                page.wait_for_timeout(3000)
                page.keyboard.type("echo dropped", delay=55)
                page.keyboard.press("Control+c")
                expect(terminal).to_contain_text("dropped^C", timeout=timeout)
                page.keyboard.type("echo RAN-$(/run/uname -s)", delay=55)
                page.keyboard.press("Enter")
                started = time.monotonic()
                expect(terminal).to_contain_text("RAN-Linux", timeout=timeout)
                print(f"a program ran in {time.monotonic() - started:.1f} s", flush=True)
                keep_typing(page)
                print("PASS: NARF's shell took commands, Ctrl+C and a program")
                browser.close()
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site", type=Path)
    parser.add_argument("--chromium", default=shutil.which("chromium"))
    parser.add_argument("--timeout", type=int, default=600, help="seconds per stage")
    args = parser.parse_args()
    if not (args.site / "index.html").is_file():
        parser.error("expected a staged site directory")
    smoke(args.site, args.chromium, args.timeout * 1000)

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

"""Boot a staged directory, or a site that is already served, and use its shell."""

import argparse
from contextlib import contextmanager
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import statistics
from threading import Thread
import time

from playwright.sync_api import expect, sync_playwright

# Milliseconds from a key to its echo, usually about 30.
ECHO_LIMIT = 100
# Commands to type in a row. An emulator that loses wakeups goes deaf after 20
# to 100 of them in most runs.
COMMANDS = 200


@contextmanager
def serve(site):
    """Serve `site` without the isolation headers. The first visit should
    install the service worker and reload, as on a plain static host."""
    handler = partial(SimpleHTTPRequestHandler, directory=str(site.resolve()))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/"
        finally:
            server.shutdown()
            thread.join()


def browser_memory():
    """Proportional set size in MiB of this process's descendants, which are
    the browser and Playwright's driver."""
    parents = {}
    for stat in Path("/proc").glob("[0-9]*/stat"):
        try:
            parents[int(stat.parent.name)] = int(stat.read_text().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError):
            continue
    total = 0
    for pid in parents:
        ancestor = pid
        while ancestor in parents and ancestor != os.getpid():
            ancestor = parents[ancestor]
        if pid != os.getpid() and ancestor == os.getpid():
            try:
                fields = Path(f"/proc/{pid}/smaps_rollup").read_text().split("Pss:", 1)[1]
                total += int(fields.split()[0])
            except (OSError, IndexError):
                continue
    return total // 1024


def smoke(url, engine, executable, timeout):
    with sync_playwright() as pw:
        browser = getattr(pw, engine).launch(executable_path=executable, headless=True)
        page = browser.new_page()
        page.on("pageerror", lambda exc: print(exc, flush=True))
        page.on("console", lambda message: print("console:", message.text, flush=True))
        responses = []
        page.on("response", responses.append)
        idle = browser_memory()
        started = time.monotonic()
        page.goto(url, wait_until="commit")
        status = page.locator("#status")
        try:
            expect(status).to_have_text("BusyBox shell ready", timeout=timeout)
        except AssertionError:
            print(f"status: {status.inner_text()}\n{page.locator('#terminal').inner_text()}", flush=True)
            raise
        print(f"{engine} {browser.version}: prompt after {time.monotonic() - started:.0f} s, "
              f"{browser_memory() - idle} MiB more memory than an empty tab", flush=True)
        if not page.evaluate("window.crossOriginIsolated"):
            raise RuntimeError("missing isolation")
        for response in responses:
            if response.status >= 400:
                raise RuntimeError(f"HTTP {response.status} for {response.url}")
        terminal = page.locator(".xterm-rows")
        try:
            use_shell(page, terminal, timeout)
        except Exception:
            print(f"terminal:\n{terminal.inner_text()}", flush=True)
            raise
        print("PASS: NARF's shell took commands, Ctrl+C and a program")
        browser.close()


def check_input(page, terminal):
    """Time from a key to its echo."""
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


def use_shell(page, terminal, timeout):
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
    use_clock(page)
    keep_typing(page)


def use_clock(page):
    """The guest's second is a second, a pause costs nothing, and top runs and ends."""
    def answer(pattern, limit):
        started = time.monotonic()
        page.wait_for_function(
            "pattern => RegExp(pattern).test(document.querySelector('.xterm-rows').innerText)",
            arg=pattern, polling=20, timeout=1000 * limit)
        return time.monotonic() - started

    page.keyboard.type("clear\nsleep 1; echo SLEPT-$((40+2))\n")
    took = answer("SLEPT-42", 30)
    print(f"sleep 1 took {took:.1f} s", flush=True)
    if not 0.9 < took < 15:
        raise RuntimeError("the guest's clock is wrong")
    for pause in (3, 8):
        page.keyboard.type("clear\n")
        page.wait_for_timeout(1000 * pause)
        page.keyboard.type(f"PAUSED{pause}")
        took = answer(f"PAUSED{pause}", 30)
        page.keyboard.press("Control+u")
        print(f"keys after {pause} idle seconds took {1000 * took:.0f} ms", flush=True)
        # A busy machine's browser may stall for a second or two.
        if took > 4:
            raise RuntimeError("keys come late after a pause")
    for key in ("q", "Control+c"):
        page.keyboard.type("clear\ntop -d 1\n")
        answer(r"Mem:[^]*PID", 30)
        page.keyboard.press(key)
        page.keyboard.type(f"echo LEFT-{len(key)}-$((40+2))\n")
        answer(f"LEFT-{len(key)}-42", 30)
    print("top left on q and on Ctrl+C", flush=True)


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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site", help="staged site directory, or the URL of a served one")
    parser.add_argument("--browser", choices=["chromium", "firefox", "webkit"], default="chromium")
    parser.add_argument("--executable", "--chromium", help="browser to run, by default a chromium on "
                        "PATH or the one that Playwright installed")
    parser.add_argument("--timeout", type=int, default=600, help="seconds per stage")
    args = parser.parse_args()
    if args.browser == "chromium" and not args.executable:
        args.executable = shutil.which("chromium")
    options = args.browser, args.executable, args.timeout * 1000
    if args.site.startswith(("http://", "https://")):
        smoke(args.site, *options)
    elif not (Path(args.site) / "index.html").is_file():
        parser.error("expected a staged site directory")
    else:
        with serve(Path(args.site)) as address:
            smoke(address, *options)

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

# Milliseconds from a key to its echo. With the serial line on the guest's
# slowed clock it is about 200.
ECHO_LIMIT = 100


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
    # A program that the shell starts through exec, after Ctrl+C has thrown
    # away a line.
    page.wait_for_timeout(3000)
    page.keyboard.type("echo dropped", delay=55)
    page.keyboard.press("Control+c")
    expect(terminal).to_contain_text("dropped^C", timeout=timeout)
    page.keyboard.type("/bin/busybox ls /bin && echo LISTED-$((40+2))", delay=55)
    page.keyboard.press("Enter")
    started = time.monotonic()
    expect(terminal).to_contain_text("LISTED-42", timeout=timeout)
    expect(terminal).to_contain_text("busybox", timeout=timeout)
    print(f"a program ran in {time.monotonic() - started:.1f} s", flush=True)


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

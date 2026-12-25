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
from threading import Thread

from playwright.sync_api import expect, sync_playwright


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
                page.locator(".xterm-helper-textarea").focus()
                page.keyboard.type("echo NARF-$((6*7)); uname -r")
                page.keyboard.press("Enter")
                terminal = page.locator(".xterm-rows")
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
                print("PASS: NARF BusyBox evaluated shell arithmetic and returned uname -r")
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

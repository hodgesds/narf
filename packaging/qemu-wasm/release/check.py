#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

"""Check how a server delivers the public copy, e.g. https://example.org/narf."""

import argparse
import http.client
import re
import sys
from urllib.parse import urljoin, urlsplit

ISOLATION = {"cross-origin-opener-policy": "same-origin", "cross-origin-embedder-policy": "require-corp"}


def get(url):
    """One request, as a browser sends it, without following a redirect."""
    parts = urlsplit(url)
    connection = {"http": http.client.HTTPConnection, "https": http.client.HTTPSConnection}[parts.scheme](
        parts.netloc, timeout=60)
    try:
        connection.request("GET", parts.path or "/", headers={
            "Accept-Encoding": "gzip, br", "User-Agent": "narf-demo-check"})
        response = connection.getresponse()
        return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read()
    finally:
        connection.close()


def check(url):
    problems = []

    def want(condition, text):
        print(("ok      " if condition else "PROBLEM ") + text)
        if not condition:
            problems.append(text)

    bare = url.rstrip("/")
    root = bare + "/"
    status, headers, _ = get(bare)
    want(status in (301, 308) and urljoin(bare, headers.get("location", "")) == root,
         f"{bare} leads to {root} (HTTP {status})")
    status, headers, body = get(root)
    page = body.decode(errors="replace")
    found = re.search(r'src="\./([0-9a-f]{12})/boot\.js"', page)
    want(status == 200 and found, f"{root} is the demo's page (HTTP {status})")
    if not found:
        return problems
    for name, value in ISOLATION.items():
        want(headers.get(name) == value, f"{name}: {value} on the page")
    want("no-cache" in headers.get("cache-control", ""), "the page is checked for updates on each visit")
    want(len(re.findall(r"<script", page)) == 1, "nothing on the way added a script to the page")

    build = urljoin(root, found[1] + "/")
    total = 0
    for name, kind, encoding in (
            ("boot.js", "text/javascript", True), ("out.js", "text/javascript", True),
            ("qemu-system-x86_64.worker.js", "text/javascript", True),
            ("qemu-system-x86_64.wasm", "application/wasm", True), ("initramfs.cpio", None, True),
            ("kernel.gz", None, False), ("notice.html", "text/html", True)):
        status, headers, body = get(build + name)
        want(status == 200, f"{name} is there (HTTP {status})")
        if kind:
            want(headers.get("content-type", "").startswith(kind), f"{name} is served as {kind}")
        want(bool(headers.get("content-encoding")) == encoding,
             f"{name} is {'compressed' if encoding else 'not compressed twice'}")
        want("immutable" in headers.get("cache-control", ""), f"{name} can stay in caches")
        want(headers.get("cross-origin-embedder-policy") == "require-corp", f"{name} may run in the page")
        total += len(body)
        if "cf-cache-status" in headers:
            print(f"        Cloudflare's cache: {headers['cf-cache-status']}")
    print(f"        a first visit downloads about {total / 2**20:.0f} MiB")
    status, headers, _ = get(urljoin(root, "/"))
    want(not any(name in headers for name in ISOLATION), "the rest of the site does not have the isolation headers")
    return problems


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    sys.exit(1 if check(parser.parse_args().url) else 0)

#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

"""Check how a server delivers the public copy, e.g. https://example.org/narf."""

import argparse
import http.client
import re
import socket
import ssl
import sys
from urllib.parse import urljoin, urlsplit

ISOLATION = {"cross-origin-opener-policy": "same-origin", "cross-origin-embedder-policy": "require-corp"}
PROTECTION = {"x-content-type-options": "nosniff", "x-frame-options": "DENY",
              "referrer-policy": "strict-origin-when-cross-origin"}


def get(url, address):
    """One request, as a browser sends it, without following a redirect."""
    parts = urlsplit(url)
    connection = {"http": http.client.HTTPConnection, "https": http.client.HTTPSConnection}[parts.scheme](
        parts.netloc, timeout=60)
    if address:
        # As curl's --connect-to: another machine, the same name.
        connection.sock = socket.create_connection((address, connection.port), 60)
        if parts.scheme == "https":
            connection.sock = ssl.create_default_context().wrap_socket(connection.sock, server_hostname=parts.hostname)
    try:
        connection.request("GET", (parts.path or "/") + (parts.query and "?" + parts.query), headers={
            "Accept-Encoding": "gzip, br", "User-Agent": "narf-demo-check"})
        response = connection.getresponse()
        return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read()
    finally:
        connection.close()


def check(url, address=None):
    problems = []

    def want(condition, text):
        print(("ok      " if condition else "PROBLEM ") + text)
        if not condition:
            problems.append(text)

    bare = url.rstrip("/")
    root = bare + "/"
    status, headers, _ = get(bare, address)
    want(status in (301, 308) and urljoin(bare, headers.get("location", "")) == root,
         f"{bare} leads to {root} (HTTP {status})")
    status, headers, body = get(root, address)
    page = body.decode(errors="replace")
    found = re.search(r'src="\./([0-9a-f]{12})/boot\.js"', page)
    want(status == 200 and found, f"{root} is the demo's page (HTTP {status})")
    if not found:
        return problems
    for name, value in (ISOLATION | PROTECTION).items():
        want(headers.get(name) == value, f"{name}: {value} on the page")
    policy = headers.get("content-security-policy", "")
    want("default-src 'none'" in policy and "'wasm-unsafe-eval'" in policy, "the page loads its own files only")
    want("no-cache" in headers.get("cache-control", ""), "the page is checked for updates on each visit")
    want(len(re.findall(r"<script", page)) == 1, "nothing on the way added a script to the page")

    build = urljoin(root, found[1] + "/")
    total = 0
    for name, kind in (
            ("boot.js", "text/javascript"), ("out.js", "text/javascript"),
            ("qemu-system-x86_64.worker.js", "text/javascript"),
            ("qemu-system-x86_64.wasm", "application/wasm"), ("initramfs.cpio", None),
            ("kernel.br", None), ("notice.html", "text/html")):
        status, headers, body = get(build + name, address)
        want(status == 200, f"{name} is there (HTTP {status})")
        if kind:
            want(headers.get("content-type", "").startswith(kind), f"{name} is served as {kind}")
        want("content-encoding" in headers, f"{name} is sent compressed")
        want("immutable" in headers.get("cache-control", ""), f"{name} can stay in caches")
        want(headers.get("cross-origin-embedder-policy") == "require-corp", f"{name} may run in the page")
        total += len(body)
        if "cf-cache-status" in headers:
            print(f"        Cloudflare's cache: {headers['cf-cache-status']}")
    print(f"        a first visit downloads about {total / 2**20:.0f} MiB")
    status, _, _ = get(build + "kernel.br?made=up", address)
    want(status == 404, f"a made-up query string does not fetch the kernel again (HTTP {status})")
    status, headers, _ = get(urljoin(root, "/"), address)
    want(not any(name in headers for name in ISOLATION), "the rest of the site does not have the isolation headers")
    return problems


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("--connect", metavar="ADDRESS", help="server to ask, e.g. 127.0.0.1 on the "
                        "server itself, in place of the one that DNS names")
    arguments = parser.parse_args()
    sys.exit(1 if check(arguments.url, arguments.connect) else 0)

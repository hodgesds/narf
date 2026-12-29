#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

"""Put the page of another copy, e.g. one with its own logo, into a public copy."""

import argparse
import json
from pathlib import Path
import re
import shutil

FOOTER = "Licenses and source"


def link(text, build, name):
    """Point the page `text` to the files of the directory `build`, which is
    called `name` on the server, and to the notices."""
    for path in build.iterdir():
        text = re.sub(rf'"(\./)?{re.escape(path.name)}"', f'"./{name}/{path.name}"', text)
    if text.count(f'"./{name}/boot.js"') != 1 or text.count("</footer>") != 1:
        raise SystemExit("expected one boot.js and one footer in index.html")
    return text.replace("</footer>", f'  <a href="./{name}/notice.html">{FOOTER}</a>\n</footer>')


def adopt(old, new):
    name = json.loads((new / "build.json").read_text())["build"]
    text = (old / "index.html").read_text()
    if FOOTER in text:
        raise SystemExit(f"{old} is a public copy already")
    text = link(text, new / name, name)
    for reference in set(re.findall(r'(?:src|href)="(?:\./)?([\w./-]+)"', text)):
        source = old / reference
        if ".." not in reference and source.is_file() and not (new / reference).exists():
            (new / reference).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, new / reference)
            print(f"kept {reference}")
    (new / "index.html").write_text(text)
    print("kept index.html")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path, help="site from build.py whose page to keep")
    parser.add_argument("new", type=Path, help="unpacked public copy")
    arguments = parser.parse_args()
    adopt(arguments.old, arguments.new)

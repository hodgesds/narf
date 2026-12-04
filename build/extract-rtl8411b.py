#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

"""Extract Linux's RTL8411B MAC patch as deployment data, never as a git asset.

Reference: Linux 7.3-rc4 drivers/net/ethernet/realtek/r8169_main.c,
rtl8411b_fix_phy_down::fix_data (GPL-2.0-only; Realtek-provided instructions).
The source is parsed as literals, never executed. Length and SHA-256 pin the
reviewed 111-word program. Use cargo narf firmware pack-firmware on the output.
"""

import argparse
import hashlib
from pathlib import Path
import re


EXPECTED_SHA256 = "f324354125e15ae76597b3aa5317eb2b7ec8efa85bd0bec9ecc5ec6bc9e6f1f1"


def extract(source: str) -> bytes:
    function = re.search(
        r"\bstatic\s+void\s+rtl8411b_fix_phy_down\s*\([^)]*\)\s*\{(.*?)^\}",
        source,
        re.S | re.M,
    )
    if function is None:
        raise ValueError("rtl8411b_fix_phy_down was not found")
    array = re.search(
        r"\bstatic\s+const\s+u16\s+fix_data\s*\[\s*\]\s*=\s*\{(.*?)\};",
        function.group(1),
        re.S,
    )
    if array is None:
        raise ValueError("fix_data literal array was not found")
    text = re.sub(r"/\*.*?\*/", "", array.group(1), flags=re.S).strip()
    tokens = text.removesuffix(",").split(",")
    if len(tokens) != 111 or any(
        re.fullmatch(r"\s*0[xX][0-9a-fA-F]{1,4}\s*", token) is None
        for token in tokens
    ):
        raise ValueError("fix_data must contain exactly 111 literal u16 words")
    payload = b"".join(int(token.strip(), 16).to_bytes(2, "little") for token in tokens)
    if hashlib.sha256(payload).hexdigest() != EXPECTED_SHA256:
        raise ValueError("fix_data differs from the reviewed Linux 7.3-rc4 patch")
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--linux", type=Path, default=Path("/usr/src/linux"))
    parser.add_argument(
        "--out", type=Path,
        default=Path("target/firmware-sources/rtl8411b-mac-fix.bin"),
    )
    args = parser.parse_args()
    source = args.linux / "drivers/net/ethernet/realtek/r8169_main.c"
    try:
        payload = extract(source.read_text())
        args.out.parent.mkdir(parents=True, exist_ok=True)
        if args.out.exists():
            if args.out.read_bytes() != payload:
                raise ValueError(f"refusing to replace different data at {args.out}")
        else:
            with args.out.open("xb") as output:
                output.write(payload)
    except (OSError, ValueError) as error:
        parser.exit(1, f"extract-rtl8411b: {error}\n")
    print(f"{args.out}: {len(payload)} bytes, SHA-256 {EXPECTED_SHA256}")


if __name__ == "__main__":
    main()

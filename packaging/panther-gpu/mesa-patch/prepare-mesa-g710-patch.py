#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
"""Prepare the minimal Mesa Mali-G710 model-entry patch (#5693).

Stock Mesa does not list the G710 in `pan_model_list`
(src/panfrost/model/pan_model.c; older trees:
src/panfrost/lib/pan_props.c), so Panfrost will not enable on
panther. The fix is one VALHALL_MODEL entry -- but its parameters
(prod id, variant, perf counters, tile-buffer sizes, rates) are
hardware facts. This tool therefore:

- verifies the Mesa source anchors (G610 entry present, G710
  absent -- if G710 is already listed, upstream has landed it and
  no patch is needed);
- refuses to emit a patch while any parameter is missing or
  unevidenced in g710-model.toml (no copying G610 values by
  analogy, no invented constants);
- with complete, evidenced parameters, emits a unified diff
  inserting the single G710 entry after the G610 entry.

It never downloads Mesa, never builds, and never touches a
device. Whether NARF carries this patch at all (own patch vs
omamobile signed-repo Mesa vs wait upstream) is Daniel's call;
lean is own minimal patch. This prep does not decide it.
"""

import argparse
import difflib
from pathlib import Path
import re
import sys
import tomllib

HERE = Path(__file__).resolve().parent
MODEL_FILES = (
    "src/panfrost/model/pan_model.c",
    "src/panfrost/lib/pan_props.c",
)
# Prod-id candidates from the encoding evidenced by neighbouring
# entries: G610 = 0xa807 (arch 10.8, product 7), G310 = 0xac04
# (arch 10.12, product 4). G710 is product 2, so its prod id is
# 0xaa02 (arch 10.10) or 0xac02 (arch 10.12) -- which one panther
# reports is unread GPU_ID fact, exactly like the CSF firmware
# arch choice in ../mesa-g710-manifest.toml.
PROD_ID_CANDIDATES = {0xAA02: 10, 0xAC02: 12}
REQUIRED_PARAMS = (
    "prod_id",
    "variant",
    "counters",
    "aniso",
    "tb_sizes",
    "rates",
    "evidence",
)
G610_ANCHOR = re.compile(r'VALHALL_MODEL\(\s*0xa807\s*,\s*0\s*,\s*"G610"')
G710_ENTRY = re.compile(r'VALHALL_MODEL\(\s*0x[0-9a-fA-F]+\s*,\s*\d+\s*,\s*"G710"')


def find_model_file(mesa_src):
    for rel in MODEL_FILES:
        path = Path(mesa_src) / rel
        if path.is_file():
            return rel, path.read_text()
    return None, None


def check_source(text):
    """Return (status, problems): status is ready/already/anchor."""
    if G710_ENTRY.search(text):
        return "already", [
            "G710 already in pan_model_list: upstream has landed it, "
            "no patch needed; re-check g710_patch_required in the manifest"
        ]
    if not G610_ANCHOR.search(text):
        return "anchor", [
            "G610 VALHALL_MODEL(0xa807, 0, \"G610\", ...) anchor not found; "
            "Mesa tree layout differs from the evidenced one, refusing to guess"
        ]
    return "ready", []


def check_params(params):
    problems = []
    for key in REQUIRED_PARAMS:
        value = params.get(key)
        if value is None or value == "" or value == []:
            problems.append(f"parameter {key!r} missing/empty in g710-model.toml")
    prod_id = params.get("prod_id")
    if prod_id is not None and prod_id != "":
        if not isinstance(prod_id, int) or prod_id not in PROD_ID_CANDIDATES:
            problems.append(
                f"prod_id {prod_id!r} is not a G710 candidate "
                f"{sorted(hex(p) for p in PROD_ID_CANDIDATES)} "
                "(0xaa02 = arch10.10, 0xac02 = arch10.12, product 2)"
            )
    for key in ("tb_sizes", "rates"):
        value = params.get(key)
        if value:
            if (
                not isinstance(value, list)
                or len(value) not in (2, 3)
                or not all(isinstance(v, int) and v > 0 for v in value)
            ):
                problems.append(f"parameter {key!r} must be 2-3 positive ints")
    evidence = params.get("evidence")
    if evidence is not None and evidence != "" and len(str(evidence)) < 20:
        problems.append("evidence must cite where the parameters came from")
    return problems


def g710_entry_lines(params):
    tb = ", ".join(str(v) for v in params["tb_sizes"])
    rates = ", ".join(str(v) for v in params["rates"])
    return [
        f'   VALHALL_MODEL(0x{params["prod_id"]:04x}, {params["variant"]}, '
        f'"G710", "{params["counters"]}", MODEL_ANISO({params["aniso"]}), '
        f"MODEL_TB_SIZES({tb}),",
        f"                 MODEL_RATES({rates})),",
    ]


def make_patch(rel, text, params):
    lines = text.splitlines()
    # Insert after the two-line G610 entry (anchor line + rates line).
    for i, line in enumerate(lines):
        if G610_ANCHOR.search(line):
            insert_at = i + 2
            break
    else:  # pragma: no cover - check_source gates this
        raise ValueError("G610 anchor not found")
    new_lines = lines[:insert_at] + g710_entry_lines(params) + lines[insert_at:]
    diff = difflib.unified_diff(
        [line + "\n" for line in lines],
        [line + "\n" for line in new_lines],
        fromfile=f"a/{rel}",
        tofile=f"b/{rel}",
    )
    header = (
        "pan: Add Mali-G710 model entry\n\n"
        "Stock Mesa lists Valhall v10 as G310/G610 only, so Panfrost\n"
        "does not enable on Mali-G710 (panther/GS201). Add the single\n"
        "model entry; parameters evidenced in NARF #5693 prep.\n\n"
        f"Evidence: {params['evidence']}\n\n"
    )
    return header + "".join(diff)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mesa-src", required=True, help="Mesa source tree")
    parser.add_argument("--params", default=str(HERE / "g710-model.toml"))
    parser.add_argument("--out", help="write patch here (default: stdout)")
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="report source/parameter readiness, emit no patch",
    )
    args = parser.parse_args(argv)

    rel, text = find_model_file(args.mesa_src)
    if rel is None:
        print(f"FAIL: no pan_model_list file under {args.mesa_src} "
              f"(looked for {', '.join(MODEL_FILES)})")
        return 1
    status, problems = check_source(text)
    params = tomllib.loads(Path(args.params).read_text()).get("g710", {})
    param_problems = check_params(params)
    if status == "already":
        print(f"ALREADY-UPSTREAM: {problems[0]}")
        return 3
    if problems or param_problems:
        print("NOT READY: refusing to emit a G710 patch")
        for problem in problems + param_problems:
            print(f"  - {problem}")
        return 1
    if args.check_only:
        print(f"READY: {rel} anchors ok, parameters complete/evidenced")
        return 0
    patch = make_patch(rel, text, params)
    if args.out:
        Path(args.out).write_text(patch)
        print(f"wrote {args.out}")
    else:
        sys.stdout.write(patch)
    return 0


if __name__ == "__main__":
    sys.exit(main())

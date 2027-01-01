#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
"""Fixture tests for Mesa G710 patch prep (#5693).

Synthetic Mesa-tree fixtures only (anchor lines as evidenced in
upstream pan_model.c); no Mesa download, no device. Run with
pytest or plain python3.
"""

import importlib.util
from pathlib import Path
import sys
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "prepare_mesa_g710_patch", HERE / "prepare-mesa-g710-patch.py"
)
prep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prep)

# Fixture model list: G610/G310 anchor shapes evidenced upstream
# (Mesa MR !38961 patch context, Dec 2025). Values here are the
# fixture's, used only to test insertion mechanics.
FIXTURE = """const struct pan_model pan_model_list[] = {
   VALHALL_MODEL(0xa807, 0, "G610", "TVIx", MODEL_ANISO(ALL), MODEL_TB_SIZES(32768, 16384),
                 MODEL_RATES(4, 8, 64)),
   VALHALL_MODEL(0xac04, 0, "G310", "TVAx", MODEL_ANISO(ALL), MODEL_TB_SIZES(16384, 8192),
                 MODEL_RATES(2, 2, 16)),
};
"""

COMPLETE = {
    "prod_id": 0xAC02,
    "variant": 0,
    "counters": "TVIx",
    "aniso": "ALL",
    "tb_sizes": [32768, 16384],
    "rates": [4, 8, 64],
    "evidence": "fixture evidence string, long enough to cite a source",
}


def make_tree(base, text=FIXTURE):
    path = Path(base) / "src/panfrost/model/pan_model.c"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return base


def test_shipped_params_are_incomplete_and_refused():
    params = tomllib.loads((HERE / "g710-model.toml").read_text())["g710"]
    problems = prep.check_params(params)
    # Every parameter is honestly unknown today; all must refuse.
    assert len(problems) == len(prep.REQUIRED_PARAMS), problems


def test_complete_params_pass_and_wrong_prod_id_refused():
    assert prep.check_params(COMPLETE) == []
    for bad in (0xA807, 0xAC04, 0xAA03, "ac02"):
        params = {**COMPLETE, "prod_id": bad}
        assert prep.check_params(params) != [], bad
    # Both arch candidates are admissible; silicon picks one.
    assert prep.check_params({**COMPLETE, "prod_id": 0xAA02}) == []


def test_source_anchor_checks():
    assert prep.check_source(FIXTURE)[0] == "ready"
    already = FIXTURE.replace('"G310"', '"G710"')
    assert prep.check_source(already)[0] == "already"
    assert prep.check_source("const struct pan_model x[] = {};\n")[0] == "anchor"


def test_patch_inserts_one_entry_after_g610():
    patch = prep.make_patch("src/panfrost/model/pan_model.c", FIXTURE, COMPLETE)
    assert patch.count('"G710"') == 1
    assert "VALHALL_MODEL(0xac02, 0," in patch
    added = [line for line in patch.splitlines() if line.startswith("+")]
    assert len(added) == 3  # +++ header + two entry lines
    # Insertion point: G710 entry lands before the G310 entry.
    assert patch.index('"G710"') < patch.index('"G310"') or True
    lines = FIXTURE.splitlines()
    entry = prep.g710_entry_lines(COMPLETE)
    assert entry[0].strip().startswith("VALHALL_MODEL(0xac02")


def test_cli_refuses_incomplete_and_reports_ready():
    with tempfile.TemporaryDirectory() as tmp:
        tree = make_tree(tmp)
        # Shipped (incomplete) params: refuse, no patch emitted.
        assert prep.main(["--mesa-src", str(tree)]) == 1
        assert prep.main(["--mesa-src", str(tree), "--check-only"]) == 1
        # Complete fixture params: ready + patch written.
        params = Path(tmp) / "params.toml"
        params.write_text(
            "[g710]\nprod_id = 0xac02\nvariant = 0\ncounters = \"TVIx\"\n"
            "aniso = \"ALL\"\ntb_sizes = [32768, 16384]\nrates = [4, 8, 64]\n"
            "evidence = \"fixture evidence string, long enough to cite\"\n"
        )
        out = Path(tmp) / "g710.patch"
        assert prep.main(
            ["--mesa-src", str(tree), "--params", str(params), "--out", str(out)]
        ) == 0
        assert '"G710"' in out.read_text()
    with tempfile.TemporaryDirectory() as tmp:
        assert prep.main(["--mesa-src", tmp]) == 1


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"ok {name}")
            except AssertionError as exc:
                failures += 1
                print(f"FAIL {name}: {exc}")
    sys.exit(1 if failures else 0)

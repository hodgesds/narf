#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Daniel Hodges and NARF contributors
import json, subprocess, sys, tempfile, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


class BundlePlan(unittest.TestCase):
    def test_plan_builds_nothing_and_records_mesa_status(self):
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run([sys.executable, str(HERE / "build-testing-bundle.py"),
                                "--out", d, "--plan"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            b = json.loads((Path(d) / "bundle.json").read_text())
            self.assertEqual(b["artifacts"], {})
            self.assertEqual(b["plan"]["boot_partition_bytes"], 67_108_864)
            mesa = b["plan"]["mesa"]
            self.assertTrue(mesa["in_this_pr"])
            self.assertFalse(mesa["stock_mesa_enables_g710"])
            self.assertTrue(mesa["patch_required"])
            # Shipped params are unevidenced; bundle must say so, and
            # must never claim D3 exit or an arch10.8 CSF dest.
            self.assertFalse(mesa["patch_params_complete"])
            self.assertIn("not met", mesa["d3_exit"])
            self.assertEqual(
                mesa["mali_csf_firmware_dests"],
                ["lib/firmware/arm/mali/arch10.10/mali_csffw.bin",
                 "lib/firmware/arm/mali/arch10.12/mali_csffw.bin"])
            self.assertTrue(any("never relock" in c for c in b["checklist"]))


if __name__ == "__main__":
    unittest.main()

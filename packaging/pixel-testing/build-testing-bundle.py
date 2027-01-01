#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 Daniel Hodges and NARF contributors
"""Assemble one panther testing bundle: boot.img + rootfs plan/artifacts.

Host-side only. Never unlocks, flashes, or talks to a device; the
fastboot checklist it emits is for the operator, gated on Daniel's
explicit go (docs/PIXEL7_PANTHER.md). Mesa G710 packaging rides this
same PR (#5766, Daniel: single packaging PR, no separate Mesa diffs);
the bundle records its honest status -- stock Mesa lacks the G710
model entry, patch parameters are still unevidenced, and the
own-patch vs omamobile-repo vs wait-upstream source call is Daniel's
(#5693). Firmware is names-only via panther-rootfs tooling.

Modes:
  --plan            validate manifests, print the build plan, build nothing
  --kernel-image F  pack boot.img from a flattened Image (no kernel build)
  (default)         build kernel + pack boot.img via cargo narf, and build
                    the rootfs if mmdebstrap is present (else plan-only
                    rootfs entry, disclosed in bundle.json)
"""
import argparse, hashlib, json, shutil, subprocess, sys, tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BOOT_PARTITION = 67_108_864  # 64 MiB panther boot partition


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run(cmd, **kw):
    print("+", " ".join(map(str, cmd)), flush=True)
    return subprocess.run(cmd, check=True, text=True, **kw)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--kernel-image", type=Path)
    ap.add_argument("--authorized-keys", type=Path)
    ap.add_argument("--firmware-staging", type=Path)
    a = ap.parse_args()
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=True)

    rootfs = ROOT / "packaging/panther-rootfs"
    gpu = ROOT / "packaging/panther-gpu"
    run([sys.executable, str(rootfs / "validate_manifest.py"), str(rootfs)])
    run([sys.executable, str(gpu / "check-mesa-g710.py")])
    # Cross-manifest consistency (#5688 x #5693): the rootfs firmware
    # dests for Mali CSF must be exactly the GPU manifest paths, and
    # arch10.8 (G610 generation) must never appear for the G710.
    fw = tomllib.loads((rootfs / "firmware.toml").read_text())["firmware"]
    mali_dests = sorted(e["dest"] for e in fw if e["name"].startswith("mali-g710"))
    gpu_fw = tomllib.loads((gpu / "mesa-g710-manifest.toml").read_text())["firmware"]
    want = sorted("lib/firmware/" + p for p in gpu_fw["paths"])
    if mali_dests != want or any("arch10.8" in d for d in mali_dests):
        print(f"mali firmware dests {mali_dests} != gpu manifest {want}",
              file=sys.stderr)
        return 1
    params = tomllib.loads(
        (gpu / "mesa-patch/g710-model.toml").read_text())["g710"]
    params_complete = all(params[k] for k in
                          ("prod_id", "variant", "counters", "aniso",
                           "tb_sizes", "rates", "evidence"))
    plan = {
        "board": "panther",
        "boot_partition_bytes": BOOT_PARTITION,
        "rootfs": {"suite": "trixie", "base_call": "Debian D1/D2 lean; Arch decided at D3 (#5688)"},
        "mesa": {
            "in_this_pr": True,
            "stock_mesa_enables_g710": False,
            "patch_required": True,
            "patch_params_complete": params_complete,
            "patch_params": "evidenced" if params_complete else
                "unevidenced [unknown]; generator refuses (no invented constants)",
            "source_call": "Daniel: own minimal patch (lean) vs omamobile "
                           "signed-repo Mesa vs wait upstream (#5693)",
            "d3_exit": "not met: no packaged patched Mesa in rootfs, "
                       "no silicon render yet",
            "mali_csf_firmware_dests": mali_dests,
        },
        "device_interaction": "none; unlock/fastboot gated on Daniel",
        "mmdebstrap_present": shutil.which("mmdebstrap") is not None,
    }
    artifacts = {}
    if not a.plan:
        boot = out / "boot.img"
        cmd = ["cargo", "narf", "build", "android-boot-image",
               "--arch=aarch64", "--board=panther"]
        if a.kernel_image:
            cmd += ["--kernel-image", str(a.kernel_image.resolve())]
        run(cmd, cwd=ROOT)
        built = ROOT / "target/panther/boot.img"
        if not built.exists():
            print(f"packer produced no {built}", file=sys.stderr); return 1
        shutil.copyfile(built, boot)
        if boot.stat().st_size > BOOT_PARTITION:
            print(f"boot.img {boot.stat().st_size} > partition {BOOT_PARTITION}", file=sys.stderr)
            return 1
        artifacts["boot.img"] = {"bytes": boot.stat().st_size, "sha256": sha256(boot),
                                  "headroom_bytes": BOOT_PARTITION - boot.stat().st_size}
        if plan["mmdebstrap_present"] and a.authorized_keys:
            cmd = [str(rootfs / "build-rootfs.sh"), "--out", str(out / "rootfs"),
                   "--authorized-keys", str(a.authorized_keys)]
            if a.firmware_staging:
                cmd += ["--firmware-staging", str(a.firmware_staging)]
            run(cmd)
            for name in ("panther-rootfs.tar", "panther-rootfs.ext4"):
                p = out / "rootfs" / name
                artifacts[name] = {"bytes": p.stat().st_size, "sha256": sha256(p)}
        else:
            plan["rootfs"]["built"] = False
            plan["rootfs"]["reason"] = ("mmdebstrap absent (install is a Daniel call)"
                                        if not plan["mmdebstrap_present"]
                                        else "no --authorized-keys given")
    bundle = {"plan": plan, "artifacts": artifacts,
              "checklist": [
                  "operator: confirm spare device, OEM unlocking available, battery charged",
                  "operator: Daniel explicit go before unlock (unlock wipes userdata)",
                  "fastboot boot boot.img  # no flash, one slot stays stock, never relock custom",
                  "rootfs ext4 -> designated narf-rootfs partition only; never userdata/super/vbmeta",
                  "SSH key-only over USB NCM; firmware extracted per-device, never committed",
              ]}
    (out / "bundle.json").write_text(json.dumps(bundle, indent=2) + "\n")
    print(json.dumps(bundle, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

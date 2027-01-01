#!/usr/bin/env python3
"""Fixture tests for the panther rootfs packaging (#5688).

No network, no root, no device: validates the committed manifest and
overlay, applies the overlay to a synthetic rootfs tree, and exercises
the firmware extractor against a fake vendor dump (dummy text files
created in a temp dir — never committed blobs).

Run: python3 -m unittest test_validate_manifest -v
"""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import apply_overlay  # noqa: E402
import validate_manifest  # noqa: E402


def load_manifest():
    with open(HERE / "manifest.toml", "rb") as fh:
        return tomllib.load(fh)


class ManifestTest(unittest.TestCase):
    def test_committed_manifest_validates(self):
        m, fw = validate_manifest.validate(HERE)
        self.assertEqual(m["arch"], "arm64")
        self.assertEqual(m["boot"]["init"], "/usr/lib/systemd/systemd")
        self.assertTrue(fw["firmware"])

    def mutated_text(self, old, new):
        """Copy the packaging tree, text-edit manifest.toml, return it."""
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        shutil.copytree(HERE, tmp / "pkg",
                        ignore=shutil.ignore_patterns("__pycache__"))
        path = tmp / "pkg" / "manifest.toml"
        text = path.read_text()
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1))
        return tmp / "pkg"

    def test_rejects_noncanonical_init(self):
        pkg = self.mutated_text('init = "/usr/lib/systemd/systemd"',
                                'init = "/sbin/init"')
        with self.assertRaises(validate_manifest.ManifestError):
            validate_manifest.validate(pkg)

    def test_rejects_gpu_renderer_at_d1(self):
        pkg = self.mutated_text('renderer = "pixman"', 'renderer = "gles2"')
        with self.assertRaises(validate_manifest.ManifestError):
            validate_manifest.validate(pkg)

    def test_rejects_snapshot_epoch_mismatch(self):
        pkg = self.mutated_text("source_date_epoch = 1764547200",
                                "source_date_epoch = 1764547201")
        with self.assertRaises(validate_manifest.ManifestError):
            validate_manifest.validate(pkg)

    def test_rejects_userdata_as_rootfs_partition(self):
        pkg = self.mutated_text('partition_label = "narf-rootfs"',
                                'partition_label = "userdata"')
        with self.assertRaises(validate_manifest.ManifestError):
            validate_manifest.validate(pkg)

    def test_rejects_firmware_package(self):
        pkg = self.mutated_text('"vim-tiny",',
                                '"vim-tiny",\n  "firmware-linux",')
        with self.assertRaises(validate_manifest.ManifestError):
            validate_manifest.validate(pkg)

    def test_rejects_committed_blob(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        shutil.copytree(HERE, tmp / "pkg",
                        ignore=shutil.ignore_patterns("__pycache__"))
        (tmp / "pkg" / "brcmfmac4389c1-pcie.bin").write_bytes(b"dummy")
        with self.assertRaises(validate_manifest.ManifestError):
            validate_manifest.validate(tmp / "pkg")


class OverlayFixtureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.root = self.tmp / "rootfs"
        # Synthetic bootstrapped tree: base passwd/group + unit files.
        (self.root / "etc/ssh").mkdir(parents=True)
        (self.root / "etc/passwd").write_text(
            "root:x:0:0:root:/root:/bin/bash\n")
        (self.root / "etc/group").write_text("root:x:0:\nsudo:x:27:\n")
        (self.root / "etc/shadow").write_text("root:*:1:0:99999:7:::\n")
        (self.root / "etc/machine-id").write_text("deadbeef\n")
        (self.root / "etc/ssh/ssh_host_ed25519_key").write_text("baked\n")
        units = self.root / "usr/lib/systemd/system"
        units.mkdir(parents=True)
        for unit, wanted in [
            ("ssh.service", "multi-user.target"),
            ("seatd.service", "multi-user.target"),
            ("NetworkManager.service", "multi-user.target"),
            ("systemd-resolved.service", "multi-user.target"),
            ("getty@.service", "multi-user.target"),
            ("graphical.target", "multi-user.target"),
        ]:
            (units / unit).write_text(
                f"[Unit]\nDescription={unit}\n\n[Install]\n"
                f"WantedBy={wanted}\n")
        self.keys = self.tmp / "authorized_keys"
        self.keys.write_text("ssh-ed25519 AAAAFIXTURE operator@host\n")
        apply_overlay.apply(self.root, HERE / "overlay", load_manifest(),
                            self.keys)

    def test_graphical_target_is_default(self):
        link = self.root / "etc/systemd/system/default.target"
        self.assertEqual(os.readlink(link),
                         "/usr/lib/systemd/system/graphical.target")

    def test_services_enabled(self):
        graphical = self.root / "etc/systemd/system/graphical.target.wants"
        self.assertTrue((graphical / "narf-cage.service").is_symlink())
        multi = self.root / "etc/systemd/system/multi-user.target.wants"
        for unit in ("ssh.service", "seatd.service",
                     "NetworkManager.service", "getty@tty2.service"):
            self.assertTrue((multi / unit).is_symlink(), unit)

    def test_user_and_key_only_login(self):
        passwd = (self.root / "etc/passwd").read_text()
        self.assertIn("narf:x:1000:1000:", passwd)
        shadow = (self.root / "etc/shadow").read_text()
        self.assertIn("narf:!:", shadow)  # locked password
        group = (self.root / "etc/group").read_text()
        self.assertIn("seat:x:993:narf", group)
        auth = self.root / "home/narf/.ssh/authorized_keys"
        self.assertIn("ssh-ed25519", auth.read_text())
        self.assertEqual(stat.S_IMODE(auth.stat().st_mode), 0o600)

    def test_identity_not_baked(self):
        self.assertEqual((self.root / "etc/machine-id").read_text(), "")
        self.assertFalse(
            (self.root / "etc/ssh/ssh_host_ed25519_key").exists())

    def test_fstab_and_nm_keyfile_mode(self):
        fstab = (self.root / "etc/fstab").read_text()
        self.assertIn("UUID=6e617266-7061-6e74-6865-722d726f6f74 / ext4",
                      fstab)
        keyfile = (self.root / "etc/NetworkManager/system-connections"
                   / "usb-gadget.nmconnection")
        self.assertEqual(stat.S_IMODE(keyfile.stat().st_mode), 0o600)

    def test_refuses_private_key_as_authorized_keys(self):
        bad = self.tmp / "bad_keys"
        bad.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\n")
        with self.assertRaises(SystemExit):
            apply_overlay.apply(self.root, HERE / "overlay",
                                load_manifest(), bad)


class FirmwareExtractTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.vendor = self.tmp / "vendor"
        (self.vendor / "firmware/brcm").mkdir(parents=True)
        # Dummy stand-ins created at test time, never committed.
        (self.vendor / "firmware/brcm/fw_bcmdhd.bin") \
            .write_text("dummy wifi firmware\n")
        (self.vendor / "firmware/brcm/bcmdhd.cal") \
            .write_text("dummy nvram\n")
        self.staging = self.tmp / "staging"

    def run_extract(self, staging=None):
        return subprocess.run(
            ["bash", str(HERE / "extract-firmware.sh"),
             "--vendor-dir", str(self.vendor),
             "--staging", str(staging or self.staging)],
            capture_output=True, text=True)

    def test_extracts_and_hashes(self):
        result = self.run_extract()
        self.assertEqual(result.returncode, 0, result.stderr)
        dest = (self.staging
                / "lib/firmware/brcm/brcmfmac4389c1-pcie.google,gs201-panther.bin")
        self.assertTrue(dest.is_file())
        hashes = json.loads(
            (self.staging / "firmware-hashes.json").read_text())
        self.assertIn("bcm4389-wifi", hashes)
        self.assertIn("bcm4389-wifi-nvram", hashes)
        self.assertEqual(len(hashes["bcm4389-wifi"]["sha256"]), 64)

    def test_refuses_staging_inside_git_worktree(self):
        repo = self.tmp / "repo"
        (repo / ".git").mkdir(parents=True)
        result = self.run_extract(staging=repo / "staging")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("never be committed", result.stderr)

    def test_ambiguous_match_refused(self):
        other = self.vendor / "other"
        other.mkdir()
        (other / "fw_bcmdhd.bin").write_text("second copy\n")
        result = self.run_extract()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("AMBIGUOUS", result.stderr)


class DryRunTest(unittest.TestCase):
    """--dry-run: full plan, no image, missing tools reported."""

    def run_dry(self, *extra):
        return subprocess.run(
            ["bash", str(HERE / "build-rootfs.sh"), "--dry-run", *extra],
            capture_output=True, text=True)

    def test_dry_run_plan_without_tools_or_keys(self):
        result = self.run_dry()
        self.assertEqual(result.returncode, 0, result.stderr)
        out = result.stdout
        self.assertIn("dry-run: OK", out)
        self.assertIn("trixie/arm64", out)
        self.assertIn("snapshot=20251201T000000Z", out)
        self.assertIn("init=/usr/lib/systemd/systemd", out)
        self.assertIn("cage", out)
        self.assertIn("narf-cage.service", out)
        self.assertIn("no image produced", out)

    def test_dry_run_rejects_missing_keys_file(self):
        result = self.run_dry("--authorized-keys", "/nonexistent/key.pub")
        self.assertNotEqual(result.returncode, 0)

    def test_dry_run_reports_firmware_staging_names_only(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        fw = tmp / "staging/lib/firmware/brcm"
        fw.mkdir(parents=True)
        (fw / "brcmfmac4389c1-pcie.bin").write_text("dummy\n")
        result = self.run_dry("--firmware-staging", str(tmp / "staging"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("brcmfmac4389c1-pcie.bin", result.stdout)
        result = self.run_dry("--firmware-staging", str(tmp / "absent"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("MISSING lib/firmware", result.stdout)

    def test_dry_run_self_heal_is_opt_in_and_never_installs(self):
        # --install-host-tools with --dry-run: plan only. When
        # tools are missing the exact self-heal route is named;
        # nothing is installed either way.
        result = self.run_dry("--install-host-tools")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("dry-run: OK", result.stdout)
        if "missing host tools" in result.stdout:
            self.assertIn("--install-host-tools", result.stdout)
            self.assertIn("apt-get install -y", result.stdout)

    def test_real_build_still_requires_out_and_keys(self):
        result = subprocess.run(
            ["bash", str(HERE / "build-rootfs.sh")],
            capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--dry-run", result.stderr)


if __name__ == "__main__":
    unittest.main()

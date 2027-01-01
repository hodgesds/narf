# Pixel testing bundle — one PR batch (tracker #5676)

Daniel 2026-12-31 / 2027-01-01: one combined packaging PR (#5766);
no separate Mesa patch packaging diffs. This directory is the
packaging half: rootfs + boot image in one bundle, with the Mesa
G710 packaging status recorded in `bundle.json`. Driver slices
(UFS/Wi-Fi/DWC3/...) landed as their own PRs.

```sh
python3 packaging/pixel-testing/build-testing-bundle.py --out ~/panther-bundle --plan
python3 packaging/pixel-testing/build-testing-bundle.py --out ~/panther-bundle \
    --authorized-keys ~/.ssh/id_ed25519.pub
```

Boot image: `cargo narf build android-boot-image --arch=aarch64
--board=panther` (opt-z `[profile.panther]`, LZ4 HC, AVB footer with
throwaway dev key generated at pack time, never committed); bundle
refuses `boot.img` over the 64 MiB partition and records size,
headroom, and sha256 in `bundle.json`.

Rootfs: Debian trixie snapshot-pinned via `packaging/panther-rootfs`
(cage/pixman + foot, squeekboard packaged-not-autostarted, key-only
SSH, firmware names-only extractor). Full build needs `mmdebstrap`
on the host — absent on the current VM, disclosed in `bundle.json`
as plan-only until installed (Daniel call). Arch ARM decision stays
at D3 (#5688). Mesa: stock Mesa does not enable the G710; the
one-entry patch prep rides this PR, its parameters are still
unevidenced (generator refuses), and own-patch (lean) vs
omamobile-repo vs wait-upstream is Daniel's call (#5693). The
bundle plan runs `check-mesa-g710.py` and cross-checks the Mali
CSF firmware dests between the rootfs and GPU manifests
(arch10.10 + arch10.12, never arch10.8).

No device interaction: unlock + `fastboot boot` only on Daniel's
explicit go, one slot stock, never relock custom
(`docs/PIXEL7_PANTHER.md`).

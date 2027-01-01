# Panther Mesa Panfrost / GBM / EGL packaging (#5693)

Wave D (D3 GPU desktop) host packaging for the Pixel 7 (panther,
GS201, Mali-G710). Parent tracker #5676, programme doc §4. This
directory is host packaging scripts/config only — no userspace code,
no kernel driver (#5692 Panthor and #5684 DECON are parallel lanes),
no firmware blobs, no device interaction.

## Verdict: stock packaged Mesa does not enable the G710

The v10 Panfrost code path exists and is proven on this exact GPU,
but **no stock distro Mesa recognises the Mali-G710 model ID**, so
packaging must carry a patched Mesa. Evidence, checked 2026-12-31:

| Claim | Evidence |
|---|---|
| Panthor kernel driver covers 10th-gen Mali (G310/G510/G710); Mesa Panthor support since 24.1 | Linux 6.10 Panthor / Mesa 24.1 announcements; G610 GLES 3.1 conformance on kernel 6.10 + Mesa 24.1.1 |
| Upstream Mesa supported table (latest docs, 26.3 era) lists Valhall v10 as **G310, G610 only** — G710 absent; only G610 conformant (GLES 3.1, Vulkan 1.4) | https://docs.mesa3d.org/drivers/panfrost.html |
| G710 still needs its ID added to Mesa as of Dec 2026 | lore.kernel.org, 2026-12-13 MT6983 (Dimensity 9000, Mali-G710) series: "Tested with panthor on the OnePlus Pad (Mesa needs the G710 id)" |
| Patched Mesa works on GS201/G710 silicon | Omamobile: cheetah GPU "works — Mali-G710 on Panthor, with Mesa patched for G710"; panther GPU "testing — Panthor on the Mali-G710; Hyprland renders on it"; signed repo ships "Mesa for the Mali-G710" (release 2026.11.24, Arch Linux ARM + Hyprland) — https://omamobile.org/devices/cheetah/ , https://omamobile.org/devices/panther/ |
| Packaged versions are new enough, just unpatched | Arch mesa `1:26.3.2-1`; Arch Linux ARM mesa-docs `1:26.3.3-1` (armv7h, built 2026-12-22), hyprland `0.57.2-6` (ALARM extra); Debian trixie arm64 mesa `25.0.7-2+deb13u1`. Exact ALARM aarch64 pkgrels are [unknown] until rootfs build |
| CSF firmware is redistributable; G710 arch is 10.10/10.12, not 10.8 | linux-firmware `arm/mali/arch10.10/mali_csffw.bin` + `arch10.12` candidates, `LICENCE.mali_csffw` redistributable. `arch10.8` is the G610 generation (pinned in error by #5716, corrected in #5737); which minor panther reports is unread GPU_ID fact, so the rootfs installs both candidates and the Panthor probe selects, refusing any other minor. Never committed here |
| kmsro is mandatory | Mesa Panfrost docs: Mali is render-only, Mesa uses kmsro to pair it with the display controller. Gallium drivers required: `panfrost,kmsro` |

So the D3 packaging problem is small and specific: one model entry
in Mesa, carried as a packaging patch, plus GBM/EGL/compositor
config that refuses CPU fallback. It is not a driver port.

## Contents

- `mesa-g710-manifest.toml` — pinned evidence, package lists
  (Arch ARM lean, Debian alternative), firmware path, validation
  manifest. Consumed by the rootfs lane (#5688).
- `check-mesa-g710.py` — fail-closed host checker: manifest
  invariants, overlay CPU-fallback/blob scan, optional rootfs
  inspection (panfrost + kmsro DRI drivers, libgbm/libEGL/libGLESv2,
  CSF firmware candidates — both arch10.10+arch10.12 while GPU_ID is unread, or the exact one with `--gpu-arch-minor`; an arch10.8-only rootfs FAILs), Mesa version + G710-patch gate, renderer
  string gate (llvmpipe/softpipe = FAIL).
- `test_panther_gpu.py` — fixture tests (disposable rootfs trees).
- `mesa-patch/` — minimal one-entry G710 model patch prep: parameter
  file (all [unknown] until evidenced; prod id 0xaa02/0xac02 by GPU_ID
  arch read), fail-closed patch generator, fixture tests. Own-patch
  vs omamobile-repo vs wait-upstream is Daniel's call (below).
- `overlay/etc/environment.d/50-panther-gpu.conf` — session env:
  DRM device selection template (by-path names recorded on silicon),
  CPU fallback explicitly off.
- `compositor/hyprland-panther.conf` — Hyprland fragment (primary
  lean; omamobile precedent on this GPU), 1080×2400 panel.
- `compositor/kwin-panther.env` — KWin/Plasma alternative env,
  GLES composition forced, QPainter CPU path banned.

## GBM/EGL shape

DECON (#5684) owns scanout, Panthor (#5692) owns rendering; they are
separate DRM devices. Mesa kmsro bridges them so GBM/EGL on the
display card renders on the G710. Both cards must be visible to the
compositor (`AQ_DRM_DEVICES` / `KWIN_DRM_DEVICES`, by-path names —
card numbering is dynamic). Which card must be primary on GS201 is
[unknown] until silicon; the overlay documents the swap. Do not set
`MESA_LOADER_DRIVER_OVERRIDE=panfrost` (bypasses kmsro pairing) and
never `LIBGL_ALWAYS_SOFTWARE=1` / `WLR_RENDERER=pixman` /
`KWIN_COMPOSE=Q` — D3 exit forbids CPU-render fallback, and the
checker fails packaging that enables it.

## Validation

Host (this slice, executed):

```
python3 packaging/panther-gpu/test_panther_gpu.py
python3 packaging/panther-gpu/check-mesa-g710.py
python3 packaging/panther-gpu/check-mesa-g710.py --rootfs <rootfs> \
    --mesa-version <ver> --patched-g710
```

Silicon (remainder, after #5684 + #5692 and Daniel unlocks the
phone): panthor probe + CSF firmware load in dmesg; record
`/dev/dri/by-path` names; `eglinfo -B` renderer Mali-G710 / GLES 3.1;
`kmscube` on the DECON card; `glmark2-es2-drm`/`-wayland` on GPU;
Hyprland log shows G710 renderer at 1080×2400; thermal soak. Full
list in the manifest `[validation]` section. None of this has run —
no device interaction in this lane.

## Daniel calls (leans in README of record on #5693)

1. **Patched Mesa source**: own minimal packaging patch (add G710
   model entry to Arch ARM mesa, submit upstream) vs consume
   omamobile's signed-repo Mesa vs wait for upstream. Lean: own
   patch — one model entry, no third-party repo in the rootfs.
   Note this crosses from packaging into carrying a Mesa patch;
   design is on #5693 per the no-userspace-fleet rule.
2. **Compositor**: Hyprland primary (lean; proven on panther G710
   by omamobile, lighter) vs KWin/Plasma. Both configs shipped.
3. **PanVK in D3 exit?** Lean: no — GLES 3.1 gate only; PanVK
   package optional, experimental on G710 (conformant only G610).
4. **Rootfs base**: Arch ARM (lean; Mesa 26.3, Hyprland in extra,
   omamobile precedent) vs Debian trixie (Mesa 25.0.7).

# Mesa G710 minimal patch prep (#5693)

Stock Mesa (Arch 26.3.x, Debian trixie 25.0.7, upstream docs
26.3 era) lists Valhall v10 as **G310, G610 only** — no G710
model entry, so Panfrost does not enable on panther. The v10
code path itself works on this GPU (omamobile ships "Mesa
patched for G710" and Hyprland renders on panther/cheetah), so
the missing piece is one `VALHALL_MODEL` entry in
`src/panfrost/model/pan_model.c`, not a driver port.

This directory prepares that one-entry patch without inventing
its parameters:

- `g710-model.toml` — the entry parameters, every one
  **[unknown]** today. `prod_id` is `0xaa02` (arch10.10) or
  `0xac02` (arch10.12) depending on the GPU_ID arch minor read
  on silicon — the same read that selects the CSF firmware
  candidate (`../mesa-g710-manifest.toml`); neighbouring
  encodings G610 `0xa807` / G310 `0xac04` are evidenced in
  upstream `pan_model.c`. Variant, counters, aniso, TB sizes
  and rates need upstream/omamobile/Arm evidence, cited in the
  file. Copying G610 values by analogy is explicitly refused.
- `prepare-mesa-g710-patch.py` — verifies a Mesa tree's anchors
  (G610 present; G710 absent — if present, upstream landed it
  and no patch is needed), refuses while any parameter is
  missing/unevidenced, and with complete parameters emits the
  unified diff inserting the G710 entry after G610.
- `test_mesa_patch_prep.py` — fixture tests (synthetic tree).

## Daniel call (unchanged, prep does not decide it)

Own minimal packaging patch (lean: one entry, submit upstream,
no third-party repo in the rootfs) vs consume omamobile's
signed-repo Mesa vs wait for upstream. Carrying a Mesa patch
crosses the no-userspace-fleet line, so it needs Daniel's call;
everything here is host prep tooling. Once decided and the
parameters are evidenced, the patch applies to the rootfs
lane's Mesa build (#5688) and `../check-mesa-g710.py
--patched-g710` becomes honestly assertable.

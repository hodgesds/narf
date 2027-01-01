# build — Specification

> Status: **v1.0** (Stage 1 design lock). v0.2 specified the
> compiler-fence discipline for LTO; v1.0 locks the toolchain
> pinning policy, the linker selection, the
> reorder-hazard audit gate, and the FDO/BOLT integration
> path.

## 1. Purpose & scope

**Owns:** Cargo workspace layout, `build-std` configuration, linker scripts
per arch, cargo narf commands (`run`, `test`, `qemu`, `image`), Global LTO config,
and CI compiler-cache integration.

**Does NOT own:** Release management, CI test policy, debian-style packaging.

## 2. Assumptions

- Nightly Rust toolchain (`build-std` is unstable).
- `rust-src` component available.
- QEMU with KVM on host for faster iteration; TCG fallback.

## 3. Public interface

The developer entry point is `cargo narf` (cargo alias `narf`, binary
`cargo-narf` in `build/cargo-narf`). Commands nest under groups — `build`,
`test`, `run`, `smoke`, `bench`, `firmware`, `pkg`, `ci`, `disk` — so the
build is `cargo narf build build`, the QEMU test suite is
`cargo narf test test`, and native packaging is `cargo narf pkg package`.
The old flat `cargo xtask <command>` alias keeps working as a deprecated
shim: it prints a notice and forwards to the nested form.

`cargo narf build build --features native-ring` opts into the native userspace ring
ABI. The feature is forwarded from `narf-frame` to userspace, ABI, and scheduler;
it is absent from defaults and is not enabled implicitly by `kernel-test`.
The default kernel retains the Linux-compatible syscall surface and generic
kernel IPC. CI checks both native-ring feature configurations.

- `cargo narf build efi-image [--arch=x86_64] [--run | --smoke]` builds a
  self-contained PE/COFF application embedding the kernel, CPIO initramfs, and
  command line. Defaults to `boot-init` and `narf.disks=all`; smoke mode
  adds `boot-smoke` and writes a distinct artifact. Building with
  `init=/sbin/init`, `init=/sbin/openrc-init`, or `init=/usr/lib/systemd/systemd` on the command
  line enables `cgroup-all` and `container` for the installed distribution. `--prebuilt ELF` selects an
  exact existing kernel without rebuilding it; `--initramfs CPIO` supplies the
  complete uncompressed `newc` archive; `--cmdline STRING` binds boot policy;
  `--output EFI` selects the output path. The generated archive includes
  init/shell/coreutils, selected firmware, and composed modules. A supplied
  archive cannot be combined with firmware globs or composed modules.
  Command lines exceeding kernel capacity are rejected. QEMU boots an isolated
  read-only FAT directory containing only `EFI/BOOT/BOOTX64.EFI`; smoke mode
  requires the existing clean-exit marker and natural ACPI shutdown. Existing
  media commands retain their layouts; default native x86 packages use this
  image. `--root-image RAW` attaches a regular raw file as a modern virtio-blk
  device with a disposable snapshot, never a host block device.
  See `docs/NATIVE_UEFI.md`.

- `cargo narf build bzimage [--arch=x86_64] [--prebuilt ELF]
  [--output BZIMAGE] [--initrd CPIO] [--append STRING] | [--verify
  BZIMAGE]` emits a kexec-loadable bzImage (issue #4008 slice 1b):
  a 2560-byte setup area carrying the protocol 2.12 setup header at
  `0x1f1`, then the kernel ELF's `PT_LOAD` span flattened at its
  physical load addresses with gaps and the `.bss` zero tail
  included (kexec copies exactly `syssize` paragraphs and the stub
  does not clear `.bss`). The header is honest about placement:
  `relocatable_kernel = 1` pref-bounded, `pref_address =
  code32_start` = the 256 MiB link base, `xloadflags =
  XLF_KERNEL_64` only (no above-4 GiB claim), `cmdline_size =
  2048`, `initrd_addr_max = 0x7fffffff`. Initrd and
  cmdline are loader-supplied at `kexec -c -l` time, never embedded;
  `--initrd`/`--append` validate what the printed recipe passes
  (uncompressed CPIO newc; cmdline fits the kernel buffer) and a
  distro `init=` selects the distro-PID1 kernel build as in
  `efi-image`. Emission verifies `bzimage_entry32` at the payload
  base and `bzimage_entry64` at payload offset `0x200` in the ELF
  and round-trips the written file
  through the kernel's setup-header reader; `--verify` re-checks an
  existing file. See `docs/KEXEC.md`.
- Commands with common kernel build arguments accept
  `--composition FILE`, repeatable `--builtin-crate MANIFEST`, and repeatable
  `--module-crate MANIFEST`. The versioned composition selects Cargo packages
  as linked built-ins or ABI-stamped modules. All generated Cargo manifests,
  registrars, lockfiles, and artifacts live below
  `target/narf-compositions/`; source manifests are never rewritten.
- Built-ins are dependencies of a generated standalone copy of the frame
  manifest and compile in the same Cargo graph. A generated registrar calls
  the selected direct entry as the body of its declared init stage (the entry
  must not register another call into that same stage), with a compile-time
  `DomainId` argument when requested. Modules build through the relocatable
  `.ko` pipeline and are staged for QEMU and x86_64 media. Entries with autoload
  enabled contribute `modules_load` and any per-path `modules_domains` boot
  arguments. Use `autoload = false` to stage a module for manual loading.
  Public keys selected by signed module entries augment the build-time module
  trust store.
- `cargo narf build build-module --manifest-path PATH --package NAME ...` builds an
  out-of-tree module without adding it to the repository workspace.
  The `.ko` is one `ld -r` of the crate's objects plus the archive members
  they reach, section-GC'd and then linked with a script that folds rustc's
  per-function and per-object sections into one section per kind (`.text`,
  `.rodata.str`, `.rodata.cst`, `.rodata`, `.data.rel.ro`, `.data`, `.bss`);
  any other section, `.modinfo` and `.narf_kparams` included, keeps its own
  name. `--compress` wraps the ELF in the `NRFCMOD` LZ4 envelope with a
  hash-chain match finder (window 64 KiB); the in-tree Wi-Fi driver modules
  compress 2.1x to 3.9x.
- Commands with common kernel build arguments also accept
  `--config NAME-OR-PATH`, naming a TOML driver configuration
  (design `narf-configurable-drivers-design.md` §5.1/§5.2,
  loader/resolver/validator/translator in
  `build/cargo-narf/src/dev/configs.rs`). A bare word is a preset name
  resolving to `configs/<name>.toml` under the repo root. The `all` preset
  selects the default built-in drivers. The `minimal` preset omits the
  configurable net and storage drivers. The x86_64 EFI release uses `release`
  with `packaging/release-modules.toml` to stage additional module artifacts.
  An argument containing `/` or ending in `.toml` is a path relative to
  the current working directory. The file lists
  `[drivers.*]` tables with `"y"` / `"n"` / `"m"` per driver
  (`[drivers.net]` with 18 keys and `[drivers.storage]` with eight, including
  `nvme` for the standalone `drivers/nvme` crate, and `[drivers.accel]` with
  `intel_npu` on x86_64). Unspecified keys default
  to `"y"` and unknown tables, keys, or values fail validation. With `"m"`,
  the same invocation builds the driver's `.ko`, stamps it for the kernel ABI,
  and stages it for autoload via the embedded `modules_load=` (design §5.6).
  The net keys that accept `"m"` are `aqc1xx`, `atheros`, `e1000`,
  `forcedeth`, `i40e`, `igb`, `igc`, `ixgbe`, `mlx4`, `mlx5`, `realtek`, `rtl8139`,
  `tg3` and `vmxnet3`.
  Storage supports `nvme` and the x86_64 accelerator group supports
  `intel_npu`. The `intel-npu-module` preset selects the loadable NPU driver.
  Selecting `"m"` for another driver fails
  validation and reports the driver name. `auto` is reserved for the lane-5
  test-config generator. The build combines the features selected by the TOML
  with extra `--features` flags. Select per-driver features through the TOML
  to keep the built-in and module selections consistent.
- `cargo narf test test` (kernel-test features) stages its module fixtures in the
  initramfs: `lib/modules/{narf_test_module,narf_module_rt_smoke,
  narf_drivers_net_e1000}.ko` raw, `narf_test_module.ko.lz4`, and the
  whole-driver fixtures as `lib/modules/test-fixtures/<name>.ko.lz4`
  envelopes (for example `intel_gpu`, `btintel_pcie`, `ath9k`, `ath10k`,
  `ath11k`, `brcmfmac`, `iwlwifi`, `mt76`, `rtl` and `rtw88`), because the
  archive stays resident in guest RAM for the whole boot.
  The kernel-test phase also enables `narf-modules/firmware-test` for native
  bound-PCI BIOS KABI fixtures; the production boot phase strips that feature.

- `NARF_FIRMWARE_TRUSTED_KEYS=/absolute/path/keys.txt` embeds firmware
  verification public keys (one 64-digit hex Ed25519 key per line).
  Firmware bootstrap installs them before signed-blob discovery.
- The boot header names the commit that the kernel was built from. After an
  x86_64 link, `cargo narf` writes it into the image: the first 12 digits of
  `HEAD`, plus `-dirty` when a tracked file has uncommitted changes. A build
  without git, such as from a release tarball, can set `NARF_BUILD_COMMIT`
  instead; otherwise the header names no commit.
- `cargo narf firmware pack-firmware --name NAME --payload FILE --signature SIG
  --public-key KEY` verifies an externally signed BLAKE3 payload digest
  and stages the NRFW blob in `target/firmware/NAME`. `SIG` and `KEY` are
  raw 64- and 32-byte files. Without both options, the blob is unsigned.
- `python3 build/extract-rtl8411b.py --linux /usr/src/linux [--out FILE]`
  extracts Linux's embedded RTL8411B MAC instruction patch as external
  deployment data. It accepts only the reviewed 111 literal u16 words
  (222 little-endian bytes, pinned SHA-256), never executes source, and
  defaults to `target/firmware-sources/rtl8411b-mac-fix.bin`. Pack that
  payload under registry key `rtl_nic/rtl8411b-mac-fix.bin` using the
  existing firmware command above. No firmware bytes are committed.
- `cargo narf firmware wifi-firmware --source /lib/firmware [--profile ID,...]
  [--report FILE] [--require-assets]` inventories the fixed-name payloads
  in `verification/data/wifi-firmware/profiles.json`. It resolves raw/zstd
  files and contained file aliases, reports decompressed lengths/SHA256 and
  canonical registry keys, and lists external board/calibration/policy gates.
  Missing files permit the next candidate; existing corrupt, empty, oversized
  or escaping inputs fail. `--require-assets` fails for missing required
  payloads; conditional PNVM and board qualification remain explicit manual
  gates. A JSON report must be a new file outside the source tree. Inventory
  does not verify signatures, parse firmware or establish hardware readiness.
- `cargo narf firmware import-firmware --vendor iwlwifi` accepts linux-firmware's
  flat `iwlwifi-*.ucode/.pnvm` names and stages `iwlwifi/<name>` registry keys.
  The importer retains board NVRAM `.txt` files, filters documentation after
  stripping `.zst`, bounds decoded payloads and zstd windows, and imports only
  file aliases resolving inside the source root. It emits unsigned developer
  NRFW wrappers without inventing firmware versions from the host kernel.
  Audit and import share a deterministic order: canonical raw, canonical zstd,
  then Intel flat raw/zstd aliases. An existing invalid primary stops fallback.
  Production blobs still use externally signed `pack-firmware` and trusted
  public keys; neither tool qualifies board-power or regulatory artifacts.

- `cargo narf run run --arch=x86_64 [--release]` — build + QEMU boot. Optimized
  builds omit DWARF generation and strip debug-only ELF sections by default
  while retaining ordinary symbols; `--debug` retains full debuginfo for GDB
  and crash diagnosis.
- `cargo narf smoke cachyos-root-smoke --prebuilt ELF ...` boots an explicitly
  selected regular kernel file without rebuilding the shared target artifact.
  It reports the selected path and SHA-256. Firmware initramfs construction
  still uses the build options; the caller must supply a compatible kernel.
- `cargo narf smoke cachyos-root-smoke --luks` selects the 21ME-style
  fixture: a GPT ESP and LUKS1 container with an ext4 root, installer-style
  crypttab/fstab, and key file. It types the fixture passphrase through the
  emulated PS/2 keyboard and checks the boot-published mapping, udev identity
  and links, cryptsetup state, mounted root source, and refusal to remove the
  in-use mapping. The fixture is root-ro; `--rw`, `--disk`, and `--interactive`
  conflict with `--luks`. Failed systemd units fail this variant after its
  default shutdown and root/decoy integrity checks have run.
- `XTASK_STAGE_BIN=/host/path[:guest/path] cargo narf run run-interactive ...`
  adds one executable host file to the generated initramfs. With no guest path
  it is installed as `/usr/bin/<basename>`, and the boot shell searches
  `/bin` followed by `/usr/bin`. Destinations hidden by boot-init mounts (for
  example `/bin`) are rejected instead of producing a misleading `ENOENT` at
  `execve`; staged entries retain mode `0755`.
- `cargo narf run run --arch=x86_64 --passthrough-device 03:00.0
  --passthrough-device 03:00.1` — attach host PCI functions to the guest with
  QEMU `vfio-pci`. The repeatable option is a cargo narf/QEMU boot option, not a
  guest kernel command-line parameter. Before launch, cargo narf requires KVM,
  active host IOMMU groups, every requested endpoint bound to `vfio-pci`,
  complete IOMMU-group assignment, and BAR sizes compatible with NARF's mapped
  physical windows. It never unbinds or rebinds host hardware. PCI passthrough
  is currently x86_64-only. A passed-through display removes the explicit
  Bochs and VirtIO display devices as well as the default VGA adapter.
  The `max` and KVM `host` CPU models default to
  `phys-bits=40,host-phys-bits-limit=40` so q35's automatic 64-bit PCI BAR
  placements stay within the intended 1 TiB MMIO window. The host limit
  prevents KVM physical-width passthrough from overriding `phys-bits`.
  An explicit `phys-bits=N` receives `host-phys-bits-limit=N`; explicit
  host limits and other named CPU models retain the caller's policy.
- `cargo narf run run --arch=x86_64 --gpu-backend=virgl --display=gtk,gl=on`
  — opt into QEMU's OpenGL-backed virtio-gpu device. The default remains
  `--gpu-backend=auto`: graphical runs prefer VirGL when QEMU advertises the
  GL device and otherwise fall back to `virtio-2d`; headless runs stay on 2D.
  Selecting VirGL does not by itself make a guest renderer available: the
  guest must also negotiate
  `VIRTIO_GPU_F_VIRGL` and expose the matching render-node UAPI.
- GTK displays automatically enable QEMU's `grab-on-hover=on` unless the
  caller explicitly provides a `grab-on-hover=` option. This routes the host
  keyboard and pointer to the guest's virtio input devices as soon as the
  pointer enters the window; `Ctrl-Alt-G` still releases the grab.
- On x86_64, a VirGL-backed VirtIO fixture (`full` or `virtio-only`) and a
  graphical 2D `virtio-only` fixture pass QEMU `-vga none`, leaving virtio-gpu
  as the sole display adapter. This keeps KWin's DRM/render-node selection on
  the 1af4:1050 device rather than QEMU's default Bochs VGA fallback; in the
  2D `virtio-only` case it also makes GTK present the virtio-gpu scanout rather
  than the legacy VGA text console. Headless 2D and full-profile 2D fixtures
  retain their legacy display coverage.
- `cargo narf test test --arch=aarch64` — boot + run all kernel tests.
  The host launcher places the module initramfs above the actual kernel ELF
  physical PT_LOAD memory end (including BSS), aligned to 1 MiB and below the
  DTB. A native Rust FDT helper updates both `/chosen/linux,initrd-{start,end}`
  properties and the loader uses the same address. Missing/malformed ranges,
  overflow and insufficient space fail before QEMU; the dummy kernel used for
  DTB generation is never used to infer the real image's occupied memory.
- GPU validation uses native Rust kernel tests through
  `cargo narf test test --arch=x86_64 --subsystem drivers/gpu` (and aarch64).
  Driver builds/tests do not extract Linux/Mesa functions, invoke host C shims,
  or compile temporary Rust source slices for reference comparison. Fixed
  hardware data and reviewed Rust vectors retain their provenance; physical
  hardware and external userspace interoperability require separate acceptance.
- Wi-Fi firmware parser tests construct small, explicit wire inputs in Rust.
  No extracted metadata binaries, regeneration step or local vendor firmware
  installation is required. `cargo narf firmware wifi-fixtures board-manifest` encodes
  explicit deployment facts (families `pcie43602`, `sdio43439` and
  `pciefullmac` with its `chip` and optional `antenna_sku`) as unsigned NBSP
  v1 data for the existing
  `pack-firmware` signing flow. It does not invent board calibration or grant
  device authority. The former metadata `check`, `write` and `extract` commands
  are removed.
- `cargo narf test test --arch=x86_64 --subsystem userspace` — run that subsystem
  and its `/`-delimited children, then perform the normal whole-kernel boot
  smoke. Comma-separated filters select the union of those subtrees.
- `cargo narf test test --arch=x86_64 --exclude-subsystem drivers/gpu` — remove
  that subsystem subtree from whatever the include filter (or the full
  suite) selects; the two filters compose, and both thread onto the kernel
  cmdline (`test_subsystem=` / `test_subsystem_exclude=`). CI's primary
  kernel-test invocation always excludes `drivers/gpu`; that group runs in
  the dedicated `kernel-test-gpu` job (three boots, the last of which is the
  exact complement of the other two), gated by the affected plan's
  `run_gpu_tests` output, so an intermittent GPU-fixture hang cannot stall
  the primary suite.
- `cargo narf test test --arch=x86_64 --split` — run the kernel-test phase as
  one QEMU boot per subsystem group instead of a single boot. The guest
  harness runs tests as direct synchronous calls, so a hung test never
  returns control and no in-guest watchdog can preempt it; in one boot a
  single hang burns the phase's whole 2400 s cap and every later test's
  result is lost. Each split boot is capped by
  `XTASK_QEMU_GROUP_TIMEOUT_SECS` (default 900; the slowest group, the
  btrfs subtree on x86_64 TCG, needs about 1300 s on GitHub's runners,
  so the CI workflow sets 1800, and gives that group 6 CPUs instead of 16,
  since the runner has 4). Groups are the `--subsystem` entries when one is given, else a
  fixed partition of the suite whose final group is the exact complement
  of the others, so coverage is unchanged; caller excludes apply to every
  group. A boot killed at the cap, or one that dies without a summary,
  is accounted from the tests that completed plus exactly one failure
  for the in-flight test, whose reason names the timeout — a timeout is
  a failure, never a skip. cargo narf aggregates the groups into the same
  `── summary: P pass, F fail, S skip ──` and `── failing tests ──`
  lines the guest prints, and the phase-2 boot-smoke and postflight run
  once, afterwards, as in the single-boot form.
- Before a kernel-test guest is killed (a cap, a silence, a panic without an
  exit), cargo narf asks QEMU for the registers of every CPU and the top of its
  stack and prints them: where a test hangs, not just which one does.
- `cargo narf smoke net-smoke --arch=x86_64` runs live host-to-guest TCP and UDP
  echoes plus a guest-originated DNS query over virtio-net. `cargo narf
  e1000-module-net-smoke --arch=x86_64` runs the identical exchanges over an
  exclusively module-owned QEMU 82540EM: cargo narf builds and ABI-stamps
  `e1000.ko`, stages it in an initramfs, selects `driver2` at boot load, and
  suppresses the built-in e1000 registration for that fixture. `cargo narf
  igb-net-smoke --arch=x86_64` runs the same exchanges over the built-in IGB
  driver and QEMU's 82576 `igb` model, with no competing virtio-net device.
- QEMU network backends are selectable without source changes.
  `XTASK_QEMU_TAP=<ifname>` attaches virtio-net to a pre-created TAP, or e1000
  when `--hw-profile=legacy-only` makes that selection unambiguous.
  `XTASK_QEMU_LEGACY_TAP=<ifname>` explicitly selects the e1000 TAP in any
  hardware profile. TAP selection takes precedence over the corresponding
  `XTASK_QEMU_HOSTFWD` / `XTASK_QEMU_LEGACY_HOSTFWD` SLIRP configuration.
- `XTASK_QEMU_SECOND_NIC=1` attaches a second legacy NIC of the same model as
  the first (e1000 by default, igb under `XTASK_QEMU_IGB=1`) on its own
  user-mode netdev `n2`, so the #795 multi-instance fixtures can probe two
  same-family NICs at once (issue #1632). QEMU auto-assigns the second NIC a
  distinct MAC (52:54:00:12:34:56, then counting the last octet upward).
  Kernel-test config:
  `XTASK_QEMU_SECOND_NIC=1 cargo narf test test --arch=x86_64 --subsystem drivers/net/e1000`.
  CI runs that invocation as the `run_second_nic` shard of the `kernel-test`
  job (x86_64 only) whenever the e1000 driver, the shared net driver crates,
  or the bus changes, a frame/verification change re-links the test harness,
  or the run is full.
- `cargo narf ci affected --base REF --head REF --event EVENT` computes CI jobs,
  directly changed packages, reverse-dependent packages, and kernel subsystem
  filters from Cargo metadata and Rust registration tokens. Kernel tests cover
  the changed packages and their direct dependents. Jobs that build an image of
  their own (`musl-demo`, `net-smoke`, the `native-ring`, `user-mode` and
  `apic-gapped` shards, the firmware and packaging legs of `boot-smoke`) follow
  the changed packages alone, by the tables at the top of
  `build/cargo-narf/src/dev/affected.rs`. The `native-ring` shard also runs
  when a changed line is in an item that names the feature, or in one of the
  same file that code gated on the feature uses, and when a changed file is
  declared under it. `build-module` builds the `.ko`s whose
  own build compiles a changed package. `test_arches` is what the QEMU jobs
  boot: x86_64, plus aarch64 when a changed line is in an item that names
  `target_arch` or a devicetree match or probe, that names such an item of the
  same file, or that defines what aarch64 code of the same file uses, and is
  not for x86_64 only (its first and last lines count, and so does code that a
  diff moves into it or takes out of it, where the two sides differ in length),
  or in a file that has a glob import for aarch64; when a changed line has a
  block comment mark and its file names `target_arch` or the devicetree;
  when a changed file is declared under `target_arch`, is named for an Arm
  platform or belongs to a boot, trap, paging or scheduler package; or when a
  selected job has legs only aarch64 runs. A diff confined to one
  architecture's directories boots that one. A change that reaches
  per-architecture code only through another file or a second step is left to
  the full runs on main. A file that another
  package compiles through `#[path]` or `include*!` counts as a change to that
  package too. A driver with a `.ko` fixture runs its `modules/e2e` tests when it
  or a package it depends on directly changes. Changes to the frame ratchet or `configs/`
  run the build gates on both architectures and the `frame` tests; changes to
  this planner or the clippy driver run the host tests and lints. A `Cargo.lock` change that
  leaves every external package alone adds nothing to the plan; any other one
  is infrastructure. PRs use their head
  and base SHAs; pushes compare the event's before/after SHAs directly, including force pushes. Nightly, manual,
  `--force-full`/`ci-full`, other infrastructure, hub-crate, and unknown-input changes
  retain full-test fallbacks. Failed diffs or inventory scans also fall back.
  Embedded userspace images are build inputs to `narf-verification`, even
  though their manifests are outside the kernel workspace.
  `module_only=true` marks a PR diff whose every non-doc path is a `.rs` file
  that only a dual-build crate's loadable `.ko` compiles (a module reachable
  solely through `#[cfg(feature = "module")]` / `all(feature = "module", …)`
  `mod` declarations, and named by no `#[path]` or `include*!`). Such a diff
  cannot change the kernel image, so it runs only the touched modules' tests:
  `build-module` for the changed crates only (`module_crates`, passed to
  `cargo narf build build-module` as `CI_BUILD_MODULE_CRATES`), and
  `kernel-test` narrowed to the `modules/e2e/<name>` subsystems whose smokes
  load a changed crate's `.ko` fixture (`DRIVER_MODULE_FIXTURE_TESTS` in
  `dev.rs`; a fixture with no row, or a row naming no test, runs all of
  `modules/e2e`). Every kernel-test boot likewise builds a driver `.ko`
  fixture only when its `test_subsystem=` filter can select a smoke that
  loads it. Kernel-target clippy is skipped: its `builtin` contexts never
  compile a module-only file. Any doubt
  (a gated file also declared ungated, a declaration inside a macro, a crate
  whose `module` feature another package can switch on) leaves the path
  shared, and full runs are never `module_only`.
  `--github` emits Actions outputs; the default is JSON. `changed_crates`
  contains direct workspace owners; `crates` contains affected test owners.
  `clippy_crates` and `host_clippy_crates` are JSON arrays of lint targets.
  `subsystems` is a JSON array (a comma-separated string for Actions); an empty
  filter with `run_kernel_test=true` means all tests. Prefix compaction may
  shorten a filter only when it adds no unselected registration; a 1024-byte
  filter budget replaces the former arbitrary tag-count limit.
  `run_large_memory`, `run_xapic`, `run_virtio_mmio`, `run_user_mode`, and
  `run_uefi` gate secondary configurations independently; `run_gpu_tests`
  gates the dedicated GPU kernel-test job. Kernel lint and test
  jobs retain both architectures. Shared compiler/configuration changes and
  explicit full runs lint all packages; ordinary crate edits lint direct
  owners even when their tests require a full run.
- `cargo narf ci clippy-changed --arch=x86_64 --packages '["narf-audio"]'`
  lints selected packages with `--no-deps` in Cargo-resolved production,
  container, and user-mode-e2e feature contexts. The pinned nightly's unit
  graph separates target features from host build-script features; metadata
  alone merges those contexts and can wrongly enable `std` on bare metal.
  Identical selected-package
  and direct-dependency feature sets are checked once. Dependencies still
  compile. `--arch=host` checks selected host tools with `--all-targets`;
  `--dry-run` prints commands without running Clippy. Debug kernel linking
  remains a boot-job check, independent of package lint selection.
- QEMU's HDA and VirtIO sound devices use distinct audio backends. A shared
  mixer can stall HDA DMA after a VirtIO test leaves an idle playback voice;
  the combined `audio` subsystem run covers this ordering regression.
- `cargo narf test test --arch=x86_64 --subsystem userspace --kernel-tests-only`
  — run only the selected in-kernel tests. This is for secondary CI
  configuration shards after a primary invocation for that architecture has
  already completed the production-init boot and host-side btrfs
  interoperability postflight; the default remains the full two-phase gate.
- Successful kernel-test and boot-smoke QEMU phases keep serial output
  captured and print concise summaries by default. With
  `XTASK_QEMU_SERIAL_TEE=1`, the captured stream is also flushed to stdout as
  it arrives so CI exposes guest progress without changing result parsing. A
  failure or timeout emits a bounded 64-KiB diagnostic tail. Abnormal emulator
  termination is reported with the platform exit-status description
  (including the Unix signal when present), not only the optional numeric exit
  code. Child timeouts use polling rather than process-wide signal handlers,
  so sandboxed runners remain supported.
- `cargo narf test boot-smoke --arch=<arch>` accepts success only when the guest
  emits its clean-exit marker and QEMU then exits naturally with status zero
  through ACPI S5 on x86_64 or PSCI `SYSTEM_OFF` on aarch64. The x86
  `isa-debug-exit` test device returns status one and therefore cannot satisfy
  this platform-shutdown gate.
- `XTASK_QEMU_SERIAL_LOG=/path/to/serial.log` optionally copies the kernel-test
  QEMU stdout stream to a host file while tests run. The file is truncated at
  the start of that phase; normal concise summaries and timeout diagnostics
  remain enabled. It may be combined with `XTASK_QEMU_SERIAL_TEE=1`. Neither
  option adds guest-side instrumentation.
- The second, whole-kernel phase of `cargo narf test test` strips both
  `kernel-test` and features that transitively select that harness
  (`user-mode-e2e`, `user-mode-testbin`, and `narf-libc-validate`) so it
  always exercises the production init path.
- `cargo narf run systemd-pid1 --arch=x86_64` — boot a systemd rootfs as real
  PID 1 for a bounded capture. The command enables the `qemu-net` static
  configuration, exposing `vnet0` as `10.0.2.15/24` with QEMU SLIRP gateway
  `10.0.2.2`, so graphical distro boots have an immediately usable network.
  `XTASK_SYSTEMD_PID1_SUCCESS_MARKER` and
  `XTASK_SYSTEMD_PID1_FAILURE_MARKER` optionally make serial substrings into
  fail-fast integration assertions; the run fails if an expected success
  marker is absent at the timeout. `XTASK_SYSTEMD_PID1_NET_CHECK=1` turns the
  boot into a network acceptance run: cargo narf serves a token on an ephemeral
  host port, threads `narf_net_check`/`narf_net_check_port=` onto the kernel
  cmdline, and the rootfs's `narf-net-check.service` gate (staged by
  `REGEN_fedora_kde_rootfs.sh`) proves vnet0 is visible, TCP round-trips to
  the host across SLIRP, DNS resolves through `10.0.2.3`, and
  `unshare(CLONE_NEWNET)` both works and isolates (the same host round-trip
  must fail inside a fresh netns); its single `NARF-NET-CHECK:` verdict line
  becomes the default success/failure marker pair.
- `cargo narf build iso-boot --arch=x86_64` — build the removable-media
  image, boot it through a read-only OVMF pflash + Limine's
  `BOOTX64.EFI`, and require
  the real-init clean-exit marker with no kernel panic.
- `cargo narf build iso-boot --arch=aarch64` — build a FAT ESP containing
  `EFI/BOOT/BOOTAA64.EFI`, generate and attach QEMU's `virt` DTB with
  ACPI disabled so AAVMF publishes the EFI DTB table, and require the
  same clean-exit marker. Before the image is published, the exact kernel's
  BLAKE2b-512 digest is bound into the loader; an unbound loader fails closed.
- `cargo narf test host-test` — run the fast host unit-test allowlist.
  Only hardware-independent crates belong here; privileged, linker-script,
  and device integration coverage remains under `cargo narf test test`.
  `cargo-narf`'s own tests include the source guards, which read every `.rs`
  file of the repository: no device address is cast to a pointer, and no lock
  taken in the head of an `if let`, `while let`, `match` or `for` is held over
  a body that does not need it or that takes it again (`dev/lock_heads.rs`).
- `cargo narf ci crate-release list|bump|check` manages crates.io preparation
  without uploading. A publishable package opts in with an explicit
  `[package].version` and `package.metadata.narf.release-managed = true`;
  workspace-inherited versions are never rewritten. `bump --package NAME`
  advances only that crate's patch version, repeatable `--set NAME=VERSION`
  supports an exact independent version, and `--changed-since-tags` selects
  crates whose owned files changed after `crate/NAME/vCURRENT`. Missing
  publication tags are reported and skipped. A bump adds or repairs registry
  requirements on the selected crate's internal path dependencies and expands
  to a release-managed dependent only when its existing requirement excludes
  the new version. `check` verifies those requirements, constructs the crate
  archive with checkout-local patches for not-yet-published internal crates,
  enforces crates.io's archive-size limit, and never uploads, commits, tags,
  or pushes.
- `cargo narf bench bpf --arch=x86_64 --baseline <record.json>` — collect the
  BPF suite and compare each compatible metric with a previous green-main
  §8.8 record. `--release-baseline <record.json>` adds the cumulative
  slow-cooking check. Both comparisons require the same runner, accelerator,
  guest architecture, unit, direction, inner-iteration count, warmup, and work
  declaration. An unverified run prints only advisory diagnostics and emits no
  JSON record; a dirty source tree may emit a non-publishable record carrying
  its dirty bit so an
  uncommitted candidate cannot be mistaken for the named commit. The runner
  rejects a missing or inconsistent guest end marker, a declared/sample count
  mismatch, N below 30, and N below 100 when observed CV exceeds 5%. Guest
  `irq_masked` and `tick_reliable` flags are part of the publishability gate,
  not informational metadata, and the publication path requires exactly 10,000
  bootstrap resamples. The host observes temperature and hardware throttle
  counters for 30 seconds before launch. An explicitly allowed development run
  may print advisory statistics but emits no JSON performance record.
- `cargo narf build image --arch=x86_64 --bootloader=limine` — produce bootable ISO.
- `cargo narf build grub-image --arch=x86_64` — produce
  `target/grub-x86_64/boot/narf-frame-grub`, a direct-GRUB Multiboot2
  artifact. The canonical image build first materialises NARF's compact,
  loadable KASLR table; this compatibility artifact then removes only the
  ordinary non-loadable ELF relocation sections that GRUB rejects. The bundle
  also contains its initramfs and a mergeable `grub.cfg` stanza. On BIOS the
  stanza loads that ELF directly; on x86_64 UEFI it chainloads the bundled
  Limine EFI app from `target/grub-x86_64/esp/`, which also contains the
  canonical kernel, initramfs, and Limine configuration for installation to
  the ESP. Disks are writable by default. `--root-uuid` selects an installed
  root with `root-rw` unless `--root-policy root-ro` is explicit.
  `--cmdline-extra init=/sbin/init` selects the distribution's conventional init.
  `--cmdline-extra init=/sbin/openrc-init` selects OpenRC as PID 1.
  Both omit generated systemd options.
- `packaging/build-release.sh --version X.Y.Z [--arch x86_64|aarch64]
  [--uefi-loader FILE] [--limine-efi FILE] [--limine-tool FILE]
  [--secure-boot-key FILE
  --secure-boot-cert FILE]` — wrap the canonical architecture-specific kernel
  and bound EFI loader in native distribution packages, install an isolated
  `/EFI/NARF` payload and BLS Type #1 entry through `narf-uefi`, and emit a
  checksummed release manifest. Default x86_64 packages use the complete native
  EFI image, inspect its embedded SHA-256 bundle, and extract that exact kernel
  for the BIOS copy. Explicit `--limine-efi` packages retain configuration/kernel
  digest binding. `--cmdline` and `--initramfs` configure new native builds.
  The ESP needs only the native EFI application; BIOS GRUB remains available. aarch64 binds that digest into NARF's loader.
  Optional signing uses administrator/distribution inputs through `sbsign` and
  verifies the output with `sbverify`; private keys never enter package staging.
  UEFI GRUB chainloads the payload; systemd-boot, rEFInd, and CachyOS Limine
  consume their native discovery/registration paths.
- `packaging/install-next-boot.sh --esp FAT_MOUNT [--boot-directory DIR]
  [--dry-run] IMAGE` stages a verified native x86_64 EFI image alongside EFI
  GRUB on Btrfs. A dedicated GRUB environment block on the ESP selects one
  boot; GRUB consumes the selection before loading the image. This installed-
  root workflow runs on NARF and Linux with the stock GRUB custom.cfg hook.
- `cargo install --path build/cargo-narf` installs the optional source-tree
  frontend. `cargo narf pkg package` drives reproducible native package generation;
  both package/install commands expose the architecture, loader, and optional
  signing inputs; `cargo narf pkg install` delegates the resulting artifact to
  apt/dpkg, dnf/rpm, or pacman rather than writing `/boot` or the ESP directly.
- `narf-uefi install --sign-with-sbctl` explicitly opts an installation into
  the host's existing `sbctl` database key. That preference persists for
  package upgrades; `--no-sbctl-sign` removes it. The helper never creates or
  enrolls Secure Boot keys and refuses to publish an unsigned loader when
  firmware reports active Secure Boot.
- Kernel ELFs on both architectures carry a deterministic SHA-1 GNU build-ID;
  linker symbols `__build_id_note_start` and `__build_id_note_end` delimit the
  retained note for `/sys/kernel/notes`.
- **Kernel symbol table (`/proc/kallsyms`).** Both linker scripts reserve a
  `KALLSYMS_RESERVE` (8 MiB) PROGBITS `.kallsyms` section in the read-only
  segment, bounded by `__kallsyms_start`/`__kallsyms_end`, and define Linux's
  image markers `_text` = `_stext` (start of `.text`, the lowest kernel-half
  symbol), `_etext`, `_sdata`/`_edata` (around `.data`) and `_end` (end of
  `.bss`). Every kernel link (`cargo narf build` / `run` / `test` ...) runs
  `kallsyms::patch` after the KASLR table: it reads the image's `.symtab`,
  keeps kernel-half text and data symbols with their `nm(1)` letters (dropping
  undefined, absolute, debugging, `$x`/`$d` mapping, `.L*` local and LLVM
  `anon.*` constants, as `scripts/mksysmap` does), demangles Rust names to the
  `nm -C` form, truncates names to 511 bytes, and writes the
  `narf-kallsyms` table (offsets from `_text`, deduplicated front-coded names,
  Linux's best-pair token compression) into the reservation, zero-filling the
  rest. Filling a fixed reservation moves no address, so one link reaches what
  Linux's multi-pass `link-vmlinux.sh` does; the table holds no absolute
  address and needs no KASLR relocation. A table larger than the reservation
  fails the build. Measured: 4.4 MiB for the x86_64 `cargo narf test test` image
  (384k symbols, 89k distinct names, 39 MB of names), 2.4 MiB for a native
  x86_64 release image (195k symbols), 4.0 MiB for aarch64 release.
- `cargo narf build kallsyms ELF [--patch] [--print-slide OFFSET]` reports the
  table an image would carry, patches it, or prints the patched table in
  `/proc/kallsyms` format with every address moved by `OFFSET` (the panic
  report's `Kernel Offset:`), for symbolising a capture offline. The boot log
  no longer prints the KASLR slide; only panic and fatal-exception reports do
  (`memory/` §3, `narf_memory::kaslr::KernelOffset`).
- The x86_64 ELF uses a 256 MiB physical load base for both PVH and
  Multiboot2. The complete load span includes `.bss`; it must avoid firmware
  reservations, not just place the entry point in free RAM. In particular,
  the Gigabyte B650I AORUS ULTRA reserves `[0x099ff000, 0x0a000000)`, which
  a production image at the former 32 MiB base overlapped. The fixed base
  also clears Secure Boot OVMF's low ACPI NVS/SMM reservations; it does not
  guarantee compatibility with every physical memory map.
- Workspace: single Cargo workspace so Global LTO spans everything.

## 4. Invariants & safety properties

- Release builds must use `lto = "fat"` across the whole workspace.
- `panic = "abort"`; no unwinding in the kernel.
- Reproducibility: identical inputs produce identical binaries
  (`-Z remap-path-prefix`, `SOURCE_DATE_EPOCH`).
- CI keeps Cargo target directories job-local and shares content-addressed
  rustc outputs through `sccache`. Cargo incremental compilation is disabled
  while the wrapper is active; registry and git sources are cached separately.
  This avoids restoring large immutable target snapshots across jobs while
  still reusing objects whose source, target, toolchain, features, and flags
  match. The `sccache` server runs for the whole job (`SCCACHE_IDLE_TIMEOUT=0`):
  one that quits while large crates compile makes its clients compile them a
  second time.
- **Fat LTO + domain switches is a correctness hazard.** With whole-
  program LTO, LLVM sees the inline asm / intrinsic that writes PKRS
  (x86_64) or `SCTLR_EL1.TCF` (aarch64) as just another memory-barrier-
  less operation. It is free to sink a load across the write or hoist
  a store past it, silently observing the wrong domain's rights at
  the wrong time. This must be prevented at the source level — LTO
  flags alone cannot fix it.
- **Every domain-switch intrinsic is wrapped in an `asm!` block with
  the `"memory"` clobber** *plus* an explicit
  `core::sync::atomic::compiler_fence(Ordering::SeqCst)` before and
  after. The `"memory"` clobber alone is insufficient under fat LTO
  because LLVM can still hoist / sink pure-register operations around
  the asm block when it proves they do not touch memory — but it
  cannot prove that about a post-domain-switch load, because the
  *meaning* of the load changed. The double-fence discipline is what
  tells LLVM that correctness depends on no reorder.
- **Any inline asm that the codegen could plausibly reorder around** —
  TLB invalidations (`INVLPG`, `DSB ISHST`), cache maintenance (`CLFLUSHOPT`,
  `DC CVAC`), MMIO writes to doorbell pages, `WRMSR` to security-
  relevant MSRs (PKRS, CR3, TCR_ELx) — uses the same discipline.
  `arch/` owns the wrapper functions; callers must not reach around
  to raw asm.
- **`build/` emits the required CPU-feature flags to rustc** so the
  above intrinsics are even available. PKS requires
  `-C target-feature=+pks` (gated behind a nightly feature); MTE
  requires `+mte`. Missing flags produce a compile-time error in
  `arch/` wrappers rather than silent emit-nothing behaviour.

## 5. Architecture notes

### x86_64
- Target: `x86_64-unknown-none`.
- Linker script places kernel at `-2GiB` (kernel high-half).
- Bootloader: native EFI for x86 packages; Limine for existing media; Multiboot2 handoff supported.

### aarch64
- Kernel target: `aarch64-unknown-none`; EFI loader target:
  `aarch64-unknown-uefi`.
- CPU baseline is a board axis (`cargo narf --board`), separate
  from the target triple: `generic` (default) builds with
  `-C target-feature=+lse` (ARMv8.1 LSE atomics); `raspi4b`
  (Raspberry Pi 4, Cortex-A72, ARMv8.0) builds the same target
  with `-lse`, so compiler atomics lower to LL/SC loops and
  `cfg(target_feature = "lse")` fallbacks are selected. Every
  other aarch64 target is unchanged. `.cargo/config.toml`
  carries the generic baseline only; the Pi build exists solely
  through `cargo narf --arch=aarch64 --board=raspi4b` (kernel
  and `.ko` modules alike). `cargo narf test boot-smoke
  --arch=aarch64 --board=raspi4b` additionally boots that build
  on QEMU's `raspi4b` machine: the ELF is flattened to the raw
  arm64 `Image` the board loads, the DTB comes from
  `NARF_RASPI4B_DTB` (QEMU generates none for this machine; CI
  fetches the pinned firmware `bcm2711-rpi-4-b.dtb`), and the
  verdict is marker-based (Stage 1 banner + 4 CPUs online)
  because the board has no PSCI power-off. Early boot only —
  no SD/rootfs, network, or power-off coverage. `panther`
  (Pixel 7, GS201, #5675) keeps the generic `+lse` baseline and
  instead links at `0x8008_0000` for DRAM at `0x8000_0000`
  (linker defsyms + `cfg(narf_board_panther)`, own target
  directory, physical relocation off). Non-debug panther
  builds select the `[profile.panther]` size profile
  (opt-level "z", inheriting release otherwise; rtw/gpu at
  opt-level 2, where "z" OOM-kills rustc) and
  right-sized KASLR-reloc/kallsyms reserves (2 MiB / 9 MiB
  linker defsyms, `--icf=safe`),
  because the Android boot partition is a hard 64 MiB ceiling
  the release profile does not fit; generic/raspi4b are
  unchanged. `cargo narf build android-boot-image` packs that
  build (default `--config panther`: every non-GS201
  selectable driver out) or a named raw Image into an Android
  boot image header v4 with an LZ4-legacy kernel (hash-chain
  match search in the packer) and a self-signed AVB hash
  footer for the unlocked `fastboot boot` path. See
  `docs/PIXEL7_PANTHER.md`.
- Linker script places kernel per platform (QEMU virt at `0x4008_0000`,
  panther at `0x8008_0000`).
- Bootloader: U-Boot/direct FDT or the AA64 removable-media EFI loader;
  devicetree consumed by `boot/`.

## 6. Dependencies

- **Consumes:** nothing inside NARF.
- **Provides to:** everything; `cargo narf` is the entry point for every other
  subsystem's tests.

## 7. Stage assignment

Stage 1; extended each stage as new targets/tests appear.

## 8. Resolved decisions

### 8.1 Toolchain pinning (resolved)

**Decision:** **pin a specific nightly per kernel release**,
recorded in `rust-toolchain.toml`. Bumps happen at
each minor kernel release after CI validates the new
toolchain.

Rolling pin was rejected because nightly Rust changes can
introduce miscompiles on `unsafe` code paths (the kernel's
asm wrappers historically have caught nightly regressions).
A pinned toolchain means CI is reproducible and historical
builds remain buildable.

The pin file plus the `Cargo.lock` plus the `narf.toml` give
a fully-reproducible build from any commit.

### 8.2 Linker selection (resolved)

**Decision:** **`lld` from `llvm-tools-preview` (Rust-bundled)
as primary**, with `mold` as an opt-in for faster local dev
builds.

`lld` is what `cargo` resolves to with `-Z linker-flavor=lld`
on bare-metal targets; it handles all the relocations the
kernel uses (PIE for the loadable-driver path,
section-merging for the `narf.tests` distributed slice).

`mold` is faster for incremental dev builds but doesn't
handle aarch64 PIE relocations as completely as `lld` at the
versions we target. `mold` is allowed via `narf.build.linker=mold`
but CI uses `lld`.

`cargo-binutils` is rejected (deprecated in favour of
`llvm-tools-preview`).

### 8.3 FDO / BOLT (resolved)

**Decision:** **post-Stage-4 work, behind a build flag**.

Profile-guided optimisation flow:
1. Build a profiling kernel with `narf.build.profile_gen=1`.
2. Run the verification benchmark suite to gather profiles.
3. Build a release kernel with `narf.build.profile_use=<dir>`.
4. Optionally apply `bolt` to re-order hot functions for
   I-cache locality.

Each step is invocable from `cargo narf`. Stage 5 deliverable.

For v1.0 we ship without FDO/BOLT — the perf gain is nice
but not load-bearing. The mechanism is designed so it can
be turned on later without refactoring.

### 8.4 LTO reorder-hazard audit gate (resolved)

**Decision:** **mandatory CI gate** that statically verifies
`compiler_fence` wrappers are the only path to:

- PKRS write (`WRMSR IA32_PKRS`).
- TCF / GCR write on aarch64.
- CR3 write.
- TLB invalidation (`INVLPG`, `TLBI`).

Implementation: a post-link pass that walks the linked
kernel ELF, finds every `wrmsr` / `mrs` / `invlpg` /
`tlbi` instruction, and verifies it's bracketed by
`compiler_fence` wrapper functions exported from `narf-arch`.
Any direct emission outside the wrappers fails CI.

The gate is a small Rust binary in `cargo narf check-fence-discipline`,
run on every PR. Cost: ~5 seconds on a release-mode kernel.

This pays off every release: it catches the "developer
inlined a raw asm! to PKRS for one weird edge case"
class of regression at PR time, not at deploy time.

## 9. ABI versioning

`build/`'s outputs (the kernel ELF, the `.narfmod` artefacts,
the manifest format) define the on-disk ABI. The container
formats are versioned per their respective specs:

- Kernel ELF format: standard ELF + NARF note types
  (per `observability/spec` §8.4).
- `.narfmod`: per `drivers/spec` §5.
- `narf.toml` (workspace manifest): per `drivers/spec` §6.

`build/` itself doesn't have an exported ABI surface — it's a
build-time tool. Reproducible builds are the "ABI" guarantee:
two builds of the same commit + toolchain produce
byte-identical outputs.

## 10. Open questions

(none — all v0.2 questions resolved in §8)

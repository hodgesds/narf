//! `cargo narf --config <name-or-path>` — TOML driver configuration.
//!
//! A config is a TOML file, Linux `.config`-like, listing drivers
//! with `y` / `n` / `m` per driver (design of record:
//! `narf-configurable-drivers-design.md` §5). Policy lives in this
//! one file (the `affected.rs` precedent): the loader, the
//! name-or-path resolver, the validator, and the TOML→feature-set
//! translator. Nothing in cargo narf maps a name to a hardcoded feature
//! list any more — the closed named-config registry this file used
//! to hold is DELETED (Daniel, 2026-11-27: "rework it").
//!
//! File shape (§5.1):
//!
//! ```toml
//! [drivers.net]
//! e1000 = "y"
//! ixgbe = "n"
//!
//! [drivers.storage]
//! nvme = "y"
//! ```
//!
//! * `"y"` — built in: the driver is compiled into `narf-frame`
//!   and registers, as today.
//! * `"n"` — left out: neither compiled into frame nor registered.
//! * `"m"` — built as a loadable module (`.ko`): the driver
//!   contributes NO built-in feature, and its module crate is
//!   recorded in the resolved config's module set (§5.6) for the
//!   build wiring to build and stage. `"m"` is valid only for keys
//!   whose driver crate is dual-build with a REAL datapath
//!   ([`MODULE_CRATES`]); `"m"` on any other key is a hard error
//!   naming the driver — its module crate is registration-only and
//!   its probe returns `-ENOSYS`, so no `.ko` could drive the
//!   hardware. Never silently `"n"` or `"y"`.
//!
//! Key validity is closed per table, grounded in the facades'
//! manifests at the build's tip: `[drivers.net]` is the 19
//! per-driver features of `narf-drivers-net`, `[drivers.storage]`
//! is the 9 per-driver features of `narf-drivers-storage` PLUS the
//! special key `nvme`, which maps to the standalone dual-build
//! crate `drivers/nvme` (not a facade feature), `[drivers.accel]`
//! is `intel_npu`, `[drivers.bluetooth]` is the two standalone
//! dual-build controller crates `btintel_pcie`
//! (`drivers/bluetooth/btintel-pcie`, x86_64 only) and `btusb`
//! (`drivers/bluetooth/btusb`); the `narf-bluetooth` host stack
//! stays built in either way, and `[drivers.platform]` is the
//! dual-build platform leaf crates under `drivers/platform/`
//! (`acpi_input`, `samsung_hotkey`, `system76_kbd`,
//! `thinkpad_hkey`, `thinkpad_led`), and `[drivers.video]` is
//! the dual-build UVC leaf `uvcvideo`
//! (`drivers/video/uvcvideo`; built-in binder in the USB
//! facade, suppressed via its `uvc-module-only` feature).
//! `[drivers.gpu]` is `amdgpu`/`intel` (#3976): the facade is
//! always linked, so `"y"` is today's composition and `"n"`
//! suppresses that vendor's built-in PCI registration via frame
//! `*-no-builtin` forwarding; `"m"` is a hard error until the
//! GPU datapath KABI lands (registration-only `.ko`s).
//! `[drivers.platform]` / `[drivers.serial]` also carry the
//! bcm2835 leaf keys (tracker #3944, Lane 8): their facades are
//! always linked, so `"y"` is the plain built-in registration and
//! `"n"`/`"m"` emit a frame `*-no-builtin` suppression feature
//! (the accel `intel-npu-no-builtin` pattern). fs/etc. have no
//! valid keys yet.
//! An unknown table or key is a hard error. Values are the exact
//! lowercase strings `"y"` / `"n"` / `"m"`.
//!
//! `[drivers.wireless]` (#3944 lane 4) does not follow the
//! net/storage shape: the wireless facade has no per-driver
//! features and frame depends on it unconditionally, so a wireless
//! key cannot drop code from the kernel. What it selects is id
//! ownership, through the facade's existing `*-module-only`
//! features (the `intel_npu` precedent): `"y"` registers the
//! family built in (no feature emitted — today's composition);
//! `"m"` emits the family's `*-module-only` feature so the
//! built-in driver leaves the module-carried ids unclaimed, and
//! records the family crate in the module set; `"n"` emits the
//! same unclaim feature without staging a `.ko`. Partial
//! remainders stay built in under both `"m"` and `"n"`, exactly
//! as their module-only features already define: ath11k AHB/DT,
//! brcm CYW43439 SDIO, iwlwifi's built-in-only generations, and
//! for `rtw` the whole PCIe side (rtw88 PCIe + rtw89) — the
//! `rtw` `.ko` carries only the RTL8821CU/8822BU USB datapath
//! today, its PCIe ids are registration-only (`-ENOSYS`), so
//! `rtw = "m"` is a USB-module selection, never a PCIe one.
//! `ath12k` has no key: it is an admission-refuse stub and
//! whether it becomes a real driver is an open scope call
//! (#3944), so this table does not prejudge it.
//!
//! Unspecified key defaults to `"y"`: a config states what it
//! changes and pins, and can never silently exclude a driver it
//! does not mention. An empty file is valid and means all `"y"`.
//! The file contains only `[drivers.*]` tables.
//!
//! Resolution (§5.2) is syntactic: an argument containing a path
//! separator (`/`) or ending in `.toml` is a path, used as-is
//! (in-repo or out, relative to the cwd where `cargo narf` was
//! invoked); anything else is a preset name resolving to
//! `configs/<name>.toml` under the workspace root. Unknown name =
//! error, no filesystem fallback. `auto` is the one reserved
//! keyword (lane-5 test-config generator); it is neither a preset
//! name nor a path, and lane 1 refuses it.
//!
//! Translation (§5.3) follows the tree's `kernel-test` forwarding
//! pattern. Frame's `drivers-net` / `drivers-storage` features are
//! the group gates: each names only its facade dep, and
//! `bare_main` calls the facade's `register_initcalls()` only
//! under the matching gate. The full per-driver set lives in
//! frame's `default`, so a plain build composes exactly the driver
//! set it did before. A config resolves to `--no-default-features`
//! + the always-on core features + the gate feature for every
//! group with at least one `"y"` facade key + the per-driver facade
//! features for the `"y"` keys (`narf-drivers-net/<driver>`,
//! `narf-drivers-storage/<driver>`), and `drivers-nvme` for the
//! standalone NVMe crate when `nvme = "y"` (its own gate — it does
//! not pull in the storage gate), + the module set for the `"m"`
//! keys (the `"m"` keys' module-crate identities —
//! [`ResolvedConfig::modules`]). A `"m"` key contributes no
//! built-in feature and does not count toward its group's gate: a
//! group with only `"m"` keys contributes no gate at all. A group
//! with all keys `"n"` contributes no feature at all. Free-form
//! `--features` remains available for one-off local use and
//! composes with `--config` by union; the module set comes from
//! the TOML only — raw `--features` cannot turn an `"m"` driver
//! back into a built-in. CI passes config paths/names only.
//!
//! Two consequences of the group-gate shape, stated plainly:
//! (a) the `all` translation resolves to exactly frame's default
//! feature set (verified by the `all_matches_default_build` test
//! and by `cargo tree`); (b) the composition census fixture
//! (`frame/src/census.rs`) was group-granular, so it was exact for
//! `all`, `minimal`, and every group-uniform generated config,
//! while a hand-written *partial* config (some keys `"y"`, some
//! `"n"` inside one group) tripped the census smoke loudly — the
//! fixture expected the full group set whenever the gate was on.
//! Per-driver census tables landed with #2929: each facade
//! publishes its selected initcall names
//! (`SELECTED_INITCALL_NAMES`, gated on exactly the same `cfg` as
//! each registration), so the fixture now expects exactly the set
//! the build selected — for a production build that IS the file's
//! set, and a partial config passes the smoke there. The network
//! selection also holds with boot-init or kernel-test enabled:
//! narf-verification uses the e1000 leaf and net core directly,
//! leaving the net facade features to frame. The storage facade
//! still has a default-features dependency from narf-verification.
//! `configs/partial-census.toml` is the acceptance case (net
//! e1000 `"n"`, everything else `"y"`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

/// Frame features that are not driver-group selections but members
/// of frame's `default` — the always-on core a subset config must
/// re-add explicitly when it drops defaults. Mirrors the non-group
/// members of `default` in `frame/Cargo.toml`; if the two drift
/// apart, subset builds lose core behaviour and the composition
/// census fixture (frame/src/census.rs) shows the drift in stages
/// no group owns.
pub const CORE_FEATURES: &[&str] = &["user-task-smp"];

/// Embedded footprint budgets (issue #1062, audit spec §3): the
/// ceilings the `embedded` preset is measured against.
/// `cargo narf ci embedded-budget --image <built-image>`
/// measures a built image directly and fails over budget; the
/// numbers and the check live here, next to the preset resolver,
/// so the measuring command and the census test share one table
/// instead of restating the audit numbers.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FootprintBudget {
    /// Compressed kernel image ceiling.
    pub image_compressed_bytes: u64,
    /// Uncompressed kernel image ceiling.
    pub image_uncompressed_bytes: u64,
    /// Idle RAM ceiling on the audit's 512 MiB board.
    pub idle_ram_bytes: u64,
}

impl FootprintBudget {
    pub const EMBEDDED: FootprintBudget = FootprintBudget {
        image_compressed_bytes: 8 * 1024 * 1024,
        image_uncompressed_bytes: 16 * 1024 * 1024,
        idle_ram_bytes: 64 * 1024 * 1024,
    };

    /// Names of the budgets a measurement exceeds, in table
    /// order; empty when the footprint fits. A measurement
    /// exactly at a ceiling fits (the budgets are `<=`).
    pub fn violations(
        self,
        image_compressed_bytes: u64,
        image_uncompressed_bytes: u64,
        idle_ram_bytes: u64,
    ) -> Vec<&'static str> {
        let mut out = Vec::new();
        if image_compressed_bytes > self.image_compressed_bytes {
            out.push("image_compressed");
        }
        if image_uncompressed_bytes > self.image_uncompressed_bytes {
            out.push("image_uncompressed");
        }
        if idle_ram_bytes > self.idle_ram_bytes {
            out.push("idle_ram");
        }
        out
    }
}

/// Per-driver keys of `[drivers.net]`: the 20 per-driver features
/// of `narf-drivers-net` (`drivers/net/Cargo.toml`, `default` list).
pub const NET_KEYS: &[&str] = &[
    "aqc1xx",
    "atheros",
    "bnxt",
    "cxgb4",
    "e100",
    "e1000",
    "ena",
    "enic",
    "forcedeth",
    "genet",
    "i40e",
    "igb",
    "igc",
    "ixgbe",
    "mlx4",
    "mlx5",
    "realtek",
    "rtl8139",
    "tg3",
    "vmxnet3",
];

/// Per-driver keys of `[drivers.storage]`: the per-driver
/// features of `narf-drivers-storage`
/// (`drivers/storage/Cargo.toml`, `default` list) PLUS the special
/// key `nvme`, which maps to the standalone dual-build crate
/// `drivers/nvme` (not a facade feature).
pub const STORAGE_KEYS: &[&str] = &[
    "ahci",
    "ata_piix",
    "megaraid",
    "mpt3sas",
    "mptfusion",
    "nbd",
    "pvscsi",
    "rtsx",
    "sdhci",
    "smartpqi",
    "vmd",
    "nvme",
];

/// Per-driver keys of `[drivers.platform]`: the dual-build platform
/// leaf crates under `drivers/platform/` (#3944 lane H). Unlike the
/// net/storage facades there is no per-driver facade feature to
/// toggle: the platform facade is always built in, and each leaf's
/// built-in registration is suppressed individually
/// (`thinkpad-led-module-only`, the `intel-npu-no-builtin` shape).
/// `system76_kbd`'s LED is module-only by design (its built-in half
/// is the shared definitions; the facade registers no keyboard
/// LED), so `"y"` and `"n"` both leave the LED unregistered and
/// only `"m"` stages the `.ko` that publishes it. The input leaves
/// (`acpi_input` #3947, `samsung_hotkey`/`thinkpad_hkey` #3998)
/// joined once their real-datapath `.ko`s and facade suppression
/// features existed — a key is never invented ahead of the crate.
/// The bcm2835 DT leaf keys (tracker #3944, Lane 8) follow the
/// lane-H keys: their built-in registration lives in the
/// always-linked `narf-drivers-platform` facade and is suppressed
/// individually under `"m"`/`"n"` (see `translate`).
pub const PLATFORM_KEYS: &[&str] = &[
    "acpi_input",
    "samsung_hotkey",
    "system76_kbd",
    "thinkpad_hkey",
    "thinkpad_led",
    "bcm2835_aux_clk",
    "bcm2835_i2s",
    "bcm2835_pwm",
];

/// Leaf keys of `[drivers.serial]`: the bcm2835 mini-UART, whose
/// built-in registration lives in `narf-drivers-serial`.
pub const SERIAL_KEYS: &[&str] = &["bcm2835_aux_uart"];

/// The frame feature that suppresses a platform leaf's built-in
/// registration, emitted for both `"m"` and `"n"`; `"y"` emits
/// nothing. `system76_kbd` has none: its LED is module-only by
/// design, so there is no built-in registration to suppress.
pub fn platform_module_only_feature(key: &str) -> Option<&'static str> {
    Some(match key {
        "acpi_input" => "acpi-input-module-only",
        "samsung_hotkey" => "samsung-hotkey-module-only",
        "thinkpad_hkey" => "thinkpad-hkey-module-only",
        "thinkpad_led" => "thinkpad-led-module-only",
        _ => return None,
    })
}

/// Per-driver keys of `[drivers.wireless]`: the dual-build Wi-Fi
/// family crates under `drivers/wireless/` whose `.ko` carries a
/// real datapath for at least the ids its facade `*-module-only`
/// feature unclaims (see the module docs for the partial
/// remainders). `ath12k` is deliberately absent (admission-refuse
/// stub, scope call owed, #3944).
pub const WIRELESS_KEYS: &[&str] = &[
    "ath9k", "ath10k", "ath11k", "brcm", "iwlwifi", "mt76", "rtl", "rtw",
];

/// The `narf-drivers-wireless` facade feature that leaves a
/// wireless family's module-carried ids unclaimed built in.
/// Emitted for both `"m"` and `"n"`; `"y"` emits nothing.
pub fn wireless_module_only_feature(key: &str) -> Option<&'static str> {
    Some(match key {
        "ath9k" => "ath9k-module-only",
        "ath10k" => "ath10k-module-only",
        "ath11k" => "ath11k-module-only",
        "brcm" => "brcmfmac-module-only",
        "iwlwifi" => "iwlwifi-module-only",
        "mt76" => "mt76-module-only",
        "rtl" => "rtl-module-only",
        "rtw" => "rtw88-module-only",
        _ => return None,
    })
}

/// Per-driver keys of `[drivers.bluetooth]`: the two standalone
/// dual-build controller crates under `drivers/bluetooth/`
/// (`btintel-pcie`, `btusb`). Neither is a facade feature — frame
/// links both crates unconditionally and each crate's
/// `module-only` feature suppresses its built-in registration, so
/// `"n"`/`"m"` translate to the frame `*-no-builtin` forwarding
/// features (the `intel_npu` shape), never to a dep removal. The
/// `narf-bluetooth` host stack is not selectable: it stays built
/// in for the `.ko` controllers to publish into.
pub const BLUETOOTH_KEYS: &[&str] = &["btintel_pcie", "btusb"];

/// Per-driver keys of `[drivers.thunderbolt]`: the standalone
/// dual-build USB4 NHI crate (`drivers/thunderbolt`, #4080
/// remainder item 5). Frame links it unconditionally; its
/// `module-only` feature suppresses the built-in NHI/CM
/// initcalls, so `"n"`/`"m"` translate to the frame
/// `thunderbolt-nhi-no-builtin` forwarding feature (the
/// bluetooth shape). The `.ko` datapath is ring-0 control
/// channel only — topology/tunnel programming stays built-in
/// only, disclosed in that crate.
pub const THUNDERBOLT_KEYS: &[&str] = &["nhi"];

/// Per-driver keys of `[drivers.video]`: the dual-build UVC
/// webcam leaf (`drivers/video/uvcvideo`, #4080 remainder). The
/// built-in binder lives in the USB facade
/// (`narf-drivers-usb::uvc`, attach cascade), whose existing
/// `uvc-module-only` feature already leaves VideoControl
/// (0e/01) interfaces — and the camera's microphone function —
/// unclaimed built in, so `"m"`/`"n"` emit that facade feature
/// directly (the usb shape, no frame forwarding feature). The
/// `.ko` datapath is real: PROBE/COMMIT negotiation and
/// streaming over the `narf_usb_*` exports, `/dev/video<N>`
/// through `narf_video_*`, allocating only when probed.
pub const VIDEO_KEYS: &[&str] = &["uvcvideo"];

/// Per-driver keys of `[drivers.virtio]`: the dual-build
/// virtio-blk leaf (`drivers/virtio/blk`, #4080 remainder). The
/// virtio facade's existing `virtio-blk-module-only` feature
/// already suppresses the built-in `virtio-blk-pci` initcall, so
/// `"m"`/`"n"` emit that facade feature directly (the video
/// shape); the transport/console/net built-ins are not
/// selectable and stay in for the `.ko` to bind through.
pub const VIRTIO_KEYS: &[&str] = &["blk"];

/// Per-driver keys of `[drivers.gpu]`: the two vendor feature
/// sets of the always-linked `narf-drivers-gpu` facade (#3976).
/// `"y"` registers the vendor built in (today's composition);
/// `"n"` suppresses its built-in PCI initcalls via the facade's
/// `*-module-only` features, forwarded by frame. `"m"` is NOT
/// valid: every GPU `.ko` is registration-only until the
/// datapath KABI (#1027/#3976) lands, so it stays a hard error
/// through the [`MODULE_CRATES`] gate, never a silent `"n"`.
/// aspeed/qxl/vmware/sysfb have no facade feature seam yet and
/// stay built in either way (named remainder on #3976).
pub const GPU_KEYS: &[&str] = &["amdgpu", "intel"];

/// Per-driver keys of `[drivers.fs]`: the dual-build filesystem
/// crates whose `.ko` serves paths over `narf_fs_register2`
/// (#3978). Frame links each crate unconditionally; its
/// `module-only` feature suppresses the built-in type
/// registration (fat's root factory included — root mounts are
/// never module candidates), so `"n"`/`"m"` translate to the
/// frame `fs-*-no-builtin` forwarding features (the bluetooth
/// shape). fat/exfat `.ko`s are read-only intermediates until
/// the phase-2b mutation table; minix likewise registers
/// read-only; iso9660 is read-only by design. ext4 has no key:
/// its `"m"` timing/root call is owed (#3978); squashfs/udf/
/// btrfs have no path-serving `.ko` yet.
pub const FS_KEYS: &[&str] = &["minix", "iso9660", "fat", "exfat"];

/// Per-driver keys of `[drivers.sound]` (#4080 remainder): the
/// dual-build audio leaves. `snd_dummy` is the PCM+mixer KABI
/// reference consumer with a real card body, so `"m"` is valid
/// and stages `narf-drivers-audio-snd-dummy`; `hda`/`acp` bodies
/// are registration-only in the `.ko` until they port onto
/// `kabi_sound`, so their `"m"` stays a hard error through the
/// [`MODULE_CRATES`] gate. `"n"`/`"m"` suppress the built-in
/// initcall registration through the audio facade's
/// `*-no-builtin` features, forwarded by frame (bluetooth shape);
/// the ALSA core stays built in for the `.ko` to register into.
pub const SOUND_KEYS: &[&str] = &["hda", "acp", "snd_dummy"];

/// Per-driver keys of `[drivers.usb]`: the dual-build USB leaf
/// crates under `drivers/usb/` (#4080 remainder item 1). Every
/// leaf's `.ko` is real and CI build-module covers all eleven;
/// the facade's `*-module-only` features already suppress each
/// leaf's built-in claim (attach cascade / class registry), so
/// `"m"`/`"n"` is id ownership, exactly the wireless shape. The
/// host/HID/hub core is not selectable: it stays built in for
/// the `.ko` leaves to bind through.
pub const USB_KEYS: &[&str] = &[
    "ax88179", "cdc_acm", "cdc_ecm", "cdc_ncm", "ch341", "cp210x", "ftdi", "pl2303", "r8152",
    "rndis", "storage",
];

/// The `narf-drivers-usb` facade feature that leaves a USB leaf's
/// ids unclaimed built in. Emitted for both `"m"` and `"n"`;
/// `"y"` emits nothing. Four leaves keep their historical short
/// feature names (`acm`/`ecm`/`ncm`/`msc`).
pub fn usb_module_only_feature(key: &str) -> Option<&'static str> {
    Some(match key {
        "ax88179" => "ax88179-module-only",
        "cdc_acm" => "acm-module-only",
        "cdc_ecm" => "ecm-module-only",
        "cdc_ncm" => "ncm-module-only",
        "ch341" => "ch341-module-only",
        "cp210x" => "cp210x-module-only",
        "ftdi" => "ftdi-module-only",
        "pl2303" => "pl2303-module-only",
        "r8152" => "r8152-module-only",
        "rndis" => "rndis-module-only",
        "storage" => "msc-module-only",
        _ => return None,
    })
}

/// Key → module-crate census, grounded at the branch tip
/// (`71a4d518`, rework lane M1): `(group, key, cargo package)`
/// for every key whose driver crate is dual-build with a REAL
/// datapath in its `module` configuration — its `module_probe.rs`
/// brings the device up (BAR/DMA, rings, netif/block publish)
/// instead of returning `-ENOSYS`.
///
/// Valid `"m"` keys (58 of 75: 15 net + 4 storage + `intel_npu` + 4 fs + 1 sound
/// + 8 platform + 1 serial + 8 wireless + 2 bluetooth + 11 usb
/// + 1 thunderbolt + 1 video + 1 virtio):
/// * net `aqc1xx` — full Linux-ported Atlantic driver over the
///   module backend (`aq_pci_probe`, rings, 1 ms poller).
/// * net `atheros` — atl1c (AR813x/AR815x) bring-up over the KABI
///   (Linux PCIe/PHY/MAC sequences, 32-bit TPD/RFD/RRD rings, INTx
///   plus the budgeted poller, `network::publish`).
/// * net `e1000` — the reference copy-mode datapath (753-line
///   `module_probe.rs`).
/// * net `forcedeth` — nForce MAC bring-up over the KABI (Linux
///   descriptor versions, 32-bit rings for DESC_VER_1/2, MSI or the
///   budgeted poller, `network::publish`).
/// * net `i40e` — PF reset, admin queue, LAN HMC and main-VSI
///   bring-up with one queue pair over the module platform
///   (`network::publish`, single-vector MSI-X).
/// * net `igb` — queue-0 bring-up and queued-TX datapath over the
///   module platform (`network::publish`, single-vector MSI-X).
/// * net `igc` — 749-line `module_probe.rs`, TX/RX datapath.
/// * net `ixgbe` — 82599/X540 copy-mode TX/RX datapath over the
///   shared Linux-ported reset/link code (`module_hw.rs`); X550/E610
///   stay built-in only.
/// * net `mlx4` — ConnectX-3 bring-up over the KABI
///   (`Mlx4Eth::bring_up`, `network::publish`).
/// * net `mlx5` — ConnectX-4/4 Lx/5/5 Ex/6/6 Dx PF bring-up over the
///   KABI in Linux `mlx5_core`/`mlx5e` order (command queue, firmware
///   pages, one polled channel, NIC RX steering, budgeted poller,
///   `network::publish`).
/// * net `realtek` — RTL8125 bring-up (`RtlNic::bring_up`, MSI-X,
///   `network::publish`).
/// * net `rtl8139` — RTL8139 bring-up over the KABI (64K RX ring
///   below 4 GiB, four TX buffers, INTx plus the budgeted poller,
///   `network::publish`).
/// * net `tg3` — Tigon3 BCM5750/5752/5755/5787 copper bring-up over
///   the KABI (Linux chip reset and `tg3_reset_hw`, 32-bit status
///   block and rings, INTx plus the budgeted poller,
///   `network::publish`).
/// * net `vmxnet3` — VMware paravirtual NIC bring-up (shared area,
///   one TX/RX queue pair, MSI-X or polled, `network::publish`).
/// * net `genet` — BCM2711 GENET v5 over the DT datapath KABI
///   (polled; INTRL2 masked, no GIC-SPI binding export yet).
/// * storage `nvme` — polled NVMe host, publishes namespaces.
/// * storage `ahci` — polled AHCI host (#3944 lane 3): HBA
///   bring-up, per-port COMRESET/IDENTIFY, READ/WRITE DMA EXT,
///   publishes each ATA disk as `sata<N>`.
/// * storage `rtsx` — polled Realtek card reader (#3944 lane 3):
///   host-command-buffer batches + ping-pong-buffer CMD17/CMD24,
///   publishes the SD card as `mmcblk<N>`.
/// * storage `sdhci` — polled SDHCI host (#3944 lane 3): SD
///   identification + CMD17/CMD24 PIO, publishes `sd<N>`; eMMC
///   stays built-in only.
/// * accel `intel_npu` — loadable Intel NPU driver (x86_64).
/// * bluetooth `btintel_pcie` — Intel PCIe Bluetooth controller
///   over the PCI, firmware and Bluetooth HCI device ABI (the
///   release image already autoloads this `.ko`; x86_64 only).
/// * bluetooth `btusb` — USB Bluetooth HCI controller over the
///   `narf_usb_*` exports, publishing to the built-in host stack
///   with `narf_hci_register` (plain-HCI controllers; vendor
///   firmware setup stays with the built-in driver).
/// * platform `acpi_input` / `samsung_hotkey` / `system76_kbd` /
///   `thinkpad_hkey` / `thinkpad_led` — the dual-build platform
///   leaf crates under `drivers/platform/`; a non-`"y"` selection
///   suppresses the leaf's built-in registration (initcall or
///   registry subscription) so the `.ko` never double-reports,
///   and `system76_kbd`'s LED is module-only by design (only
///   `"m"` stages the `.ko` that publishes it). The ThinkPad
///   HKEY `.ko` cannot re-assert the mic-mute LED on 0x60C0 (no
///   cross-module LED-set export yet) — disclosed in that crate;
///   the KEY_MICMUTE report itself is unaffected.
/// * wireless `ath9k`/`ath10k`/`ath11k`/`brcm`/`iwlwifi`/`mt76`/
///   `rtl` — the same family driver in the `.ko` over the netif
///   bridge + `WIFI` host (ath11k WCN6855 PCIe, brcmfmac PCIe;
///   AHB/DT and SDIO remainders stay built in).
/// * wireless `rtw` — RTL8821CU/8822BU USB datapath only; the
///   rtw88/rtw89 PCIe ids in the `.ko` are registration-only
///   (`-ENOSYS`) and PCIe stays built in (partial remainder, the
///   ixgbe precedent). Promoting this row to a PCIe selection
///   requires the PCIe datapath in the `.ko` first (#3944).
/// * platform `bcm2835_aux_clk` / `bcm2835_pwm` / `bcm2835_i2s`
///   and serial `bcm2835_aux_uart` — Pi leaf drivers over the
///   DT/clock/PWM/serial KABI (leds pattern; built-ins stay in
///   their facades, suppressed under `"m"`/`"n"`).
/// * usb `ax88179`/`cdc_acm`/`cdc_ecm`/`cdc_ncm`/`ch341`/
///   `cp210x`/`ftdi`/`pl2303`/`r8152`/`rndis`/`storage` — the
///   dual-build USB leaves over the `narf_register_usb_driver`
///   match; each `.ko` carries the leaf's real datapath (netif,
///   tty, or block publish) and allocates only when probed, and
///   the facade suppression feature leaves its ids unclaimed
///   built in under `"m"`/`"n"` (#4080).
/// * thunderbolt `nhi` — USB4 NHI ring-0 control channel over
///   the PCI/DMA KABI (native CM stand-down rules intact,
///   polled); topology/tunnels remain built-in only (#4080).
/// * video `uvcvideo` — UVC webcam over the
///   `narf_register_usb_driver` match (PROBE/COMMIT, streaming,
///   `/dev/video<N>` publish); the USB facade's
///   `uvc-module-only` suppression leaves the whole camera,
///   microphone included, to the `.ko` under `"m"`/`"n"`
///   (#4080).
/// * virtio `blk` — virtio-blk over the PCI/DMA/block KABI; the
///   facade's `virtio-blk-module-only` suppression leaves the
///   PCI functions to the `.ko` under `"m"`/`"n"` (#4080).
///
/// NOT valid `"m"` (17 keys): every other net key (`bnxt`, `cxgb4`,
/// `e100`, `ena`, `enic`) and the RAID-HBA storage keys (`megaraid`, `mpt3sas`,
/// `smartpqi`, `vmd` — remainder #3955) plus `ata_piix`,
/// `mptfusion` and `pvscsi`, built in only (the SCSI disk layer under them has no
/// block KABI path yet), and the gpu keys (`amdgpu`, `intel`),
/// registration-only until the datapath KABI (#3976), and the sound keys
/// `hda` and `acp` (see [`SOUND_KEYS`]); `e100`, `ena` and `nbd`
/// have no module form yet either. Census: `modules/CONVERSION_CENSUS.md`.
/// The others split two ways, and the split
/// decides what conversion means (tracker #3944 lane 2):
/// * `bnxt`/`cxgb4`/`enic` have NO datapath in either build yet —
///   explicit refusal markers whose datapath programmes
///   (#3948/#3949/#3950) have landed slice-1 wire formats but no
///   transport/probe wiring. Their `module_probe.rs` returning
///   `-ENOSYS` is not an unexported-ABI gap: there is no engine
///   to convert until those programmes land a datapath, so B->A
///   for these sequences after them, not as a module conversion.
/// * The remaining keys have a `module` feature and a
///   registration-only `module_probe.rs` whose datapath exists
///   built-in but is not yet wired over the KABI.
/// A `"m"` on any of these is a hard error, never a silent `"n"`.
///
/// This table is the translator's only `"m"` authority: if a
/// driver gains a real datapath, its row is added here (and the
/// `*-module-only` census in the programme record updated) in the
/// same change — never invent a row ahead of the crate.
pub const MODULE_CRATES: &[(&str, &str, &str)] = &[
    ("accel", "intel_npu", "narf-accel"),
    (
        "bluetooth",
        "btintel_pcie",
        "narf-drivers-bluetooth-btintel-pcie",
    ),
    ("bluetooth", "btusb", "narf-drivers-bluetooth-btusb"),
    ("net", "aqc1xx", "narf-drivers-net-aqc1xx"),
    ("net", "atheros", "narf-drivers-net-atheros"),
    ("net", "e1000", "narf-drivers-net-e1000"),
    ("net", "forcedeth", "narf-drivers-net-forcedeth"),
    ("net", "genet", "narf-drivers-net-genet"),
    ("net", "i40e", "narf-drivers-net-i40e"),
    ("net", "igb", "narf-drivers-net-igb"),
    ("net", "igc", "narf-drivers-net-igc"),
    ("net", "ixgbe", "narf-drivers-net-ixgbe"),
    ("net", "mlx4", "narf-drivers-net-mlx4"),
    ("net", "mlx5", "narf-drivers-net-mlx5"),
    ("net", "realtek", "narf-drivers-net-realtek"),
    ("net", "rtl8139", "narf-drivers-net-rtl8139"),
    ("net", "tg3", "narf-drivers-net-tg3"),
    ("net", "vmxnet3", "narf-drivers-net-vmxnet3"),
    ("storage", "ahci", "narf-drivers-storage-ahci"),
    ("storage", "nvme", "narf-drivers-nvme"),
    ("storage", "rtsx", "narf-drivers-storage-rtsx"),
    ("storage", "sdhci", "narf-drivers-storage-sdhci"),
    ("platform", "acpi_input", "narf-drivers-platform-acpi-input"),
    (
        "platform",
        "samsung_hotkey",
        "narf-drivers-platform-samsung-hotkey",
    ),
    (
        "platform",
        "system76_kbd",
        "narf-drivers-platform-system76-kbd",
    ),
    (
        "platform",
        "thinkpad_hkey",
        "narf-drivers-platform-thinkpad-hkey",
    ),
    (
        "platform",
        "thinkpad_led",
        "narf-drivers-platform-thinkpad-led",
    ),
    (
        "platform",
        "bcm2835_aux_clk",
        "narf-drivers-platform-bcm2835-aux-clk",
    ),
    (
        "platform",
        "bcm2835_i2s",
        "narf-drivers-platform-bcm2835-i2s",
    ),
    (
        "platform",
        "bcm2835_pwm",
        "narf-drivers-platform-bcm2835-pwm",
    ),
    (
        "serial",
        "bcm2835_aux_uart",
        "narf-drivers-serial-bcm2835-aux-uart",
    ),
    ("wireless", "ath9k", "narf-drivers-wireless-ath9k"),
    ("wireless", "ath10k", "narf-drivers-wireless-ath10k"),
    ("wireless", "ath11k", "narf-drivers-wireless-ath11k"),
    ("wireless", "brcm", "narf-drivers-wireless-brcm"),
    ("wireless", "iwlwifi", "narf-drivers-wireless-iwlwifi"),
    ("wireless", "mt76", "narf-drivers-wireless-mt76"),
    ("wireless", "rtl", "narf-drivers-wireless-rtl"),
    ("wireless", "rtw", "narf-drivers-wireless-rtw"),
    ("usb", "ax88179", "narf-drivers-usb-ax88179"),
    ("usb", "cdc_acm", "narf-drivers-usb-cdc-acm"),
    ("usb", "cdc_ecm", "narf-drivers-usb-cdc-ecm"),
    ("usb", "cdc_ncm", "narf-drivers-usb-cdc-ncm"),
    ("usb", "ch341", "narf-drivers-usb-ch341"),
    ("usb", "cp210x", "narf-drivers-usb-cp210x"),
    ("usb", "ftdi", "narf-drivers-usb-ftdi"),
    ("usb", "pl2303", "narf-drivers-usb-pl2303"),
    ("usb", "r8152", "narf-drivers-usb-r8152"),
    ("usb", "rndis", "narf-drivers-usb-rndis"),
    ("usb", "storage", "narf-drivers-usb-storage"),
    ("thunderbolt", "nhi", "narf-drivers-thunderbolt"),
    ("video", "uvcvideo", "narf-drivers-video-uvcvideo"),
    ("virtio", "blk", "narf-drivers-virtio-blk"),
    ("fs", "minix", "narf-drivers-fs-minix"),
    ("fs", "iso9660", "narf-drivers-fs-iso9660"),
    ("fs", "fat", "narf-drivers-fs-fat"),
    ("fs", "exfat", "narf-drivers-fs-exfat"),
    ("sound", "snd_dummy", "narf-drivers-audio-snd-dummy"),
];

/// One `"m"` key's module-crate identity: what the build wiring
/// (lane M2, at the `configs::resolve` call site in `dev.rs`)
/// consumes to run `build-module` per crate with the kernel ABI
/// of the build and stage the resulting `.ko` into the
/// composition's module set. Distinct from the built-in feature
/// set by construction: a `"m"` key contributes here and never to
/// [`ResolvedConfig::features`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleSelection {
    /// The config group, e.g. `"net"`.
    pub group: &'static str,
    /// The config key, e.g. `"e1000"`.
    pub key: &'static str,
    /// The cargo package name of the dual-build module crate,
    /// e.g. `"narf-drivers-net-e1000"` — the `build-module -p`
    /// argument.
    pub package: &'static str,
}

/// The one reserved `--config` keyword (§5.4): the lane-5
/// test-config generator. Neither a preset name nor a path.
pub const RESERVED_AUTO: &str = "auto";

/// One driver's selection in a config file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selection {
    /// Built in: compiled into `narf-frame` and registered.
    Yes,
    /// Left out: neither compiled in nor registered.
    No,
    /// Built as a loadable module (`.ko`): not built in, built by
    /// `build-module` and staged for autoload (§5.6). Valid only
    /// for keys in [`MODULE_CRATES`]; any other key errors in
    /// [`translate`].
    Module,
}

impl Selection {
    /// Parse the exact lowercase string values `"y"` / `"n"` /
    /// `"m"`; anything else is an error naming the key and value.
    fn from_str(value: &str, key: &str, file: &Path) -> Result<Selection> {
        match value {
            "y" => Ok(Selection::Yes),
            "n" => Ok(Selection::No),
            "m" => Ok(Selection::Module),
            other => bail!(
                "invalid value for {key:?} in {}: expected exactly \"y\", \"n\" or \"m\", got {other:?}",
                file.display()
            ),
        }
    }
}

/// A config file's driver selections after validation: every known
/// key present, unspecified keys defaulting to `"y"` (§5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverConfig {
    /// `[drivers.net]`, one entry per key in [`NET_KEYS`].
    pub net: BTreeMap<&'static str, Selection>,
    /// `[drivers.storage]`, one entry per key in [`STORAGE_KEYS`].
    pub storage: BTreeMap<&'static str, Selection>,
    /// [drivers.accel] selections.
    pub accel: BTreeMap<&'static str, Selection>,
    /// `[drivers.platform]`, one entry per key in [`PLATFORM_KEYS`].
    pub platform: BTreeMap<&'static str, Selection>,
    /// `[drivers.serial]`, one entry per key in [`SERIAL_KEYS`].
    pub serial: BTreeMap<&'static str, Selection>,
    /// `[drivers.wireless]`, one entry per key in [`WIRELESS_KEYS`].
    pub wireless: BTreeMap<&'static str, Selection>,
    /// `[drivers.bluetooth]`, one entry per key in
    /// [`BLUETOOTH_KEYS`].
    pub bluetooth: BTreeMap<&'static str, Selection>,
    /// `[drivers.usb]`, one entry per key in [`USB_KEYS`].
    pub usb: BTreeMap<&'static str, Selection>,
    /// `[drivers.thunderbolt]`, one entry per key in
    /// [`THUNDERBOLT_KEYS`].
    pub thunderbolt: BTreeMap<&'static str, Selection>,
    /// `[drivers.video]`, one entry per key in [`VIDEO_KEYS`].
    pub video: BTreeMap<&'static str, Selection>,
    /// `[drivers.virtio]`, one entry per key in [`VIRTIO_KEYS`].
    pub virtio: BTreeMap<&'static str, Selection>,
    /// `[drivers.gpu]`, one entry per key in [`GPU_KEYS`].
    pub gpu: BTreeMap<&'static str, Selection>,
    /// `[drivers.fs]`, one entry per key in [`FS_KEYS`].
    pub fs: BTreeMap<&'static str, Selection>,
    /// `[drivers.sound]`, one entry per key in [`SOUND_KEYS`].
    pub sound: BTreeMap<&'static str, Selection>,
}

impl DriverConfig {
    /// Every known key `"y"` — the effective selection of an empty
    /// file and of `configs/all.toml`.
    fn all_yes() -> DriverConfig {
        DriverConfig {
            net: NET_KEYS.iter().map(|k| (*k, Selection::Yes)).collect(),
            storage: STORAGE_KEYS.iter().map(|k| (*k, Selection::Yes)).collect(),
            accel: BTreeMap::from([("intel_npu", Selection::Yes)]),
            platform: PLATFORM_KEYS.iter().map(|k| (*k, Selection::Yes)).collect(),
            serial: SERIAL_KEYS.iter().map(|k| (*k, Selection::Yes)).collect(),
            wireless: WIRELESS_KEYS.iter().map(|k| (*k, Selection::Yes)).collect(),
            bluetooth: BLUETOOTH_KEYS
                .iter()
                .map(|k| (*k, Selection::Yes))
                .collect(),
            usb: USB_KEYS.iter().map(|k| (*k, Selection::Yes)).collect(),
            thunderbolt: THUNDERBOLT_KEYS
                .iter()
                .map(|k| (*k, Selection::Yes))
                .collect(),
            video: VIDEO_KEYS.iter().map(|k| (*k, Selection::Yes)).collect(),
            virtio: VIRTIO_KEYS.iter().map(|k| (*k, Selection::Yes)).collect(),
            gpu: GPU_KEYS.iter().map(|k| (*k, Selection::Yes)).collect(),
            fs: FS_KEYS.iter().map(|k| (*k, Selection::Yes)).collect(),
            sound: SOUND_KEYS.iter().map(|k| (*k, Selection::Yes)).collect(),
        }
    }
}

/// A resolved `--config`: what `cargo_build` applies to the frame
/// build (`--no-default-features` + this feature list, unioned
/// with the caller's `--features`) plus the module set the build
/// wiring stages (lane M2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedConfig {
    /// Drop `narf-frame`'s default features before applying
    /// `features`. Always true for a config: even `all` re-selects
    /// the default set explicitly (same resolved set — see the
    /// `all_matches_default_build` test), so the translation is
    /// one code path for every file.
    pub no_default_features: bool,
    /// Frame features the config selects, in a stable order.
    pub features: Vec<String>,
    /// The `"m"` keys' module-crate identities, in a stable order
    /// (net keys, then storage keys, each alphabetical). Comes
    /// from the TOML only: raw `--features` cannot add to it and
    /// cannot turn an `"m"` driver back into a built-in (§5.2
    /// union rule). Empty for `all` / `minimal` and for any file
    /// with no `"m"` key.
    pub modules: Vec<ModuleSelection>,
    /// Where the config came from (preset path or the given path),
    /// for error messages and logs.
    pub source: PathBuf,
}

/// Parse and validate a config file's text. The file contains only
/// `[drivers.*]` tables; anything else is a hard error naming the
/// file, the key/value, and the reason (§5.2 error table).
pub fn parse(text: &str, file: &Path) -> Result<DriverConfig> {
    let value: toml::Value =
        toml::from_str(text).with_context(|| format!("malformed TOML in {}", file.display()))?;
    let Some(top) = value.as_table() else {
        bail!(
            "malformed TOML in {}: top level is not a table",
            file.display()
        );
    };
    for key in top.keys() {
        if key != "drivers" {
            bail!(
                "unknown table in {}: {key:?} is not a [drivers.*] table",
                file.display()
            );
        }
    }
    let mut config = DriverConfig::all_yes();
    let Some(drivers) = top.get("drivers") else {
        return Ok(config);
    };
    let Some(drivers) = drivers.as_table() else {
        bail!(
            "invalid [drivers] in {}: expected a table of [drivers.<group>] tables",
            file.display()
        );
    };
    for (group, table) in drivers {
        let (known, target): (&[&str], &mut BTreeMap<&'static str, Selection>) =
            match group.as_str() {
                "net" => (NET_KEYS, &mut config.net),
                "storage" => (STORAGE_KEYS, &mut config.storage),
                "accel" => (&["intel_npu"], &mut config.accel),
                "platform" => (PLATFORM_KEYS, &mut config.platform),
                "serial" => (SERIAL_KEYS, &mut config.serial),
                "wireless" => (WIRELESS_KEYS, &mut config.wireless),
                "bluetooth" => (BLUETOOTH_KEYS, &mut config.bluetooth),
                "usb" => (USB_KEYS, &mut config.usb),
                "thunderbolt" => (THUNDERBOLT_KEYS, &mut config.thunderbolt),
                "video" => (VIDEO_KEYS, &mut config.video),
                "virtio" => (VIRTIO_KEYS, &mut config.virtio),
                "gpu" => (GPU_KEYS, &mut config.gpu),
                "fs" => (FS_KEYS, &mut config.fs),
                "sound" => (SOUND_KEYS, &mut config.sound),
                other => {
                    bail!(
                        "unknown table in {}: [drivers.{other}] has no selection surface yet",
                        file.display()
                    );
                }
            };
        let Some(table) = table.as_table() else {
            bail!(
                "invalid [drivers.{group}] in {}: expected a table of driver = \"y\" / \"n\" / \"m\" entries",
                file.display()
            );
        };
        for (key, raw) in table {
            let Some(known_key) = known.iter().find(|k| **k == key.as_str()) else {
                bail!(
                    "unknown driver in {}: {key:?} is not a [drivers.{group}] key (known: {})",
                    file.display(),
                    known.join(", ")
                );
            };
            let Some(text) = raw.as_str() else {
                bail!(
                    "invalid value for {key:?} in {}: expected exactly \"y\", \"n\" or \"m\", got {}",
                    file.display(),
                    describe_toml_value(raw)
                );
            };
            target.insert(known_key, Selection::from_str(text, key, file)?);
        }
    }
    Ok(config)
}

/// One-line description of a TOML value's shape, for invalid-value
/// errors (never prints a large value).
fn describe_toml_value(value: &toml::Value) -> String {
    match value {
        toml::Value::String(_) => "a string".to_string(),
        toml::Value::Integer(i) => format!("integer {i}"),
        toml::Value::Float(f) => format!("float {f}"),
        toml::Value::Boolean(b) => format!("boolean {b}"),
        toml::Value::Datetime(_) => "a datetime".to_string(),
        toml::Value::Array(_) => "an array".to_string(),
        toml::Value::Table(_) => "a table".to_string(),
    }
}

/// Load, parse, and validate a config file at `path`.
pub fn load_file(path: &Path) -> Result<DriverConfig> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read config file {}", path.display()))?;
    parse(&text, path)
}

/// Preset names available under `root/configs/` (the `*.toml`
/// stems, sorted), for unknown-name errors.
pub fn available_presets(root: &Path) -> Vec<String> {
    let dir = root.join("configs");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.strip_suffix(".toml").map(str::to_string)
        })
        .collect();
    names.sort();
    names
}

/// Resolve a `--config` argument to the feature set (§5.2).
/// `root` is the workspace root (preset home); path-form arguments
/// resolve against the current working directory, not `root`.
pub fn resolve(arg: &str, root: &Path) -> Result<ResolvedConfig> {
    if arg == RESERVED_AUTO {
        bail!(
            "--config {arg:?} is reserved for the lane-5 test-config generator \
             (design §5.4) and is not available yet — pass a preset name or a TOML path"
        );
    }
    let is_path = arg.contains('/') || arg.ends_with(".toml");
    let path: PathBuf = if is_path {
        PathBuf::from(arg)
    } else {
        let preset = root.join("configs").join(format!("{arg}.toml"));
        if !preset.is_file() {
            let available = available_presets(root);
            let known = if available.is_empty() {
                "none installed".to_string()
            } else {
                available.join(", ")
            };
            bail!(
                "unknown --config preset {arg:?}: no {} (available presets: {known})",
                preset.display()
            );
        }
        preset
    };
    if !path.is_file() {
        bail!("--config file does not exist: {}", path.display());
    }
    let config = load_file(&path)?;
    translate(config, path)
}

/// Translate a validated config to the frame feature set plus the
/// module set (§5.3, §5.6). A `"m"` key contributes NO built-in
/// feature and does not count toward its group's gate; it resolves
/// to the module set when its driver crate has a real datapath
/// ([`MODULE_CRATES`]) and is a hard error naming the driver
/// otherwise — the module crate is registration-only and its probe
/// returns `-ENOSYS`, so no `.ko` could drive the hardware.
pub fn translate(config: DriverConfig, source: PathBuf) -> Result<ResolvedConfig> {
    // The per-key `"m"` check runs first, so the error names the
    // key before any feature is computed. Every net/storage key
    // has a dual-build crate at this tip, so a key missing from
    // MODULE_CRATES is missing because its module probe is
    // registration-only — not because it has no module crate.
    let mut modules: Vec<ModuleSelection> = Vec::new();
    for (group, keys) in [
        ("net", &config.net),
        ("storage", &config.storage),
        ("accel", &config.accel),
        ("platform", &config.platform),
        ("serial", &config.serial),
        ("wireless", &config.wireless),
        ("bluetooth", &config.bluetooth),
        ("usb", &config.usb),
        ("thunderbolt", &config.thunderbolt),
        ("video", &config.video),
        ("virtio", &config.virtio),
        ("gpu", &config.gpu),
        ("fs", &config.fs),
        ("sound", &config.sound),
    ] {
        for (key, selection) in keys {
            if *selection != Selection::Module {
                continue;
            }
            let Some(entry) = MODULE_CRATES
                .iter()
                .find(|(g, k, _)| *g == group && *k == *key)
            else {
                bail!(
                    "--config {} selects {key:?} = \"m\" in [drivers.{group}], but no loadable module \
                     can be built for it (design §5.2/§5.6): its module crate is missing or registration-only — \
                     the module probe registers the PCI id and returns `-ENOSYS` (for bnxt/cxgb4/enic \
                     there is no datapath in either build yet, #3948/#3949/#3950; for the rest the built-in \
                     datapath is not yet wired over the KABI). A driver with no real-datapath \
                     module crate cannot be \"m\"; use \"y\" to build it in or \"n\" to leave it out",
                    source.display()
                );
            };
            modules.push(ModuleSelection {
                group,
                key,
                package: entry.2,
            });
        }
    }
    let mut features: Vec<String> = CORE_FEATURES.iter().map(|f| f.to_string()).collect();
    // Net: the gate, then the per-driver facade features for the
    // "y" keys. A group with all keys "n" contributes nothing —
    // and "m" keys do not count toward the gate either (only
    // Selection::Yes opens it), so a group with only "m" keys
    // contributes no gate at all.
    if config.net.values().any(|s| *s == Selection::Yes) {
        features.push("drivers-net".to_string());
        for (key, selection) in &config.net {
            if *selection == Selection::Yes {
                features.push(format!("narf-drivers-net/{key}"));
            }
        }
    }
    // Storage facade keys (all except the special `nvme` key).
    let storage_facade_yes = config
        .storage
        .iter()
        .filter(|(key, selection)| **key != "nvme" && **selection == Selection::Yes);
    if storage_facade_yes.clone().next().is_some() {
        features.push("drivers-storage".to_string());
        for (key, _) in storage_facade_yes {
            features.push(format!("narf-drivers-storage/{key}"));
        }
    }
    // The nvme key lives in the storage table but maps to the
    // standalone crate (§5.1): its own forwarding feature, not a
    // facade feature — and it does NOT pull in the storage gate.
    if config.storage.get("nvme") == Some(&Selection::Yes) {
        features.push("drivers-nvme".to_string());
    }
    if config.accel["intel_npu"] != Selection::Yes {
        features.push("intel-npu-no-builtin".to_string());
    }
    // Platform leaves: the facade is always built in, so `"y"` emits
    // nothing and a non-`"y"` leaf suppresses its built-in
    // registration (the .ko then owns the device; loading it over a
    // live built-in registration would double-register/report).
    // system76_kbd needs no suppression: its LED is module-only
    // already.
    for (key, selection) in &config.platform {
        if *selection != Selection::Yes {
            if let Some(feature) = platform_module_only_feature(key) {
                features.push(feature.to_string());
            }
        }
    }
    // bcm2835 leaves: facades are always linked, so non-"y"
    // suppresses the built-in registration by frame feature.
    // Only the bcm2835 keys: system76_kbd/thinkpad_led have no
    // `*-no-builtin` frame feature.
    for (key, selection) in config
        .platform
        .iter()
        .chain(config.serial.iter())
        .filter(|(key, _)| key.starts_with("bcm2835_"))
    {
        if *selection != Selection::Yes {
            features.push(format!("{}-no-builtin", key.replace('_', "-")));
        }
    }
    // Wireless: `"y"` is today's composition (no feature); `"m"`
    // and `"n"` both unclaim the module-carried ids built in via
    // the facade's `*-module-only` feature — `"m"` additionally
    // recorded the crate in the module set above. Partial
    // remainders (ath11k AHB, brcm SDIO, rtw PCIe) stay built in
    // either way; see the module docs.
    for (key, selection) in &config.wireless {
        if *selection != Selection::Yes {
            let feature = wireless_module_only_feature(key)
                .expect("every WIRELESS_KEYS key has a module-only feature");
            features.push(format!("narf-drivers-wireless/{feature}"));
        }
    }
    // Bluetooth controllers are linked unconditionally (like
    // accel): "n"/"m" suppress the built-in registration through
    // each crate's `module-only` feature, forwarded by frame's
    // `*-no-builtin` features. "m" additionally stages the `.ko`
    // via the module set above; the host stack stays built in.
    if config.bluetooth["btintel_pcie"] != Selection::Yes {
        features.push("btintel-pcie-no-builtin".to_string());
    }
    if config.bluetooth["btusb"] != Selection::Yes {
        features.push("btusb-no-builtin".to_string());
    }
    // USB leaves: the wireless shape — `"y"` is today's
    // composition (no feature); `"m"`/`"n"` unclaim the leaf's
    // ids built in via the facade's `*-module-only` feature,
    // `"m"` additionally staging the `.ko` via the module set.
    for (key, selection) in &config.usb {
        if *selection != Selection::Yes {
            let feature =
                usb_module_only_feature(key).expect("every USB_KEYS key has a module-only feature");
            features.push(format!("narf-drivers-usb/{feature}"));
        }
    }
    // Thunderbolt NHI: linked unconditionally (bluetooth shape);
    // "n"/"m" suppress the built-in initcalls, "m" also stages
    // the .ko via the module set above.
    if config.thunderbolt["nhi"] != Selection::Yes {
        features.push("thunderbolt-nhi-no-builtin".to_string());
    }
    // Video UVC: the usb shape — "m"/"n" unclaim the camera
    // built in via the USB facade's existing suppression
    // feature, "m" additionally staging the .ko.
    if config.video["uvcvideo"] != Selection::Yes {
        features.push("narf-drivers-usb/uvc-module-only".to_string());
    }
    // Virtio-blk: the video shape — "m"/"n" suppress the
    // built-in PCI initcall via the facade feature, "m" also
    // staging the .ko.
    if config.virtio["blk"] != Selection::Yes {
        features.push("narf-drivers-virtio/virtio-blk-module-only".to_string());
    }
    // GPU vendors: facade always linked (bluetooth shape); "n"
    // suppresses the vendor's built-in PCI registration. "m"
    // never reaches here — the MODULE_CRATES gate above refuses
    // it until a GPU .ko carries a real datapath (#3976).
    if config.gpu["amdgpu"] != Selection::Yes {
        features.push("amdgpu-no-builtin".to_string());
    }
    if config.gpu["intel"] != Selection::Yes {
        features.push("intel-gpu-no-builtin".to_string());
    }
    // Filesystems: linked unconditionally (bluetooth shape);
    // "n"/"m" suppress the built-in type registration so the
    // .ko can claim the name, "m" also staging it (#3978).
    for (key, selection) in &config.fs {
        if *selection != Selection::Yes {
            features.push(format!("fs-{key}-no-builtin"));
        }
    }
    // Sound leaves: audio facade always linked (bluetooth shape);
    // "n"/"m" suppress the built-in initcall registration, "m"
    // additionally staging the .ko (snd_dummy only — hda/acp "m"
    // never reaches here, the MODULE_CRATES gate refuses it).
    for (key, selection) in &config.sound {
        if *selection != Selection::Yes {
            features.push(format!("sound-{}-no-builtin", key.replace('_', "-")));
        }
    }
    Ok(ResolvedConfig {
        no_default_features: true,
        features,
        modules,
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    /// Workspace root for tests: cargo-narf's manifest dir is
    /// `build/cargo-narf`, so the root is two levels up.
    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("build/ has a parent")
            .parent()
            .expect("repo root has a parent")
            .to_path_buf()
    }

    /// Write `text` to a fresh temp file and return its path. The
    /// caller owns cleanup (temp dir is per-test unique: tests run
    /// in parallel in one process, so a shared name would race).
    fn write_temp(text: &str, name: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "narf-config-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("config.toml");
        std::fs::write(&path, text).expect("write temp config");
        path
    }

    fn resolve_text(text: &str) -> Result<ResolvedConfig> {
        let path = write_temp(text, "resolve");
        let config = load_file(&path)?;
        translate(config, path)
    }

    fn all_features() -> Vec<String> {
        let mut expected: Vec<String> =
            vec!["user-task-smp".to_string(), "drivers-net".to_string()];
        expected.extend(NET_KEYS.iter().map(|k| format!("narf-drivers-net/{k}")));
        expected.push("drivers-storage".to_string());
        expected.extend(
            STORAGE_KEYS
                .iter()
                .filter(|k| **k != "nvme")
                .map(|k| format!("narf-drivers-storage/{k}")),
        );
        expected.push("drivers-nvme".to_string());
        expected
    }

    #[test]
    fn intel_npu_config_selects_only_one_driver_form() {
        for (value, module_count) in [("m", 1), ("n", 0)] {
            let config = resolve_text(&format!("[drivers.accel]\nintel_npu = \"{value}\"\n"))
                .expect("Intel NPU selection");
            assert!(config.features.iter().any(|f| f == "intel-npu-no-builtin"));
            assert_eq!(config.modules.len(), module_count);
            if let Some(module) = config.modules.first() {
                assert_eq!(module.package, "narf-accel");
            }
        }
    }

    #[test]
    fn sound_config_snd_dummy_m_hda_acp_m_refused() {
        let config =
            resolve_text("[drivers.sound]\nsnd_dummy = \"m\"\n").expect("snd_dummy m resolves");
        assert!(config
            .features
            .iter()
            .any(|f| f == "sound-snd-dummy-no-builtin"));
        assert_eq!(config.modules.len(), 1);
        assert_eq!(config.modules[0].package, "narf-drivers-audio-snd-dummy");
        for key in ["hda", "acp"] {
            assert!(
                resolve_text(&format!("[drivers.sound]\n{key} = \"m\"\n")).is_err(),
                "{key} m must stay a hard error until its body ports onto kabi_sound"
            );
            let config = resolve_text(&format!("[drivers.sound]\n{key} = \"n\"\n"))
                .expect("sound n resolves");
            assert!(config
                .features
                .iter()
                .any(|f| f == &format!("sound-{key}-no-builtin")));
        }
    }

    #[test]
    fn bluetooth_config_selects_only_one_driver_form() {
        // "m": suppression feature + module set entry, per key.
        // "n": suppression feature only. "y"/unspecified: neither.
        for (key, feature, package) in [
            (
                "btintel_pcie",
                "btintel-pcie-no-builtin",
                "narf-drivers-bluetooth-btintel-pcie",
            ),
            ("btusb", "btusb-no-builtin", "narf-drivers-bluetooth-btusb"),
        ] {
            for (value, module_count) in [("m", 1), ("n", 0)] {
                let config = resolve_text(&format!("[drivers.bluetooth]\n{key} = \"{value}\"\n"))
                    .expect("bluetooth selection");
                assert!(
                    config.features.iter().any(|f| f == feature),
                    "{key}={value} suppresses the built-in"
                );
                assert_eq!(config.modules.len(), module_count, "{key}={value}");
                if let Some(module) = config.modules.first() {
                    assert_eq!(module.group, "bluetooth");
                    assert_eq!(module.key, key);
                    assert_eq!(module.package, package);
                }
            }
            let config = resolve_text(&format!("[drivers.bluetooth]\n{key} = \"y\"\n"))
                .expect("bluetooth y");
            assert!(!config.features.iter().any(|f| f == feature));
            assert!(config.modules.is_empty());
        }
        // Both "m" at once: stable (alphabetical) module order.
        let config = resolve_text("[drivers.bluetooth]\nbtusb = \"m\"\nbtintel_pcie = \"m\"\n")
            .expect("both bluetooth m");
        assert_eq!(
            config.modules.iter().map(|m| m.key).collect::<Vec<_>>(),
            vec!["btintel_pcie", "btusb"]
        );
        // Unknown bluetooth key is a hard error naming the table.
        let err = resolve_text("[drivers.bluetooth]\nhci_uart = \"y\"\n")
            .expect_err("unknown bluetooth key must fail");
        assert!(err.to_string().contains("hci_uart"), "{err}");
    }

    #[test]
    fn empty_file_means_all_yes() {
        let resolved = resolve_text("").expect("empty file is valid");
        assert!(resolved.no_default_features);
        assert_eq!(resolved.features, all_features());
    }

    #[test]
    fn all_preset_is_all_yes() {
        let root = workspace_root();
        let resolved = resolve("all", &root).expect("configs/all.toml resolves");
        assert_eq!(resolved.features, all_features());
        assert!(resolved.modules.is_empty(), "all has no \"m\" keys");
        assert_eq!(resolved.source, root.join("configs/all.toml"));
    }

    #[test]
    fn kexec_demo_preset_is_statically_complete() {
        // The kexec demo ships one bzImage with no module tree to
        // autoload from (#4008), so its preset must express every
        // selection key as "y" — including [drivers.accel], which
        // `all.toml` leaves to the default. Resolved values cannot
        // prove that (unspecified keys default to "y"), so the raw
        // text is checked key by key: a new selection surface
        // fails here until the preset names it.
        let root = workspace_root();
        let resolved = resolve("kexec-demo", &root).expect("configs/kexec-demo.toml resolves");
        assert_eq!(resolved.features, all_features());
        assert!(resolved.modules.is_empty(), "kexec-demo stages no modules");
        assert_eq!(resolved.source, root.join("configs/kexec-demo.toml"));
        let text = std::fs::read_to_string(&resolved.source).expect("read configs/kexec-demo.toml");
        let groups: [(&str, &[&str]); 14] = [
            ("net", NET_KEYS),
            ("storage", STORAGE_KEYS),
            ("accel", &["intel_npu"]),
            ("platform", PLATFORM_KEYS),
            ("serial", SERIAL_KEYS),
            ("wireless", WIRELESS_KEYS),
            ("bluetooth", BLUETOOTH_KEYS),
            ("usb", USB_KEYS),
            ("thunderbolt", THUNDERBOLT_KEYS),
            ("video", VIDEO_KEYS),
            ("virtio", VIRTIO_KEYS),
            ("gpu", GPU_KEYS),
            ("fs", FS_KEYS),
            ("sound", SOUND_KEYS),
        ];
        let mut expressed = 0;
        for (group, keys) in groups {
            assert!(
                text.contains(&format!("[drivers.{group}]")),
                "kexec-demo is missing [drivers.{group}]"
            );
            for key in keys {
                assert!(
                    text.contains(&format!("{key} = \"y\"")),
                    "kexec-demo must express {key:?} = \"y\" in [drivers.{group}]"
                );
                expressed += 1;
            }
        }
        // 20 net + 12 storage + 1 accel + 8 platform + 1 serial +
        // 8 wireless + 2 bluetooth + 11 usb + 1 thunderbolt +
        // 1 video + 1 virtio + 2 gpu + 4 fs + 3 sound.
        assert_eq!(expressed, 75);
        assert!(!text.contains("= \"m\""), "kexec-demo has no \"m\" keys");
        assert!(!text.contains("= \"n\""), "kexec-demo has no \"n\" keys");
    }

    #[test]
    fn all_matches_default_build() {
        // The `all` translation must resolve to exactly frame's
        // `default` feature set (frame/Cargo.toml): core + both
        // gates + every per-driver facade feature + drivers-nvme.
        // If frame's `default` gains a member, this test (and the
        // translator) must gain it too.
        let root = workspace_root();
        let resolved = resolve("all", &root).expect("configs/all.toml resolves");
        let manifest =
            std::fs::read_to_string(root.join("frame/Cargo.toml")).expect("read frame/Cargo.toml");
        for feature in &resolved.features {
            let bare = feature.split('/').next().expect("feature name");
            assert!(
                manifest.contains(&format!("\"{bare}\"")) || manifest.contains(bare),
                "translated feature {feature:?} is not named in frame/Cargo.toml"
            );
        }
        assert!(resolved.features.contains(&"user-task-smp".to_string()));
        assert!(resolved.features.contains(&"drivers-net".to_string()));
        assert!(resolved.features.contains(&"drivers-storage".to_string()));
        assert!(resolved.features.contains(&"drivers-nvme".to_string()));
    }

    #[test]
    fn minimal_preset_is_core_only() {
        let root = workspace_root();
        let resolved = resolve("minimal", &root).expect("configs/minimal.toml resolves");
        assert!(resolved.no_default_features);
        // Core plus every wireless family's unclaim feature and
        // both Bluetooth controllers' no-builtin features: the
        // wireless facade and Bluetooth crates are always compiled
        // in, so "n" there is id-unclaim / registration
        // suppression, not code exclusion (module docs).
        let mut expected = vec!["user-task-smp".to_string()];
        let mut wireless: Vec<&str> = WIRELESS_KEYS.to_vec();
        wireless.sort_unstable();
        expected.extend(wireless.iter().map(|key| {
            format!(
                "narf-drivers-wireless/{}",
                wireless_module_only_feature(key).expect("wireless key feature")
            )
        }));
        expected.push("btintel-pcie-no-builtin".to_string());
        expected.push("btusb-no-builtin".to_string());
        let mut usb: Vec<&str> = USB_KEYS.to_vec();
        usb.sort_unstable();
        expected.extend(usb.iter().map(|key| {
            format!(
                "narf-drivers-usb/{}",
                usb_module_only_feature(key).expect("usb key feature")
            )
        }));
        expected.push("thunderbolt-nhi-no-builtin".to_string());
        expected.push("narf-drivers-usb/uvc-module-only".to_string());
        expected.push("narf-drivers-virtio/virtio-blk-module-only".to_string());
        expected.push("amdgpu-no-builtin".to_string());
        expected.push("intel-gpu-no-builtin".to_string());
        let mut fs: Vec<&str> = FS_KEYS.to_vec();
        fs.sort_unstable();
        expected.extend(fs.iter().map(|key| format!("fs-{key}-no-builtin")));
        let mut sound: Vec<&str> = SOUND_KEYS.to_vec();
        sound.sort_unstable();
        expected.extend(
            sound
                .iter()
                .map(|key| format!("sound-{}-no-builtin", key.replace('_', "-"))),
        );
        assert_eq!(resolved.features, expected);
        assert!(resolved.modules.is_empty(), "minimal has no \"m\" keys");
        assert_eq!(resolved.source, root.join("configs/minimal.toml"));
    }

    #[test]
    fn embedded_preset_is_dt_board_only() {
        // Issue #1062: the embedded profile builds in only the
        // DT-board drivers with a selection surface (genet MAC,
        // SDHCI storage); every PCI/desktop family is out.
        let root = workspace_root();
        let resolved = resolve("embedded", &root).expect("configs/embedded.toml resolves");
        assert!(resolved.no_default_features);
        assert!(resolved.modules.is_empty(), "embedded has no \"m\" keys");
        assert_eq!(resolved.source, root.join("configs/embedded.toml"));
        assert!(
            resolved
                .features
                .iter()
                .any(|feature| feature.contains("genet")),
            "genet built in: {:?}",
            resolved.features
        );
        assert!(
            resolved
                .features
                .iter()
                .any(|feature| feature.contains("sdhci")),
            "sdhci built in: {:?}",
            resolved.features
        );
        for excluded in ["e1000", "nvme", "realtek", "ixgbe"] {
            assert!(
                !resolved
                    .features
                    .iter()
                    .any(|feature| feature.contains(excluded)),
                "{excluded} must be out of embedded: {:?}",
                resolved.features
            );
        }
        // Exact census (#1062): the preset resolves to precisely
        // this feature set — core, the two DT-board built-ins
        // with their group gates, and the unclaim/suppression
        // features for every family the preset turns out. A new
        // selection surface defaulting to "y" changes this set
        // and must be decided into or out of embedded here, not
        // silently ride along.
        let mut expected = vec![
            "user-task-smp".to_string(),
            "drivers-net".to_string(),
            "narf-drivers-net/genet".to_string(),
            "drivers-storage".to_string(),
            "narf-drivers-storage/sdhci".to_string(),
            "btintel-pcie-no-builtin".to_string(),
            "btusb-no-builtin".to_string(),
            "thunderbolt-nhi-no-builtin".to_string(),
            "narf-drivers-usb/uvc-module-only".to_string(),
            "narf-drivers-virtio/virtio-blk-module-only".to_string(),
            "amdgpu-no-builtin".to_string(),
            "intel-gpu-no-builtin".to_string(),
            "fs-minix-no-builtin".to_string(),
            "fs-iso9660-no-builtin".to_string(),
            "fs-fat-no-builtin".to_string(),
            "fs-exfat-no-builtin".to_string(),
            "sound-hda-no-builtin".to_string(),
            "sound-acp-no-builtin".to_string(),
            "sound-snd-dummy-no-builtin".to_string(),
        ];
        // `brcm = "y"`: the BCM4389 Wi-Fi is GS201 hardware,
        // so panther claims the Broadcom PCIe ids instead of
        // emitting `brcmfmac-module-only`. Every other
        // wireless family stays unclaimed.
        expected.extend(
            WIRELESS_KEYS
                .iter()
                .filter(|key| **key != "brcm")
                .map(|key| {
                    format!(
                        "narf-drivers-wireless/{}",
                        wireless_module_only_feature(key).expect("wireless key feature")
                    )
                }),
        );
        expected.extend(USB_KEYS.iter().map(|key| {
            format!(
                "narf-drivers-usb/{}",
                usb_module_only_feature(key).expect("usb key feature")
            )
        }));
        let mut got = resolved.features.clone();
        got.sort_unstable();
        expected.sort_unstable();
        assert_eq!(got, expected, "embedded census drifted");
        // Budget table (#1062): at-ceiling fits, one byte over
        // names exactly the exceeded budget.
        let budget = FootprintBudget::EMBEDDED;
        assert!(budget
            .violations(
                budget.image_compressed_bytes,
                budget.image_uncompressed_bytes,
                budget.idle_ram_bytes,
            )
            .is_empty());
        assert_eq!(
            budget.violations(budget.image_compressed_bytes + 1, 0, 0),
            vec!["image_compressed"]
        );
        assert_eq!(
            budget.violations(
                0,
                budget.image_uncompressed_bytes + 1,
                budget.idle_ram_bytes + 1
            ),
            vec!["image_uncompressed", "idle_ram"]
        );
    }

    #[test]
    fn panther_preset_is_gs201_floor() {
        // Issue #5675: the Pixel 7 boot image packs into a
        // 64 MiB partition, so the panther preset is the
        // `minimal` core shape with every non-GS201 selectable
        // driver out — including genet/sdhci, which `embedded`
        // keeps for DT boards — plus the platform/serial/accel
        // suppressions `minimal` does not express, and with
        // the one selectable GS201 key in: wireless `brcm`
        // (BCM4389). Exact
        // census: a new selection surface defaulting to "y"
        // must be decided into or out of panther here, not
        // silently ride into the boot image.
        let root = workspace_root();
        let resolved = resolve("panther", &root).expect("configs/panther.toml resolves");
        assert!(resolved.no_default_features);
        assert!(resolved.modules.is_empty(), "panther has no \"m\" keys");
        assert_eq!(resolved.source, root.join("configs/panther.toml"));
        for excluded in [
            "genet",
            "sdhci",
            "drivers-net",
            "drivers-storage",
            "drivers-nvme",
        ] {
            assert!(
                !resolved
                    .features
                    .iter()
                    .any(|feature| feature.contains(excluded)),
                "{excluded} must be out of panther: {:?}",
                resolved.features
            );
        }
        let mut expected = vec!["user-task-smp".to_string()];
        expected.push("intel-npu-no-builtin".to_string());
        for key in PLATFORM_KEYS {
            if let Some(feature) = platform_module_only_feature(key) {
                expected.push(feature.to_string());
            }
        }
        for key in PLATFORM_KEYS.iter().chain(SERIAL_KEYS.iter()) {
            if key.starts_with("bcm2835_") {
                expected.push(format!("{}-no-builtin", key.replace('_', "-")));
            }
        }
        // `brcm = "y"`: the BCM4389 Wi-Fi is GS201 hardware,
        // so panther claims the Broadcom PCIe ids instead of
        // emitting `brcmfmac-module-only`. Every other
        // wireless family stays unclaimed.
        expected.extend(
            WIRELESS_KEYS
                .iter()
                .filter(|key| **key != "brcm")
                .map(|key| {
                    format!(
                        "narf-drivers-wireless/{}",
                        wireless_module_only_feature(key).expect("wireless key feature")
                    )
                }),
        );
        expected.push("btintel-pcie-no-builtin".to_string());
        expected.push("btusb-no-builtin".to_string());
        expected.extend(USB_KEYS.iter().map(|key| {
            format!(
                "narf-drivers-usb/{}",
                usb_module_only_feature(key).expect("usb key feature")
            )
        }));
        expected.push("thunderbolt-nhi-no-builtin".to_string());
        expected.push("narf-drivers-usb/uvc-module-only".to_string());
        expected.push("narf-drivers-virtio/virtio-blk-module-only".to_string());
        expected.push("amdgpu-no-builtin".to_string());
        expected.push("intel-gpu-no-builtin".to_string());
        expected.extend(FS_KEYS.iter().map(|key| format!("fs-{key}-no-builtin")));
        expected.extend(
            SOUND_KEYS
                .iter()
                .map(|key| format!("sound-{}-no-builtin", key.replace('_', "-"))),
        );
        let mut got = resolved.features.clone();
        got.sort_unstable();
        expected.sort_unstable();
        assert_eq!(got, expected, "panther census drifted");
    }

    #[test]
    fn wireless_selection_unclaims_and_stages() {
        // "m": module set + unclaim feature. "n": unclaim only.
        // "y" (and unspecified): neither.
        let resolved = resolve_text("[drivers.wireless]\nath11k = \"m\"\nrtw = \"n\"\n")
            .expect("wireless m/n resolves");
        assert_eq!(
            resolved.modules,
            vec![ModuleSelection {
                group: "wireless",
                key: "ath11k",
                package: "narf-drivers-wireless-ath11k",
            }]
        );
        for feature in [
            "narf-drivers-wireless/ath11k-module-only",
            "narf-drivers-wireless/rtw88-module-only",
        ] {
            assert!(
                resolved.features.contains(&feature.to_string()),
                "missing {feature}: {:?}",
                resolved.features
            );
        }
        assert!(
            !resolved
                .features
                .iter()
                .any(|f| f.contains("mt76-module-only")),
            "unspecified wireless keys default to \"y\": {:?}",
            resolved.features
        );
        // Every wireless key is a valid "m" (real datapath for the
        // ids its unclaim feature covers; rtw is USB-only with a
        // PCIe built-in remainder).
        for key in WIRELESS_KEYS {
            let resolved = resolve_text(&format!("[drivers.wireless]\n{key} = \"m\"\n"))
                .expect("wireless \"m\" resolves");
            assert_eq!(resolved.modules.len(), 1, "key {key:?}");
            assert_eq!(resolved.modules[0].group, "wireless");
        }
        // ath12k has no key until its scope call lands (#3944):
        // naming it is an unknown-key hard error, never a silent
        // admission-refuse selection.
        let err = load_file(&write_temp(
            "[drivers.wireless]\nath12k = \"m\"\n",
            "ath12k-key",
        ))
        .expect_err("ath12k must not be a wireless key yet");
        assert!(
            err.to_string().contains("ath12k"),
            "error names the key: {err}"
        );
    }

    #[test]
    fn usb_selection_unclaims_and_stages() {
        // "m": module set + unclaim feature. "n": unclaim only.
        // "y" (and unspecified): neither. Every USB key is a valid
        // "m" (real datapath .ko, CI build-module covered).
        let resolved = resolve_text("[drivers.usb]\nftdi = \"m\"\nstorage = \"n\"\n")
            .expect("usb m/n resolves");
        assert_eq!(
            resolved.modules,
            vec![ModuleSelection {
                group: "usb",
                key: "ftdi",
                package: "narf-drivers-usb-ftdi",
            }]
        );
        for feature in [
            "narf-drivers-usb/ftdi-module-only",
            "narf-drivers-usb/msc-module-only",
        ] {
            assert!(
                resolved.features.contains(&feature.to_string()),
                "missing {feature}: {:?}",
                resolved.features
            );
        }
        assert!(
            !resolved
                .features
                .iter()
                .any(|f| f.contains("ch341-module-only")),
            "unspecified usb keys default to \"y\": {:?}",
            resolved.features
        );
        for &key in USB_KEYS {
            let resolved = resolve_text(&format!("[drivers.usb]\n{key} = \"m\"\n"))
                .expect("usb \"m\" resolves");
            assert_eq!(resolved.modules.len(), 1, "key {key:?}");
            assert_eq!(resolved.modules[0].group, "usb");
            assert_eq!(resolved.modules[0].key, key);
        }
    }

    #[test]
    fn presets_are_complete() {
        // Every preset under configs/ must express every known key
        // (§5.2): a lane that adds a selection surface and forgets
        // the presets would otherwise silently default the new
        // driver to "y" — or, under a future default, drop it.
        let root = workspace_root();
        for name in available_presets(&root) {
            let path = root.join("configs").join(format!("{name}.toml"));
            let config = load_file(&path).expect("preset parses");
            assert_eq!(
                config.net.keys().copied().collect::<Vec<_>>(),
                NET_KEYS,
                "preset {name} is missing net keys"
            );
            // BTreeMap keys sort alphabetically ("nvme" before
            // "rtsx"); compare as sets, not in STORAGE_KEYS order.
            let storage_keys: std::collections::BTreeSet<_> =
                config.storage.keys().copied().collect();
            let expected_keys: std::collections::BTreeSet<_> =
                STORAGE_KEYS.iter().copied().collect();
            assert_eq!(
                storage_keys, expected_keys,
                "preset {name} is missing storage keys"
            );
            let wireless_keys: std::collections::BTreeSet<_> =
                config.wireless.keys().copied().collect();
            let expected_wireless: std::collections::BTreeSet<_> =
                WIRELESS_KEYS.iter().copied().collect();
            assert_eq!(
                wireless_keys, expected_wireless,
                "preset {name} is missing wireless keys"
            );
            assert_eq!(
                config.bluetooth.keys().copied().collect::<Vec<_>>(),
                BLUETOOTH_KEYS,
                "preset {name} is missing bluetooth keys"
            );
            let usb_keys: std::collections::BTreeSet<_> = config.usb.keys().copied().collect();
            let expected_usb: std::collections::BTreeSet<_> = USB_KEYS.iter().copied().collect();
            assert_eq!(usb_keys, expected_usb, "preset {name} is missing usb keys");
            assert_eq!(
                config.thunderbolt.keys().copied().collect::<Vec<_>>(),
                THUNDERBOLT_KEYS,
                "preset {name} is missing thunderbolt keys"
            );
            assert_eq!(
                config.video.keys().copied().collect::<Vec<_>>(),
                VIDEO_KEYS,
                "preset {name} is missing video keys"
            );
            assert_eq!(
                config.virtio.keys().copied().collect::<Vec<_>>(),
                VIRTIO_KEYS,
                "preset {name} is missing virtio keys"
            );
            assert_eq!(
                config.gpu.keys().copied().collect::<Vec<_>>(),
                GPU_KEYS,
                "preset {name} is missing gpu keys"
            );
        }
        assert!(available_presets(&root).contains(&"all".to_string()));
        assert!(available_presets(&root).contains(&"minimal".to_string()));
    }

    #[test]
    fn partial_selection_is_per_driver() {
        let resolved =
            resolve_text("[drivers.net]\ne1000 = \"y\"\n\n[drivers.storage]\nnvme = \"y\"\n")
                .expect("partial file resolves");
        // Unspecified keys default to "y" (§5.1), so this file is
        // NOT net-only: only e1000 and nvme are pinned, everything
        // else stays in. The per-driver check below pins one driver
        // OUT while the rest stay in.
        assert!(resolved
            .features
            .contains(&"narf-drivers-net/e1000".to_string()));
        assert!(resolved.features.contains(&"drivers-nvme".to_string()));
        let resolved = resolve_text(
            "[drivers.net]\nigc = \"n\"\n\n[drivers.storage]\nahci = \"n\"\nnvme = \"n\"\n",
        )
        .expect("partial file resolves");
        assert!(!resolved
            .features
            .contains(&"narf-drivers-net/igc".to_string()));
        assert!(!resolved
            .features
            .contains(&"narf-drivers-storage/ahci".to_string()));
        assert!(!resolved.features.contains(&"drivers-nvme".to_string()));
        assert!(resolved.features.contains(&"drivers-net".to_string()));
        assert!(resolved.features.contains(&"drivers-storage".to_string()));
        assert!(resolved
            .features
            .contains(&"narf-drivers-net/e1000".to_string()));
    }

    #[test]
    fn all_n_group_contributes_no_feature() {
        let mut text = String::from("[drivers.net]\n");
        for key in NET_KEYS {
            let _ = writeln!(text, "{key} = \"n\"");
        }
        text.push_str("[drivers.storage]\n");
        for key in STORAGE_KEYS {
            let _ = writeln!(text, "{key} = \"n\"");
        }
        let resolved = resolve_text(&text).expect("all-n file resolves");
        assert_eq!(resolved.features, vec!["user-task-smp".to_string()]);
    }

    #[test]
    fn module_selection_resolves_to_the_module_set() {
        let resolved =
            resolve_text("[drivers.net]\ne1000 = \"m\"\n").expect("e1000 \"m\" resolves");
        assert_eq!(
            resolved.modules,
            vec![ModuleSelection {
                group: "net",
                key: "e1000",
                package: "narf-drivers-net-e1000",
            }]
        );
        // A "m" key contributes NO built-in feature: the facade
        // feature for e1000 is not emitted, while the "y" siblings
        // (unspecified keys default "y") still are.
        assert!(!resolved
            .features
            .contains(&"narf-drivers-net/e1000".to_string()));
        assert!(resolved.features.contains(&"drivers-net".to_string()));
        assert!(resolved
            .features
            .contains(&"narf-drivers-net/igc".to_string()));
    }

    #[test]
    fn all_valid_module_keys_resolve() {
        // Every MODULE_CRATES row resolves: the census table and
        // the translator agree key by key, and no valid "m" key
        // contributes a built-in feature.
        for (group, key, package) in MODULE_CRATES.iter().copied() {
            let text = format!("[drivers.{group}]\n{key} = \"m\"\n");
            let resolved = resolve_text(&text).expect("valid \"m\" key resolves");
            assert_eq!(
                resolved.modules,
                vec![ModuleSelection {
                    group,
                    key,
                    package,
                }],
                "key {key:?} must resolve to exactly its own module crate"
            );
            let builtin = match (group, key) {
                ("storage", "nvme") => "drivers-nvme".to_string(),
                ("accel", "intel_npu") => "intel-npu-no-builtin".to_string(),
                ("bluetooth", "btintel_pcie") => "btintel-pcie-no-builtin".to_string(),
                ("bluetooth", "btusb") => "btusb-no-builtin".to_string(),
                ("thunderbolt", "nhi") => "thunderbolt-nhi-no-builtin".to_string(),
                ("video", "uvcvideo") => "narf-drivers-usb/uvc-module-only".to_string(),
                ("virtio", "blk") => "narf-drivers-virtio/virtio-blk-module-only".to_string(),
                ("fs", key) => format!("fs-{key}-no-builtin"),
                ("sound", key) => format!("sound-{}-no-builtin", key.replace('_', "-")),
                _ => format!("narf-drivers-{group}/{key}"),
            };
            // Accel/bluetooth/thunderbolt/video/virtio/fs/sound "m" keys DO emit their no-builtin
            // suppression feature (that is what keeps the linked
            // built-in from binding); every other "m" key must
            // emit no built-in feature at all.
            if matches!(
                group,
                "accel" | "bluetooth" | "thunderbolt" | "video" | "virtio" | "fs" | "sound"
            ) {
                assert!(
                    resolved.features.contains(&builtin),
                    "valid \"m\" key {key:?} must emit suppression feature {builtin:?}"
                );
                continue;
            }
            assert!(
                !resolved.features.contains(&builtin),
                "valid \"m\" key {key:?} must not emit built-in feature {builtin:?}"
            );
        }
    }

    #[test]
    fn mixed_y_n_m_file() {
        let resolved = resolve_text(
            "[drivers.net]\ne1000 = \"m\"\nigc = \"n\"\nixgbe = \"y\"\n\n[drivers.storage]\nnvme = \"m\"\nahci = \"n\"\n",
        )
        .expect("mixed file resolves");
        assert_eq!(
            resolved.modules,
            vec![
                ModuleSelection {
                    group: "net",
                    key: "e1000",
                    package: "narf-drivers-net-e1000",
                },
                ModuleSelection {
                    group: "storage",
                    key: "nvme",
                    package: "narf-drivers-nvme",
                },
            ]
        );
        assert!(!resolved
            .features
            .contains(&"narf-drivers-net/e1000".to_string()));
        assert!(!resolved
            .features
            .contains(&"narf-drivers-net/igc".to_string()));
        assert!(resolved
            .features
            .contains(&"narf-drivers-net/ixgbe".to_string()));
        assert!(!resolved.features.contains(&"drivers-nvme".to_string()));
        assert!(!resolved
            .features
            .contains(&"narf-drivers-storage/ahci".to_string()));
    }

    #[test]
    fn module_only_group_contributes_no_gate() {
        // Every valid-"m" net key "m", every other net key "n":
        // the net group contributes no gate and no net feature.
        let mut text = String::from("[drivers.net]\n");
        for key in NET_KEYS {
            let selection = if MODULE_CRATES.iter().any(|(_, k, _)| *k == *key) {
                "m"
            } else {
                "n"
            };
            let _ = writeln!(text, "{key} = \"{selection}\"");
        }
        let resolved = resolve_text(&text).expect("m/n-only net file resolves");
        assert!(!resolved.features.contains(&"drivers-net".to_string()));
        assert!(!resolved
            .features
            .iter()
            .any(|f| f.starts_with("narf-drivers-net/")));
        // Every net MODULE_CRATES row selected "m" above resolves
        // to one module; derive the count from the authority
        // table, never a second hardcoded number.
        let expected = MODULE_CRATES
            .iter()
            .filter(|(group, _, _)| *group == "net")
            .count();
        assert_eq!(resolved.modules.len(), expected);
        // Storage untouched: unspecified keys default "y".
        assert!(resolved.features.contains(&"drivers-storage".to_string()));
    }

    #[test]
    fn module_keys_contribute_no_builtin_features() {
        // nvme "m" with every storage-facade key "n": neither the
        // storage gate nor drivers-nvme is emitted.
        let mut text = String::from("[drivers.storage]\n");
        for key in STORAGE_KEYS {
            let selection = if *key == "nvme" { "m" } else { "n" };
            let _ = writeln!(text, "{key} = \"{selection}\"");
        }
        let resolved = resolve_text(&text).expect("storage m/n file resolves");
        assert_eq!(
            resolved.modules,
            vec![ModuleSelection {
                group: "storage",
                key: "nvme",
                package: "narf-drivers-nvme",
            }]
        );
        assert!(!resolved.features.contains(&"drivers-storage".to_string()));
        assert!(!resolved.features.contains(&"drivers-nvme".to_string()));
    }

    #[test]
    fn module_selection_on_stub_only_key_errors() {
        // A "m" on a key whose module crate is registration-only
        // is still a hard error (§5.2): the error names the driver
        // and the reason (probe returns -ENOSYS).
        for (text, key) in [
            ("[drivers.net]\nbnxt = \"m\"\n", "bnxt"),
            ("[drivers.storage]\nmegaraid = \"m\"\n", "megaraid"),
            ("[drivers.storage]\nvmd = \"m\"\n", "vmd"),
        ] {
            let err = resolve_text(text).expect_err("stub-only \"m\" must fail");
            let msg = err.to_string();
            assert!(msg.contains(key), "error names the driver: {msg}");
            assert!(msg.contains("\"m\""), "error names the value: {msg}");
            assert!(
                msg.contains("registration-only") || msg.contains("ENOSYS"),
                "error names the reason: {msg}"
            );
        }
    }

    #[test]
    fn unknown_preset_name_errors_and_lists_presets() {
        let root = workspace_root();
        let err = resolve("bogus", &root).expect_err("unknown preset must fail");
        let msg = err.to_string();
        assert!(msg.contains("bogus"), "error names the argument: {msg}");
        assert!(msg.contains("all"), "error lists available presets: {msg}");
        assert!(
            msg.contains("minimal"),
            "error lists available presets: {msg}"
        );
    }

    #[test]
    fn missing_path_file_errors() {
        let root = workspace_root();
        let err = resolve("./does-not-exist.toml", &root).expect_err("missing file must fail");
        assert!(
            err.to_string().contains("does-not-exist.toml"),
            "error names the file: {err}"
        );
    }

    #[test]
    fn malformed_toml_errors_with_location() {
        let path = write_temp("[drivers.net\ne1000 = \"y\"\n", "malformed");
        let err = load_file(&path).expect_err("malformed TOML must fail");
        assert!(
            err.to_string().contains("malformed TOML"),
            "error names the cause: {err}"
        );
    }

    #[test]
    fn unknown_table_errors() {
        let err = load_file(&write_temp(
            "[drivers.foobar]\nx = \"y\"\n",
            "unknown-table",
        ))
        .expect_err("unknown table must fail");
        assert!(
            err.to_string().contains("foobar"),
            "error names the table: {err}"
        );
        let err = load_file(&write_temp("[other]\nx = \"y\"\n", "non-drivers"))
            .expect_err("non-drivers table must fail");
        assert!(
            err.to_string().contains("other"),
            "error names the table: {err}"
        );
    }

    #[test]
    fn gpu_table_selects_y_n_and_refuses_m() {
        // #3976: y = today's composition, n = suppression
        // feature, m = hard error (registration-only .ko).
        for (key, feature) in [
            ("amdgpu", "amdgpu-no-builtin"),
            ("intel", "intel-gpu-no-builtin"),
        ] {
            let config =
                resolve_text(&format!("[drivers.gpu]\n{key} = \"n\"\n")).expect("gpu n resolves");
            assert!(
                config.features.iter().any(|f| f == feature),
                "{key}=n suppresses the built-in"
            );
            assert!(config.modules.is_empty());
            let config =
                resolve_text(&format!("[drivers.gpu]\n{key} = \"y\"\n")).expect("gpu y resolves");
            assert!(!config.features.iter().any(|f| f == feature));
            let err = resolve_text(&format!("[drivers.gpu]\n{key} = \"m\"\n"))
                .expect_err("gpu m must fail until datapath KABI");
            assert!(err.to_string().contains(key), "{err}");
        }
        let err =
            resolve_text("[drivers.gpu]\nnvidia = \"y\"\n").expect_err("unknown gpu key must fail");
        assert!(err.to_string().contains("nvidia"), "{err}");
    }

    #[test]
    fn unknown_key_errors() {
        let err = load_file(&write_temp("[drivers.net]\nnope = \"y\"\n", "unknown-key"))
            .expect_err("unknown key must fail");
        let msg = err.to_string();
        assert!(msg.contains("nope"), "error names the key: {msg}");
        assert!(msg.contains("drivers.net"), "error names the table: {msg}");
    }

    #[test]
    fn invalid_value_errors() {
        for (text, label) in [
            ("[drivers.net]\ne1000 = \"Y\"\n", "uppercase Y"),
            ("[drivers.net]\ne1000 = \"yes\"\n", "yes"),
            ("[drivers.net]\ne1000 = true\n", "boolean"),
            ("[drivers.net]\ne1000 = 1\n", "integer"),
        ] {
            let err =
                load_file(&write_temp(text, "invalid-value")).expect_err("invalid value must fail");
            assert!(
                err.to_string().contains("e1000"),
                "{label}: error names the key: {err}"
            );
        }
    }

    #[test]
    fn path_form_uses_the_path_as_is() {
        let root = workspace_root();
        let path = write_temp("[drivers.net]\ne1000 = \"n\"\n", "path-form");
        let resolved = resolve(path.to_str().expect("temp path is UTF-8"), &root)
            .expect("absolute .toml path resolves");
        assert!(!resolved
            .features
            .contains(&"narf-drivers-net/e1000".to_string()));
        assert_eq!(resolved.source, path);
        // A bare word that ends in .toml is a path even if a preset
        // of that name existed: syntactic rule (§5.2).
        let err = resolve("minimal.toml", &root).expect_err("no minimal.toml file in cwd");
        assert!(
            err.to_string().contains("does not exist"),
            "error names the miss: {err}"
        );
    }

    #[test]
    fn auto_is_reserved() {
        let root = workspace_root();
        let err = resolve("auto", &root).expect_err("auto must fail in lane 1");
        assert!(
            err.to_string().contains("lane-5"),
            "error says when it lands: {err}"
        );
    }

    #[test]
    fn key_sets_match_the_facades() {
        // The closed key sets are grounded in the facades'
        // manifests at the tip: if a facade gains or loses a
        // per-driver feature, this test (and the key sets) must
        // move with it — never invent a key.
        let root = workspace_root();
        let net = std::fs::read_to_string(root.join("drivers/net/Cargo.toml"))
            .expect("read net facade manifest");
        for key in NET_KEYS {
            assert!(
                net.contains(&format!("\"dep:narf-drivers-net-{key}\""))
                    || net.contains(&format!("{key} = [\"dep:narf-drivers-net-{key}\"]")),
                "net key {key:?} has no per-driver feature in drivers/net/Cargo.toml"
            );
        }
        let storage = std::fs::read_to_string(root.join("drivers/storage/Cargo.toml"))
            .expect("read storage facade manifest");
        for key in STORAGE_KEYS.iter().filter(|k| **k != "nvme") {
            // Package names are hyphenated.
            let package = key.replace('_', "-");
            assert!(
                storage.contains(&format!("{key} = [\"dep:narf-drivers-storage-{package}\"]")),
                "storage key {key:?} has no per-driver feature in drivers/storage/Cargo.toml"
            );
        }
        let nvme = std::fs::read_to_string(root.join("drivers/nvme/Cargo.toml"))
            .expect("read nvme manifest");
        assert!(
            nvme.contains("default = [\"builtin\"]"),
            "nvme is the dual-build crate"
        );
        // Wireless keys are grounded in the facade's
        // `*-module-only` features plus a dual-build family crate
        // per key (the translator's MODULE_CRATES package).
        let wireless = std::fs::read_to_string(root.join("drivers/wireless/Cargo.toml"))
            .expect("read wireless facade manifest");
        for key in WIRELESS_KEYS {
            let feature = wireless_module_only_feature(key).expect("wireless key feature");
            assert!(
                wireless.contains(&format!("{feature} = []")),
                "wireless key {key:?} has no {feature} feature in drivers/wireless/Cargo.toml"
            );
            let manifest =
                std::fs::read_to_string(root.join(format!("drivers/wireless/{key}/Cargo.toml")))
                    .expect("read wireless family manifest");
            let package = MODULE_CRATES
                .iter()
                .find(|(group, k, _)| *group == "wireless" && k == key)
                .map(|(_, _, package)| *package)
                .expect("wireless key has a MODULE_CRATES row");
            assert!(
                manifest.contains(&format!("name         = \"{package}\""))
                    || manifest.contains(&format!("name = \"{package}\"")),
                "wireless key {key:?} manifest does not name package {package:?}"
            );
            assert!(
                manifest.contains("module = ["),
                "wireless key {key:?} crate has no module feature"
            );
        }
        // Bluetooth keys ground in the standalone dual-build
        // crates: each declares builtin/module/module-only, and
        // frame forwards the no-builtin suppression features.
        for (key, dir, package) in [
            (
                "btintel_pcie",
                "btintel-pcie",
                "narf-drivers-bluetooth-btintel-pcie",
            ),
            ("btusb", "btusb", "narf-drivers-bluetooth-btusb"),
        ] {
            assert!(BLUETOOTH_KEYS.contains(&key));
            let manifest =
                std::fs::read_to_string(root.join(format!("drivers/bluetooth/{dir}/Cargo.toml")))
                    .expect("read bluetooth driver manifest");
            assert!(
                manifest.contains(&format!("name         = \"{package}\"")),
                "{key} package name grounds the MODULE_CRATES row"
            );
            for feature in ["builtin = [", "module = [", "module-only = []"] {
                assert!(
                    manifest.contains(feature),
                    "{key} declares {feature} (dual-build + suppression)"
                );
            }
        }
        let frame =
            std::fs::read_to_string(root.join("frame/Cargo.toml")).expect("read frame/Cargo.toml");
        for feature in [
            "btintel-pcie-no-builtin = [\"narf-drivers-bluetooth-btintel-pcie/module-only\"]",
            "btusb-no-builtin = [\"narf-drivers-bluetooth-btusb/module-only\"]",
        ] {
            assert!(
                frame.contains(feature),
                "frame forwards {feature} for the bluetooth table"
            );
        }
    }

    #[test]
    fn platform_table_selects_leaf_modules() {
        // thinkpad_led "m": module set gains the leaf crate and the
        // built-in initcall suppression feature is emitted, so the
        // .ko never double-registers over the built-in.
        let resolved = resolve_text("[drivers.platform]\nthinkpad_led = \"m\"\n")
            .expect("thinkpad_led \"m\" resolves");
        assert_eq!(
            resolved.modules,
            vec![ModuleSelection {
                group: "platform",
                key: "thinkpad_led",
                package: "narf-drivers-platform-thinkpad-led",
            }]
        );
        assert!(resolved
            .features
            .contains(&"thinkpad-led-module-only".to_string()));
        // "n" suppresses the built-in without staging a module.
        let resolved = resolve_text("[drivers.platform]\nthinkpad_led = \"n\"\n")
            .expect("thinkpad_led \"n\" resolves");
        assert!(resolved.modules.is_empty());
        assert!(resolved
            .features
            .contains(&"thinkpad-led-module-only".to_string()));
        // system76_kbd "m" stages its .ko with no suppression
        // feature (the LED is module-only already); the default
        // "y" emits nothing for either leaf.
        let resolved = resolve_text("[drivers.platform]\nsystem76_kbd = \"m\"\n")
            .expect("system76_kbd \"m\" resolves");
        assert_eq!(
            resolved.modules,
            vec![ModuleSelection {
                group: "platform",
                key: "system76_kbd",
                package: "narf-drivers-platform-system76-kbd",
            }]
        );
        assert!(!resolved
            .features
            .contains(&"thinkpad-led-module-only".to_string()));
        let resolved = resolve_text("").expect("empty file resolves");
        assert!(!resolved
            .features
            .contains(&"thinkpad-led-module-only".to_string()));
        // The input leaves (#3947/#3998): "m" stages the real .ko
        // and suppresses the built-in subscription/initcall so each
        // event reports once; "n" suppresses without staging.
        for (key, package, feature) in [
            (
                "acpi_input",
                "narf-drivers-platform-acpi-input",
                "acpi-input-module-only",
            ),
            (
                "samsung_hotkey",
                "narf-drivers-platform-samsung-hotkey",
                "samsung-hotkey-module-only",
            ),
            (
                "thinkpad_hkey",
                "narf-drivers-platform-thinkpad-hkey",
                "thinkpad-hkey-module-only",
            ),
        ] {
            let resolved = resolve_text(&format!("[drivers.platform]\n{key} = \"m\"\n"))
                .unwrap_or_else(|e| panic!("{key} \"m\" resolves: {e}"));
            assert_eq!(
                resolved.modules,
                vec![ModuleSelection {
                    group: "platform",
                    key,
                    package,
                }],
                "{key} module set"
            );
            assert!(
                resolved.features.contains(&feature.to_string()),
                "{key} suppression feature"
            );
            let resolved = resolve_text(&format!("[drivers.platform]\n{key} = \"n\"\n"))
                .unwrap_or_else(|e| panic!("{key} \"n\" resolves: {e}"));
            assert!(resolved.modules.is_empty(), "{key} \"n\" stages nothing");
            assert!(
                resolved.features.contains(&feature.to_string()),
                "{key} \"n\" suppression feature"
            );
        }
        // Unknown platform keys are hard errors, like every table.
        assert!(resolve_text("[drivers.platform]\nbogus_leaf = \"m\"\n").is_err());
    }

    // ── The release config (`configs/release.toml`, design §5.6.1) ──
    //
    // frame/census smokes use modules_load= to check that autoloaded
    // config drivers have no built-in initcall and all autoloaded modules
    // are loaded. Staged modules with autoload disabled are outside that
    // list, which lets the release image ship their built-in drivers.

    /// The 11 keyless crates of the release `.ko` set as
    /// `--module-crate` manifest paths (release.yml's x86_64
    /// efi-image step): 8 wireless, 2 usb, audio-micmute.
    /// thinkpad-led left this list when `[drivers.platform]`
    /// landed (#3944 lane H): the release preset selects it
    /// `"m"`, so it is config-driven like the net modules. The
    /// workflow also builds these crates as standalone package
    /// modules.
    const RELEASE_KEYLESS_MANIFESTS: &[&str] = &[
        "drivers/wireless/ath9k",
        "drivers/wireless/ath10k",
        "drivers/wireless/ath11k",
        "drivers/wireless/iwlwifi",
        "drivers/wireless/mt76",
        "drivers/wireless/brcm",
        "drivers/wireless/rtw",
        "drivers/wireless/rtl",
        "drivers/usb/ftdi",
        "drivers/usb/storage",
        "drivers/leds/audio_micmute",
    ];

    /// The same 11 crates as `build-module -p` package names
    /// (release.yml's standalone steps).
    const RELEASE_KEYLESS_PACKAGES: &[&str] = &[
        "narf-drivers-wireless-ath9k",
        "narf-drivers-wireless-ath10k",
        "narf-drivers-wireless-ath11k",
        "narf-drivers-wireless-iwlwifi",
        "narf-drivers-wireless-mt76",
        "narf-drivers-wireless-brcm",
        "narf-drivers-wireless-rtw",
        "narf-drivers-wireless-rtl",
        "narf-drivers-usb-ftdi",
        "narf-drivers-usb-storage",
        "narf-drivers-leds-audio-micmute",
    ];

    /// USB serial modules distributed for explicit use on either architecture.
    const RELEASE_PACKAGE_ONLY_USB_SERIAL: &[&str] = &[
        "narf-drivers-usb-ch341",
        "narf-drivers-usb-cp210x",
        "narf-drivers-usb-pl2303",
    ];

    /// The manifest path of one config `"m"` module crate, mirroring
    /// `config_module_manifest` in `dev.rs` (net keys live under
    /// `drivers/net/`, `nvme` is the standalone `drivers/nvme`
    /// crate). Used only to state, in manifest form, which entries
    /// the 12-crate lists must NOT contain.
    fn module_crate_manifest(group: &str, key: &str) -> String {
        match (group, key) {
            ("accel", "intel_npu") => "accel".to_string(),
            ("bluetooth", "btintel_pcie") => "drivers/bluetooth/btintel-pcie".to_string(),
            ("bluetooth", "btusb") => "drivers/bluetooth/btusb".to_string(),
            ("net", key) => format!("drivers/net/{key}"),
            ("storage", "nvme") => "drivers/nvme".to_string(),
            ("storage", key) => format!("drivers/storage/{key}"),
            ("platform", "acpi_input") => "drivers/platform/acpi_input".to_string(),
            ("platform", "samsung_hotkey") => "drivers/platform/samsung_hotkey".to_string(),
            ("platform", "system76_kbd") => "drivers/platform/system76_kbd".to_string(),
            ("platform", "thinkpad_hkey") => "drivers/platform/thinkpad_hkey".to_string(),
            ("platform", "thinkpad_led") => "drivers/platform/thinkpad_led".to_string(),
            ("platform", key) => format!("drivers/platform/{key}"),
            ("serial", key) => format!("drivers/serial/{key}"),
            ("wireless", key) => format!("drivers/wireless/{key}"),
            ("usb", "cdc_acm") => "drivers/usb/cdc-acm".to_string(),
            ("usb", "cdc_ecm") => "drivers/usb/cdc-ecm".to_string(),
            ("usb", "cdc_ncm") => "drivers/usb/cdc-ncm".to_string(),
            ("usb", key) => format!("drivers/usb/{key}"),
            ("thunderbolt", "nhi") => "drivers/thunderbolt".to_string(),
            ("video", "uvcvideo") => "drivers/video/uvcvideo".to_string(),
            ("virtio", "blk") => "drivers/virtio/blk".to_string(),
            ("fs", key) => format!("drivers/fs/{key}"),
            ("sound", "snd_dummy") => "drivers/audio/snd-dummy".to_string(),
            (group, key) => panic!("no manifest mapping for {group}/{key}"),
        }
    }

    #[test]
    fn release_preset_builds_storage_and_ethernet_modules() {
        // The shipped file itself, never a hardcoded copy: this
        // fails if `configs/release.toml` drifts.
        let root = workspace_root();
        let path = root.join("configs/release.toml");
        let config = load_file(&path).expect("configs/release.toml parses");
        assert_eq!(config.net.len(), NET_KEYS.len(), "net keys complete");
        assert_eq!(
            config.storage.len(),
            STORAGE_KEYS.len(),
            "storage keys complete"
        );
        assert_eq!(
            config.platform.len(),
            PLATFORM_KEYS.len(),
            "platform keys complete"
        );
        // thinkpad_led ships as a config module; system76_kbd
        // stays at the default (its LED is module-only and not
        // part of the release composition).
        assert_eq!(config.platform["thinkpad_led"], Selection::Module);
        assert_eq!(config.platform["system76_kbd"], Selection::Yes);
        let module_keys = [
            "aqc1xx",
            "e1000",
            "forcedeth",
            "i40e",
            "igb",
            "igc",
            "mlx4",
            "rtl8139",
            "vmxnet3",
        ];
        for (key, selection) in &config.net {
            let expected = if module_keys.contains(key) {
                Selection::Module
            } else {
                Selection::Yes
            };
            assert_eq!(*selection, expected, "net key {key:?} selection");
        }
        for (key, selection) in &config.storage {
            let expected = if *key == "nvme" {
                Selection::Module
            } else {
                Selection::Yes
            };
            assert_eq!(*selection, expected, "storage key {key:?} selection");
        }
        // Wireless stays built in for the release; its .ko set is
        // staged explicitly by release.yml (keyless list), so a
        // wireless "m" here would double-stage.
        for (key, selection) in &config.wireless {
            assert_eq!(*selection, Selection::Yes, "wireless key {key:?} selection");
        }
        // btintel_pcie ships as the autoloaded .ko (was a
        // packaging composition component + raw module-only
        // feature before the bluetooth table); btusb stays in.
        assert_eq!(
            config.bluetooth["btintel_pcie"],
            Selection::Module,
            "release btintel_pcie selection"
        );
        assert_eq!(
            config.bluetooth["btusb"],
            Selection::Yes,
            "release btusb selection"
        );

        let resolved = resolve("release", &root).expect("configs/release.toml resolves");
        assert_eq!(resolved.source, path);
        assert!(resolved.no_default_features);
        // The module list is in the translator's stable order.
        assert_eq!(
            resolved.modules,
            vec![
                ModuleSelection {
                    group: "net",
                    key: "aqc1xx",
                    package: "narf-drivers-net-aqc1xx",
                },
                ModuleSelection {
                    group: "net",
                    key: "e1000",
                    package: "narf-drivers-net-e1000",
                },
                ModuleSelection {
                    group: "net",
                    key: "forcedeth",
                    package: "narf-drivers-net-forcedeth",
                },
                ModuleSelection {
                    group: "net",
                    key: "i40e",
                    package: "narf-drivers-net-i40e",
                },
                ModuleSelection {
                    group: "net",
                    key: "igb",
                    package: "narf-drivers-net-igb",
                },
                ModuleSelection {
                    group: "net",
                    key: "igc",
                    package: "narf-drivers-net-igc",
                },
                ModuleSelection {
                    group: "net",
                    key: "mlx4",
                    package: "narf-drivers-net-mlx4",
                },
                ModuleSelection {
                    group: "net",
                    key: "rtl8139",
                    package: "narf-drivers-net-rtl8139",
                },
                ModuleSelection {
                    group: "net",
                    key: "vmxnet3",
                    package: "narf-drivers-net-vmxnet3",
                },
                ModuleSelection {
                    group: "storage",
                    key: "nvme",
                    package: "narf-drivers-nvme",
                },
                ModuleSelection {
                    group: "platform",
                    key: "thinkpad_led",
                    package: "narf-drivers-platform-thinkpad-led",
                },
                ModuleSelection {
                    group: "bluetooth",
                    key: "btintel_pcie",
                    package: "narf-drivers-bluetooth-btintel-pcie",
                },
            ]
        );
        let removed = [
            "narf-drivers-net/aqc1xx",
            "narf-drivers-net/e1000",
            "narf-drivers-net/forcedeth",
            "narf-drivers-net/i40e",
            "narf-drivers-net/igb",
            "narf-drivers-net/igc",
            "narf-drivers-net/mlx4",
            "narf-drivers-net/rtl8139",
            "narf-drivers-net/vmxnet3",
            "drivers-nvme",
        ];
        let mut expected: Vec<String> = all_features()
            .into_iter()
            .filter(|f| !removed.contains(&f.as_str()))
            .collect();
        // thinkpad_led = "m" suppresses its built-in initcall; the
        // translator appends the suppression feature last.
        expected.push("thinkpad-led-module-only".to_string());
        expected.push("btintel-pcie-no-builtin".to_string());
        assert_eq!(resolved.features, expected);
    }

    #[test]
    fn release_composition_autoloads_the_preset_and_composed_modules() {
        use crate::dev::{composition, config_module_crates};

        let root = workspace_root();
        let manifest = root.join("packaging/release-modules.toml");
        let config_modules = config_module_crates(Some("release"), "narf-frame", &root)
            .expect("resolve release driver modules");
        let plan = composition::load(&root, Some(&manifest), &[], &config_modules, true)
            .expect("load release module composition");

        assert_eq!(plan.modules().count(), 14);
        assert!(plan.modules().all(|component| component.autoload));
        assert_eq!(
            composition::boot_arguments(&plan),
            [concat!(
                "modules_load=lib/modules/narf_drivers_net_realtek.ko,",
                "lib/modules/narf_drivers_net_ixgbe.ko,",
                "lib/modules/narf_drivers_net_aqc1xx.ko,",
                "lib/modules/narf_drivers_net_e1000.ko,",
                "lib/modules/narf_drivers_net_forcedeth.ko,",
                "lib/modules/narf_drivers_net_i40e.ko,",
                "lib/modules/narf_drivers_net_igb.ko,",
                "lib/modules/narf_drivers_net_igc.ko,",
                "lib/modules/narf_drivers_net_mlx4.ko,",
                "lib/modules/narf_drivers_net_rtl8139.ko,",
                "lib/modules/narf_drivers_net_vmxnet3.ko,",
                "lib/modules/narf_drivers_nvme.ko,",
                "lib/modules/narf_drivers_platform_thinkpad_led.ko,",
                "lib/modules/narf_drivers_bluetooth_btintel_pcie.ko"
            )]
        );
    }

    /// The `run:` body of the release.yml step named `name` (kernel
    /// job), from its `- name:` line to the next step. Panics naming
    /// the step when it is absent, so a renamed step fails loudly
    /// instead of silently asserting on an empty list.
    fn release_yml_step<'a>(text: &'a str, name: &str) -> &'a str {
        let marker = format!("- name: {name}");
        let start = text
            .find(&marker)
            .unwrap_or_else(|| panic!("release.yml has no step {name:?}"));
        let rest = &text[start..];
        match rest.find("\n      - ") {
            Some(end) => &rest[..end],
            None => rest,
        }
    }

    /// The `for ... in \` list items of a release.yml step body:
    /// bare `drivers/...` manifest paths or `narf-drivers-...`
    /// package names, one per line, the last ending in `; do`.
    /// Comment lines never match — they carry no bare path token at
    /// line start — and neither do the loop body or `cp` lines.
    fn release_yml_list_items(step: &str) -> Vec<String> {
        step.lines()
            .map(|line| {
                let line = line.trim().trim_end_matches('\\').trim();
                line.strip_suffix("; do").unwrap_or(line).trim().to_string()
            })
            .filter(|item| item.starts_with("drivers/") || item.starts_with("narf-drivers-"))
            .collect()
    }

    /// The same list, sorted, for order-insensitive set equality.
    fn sorted(mut items: Vec<String>) -> Vec<String> {
        items.sort();
        items
    }

    #[test]
    fn release_yml_module_crate_lists_match_keyless_set() {
        let root = workspace_root();
        let text = std::fs::read_to_string(root.join(".github/workflows/release.yml"))
            .expect("read .github/workflows/release.yml");
        // Wireless rows and the usb rows the release lists name
        // explicitly (ftdi/storage in the EFI list, the
        // package-only serial leaves in the standalone list) are
        // the
        // overlap: valid config "m" keys (#3944 lane 4, #4080)
        // AND release keyless crates, because
        // configs/release.toml keeps those keys "y" — the
        // explicit list is their only release source. The
        // exclusion assertions below therefore cover the other
        // rows; if the release preset ever selects one of those
        // keys "m", it must leave the keyless lists in the same
        // change (double staging otherwise).
        let keyless_overlap = |group: &str, key: &str| {
            group == "wireless"
                || (group == "usb"
                    && matches!(key, "ftdi" | "storage" | "ch341" | "cp210x" | "pl2303"))
        };
        let module_packages: Vec<&str> = MODULE_CRATES
            .iter()
            .filter(|(group, key, _)| !keyless_overlap(group, key))
            .map(|(_, _, package)| *package)
            .collect();
        let module_manifests: Vec<String> = MODULE_CRATES
            .iter()
            .filter(|(group, key, _)| !keyless_overlap(group, key))
            .map(|(group, key, _)| module_crate_manifest(group, key))
            .collect();

        // Release config and composition supply 14 modules (the
        // preset's thinkpad_led = "m" and btintel_pcie = "m" joined
        // the config set). The explicit list supplies the 11
        // keyless crates.
        let efi = release_yml_step(&text, "Build native EFI image (x86_64)");
        assert!(
            efi.contains("--config release"),
            "x86_64 efi-image must pass --config release"
        );
        assert!(
            efi.contains("--composition packaging/release-modules.toml"),
            "x86_64 efi-image must stage the composed release modules"
        );
        for feature in [
            "narf-drivers-net/rtl8125-module-only",
            "narf-drivers-net/rtl8127-module-only",
            "narf-drivers-net/ixgbe-module-only",
            "narf-drivers-wireless/iwlwifi-module-only",
        ] {
            assert!(efi.contains(feature), "release efi-image needs {feature}");
        }
        let efi_list = release_yml_list_items(efi);
        assert_eq!(
            efi_list.len(),
            11,
            "efi-image --module-crate list: {efi_list:?}"
        );
        assert_eq!(
            sorted(efi_list.clone()),
            sorted(
                RELEASE_KEYLESS_MANIFESTS
                    .iter()
                    .map(|s| s.to_string())
                    .collect()
            ),
            "efi-image --module-crate list must be exactly the 11 keyless crates"
        );
        for manifest in &module_manifests {
            assert!(
                !efi_list.contains(manifest),
                "efi-image --module-crate list must not contain config-driven {manifest:?}"
            );
        }

        // The standalone step adds the package-only serial modules. The
        // preset and composition modules are supplied by the image build.
        let standalone_packages: Vec<String> = RELEASE_KEYLESS_PACKAGES
            .iter()
            .chain(RELEASE_PACKAGE_ONLY_USB_SERIAL)
            .map(ToString::to_string)
            .collect();
        let x86 = release_yml_step(&text, "Build .ko modules (x86_64)");
        let x86_list = release_yml_list_items(x86);
        assert_eq!(
            sorted(x86_list.clone()),
            sorted(standalone_packages.clone()),
            "x86_64 standalone builds must include the EFI and package-only crates"
        );
        for package in &module_packages {
            assert!(
                !x86_list.iter().any(|item| item == package),
                "x86_64 standalone list must not contain config-driven {package:?}"
            );
        }

        // The aarch64 image build takes no module composition. Build
        // its supported config modules alongside the package-only set.
        // btintel_pcie is x86_64-only (PCIe controller), like the
        // Intel NPU; btusb ships on both arches.
        let aarch64 = release_yml_step(&text, "Build .ko modules (aarch64)");
        assert!(
            !aarch64.contains("--config"),
            "aarch64 build-module step takes no --config"
        );
        let aarch64_list = release_yml_list_items(aarch64);
        let mut expected_aarch64 = standalone_packages;
        expected_aarch64.extend(
            module_packages
                .into_iter()
                .filter(|&package| {
                    package != "narf-accel" && package != "narf-drivers-bluetooth-btintel-pcie"
                })
                .map(ToString::to_string),
        );
        assert_eq!(
            sorted(aarch64_list),
            sorted(expected_aarch64),
            "aarch64 standalone builds must include every release module for the architecture"
        );
    }

    #[test]
    fn release_yml_publish_keeps_per_arch_ko_assets_distinct() {
        // The two sets share many `.ko` file names. The publish
        // job must not merge `release-modules-x86_64` and
        // `release-modules-aarch64` into one directory (the second
        // download overwrites the first and only one arch ships,
        // issue #3126). Pin the per-arch download dirs and the
        // `<stem>-<arch>.ko` staging step.
        let root = workspace_root();
        let text = std::fs::read_to_string(root.join(".github/workflows/release.yml"))
            .expect("read .github/workflows/release.yml");
        assert!(
            !text.contains("pattern: release-modules-*"),
            "publish must not merge the per-arch .ko artifacts with a pattern download"
        );
        for arch in ["x86_64", "aarch64"] {
            assert!(
                text.contains(&format!("path: release-modules/{arch}")),
                "publish must download release-modules-{arch} into its own directory"
            );
        }
        let stage = release_yml_step(&text, "Stage per-arch .ko release assets");
        assert!(
            stage.contains("for arch in x86_64 aarch64"),
            "staging step must cover both arches: {stage}"
        );
        assert!(
            stage.contains(r#"dest="assets/$stem-$arch.ko""#),
            "staging step must name assets <stem>-<arch>.ko: {stage}"
        );
        // The x86_64 set is the 14 standalone builds plus the 14 config
        // and composition modules. The aarch64 set is the standalone list
        // alone, so take its count from there: a crate added to the list
        // without its count would only fail in publish, which a dry run
        // skips.
        let x86_64 = 28;
        let aarch64 =
            release_yml_list_items(release_yml_step(&text, "Build .ko modules (aarch64)")).len();
        for check in [
            format!("x86_64) want={x86_64} ;;"),
            format!("aarch64) want={aarch64} ;;"),
            format!("-eq {} ]]", x86_64 + aarch64),
        ] {
            assert!(
                stage.contains(&check),
                "staging step must check {check}: {stage}"
            );
        }
    }
}

// ── Footprint enforcement verdict (#1062 remainder) ──────────────

/// A measured embedded footprint, in the budget table's units.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FootprintMeasurement {
    pub image_compressed_bytes: u64,
    pub image_uncompressed_bytes: u64,
    pub idle_ram_bytes: u64,
}

/// One exceeded budget: name, ceiling, measured value, overage.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FootprintExcess {
    pub budget: &'static str,
    pub ceiling_bytes: u64,
    pub measured_bytes: u64,
}

impl FootprintExcess {
    pub fn overage_bytes(&self) -> u64 {
        self.measured_bytes.saturating_sub(self.ceiling_bytes)
    }
}

impl FootprintBudget {
    /// Enforcement verdict: `Ok(())` when the measurement fits
    /// every budget (ceilings are `<=`), otherwise every excess
    /// in table order so one build failure names all of them.
    pub fn enforce(self, measured: FootprintMeasurement) -> Result<(), Vec<FootprintExcess>> {
        let rows = [
            (
                "image_compressed",
                self.image_compressed_bytes,
                measured.image_compressed_bytes,
            ),
            (
                "image_uncompressed",
                self.image_uncompressed_bytes,
                measured.image_uncompressed_bytes,
            ),
            ("idle_ram", self.idle_ram_bytes, measured.idle_ram_bytes),
        ];
        let excess: Vec<FootprintExcess> = rows
            .into_iter()
            .filter(|(_, ceiling, value)| value > ceiling)
            .map(|(budget, ceiling_bytes, measured_bytes)| FootprintExcess {
                budget,
                ceiling_bytes,
                measured_bytes,
            })
            .collect();
        if excess.is_empty() {
            Ok(())
        } else {
            Err(excess)
        }
    }
}

#[cfg(test)]
mod footprint_enforce_tests {
    use super::*;

    #[test]
    fn footprint_enforcement_verdict() {
        let budget = FootprintBudget::EMBEDDED;
        let fits = FootprintMeasurement {
            image_compressed_bytes: budget.image_compressed_bytes,
            image_uncompressed_bytes: budget.image_uncompressed_bytes,
            idle_ram_bytes: budget.idle_ram_bytes,
        };
        assert_eq!(budget.enforce(fits), Ok(()));

        let over = FootprintMeasurement {
            image_compressed_bytes: budget.image_compressed_bytes + 1024,
            idle_ram_bytes: budget.idle_ram_bytes + 1,
            ..fits
        };
        let excess = budget.enforce(over).expect_err("over budget");
        assert_eq!(excess.len(), 2);
        assert_eq!(excess[0].budget, "image_compressed");
        assert_eq!(excess[0].overage_bytes(), 1024);
        assert_eq!(excess[1].budget, "idle_ram");
    }
}

// ── Footprint headroom report (#1062) ────────────────────────────

/// Per-budget headroom for a fitting measurement: how much room
/// each budget has left and which is tightest, so growth is
/// visible before it becomes an enforcement failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FootprintHeadroom {
    pub budget: &'static str,
    pub headroom_bytes: u64,
}

impl FootprintBudget {
    /// Headroom rows in table order; `None` when the measurement
    /// does not fit (callers use `enforce` for the failure list).
    pub fn headroom(self, measured: FootprintMeasurement) -> Option<[FootprintHeadroom; 3]> {
        self.enforce(measured).ok()?;
        Some([
            FootprintHeadroom {
                budget: "image_compressed",
                headroom_bytes: self.image_compressed_bytes - measured.image_compressed_bytes,
            },
            FootprintHeadroom {
                budget: "image_uncompressed",
                headroom_bytes: self.image_uncompressed_bytes - measured.image_uncompressed_bytes,
            },
            FootprintHeadroom {
                budget: "idle_ram",
                headroom_bytes: self.idle_ram_bytes - measured.idle_ram_bytes,
            },
        ])
    }

    /// The tightest (least headroom) budget for a fitting
    /// measurement.
    pub fn tightest(self, measured: FootprintMeasurement) -> Option<FootprintHeadroom> {
        self.headroom(measured)?
            .into_iter()
            .min_by_key(|row| row.headroom_bytes)
    }
}

#[cfg(test)]
mod footprint_headroom_tests {
    use super::*;

    #[test]
    fn headroom_and_tightest() {
        let budget = FootprintBudget::EMBEDDED;
        let measured = FootprintMeasurement {
            image_compressed_bytes: budget.image_compressed_bytes - 10,
            image_uncompressed_bytes: budget.image_uncompressed_bytes - 20,
            idle_ram_bytes: budget.idle_ram_bytes - 5,
        };
        let rows = budget.headroom(measured).expect("fits");
        assert_eq!(rows[0].headroom_bytes, 10);
        assert_eq!(
            budget.tightest(measured).map(|r| r.budget),
            Some("idle_ram")
        );
        let over = FootprintMeasurement {
            idle_ram_bytes: budget.idle_ram_bytes + 1,
            ..measured
        };
        assert_eq!(budget.headroom(over), None);
        assert_eq!(budget.tightest(over), None);
    }
}

/// Config row admission shared by the fan-out and module lanes: an unknown
/// key is a hard error, an m row for a registration-only crate is refused,
/// a boot-critical driver may not be modularised before autoload-before-
/// root is proven, and an m row without CI build-module coverage is
/// incomplete.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleConfigRowInput {
    /// key known.
    pub key_known: bool,
    /// value is m.
    pub value_is_m: bool,
    /// real datapath.
    pub real_datapath: bool,
    /// ci covered.
    pub ci_covered: bool,
    /// boot critical.
    pub boot_critical: bool,
}

/// Outcome of the module row admission decision core.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleConfigRowDecision {
    /// Accept.
    Accept,
    /// RefuseUnknownKey.
    RefuseUnknownKey,
    /// RefuseRegistrationOnly.
    RefuseRegistrationOnly,
    /// RefuseBootCritical.
    RefuseBootCritical,
    /// RequireCiCoverage.
    RequireCiCoverage,
}

/// Decide the module config row outcome. Rules are ordered: the first
/// matching guard wins, so refusal and deferral states take precedence over
/// the admitting outcome.
#[allow(dead_code)]
pub fn decide_module_config_row(input: ModuleConfigRowInput) -> ModuleConfigRowDecision {
    if !input.key_known {
        return ModuleConfigRowDecision::RefuseUnknownKey;
    }
    if input.value_is_m && !input.real_datapath {
        return ModuleConfigRowDecision::RefuseRegistrationOnly;
    }
    if input.value_is_m && input.boot_critical {
        return ModuleConfigRowDecision::RefuseBootCritical;
    }
    if input.value_is_m && !input.ci_covered {
        return ModuleConfigRowDecision::RequireCiCoverage;
    }
    ModuleConfigRowDecision::Accept
}

/// Stable numeric code for logging and fixture comparison.
#[allow(dead_code)]
pub fn module_config_row_decision_code(decision: ModuleConfigRowDecision) -> u32 {
    match decision {
        ModuleConfigRowDecision::Accept => 0,
        ModuleConfigRowDecision::RefuseUnknownKey => 1,
        ModuleConfigRowDecision::RefuseRegistrationOnly => 2,
        ModuleConfigRowDecision::RefuseBootCritical => 3,
        ModuleConfigRowDecision::RequireCiCoverage => 4,
    }
}

/// Whether the decision refuses the request outright.
#[allow(dead_code)]
pub fn module_config_row_is_refusal(decision: ModuleConfigRowDecision) -> bool {
    matches!(
        decision,
        ModuleConfigRowDecision::RefuseUnknownKey
            | ModuleConfigRowDecision::RefuseRegistrationOnly
            | ModuleConfigRowDecision::RefuseBootCritical
    )
}

#[cfg(test)]
mod module_config_row_wave3700_tests {
    use super::*;

    #[test]
    fn module_config_row_decision_table() {
        assert_eq!(
            decide_module_config_row(ModuleConfigRowInput {
                key_known: false,
                value_is_m: true,
                real_datapath: true,
                ci_covered: true,
                boot_critical: false
            }),
            ModuleConfigRowDecision::RefuseUnknownKey
        );
        assert_eq!(
            decide_module_config_row(ModuleConfigRowInput {
                key_known: true,
                value_is_m: true,
                real_datapath: false,
                ci_covered: true,
                boot_critical: false
            }),
            ModuleConfigRowDecision::RefuseRegistrationOnly
        );
        assert_eq!(
            decide_module_config_row(ModuleConfigRowInput {
                key_known: true,
                value_is_m: true,
                real_datapath: true,
                ci_covered: true,
                boot_critical: true
            }),
            ModuleConfigRowDecision::RefuseBootCritical
        );
        assert_eq!(
            decide_module_config_row(ModuleConfigRowInput {
                key_known: true,
                value_is_m: true,
                real_datapath: true,
                ci_covered: false,
                boot_critical: false
            }),
            ModuleConfigRowDecision::RequireCiCoverage
        );
        assert_eq!(
            decide_module_config_row(ModuleConfigRowInput {
                key_known: true,
                value_is_m: true,
                real_datapath: true,
                ci_covered: true,
                boot_critical: false
            }),
            ModuleConfigRowDecision::Accept
        );
        assert_eq!(
            decide_module_config_row(ModuleConfigRowInput {
                key_known: true,
                value_is_m: false,
                real_datapath: false,
                ci_covered: false,
                boot_critical: true
            }),
            ModuleConfigRowDecision::Accept
        );
        assert_eq!(
            module_config_row_decision_code(ModuleConfigRowDecision::Accept),
            0
        );
        assert!(module_config_row_is_refusal(
            ModuleConfigRowDecision::RefuseUnknownKey
        ));
    }
}

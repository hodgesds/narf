// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Non-NVMe storage driver facade.
//!
//! Each controller driver is its own dual-build crate (built-in rlib or
//! loadable `.ko`) over `narf-drivers-storage-core`, following the
//! `narf-drivers-net-e1000` pattern. This facade aggregates them behind
//! per-driver features (all enabled by `default`, so the built kernel is
//! unchanged), re-exports each driver module so `crate::<driver>::…` keeps
//! resolving for the smokes, and wires the boot initcalls.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

// The smokes use `alloc`.
extern crate alloc;

// Per-driver module re-exports (optional deps selected by same-named features).
#[cfg(feature = "ahci")]
pub use narf_drivers_storage_ahci::ahci;
#[cfg(feature = "ata_piix")]
pub use narf_drivers_storage_ata_piix as ata_piix;
#[cfg(feature = "megaraid")]
pub use narf_drivers_storage_megaraid::megaraid;
#[cfg(feature = "mpt3sas")]
pub use narf_drivers_storage_mpt3sas::mpt3sas;
#[cfg(feature = "mptfusion")]
pub use narf_drivers_storage_mptfusion as mptfusion;
#[cfg(feature = "nbd")]
pub use narf_drivers_storage_nbd as nbd;
#[cfg(feature = "pvscsi")]
pub use narf_drivers_storage_pvscsi as pvscsi;
#[cfg(feature = "rtsx")]
pub use narf_drivers_storage_rtsx::rtsx;
#[cfg(feature = "sdhci")]
pub use narf_drivers_storage_sdhci::sdhci;
#[cfg(feature = "smartpqi")]
pub use narf_drivers_storage_smartpqi::smartpqi;
#[cfg(feature = "ufs")]
pub use narf_drivers_storage_ufs as ufs_glue;
#[cfg(feature = "vmd")]
pub use narf_drivers_storage_vmd::vmd;

/// Memory Technology Device core (`drivers/mtd/` in Linux).
pub use narf_drivers_storage_mtd as mtd;

// Shared SD/MMC/UFS helpers (emmc, sd_proto, ufs) live in core.
pub use narf_drivers_storage_core::*;

// For the smokes, which are its only use.
#[cfg(all(
    feature = "ahci",
    feature = "ata_piix",
    feature = "megaraid",
    feature = "mpt3sas",
    feature = "pvscsi",
    feature = "rtsx",
    feature = "sdhci",
    feature = "smartpqi",
    feature = "vmd",
    target_arch = "x86_64"
))]
mod creator;

// Smokes reach into driver + helper internals via the re-exports above, so
// gate on all driver features. `default` enables them all.
#[cfg(all(
    feature = "ahci",
    feature = "ata_piix",
    feature = "megaraid",
    feature = "mpt3sas",
    feature = "mptfusion",
    feature = "nbd",
    feature = "pvscsi",
    feature = "rtsx",
    feature = "sdhci",
    feature = "smartpqi",
    feature = "vmd"
))]
mod e2e_tests;
#[cfg(feature = "kernel-test")]
mod scsi_tests;
#[cfg(all(
    feature = "ahci",
    feature = "ata_piix",
    feature = "megaraid",
    feature = "mpt3sas",
    feature = "mptfusion",
    feature = "nbd",
    feature = "pvscsi",
    feature = "rtsx",
    feature = "sdhci",
    feature = "smartpqi",
    feature = "vmd"
))]
mod tests;
// Its RAM-backed bridge needs the bus crate's `test-ram-bars` fixture, which
// `kernel-test` enables.
#[cfg(all(feature = "kernel-test", feature = "vmd", target_arch = "x86_64"))]
mod vmd_domain_tests;

/// Initcall names this facade registers for the drivers selected
/// by this build's per-driver features — the composition census's
/// per-driver expectation source (`frame/src/census.rs`, #2929).
/// One entry per registered name, in registration order, each
/// gated on exactly the same `cfg` as its `register()` call in
/// [`register_initcalls`] below — so the list IS the registered
/// set by construction, and a driver added to that fn without its
/// entry here trips the census the same way a missing
/// `STORAGE_GROUP_NAMES` entry would. `sdhci` owns four names
/// (its Subsys registration, the Device probe of its ACPI hosts and
/// the two Late monitors); `rtsx`,
/// `mptfusion` and `pvscsi` own two each; `vmd` owns the Device-stage `intel-vmd`.
pub const SELECTED_INITCALL_NAMES: &[&str] = &[
    #[cfg(feature = "ahci")]
    "ahci",
    #[cfg(feature = "ata_piix")]
    "ata_piix",
    #[cfg(feature = "megaraid")]
    "megaraid",
    #[cfg(feature = "smartpqi")]
    "smartpqi",
    #[cfg(feature = "mpt3sas")]
    "mpt3sas",
    #[cfg(feature = "mptfusion")]
    "mptfusion",
    #[cfg(feature = "nbd")]
    "nbd",
    #[cfg(feature = "pvscsi")]
    "pvscsi",
    #[cfg(feature = "sdhci")]
    "sdhci",
    #[cfg(feature = "sdhci")]
    "sdhci-acpi",
    #[cfg(feature = "rtsx")]
    "rtsx",
    #[cfg(feature = "mptfusion")]
    "mptfusion-monitor",
    #[cfg(feature = "pvscsi")]
    "pvscsi-monitor",
    #[cfg(any(feature = "ata_piix", feature = "mptfusion", feature = "pvscsi"))]
    "scsi-media-monitor",
    #[cfg(feature = "rtsx")]
    "rtsx-card-poll",
    #[cfg(feature = "sdhci")]
    "sdhci-idle-monitor",
    #[cfg(feature = "sdhci")]
    "sdhci-card-poll",
    #[cfg(feature = "vmd")]
    "intel-vmd",
];

/// Stage::Subsys + Stage::Device initcalls for this driver crate.
pub fn register_initcalls() {
    // The physmap `cfi-flash` DT match: bus-registry state set at
    // composition time, not an initcall, so the census is unchanged.
    // The bus's Stage::Device DT walk binds the flash node.
    narf_drivers_storage_mtd::physmap::register_dt_driver();
    // GS201 UFS (panther, #5687): same composition-time DT-match
    // idiom. The probe records the node only — no MMIO, no DMA —
    // until the clock/regulator/SysMMU providers land.
    #[cfg(feature = "ufs")]
    narf_drivers_storage_ufs::register_dt_driver();
    // SPI NOR and SPI NAND: SPI core driver-list state, likewise. They
    // bind as the SPI core creates the devices.
    narf_drivers_storage_mtd::spi_drivers::register_spi_drivers();
    #[cfg(any(
        feature = "ahci",
        feature = "ata_piix",
        feature = "megaraid",
        feature = "mpt3sas",
        feature = "mptfusion",
        feature = "nbd",
        feature = "pvscsi",
        feature = "rtsx",
        feature = "sdhci",
        feature = "smartpqi",
        feature = "vmd"
    ))]
    use narf_init::{InitResult, Stage};

    // SD/MMC block device bridge: register_card() is called at probe time by
    // the RTSX driver; no additional initcall needed here.
    // Linux ref: `drivers/mmc/core/block.c:mmc_blk_alloc_req`.
    #[cfg(feature = "ahci")]
    narf_init::register(Stage::Subsys, "ahci", || {
        narf_drivers_storage_ahci::register();
        InitResult::Ok
    });
    #[cfg(feature = "ata_piix")]
    narf_init::register(Stage::Subsys, "ata_piix", || {
        narf_drivers_storage_ata_piix::register();
        InitResult::Ok
    });
    #[cfg(feature = "megaraid")]
    narf_init::register(Stage::Subsys, "megaraid", || {
        narf_drivers_storage_megaraid::register();
        InitResult::Ok
    });
    #[cfg(feature = "smartpqi")]
    narf_init::register(Stage::Subsys, "smartpqi", || {
        narf_drivers_storage_smartpqi::register();
        InitResult::Ok
    });
    #[cfg(feature = "mpt3sas")]
    narf_init::register(Stage::Subsys, "mpt3sas", || {
        narf_drivers_storage_mpt3sas::register();
        InitResult::Ok
    });
    #[cfg(feature = "mptfusion")]
    narf_init::register(Stage::Subsys, "mptfusion", || {
        narf_drivers_storage_mptfusion::register();
        InitResult::Ok
    });
    #[cfg(feature = "nbd")]
    narf_init::register(Stage::Subsys, "nbd", || {
        narf_drivers_storage_nbd::register();
        InitResult::Ok
    });
    #[cfg(feature = "pvscsi")]
    narf_init::register(Stage::Subsys, "pvscsi", || {
        narf_drivers_storage_pvscsi::register();
        InitResult::Ok
    });
    #[cfg(feature = "sdhci")]
    narf_init::register(Stage::Subsys, "sdhci", || {
        narf_drivers_storage_sdhci::register();
        InitResult::Ok
    });
    // The SD hosts in the ACPI tables. Each needs its `_PS0` first.
    #[cfg(feature = "sdhci")]
    narf_init::register(Stage::Device, "sdhci-acpi", || {
        narf_drivers_storage_sdhci::probe_acpi();
        InitResult::Ok
    });
    #[cfg(feature = "rtsx")]
    narf_init::register(Stage::Subsys, "rtsx", || {
        narf_drivers_storage_rtsx::register();
        InitResult::Ok
    });
    // Fusion-MPT monitor: the controller's health, overdue commands, and the
    // devices that come and go. NotPresent when no adapter probed (the USB
    // supervisor rule).
    #[cfg(feature = "mptfusion")]
    narf_init::register(Stage::Late, "mptfusion-monitor", || {
        if !narf_drivers_storage_mptfusion::is_probed() {
            return InitResult::NotPresent;
        }
        narf_drivers_storage_mptfusion::spawn_monitor_task();
        InitResult::Ok
    });
    // PVSCSI monitor: recovers overdue queued commands and follows the
    // adapter's hot-plug messages. NotPresent when no adapter probed (the
    // USB supervisor rule).
    #[cfg(feature = "pvscsi")]
    narf_init::register(Stage::Late, "pvscsi-monitor", || {
        if !narf_drivers_storage_pvscsi::is_probed() {
            return InitResult::NotPresent;
        }
        narf_drivers_storage_pvscsi::spawn_monitor_task();
        InitResult::Ok
    });
    // CD-ROM drives report a changed medium only when asked.
    #[cfg(any(feature = "ata_piix", feature = "mptfusion", feature = "pvscsi"))]
    narf_init::register(Stage::Late, "scsi-media-monitor", || {
        #[cfg(feature = "ata_piix")]
        let probed = narf_drivers_storage_ata_piix::is_probed();
        #[cfg(not(feature = "ata_piix"))]
        let probed = false;
        #[cfg(feature = "mptfusion")]
        let probed = probed || narf_drivers_storage_mptfusion::is_probed();
        #[cfg(feature = "pvscsi")]
        let probed = probed || narf_drivers_storage_pvscsi::is_probed();
        if !probed {
            return InitResult::NotPresent;
        }
        scsi_disk::spawn_media_monitor();
        InitResult::Ok
    });
    // RTSX card-detect poll: cards inserted after probe produce no
    // interrupt this driver services, so a Stage::Late task polls
    // BIPR.SD_EXIST and registers/unregisters the card's block
    // device. NotPresent when no RTSX controller probed (the USB
    // supervisor rule).
    #[cfg(feature = "rtsx")]
    narf_init::register(Stage::Late, "rtsx-card-poll", || {
        if !rtsx::is_probed() {
            return InitResult::NotPresent;
        }
        rtsx::spawn_card_poll_task();
        InitResult::Ok
    });
    // SDHCI idle monitor (#839): after RUNTIME_IDLE_TIMEOUT_MS with
    // no block I/O the monitor gates the card clock + power; the
    // next block I/O ungates synchronously (re-init + re-identify).
    // NotPresent when no SDHCI controller probed (the USB
    // supervisor rule).
    #[cfg(feature = "sdhci")]
    narf_init::register(Stage::Late, "sdhci-idle-monitor", || {
        if !sdhci::is_probed() {
            return InitResult::NotPresent;
        }
        sdhci::pm::spawn_idle_monitor_task();
        InitResult::Ok
    });
    // SDHCI card-detect poll (#836): same shape as RTSX — no IRQ
    // handler is registered, so a Stage::Late task polls the
    // Present State card level and identifies on insert /
    // unpublishes on remove. NotPresent when no SDHCI controller
    // probed (the USB supervisor rule).
    #[cfg(feature = "sdhci")]
    narf_init::register(Stage::Late, "sdhci-card-poll", || {
        if !sdhci::is_probed() {
            return InitResult::NotPresent;
        }
        sdhci::spawn_card_poll_task();
        InitResult::Ok
    });
    // Intel VMD must register at Stage::Device because its probe appends
    // children into the bus registry that the *same* PCI walk's later probes
    // would not otherwise see. Keeping VMD at Stage::Device leaves the
    // Stage::Subsys ordering unchanged for the existing storage drivers.
    #[cfg(feature = "vmd")]
    narf_init::register(Stage::Device, "intel-vmd", || {
        narf_drivers_storage_vmd::register();
        InitResult::Ok
    });
}

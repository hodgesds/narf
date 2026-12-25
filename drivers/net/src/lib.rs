// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-drivers-net — hardware NIC driver facade.
//!
//! Each NIC driver is its own crate (see `narf-drivers-net-e1000` for the
//! dual-build pattern): buildable as a built-in (linked into the kernel) or a
//! loadable `.ko` from one source. This facade aggregates them behind
//! per-driver cargo features — all enabled by `default`, so the built kernel is
//! unchanged — re-exports each driver module so `narf_drivers_net::<driver>`
//! and `crate::<driver>::…` keep resolving for the smokes and external callers,
//! and wires every enabled driver's registration into the boot initcalls.
//!
//! The driver-agnostic surface (`HwNic`, `NicModel`, `NicCaps`,
//! `NicDescriptor`, `NicError`) and the Realtek PHY helpers live in
//! `narf-drivers-net-core`, re-exported here.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

// The smokes in `tests` use `alloc`.
extern crate alloc;

// Per-driver module re-exports. Each is an optional dependency selected by a
// same-named feature; `default` enables them all.
#[cfg(feature = "aqc1xx")]
pub use narf_drivers_net_aqc1xx::aqc113;
#[cfg(feature = "atheros")]
pub use narf_drivers_net_atheros::atheros;
#[cfg(feature = "bnxt")]
pub use narf_drivers_net_bnxt::bnxt;
#[cfg(feature = "cxgb4")]
pub use narf_drivers_net_cxgb4::cxgb4;
#[cfg(feature = "e100")]
pub use narf_drivers_net_e100 as e100;
#[cfg(feature = "e1000")]
pub use narf_drivers_net_e1000::e1000;
#[cfg(feature = "ena")]
pub use narf_drivers_net_ena as ena;
#[cfg(feature = "enic")]
pub use narf_drivers_net_enic::enic;
#[cfg(feature = "forcedeth")]
pub use narf_drivers_net_forcedeth::forcedeth;
#[cfg(feature = "genet")]
pub use narf_drivers_net_genet::genet;
#[cfg(feature = "i40e")]
pub use narf_drivers_net_i40e::i40e;
#[cfg(feature = "igb")]
pub use narf_drivers_net_igb::igb;
#[cfg(feature = "igc")]
pub use narf_drivers_net_igc::igc;
#[cfg(feature = "ixgbe")]
pub use narf_drivers_net_ixgbe::ixgbe;
#[cfg(feature = "mlx4")]
pub use narf_drivers_net_mlx4::mlx4;
#[cfg(feature = "mlx5")]
pub use narf_drivers_net_mlx5::mlx5;
// The Realtek family ships as one crate (dependency chain + shared rtl_phy).
#[cfg(feature = "realtek")]
pub use narf_drivers_net_realtek::{r8169, rtl8125, rtl8126, rtl8127};
#[cfg(feature = "rtl8139")]
pub use narf_drivers_net_rtl8139::rtl8139;
#[cfg(feature = "tg3")]
pub use narf_drivers_net_tg3::tg3;
#[cfg(feature = "vmxnet3")]
pub use narf_drivers_net_vmxnet3::vmxnet3;

pub use narf_drivers_net_core::*;

/// Bosch M_CAN controller driver (#1060): built in, DT-probed.
pub mod m_can;

// Per-driver smoke tests register against `narf-kernel-test` and land in the
// same `narf.tests` ELF section. They reach into the driver modules via the
// re-exports above, so the suite compiles only when every driver crate is
// present — gate on all driver features. `default` enables them all, so
// standard builds compile the full suite.
#[cfg(all(
    feature = "aqc1xx",
    feature = "atheros",
    feature = "bnxt",
    feature = "cxgb4",
    feature = "e100",
    feature = "e1000",
    feature = "ena",
    feature = "enic",
    feature = "forcedeth",
    feature = "genet",
    feature = "i40e",
    feature = "igb",
    feature = "igc",
    feature = "ixgbe",
    feature = "mlx4",
    feature = "mlx5",
    feature = "realtek",
    feature = "rtl8139",
    feature = "tg3",
    feature = "vmxnet3"
))]
mod tests;

/// Initcall names this facade registers for the drivers selected
/// by this build's per-driver features — the composition census's
/// per-driver expectation source (`frame/src/census.rs`, #2929).
/// One entry per registered name, in registration order, each
/// gated on exactly the same `cfg` as its `register()` call in
/// [`register_initcalls`] / [`register_late_firmware_initcalls`]
/// below — so the list IS the registered set by construction, and
/// a driver added to either register fn without its entry here
/// trips the census the same way a missing
/// `NET_GROUP_NAMES` entry would. `qemu-static-ipv4` is excluded
/// on purpose: it is not a config key and never in the census
/// baseline (only QEMU run paths enable that facade feature).
pub const SELECTED_INITCALL_NAMES: &[&str] = &[
    #[cfg(feature = "cxgb4")]
    "cxgb4",
    #[cfg(all(feature = "aqc1xx", not(feature = "aqc1xx-module-only")))]
    "aqc1xx",
    #[cfg(feature = "e100")]
    "e100",
    #[cfg(all(feature = "e1000", not(feature = "e1000-module-only")))]
    "e1000",
    #[cfg(feature = "ena")]
    "ena",
    #[cfg(feature = "i40e")]
    "i40e",
    #[cfg(feature = "realtek")]
    "realtek",
    #[cfg(all(feature = "mlx4", not(feature = "mlx4-module-only")))]
    "mlx4",
    #[cfg(all(feature = "mlx5", not(feature = "mlx5-module-only")))]
    "mlx5",
    #[cfg(feature = "ixgbe")]
    "ixgbe",
    #[cfg(all(feature = "igb", not(feature = "igb-module-only")))]
    "igb",
    #[cfg(all(feature = "igc", not(feature = "igc-module-only")))]
    "igc",
    #[cfg(all(feature = "rtl8139", not(feature = "rtl8139-module-only")))]
    "rtl8139",
    #[cfg(all(feature = "atheros", not(feature = "atheros-module-only")))]
    "atheros",
    #[cfg(all(feature = "tg3", not(feature = "tg3-module-only")))]
    "tg3",
    #[cfg(all(feature = "vmxnet3", not(feature = "vmxnet3-module-only")))]
    "vmxnet3",
    #[cfg(all(feature = "forcedeth", not(feature = "forcedeth-module-only")))]
    "forcedeth",
    #[cfg(feature = "bnxt")]
    "bnxt",
    #[cfg(feature = "enic")]
    "enic",
    #[cfg(all(feature = "genet", not(feature = "genet-module-only")))]
    "genet",
    #[cfg(feature = "realtek")]
    "rtl8127-phy-firmware",
    #[cfg(feature = "realtek")]
    "rtl8125-phy-firmware",
    #[cfg(feature = "realtek")]
    "rtl8126-phy-firmware",
];

/// Register the late PHY-firmware pass.
///
/// Kept out of [`register_initcalls`] because it must run after the firmware
/// registry has been populated, and `Stage::Late` initcalls run in
/// registration order — this crate registers before `narf-firmware` does.
/// `bare_main` calls this after `narf_firmware::register_initcalls()`, which is
/// what puts it after the initramfs and rootfs firmware scans.
pub fn register_late_firmware_initcalls() {
    #[cfg(feature = "realtek")]
    {
        use narf_init::{InitResult, Stage};
        #[cfg(not(feature = "rtl8127-module-only"))]
        narf_init::register(Stage::Late, "rtl8127-phy-firmware", || {
            narf_drivers_net_realtek::configure_rtl8127_phy_late();
            InitResult::Ok
        });
        #[cfg(not(feature = "rtl8125-module-only"))]
        narf_init::register(Stage::Late, "rtl8125-phy-firmware", || {
            narf_drivers_net_realtek::configure_rtl8125_phy_late();
            InitResult::Ok
        });
        narf_init::register(Stage::Late, "rtl8126-phy-firmware", || {
            narf_drivers_net_realtek::configure_rtl8126_phy_late();
            InitResult::Ok
        });
    }

    #[cfg(feature = "qemu-static-ipv4")]
    {
        use core::fmt::Write as _;
        use narf_init::{InitResult, Stage};

        narf_init::register(Stage::Late, "qemu-static-ipv4", || {
            let Some(iface) = narf_net::iface::primary() else {
                return InitResult::Error("qemu static IPv4 found no interface");
            };
            let name = iface.name;
            if !narf_net::iface::set_link_state(&name, true) {
                return InitResult::Error("qemu static IPv4 configuration failed");
            }
            narf_net::iface::add_addr(&name, [10, 0, 2, 15], 24);
            narf_net::iface::set_iface_ipv4(&name, [10, 0, 2, 15], [10, 0, 2, 2]);
            let _ = writeln!(
                narf_console::Writer,
                "  net: qemu static config — {} = 10.0.2.15/24 gw 10.0.2.2",
                name,
            );
            InitResult::Ok
        });
    }
}

/// Stage::Subsys initcalls for this driver crate. Each enabled driver crate's
/// `register()` registers its PCI match(es); the Realtek family registers all
/// four of its drivers from one entry.
pub fn register_initcalls() {
    #[cfg(any(
        feature = "aqc1xx",
        feature = "atheros",
        feature = "bnxt",
        feature = "cxgb4",
        feature = "e100",
        feature = "e1000",
        feature = "ena",
        feature = "enic",
        feature = "forcedeth",
        feature = "genet",
        feature = "i40e",
        feature = "igc",
        feature = "ixgbe",
        feature = "mlx4",
        feature = "mlx5",
        feature = "realtek",
        feature = "rtl8139",
        feature = "tg3",
        feature = "vmxnet3"
    ))]
    use narf_init::{InitResult, Stage};

    #[cfg(feature = "cxgb4")]
    narf_init::register(Stage::Subsys, "cxgb4", || {
        narf_drivers_net_cxgb4::register();
        InitResult::Ok
    });
    #[cfg(all(feature = "aqc1xx", not(feature = "aqc1xx-module-only")))]
    narf_init::register(Stage::Subsys, "aqc1xx", || {
        narf_drivers_net_aqc1xx::register();
        InitResult::Ok
    });
    #[cfg(feature = "e100")]
    narf_init::register(Stage::Subsys, "e100", || {
        narf_drivers_net_e100::register();
        InitResult::Ok
    });
    #[cfg(all(feature = "e1000", not(feature = "e1000-module-only")))]
    narf_init::register(Stage::Subsys, "e1000", || {
        narf_drivers_net_e1000::register();
        InitResult::Ok
    });
    #[cfg(feature = "ena")]
    narf_init::register(Stage::Subsys, "ena", || {
        narf_drivers_net_ena::register();
        InitResult::Ok
    });
    #[cfg(feature = "i40e")]
    narf_init::register(Stage::Subsys, "i40e", || {
        narf_drivers_net_i40e::register();
        InitResult::Ok
    });
    #[cfg(feature = "realtek")]
    narf_init::register(Stage::Subsys, "realtek", || {
        narf_drivers_net_realtek::register();
        InitResult::Ok
    });
    #[cfg(all(feature = "mlx4", not(feature = "mlx4-module-only")))]
    narf_init::register(Stage::Subsys, "mlx4", || {
        narf_drivers_net_mlx4::register();
        InitResult::Ok
    });
    #[cfg(all(feature = "mlx5", not(feature = "mlx5-module-only")))]
    narf_init::register(Stage::Subsys, "mlx5", || {
        narf_drivers_net_mlx5::register();
        InitResult::Ok
    });
    #[cfg(feature = "ixgbe")]
    narf_init::register(Stage::Subsys, "ixgbe", || {
        narf_drivers_net_ixgbe::register();
        InitResult::Ok
    });
    #[cfg(all(feature = "igb", not(feature = "igb-module-only")))]
    narf_init::register(Stage::Subsys, "igb", || {
        narf_drivers_net_igb::register();
        InitResult::Ok
    });
    #[cfg(all(feature = "igc", not(feature = "igc-module-only")))]
    narf_init::register(Stage::Subsys, "igc", || {
        narf_drivers_net_igc::register();
        InitResult::Ok
    });
    #[cfg(all(feature = "rtl8139", not(feature = "rtl8139-module-only")))]
    narf_init::register(Stage::Subsys, "rtl8139", || {
        narf_drivers_net_rtl8139::register();
        InitResult::Ok
    });
    #[cfg(all(feature = "atheros", not(feature = "atheros-module-only")))]
    narf_init::register(Stage::Subsys, "atheros", || {
        narf_drivers_net_atheros::register();
        InitResult::Ok
    });
    #[cfg(all(feature = "tg3", not(feature = "tg3-module-only")))]
    narf_init::register(Stage::Subsys, "tg3", || {
        narf_drivers_net_tg3::register();
        InitResult::Ok
    });
    #[cfg(all(feature = "vmxnet3", not(feature = "vmxnet3-module-only")))]
    narf_init::register(Stage::Subsys, "vmxnet3", || {
        narf_drivers_net_vmxnet3::register();
        InitResult::Ok
    });
    #[cfg(all(feature = "forcedeth", not(feature = "forcedeth-module-only")))]
    narf_init::register(Stage::Subsys, "forcedeth", || {
        narf_drivers_net_forcedeth::register();
        InitResult::Ok
    });
    #[cfg(feature = "bnxt")]
    narf_init::register(Stage::Subsys, "bnxt", || {
        narf_drivers_net_bnxt::register();
        InitResult::Ok
    });
    #[cfg(feature = "enic")]
    narf_init::register(Stage::Subsys, "enic", || {
        narf_drivers_net_enic::register();
        InitResult::Ok
    });
    #[cfg(all(feature = "genet", not(feature = "genet-module-only")))]
    narf_init::register(Stage::Subsys, "genet", || {
        narf_drivers_net_genet::register();
        InitResult::Ok
    });
    // M_CAN (#1060): registering a DT match is not itself an
    // initcall — the Stage::Device probe walk binds enabled
    // nodes — so it needs no census entry.
    m_can::register_dt_driver();
}

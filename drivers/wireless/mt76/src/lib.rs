// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/mediatek/mt76/. See LICENSES.md.

//! MediaTek CONNAC2/CONNAC3 Wi-Fi (MT7921 / MT7922 / MT7961 / MT7920 +
//! MT7925) — dual-build (built-in or loadable `.ko`).
//!
//! Promoted from the former `drivers/wireless/src/mt7921/` module. See
//! `drivers/net/i40e/` for the reference dual-build shape.
//!
//! One source tree, two builds. The driver in [`mt7921`] (L1 remap, WFDMA
//! rings, MCU framing, firmware download, the station join with its in-driver
//! WPA2/WPA3 supplicant, the packet path) reaches the kernel only through
//! [`platform`]: the kernel's crates built in, `narf-module-rt` and the KABI
//! in the `.ko` (the `drivers/wireless/ath11k` precedent).
//!
//! - Built in, [`iface`] is the full `WirelessNetIface` netdev (station, AP,
//!   P2P, monitor, WoW, system PM). The retired private copy-mode family host
//!   (`module_host.rs` / `module_protocol.rs`, family `"mt76"` v1) is gone:
//!   no host answers that family any more, and the loadable frontend runs
//!   MCU/WFDMA in-module over the generic `WIFI` host instead.
//! - As a module, `mt7921::pci_kabi` binds the function over the KABI and
//!   `iface_module` publishes the station netdev and wiphy through the netif
//!   bridge and the generic `WIFI` family host (version 2), plus the passive
//!   monitor role: MONITOR advertised in `REGISTER_WIPHY`, mode and channel
//!   driven by the host's `SET_IFTYPE` / `SET_MONITOR_CHANNEL` events,
//!   capture published to AF_PACKET under a kernel-minted token. The AP role
//!   is carried too: AP advertised in `REGISTER_WIPHY` with the `ext::AP`
//!   extension word, mode driven by `SET_IFTYPE` to AP (3), and the control
//!   plane (start/stop, beacon, stations, keys, management and control-port
//!   TX) over the `EVENT_AP_*` events completing as `OP_AP_RESULT`, with
//!   native receive events as `OP_AP_EVENT`.
//!
//! ## Hardware validation is gated
//!
//! QEMU emulates no MediaTek Wi-Fi PCIe device, so chip-id read, firmware
//! download, and association cannot run here. Validation includes dual builds,
//! command fixtures, native descriptor models and retained station/reset
//! ownership tests on both architectures. These do not establish RF acceptance.

#![no_std]
#![feature(arbitrary_self_types)]
#![allow(dead_code)]

extern crate alloc;

use narf_driver_macros::narf_driver;

#[cfg(feature = "builtin")]
mod creator;
/// Retirement smokes for the removed copy-mode family host.
#[cfg(feature = "builtin")]
#[path = "module_tests.rs"]
mod tests;

/// Heap-retain infrequent control futures outside their callers,
/// type-erased so polling cannot inline the child's state machine
/// into the parent frame (#4035). Pure alloc/core: both builds.
pub mod future_heap {
    use alloc::boxed::Box;
    use core::{
        future::Future,
        pin::Pin,
        task::{Context, Poll},
    };

    #[inline(never)]
    pub fn build<'a, F: Future + 'a>(make: impl FnOnce() -> F) -> HeapFuture<'a, F::Output, F> {
        HeapFuture {
            inner: Erased(Box::pin(make())),
            _marker: core::marker::PhantomData,
        }
    }

    /// Type-erased heap future. `F` is retained only as a phantom marker so
    /// this type is `Send`/`Sync` exactly when the erased future is — the
    /// same auto traits `Pin<Box<F>>` had before type erasure (#4035) — while
    /// the future itself lives behind a `dyn` pointer and polls indirectly.
    pub struct HeapFuture<'a, T, F = ()> {
        inner: Erased<'a, T>,
        _marker: core::marker::PhantomData<F>,
    }

    struct Erased<'a, T>(Pin<Box<dyn Future<Output = T> + 'a>>);

    // SAFETY: `Erased` is private and reachable only through `HeapFuture`,
    // whose `PhantomData<F>` gates `Send`/`Sync` on the erased future `F`
    // itself, so moving/sharing a `HeapFuture` moves/shares `F` only when
    // `F: Send`/`F: Sync` allows it. Polling needs `&mut HeapFuture` and
    // dropping needs ownership, so `&HeapFuture` cannot touch the future.
    unsafe impl<T> Send for Erased<'_, T> {}
    // SAFETY: as for `Send`.
    unsafe impl<T> Sync for Erased<'_, T> {}
    // The erased future is heap-pinned behind the box, so moving a
    // `HeapFuture` never moves it, whatever `F`'s own `Unpin` is.
    impl<T, F> Unpin for HeapFuture<'_, T, F> {}

    impl<T, F> HeapFuture<'_, T, F> {
        /// Pin-projection for manual polling, as `Pin::as_mut` was used on
        /// the `pin!`ed futures this type replaces.
        pub fn as_mut(&mut self) -> Pin<&mut Self> {
            Pin::new(self)
        }
    }

    impl<T, F> core::fmt::Debug for HeapFuture<'_, T, F> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("HeapFuture").finish_non_exhaustive()
        }
    }

    impl<T, F> Future for HeapFuture<'_, T, F> {
        type Output = T;

        // Keep reconstruction/control polling separate under fat LTO too.
        // This indirection is used only outside packet/IRQ fast paths.
        #[inline(never)]
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            self.get_mut().inner.0.as_mut().poll(cx)
        }
    }
}

/// Kernel services under one name in both builds.
pub mod mt76_gro_eligibility;
pub mod mt76_rx_reassembly;
pub mod mt76_wtbl_translation;
pub mod platform;

/// The driver. One source tree in both builds.
pub mod mt7921;

/// The CONNAC3 UNI MCU layer (kernel-free; its smokes are built-in only).
pub mod mt7925;

/// MT7996-family admission (classification + park-and-refuse;
/// no PCI registration until DMA/MCU slices land, #3754).
pub mod mt7996;

#[cfg(feature = "builtin")]
pub mod iface;

/// Station helpers both netdevs share (scan plans, join resolution).
pub(crate) mod iface_station;

/// The module build's polled device-PM protocol (`module_pm.rs` in the
/// kernel); always compiled so the kernel tests can pin it.
pub mod module_pm;

/// The station netdev and wiphy of the module build.
#[cfg(feature = "module")]
pub mod iface_module;

// Re-export the key driver surface so the facade (and tests in other crates)
// can reach it through the crate root, mirroring the pre-promotion module.
#[cfg(feature = "builtin")]
pub use iface::Mt76Iface;
#[cfg(feature = "builtin")]
pub use mt7921::{
    firmware_blobs_for, is_mt7925_did, l1_remap, name_for, probe, Mt7921Device, ProbeError,
    ALL_DEV_IDS, ITTIM_VENDOR, MTK_DEV_MT7920, MTK_DEV_MT7921, MTK_DEV_MT7921_ALT, MTK_DEV_MT7922,
    MTK_DEV_MT7925, MTK_DEV_MT7925_ALT, MTK_DEV_MT7961, MTK_VENDOR,
};

narf_driver! {
    name: "mt76",
    module: {
        version: "0.1.0",
        license: "GPL-2.0-or-later",
        author: "narf",
        description: "MediaTek CONNAC2/CONNAC3 Wi-Fi (MT7921/MT7922/MT7961/MT7920/MT7925)",
        target_domain: "net",
        required_caps: "BusDevice:Write,NetIface:Write,DmaBuffer:Write,Firmware:Read,Rng:Read",
    },
    register: do_register,
    exit: mt7921::pci::exit,
}

#[cfg(feature = "builtin")]
fn do_register() {
    mt7921::register();
}

/// `mt76.debug=1` (or the load argument `debug=1`): the routine firmware and
/// station traces the built-in driver prints under `mt76.dyndbg=+p`
/// ([`mt7921::debug`]), declared so the loader applies it before init.
#[cfg(feature = "module")]
#[used]
#[link_section = ".narf_kparams"]
static KPARAMS: [u8; 7] = *b"debug=\n";

#[cfg(feature = "module")]
fn do_register() {
    mt7921::pci::register();
}

// The `narf_driver!` macro above generates the public `register()` entry point
// (it calls `do_register`). The `narf-drivers-wireless` facade invokes
// `mt76::register()` from its `Stage::Subsys` initcall.

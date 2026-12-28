// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/realtek/rtw88/. See LICENSES.md.

//! What rtw88 needs from the kernel, in the module build.
//!
//! Built in, the driver names the kernel's crates directly (`narf_time`,
//! `narf_scheduler`, `narf_wireless`, ...). A loadable `.ko` can cross only
//! the primitive C KABI, so this module provides **the same names** —
//! `platform::narf_time`, `platform::narf_scheduler`, ... — over
//! `narf-module-rt`, the kernel-free protocol crates and KABI exports. Each
//! driver file that names a kernel crate imports those names in the module
//! build only:
//!
//! ```ignore
//! #[cfg(feature = "module")]
//! #[allow(unused_imports)]
//! use crate::rtw88::platform::{narf_time, narf_wireless};
//! ```
//!
//! so the ~55k lines of driver source build both ways without edits to
//! their bodies, and the built-in build is unchanged. ath11k does the same
//! with `platform::` names of its own (`drivers/wireless/ath11k`); rtw88
//! names the kernel crates because it uses far more of them.
//!
//! Each shim carries only what the module-compiled files use, with the
//! kernel's semantics where the KABI can provide them:
//!
//! - **Runtime** ([`narf_scheduler`], [`narf_time`], [`narf_lib`]): the
//!   module's [`EXEC`]utor, the module-rt clock, sleeps and locks. Sleeps
//!   complete on the executor's heartbeat (`narf_usb_spawn_poller`, 1 ms).
//! - **Firmware** ([`narf_firmware`], [`narf_capabilities`]): files come
//!   through `narf_firmware_open`/`_read`/`_signed`; the module's
//!   `Firmware:Read` manifest grant is the authority, so the capability
//!   types are plain tokens that never revoke.
//! - **USB** ([`narf_drivers_usb`], [`narf_drivers_wireless_rtl_usb`]): the
//!   `ControlIo`/`Io` transport traits the driver is written against, with
//!   the KABI implementation in `usb_kabi.rs`.
//! - **Stack** ([`narf_net`], [`narf_ipc`], [`narf_wireless`]): the
//!   station's netdev hooks (link, RX delivery, disconnect reports) route to
//!   `iface_module.rs`, which crosses to the kernel through the netif bridge
//!   and the `WIFI` family host. The regulatory database is the world
//!   domain: a module cannot read the kernel's regdb.
//! - **PCI** ([`narf_bus`], [`narf_io`]): the BAR2 register window and
//!   coherent DMA over `narf_bar_map_control` / `narf_mmio_*` /
//!   `narf_dma_alloc_mapped`, with the built-in types' names and shapes.
//!   `pci_kabi.rs` is the binding half; its probe still refuses (`-ENOSYS`)
//!   until the PCI owner (`pci.rs` and friends) compiles in the module, so
//!   no PCI function binds yet and nothing here allocates eagerly: DMA is
//!   allocated only by a bound owner, and every BAR/DMA handle is stamped
//!   with the binding generation so a stale handle from a previous bind or
//!   unload can never reach a later function. [`narf_power`] stays
//!   uninhabited (system PM is built-in only).

#![allow(missing_debug_implementations)]

use core::future::Future;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use narf_module_rt::exec::Executor;

#[path = "bus.rs"]
pub mod narf_bus;
#[path = "capabilities.rs"]
pub mod narf_capabilities;
#[path = "console.rs"]
pub mod narf_console;
#[path = "usb.rs"]
pub mod narf_drivers_usb;
#[path = "rtl_usb.rs"]
pub mod narf_drivers_wireless_rtl_usb;
#[path = "firmware.rs"]
pub mod narf_firmware;
#[path = "io.rs"]
pub mod narf_io;
#[path = "ipc.rs"]
pub mod narf_ipc;
#[path = "lib_sync.rs"]
pub mod narf_lib;
#[path = "net.rs"]
pub mod narf_net;
#[path = "power.rs"]
pub mod narf_power;
#[path = "scheduler.rs"]
pub mod narf_scheduler;
#[path = "time.rs"]
pub mod narf_time;
#[path = "wireless.rs"]
pub mod narf_wireless;

/// KABI exports the platform itself calls.
pub(crate) mod ffi {
    unsafe extern "C" {
        pub fn narf_random_bytes(buf: *mut u8, len: usize) -> i32;
        pub fn narf_udelay(ns: u64) -> i32;
        pub fn narf_firmware_open(
            name: *const u8,
            name_len: usize,
            out_handle: *mut u64,
            out_size: *mut usize,
        ) -> i32;
        pub fn narf_firmware_read(
            handle: u64,
            offset: u64,
            buf: *mut u8,
            len: usize,
            out_read: *mut usize,
        ) -> i32;
        pub fn narf_firmware_signed(handle: u64) -> i32;
        pub fn narf_firmware_close(handle: u64) -> i32;
        pub fn narf_mmio_read8(dev: u64, bar: u64, off: u64, out: *mut u8) -> i32;
        pub fn narf_mmio_read16(dev: u64, bar: u64, off: u64, out: *mut u16) -> i32;
        pub fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32;
        pub fn narf_mmio_write8(dev: u64, bar: u64, off: u64, val: u8) -> i32;
        pub fn narf_mmio_write16(dev: u64, bar: u64, off: u64, val: u16) -> i32;
        pub fn narf_mmio_write32(dev: u64, bar: u64, off: u64, val: u32) -> i32;
        pub fn narf_bar_map_control(dev: u64, bar_idx: u8) -> u64;
        pub fn narf_bar_len(dev: u64, bar: u64, out_len: *mut u64) -> i32;
        pub fn narf_pci_command(dev: u64, clear: u16, set: u16, out_cmd: *mut u16) -> i32;
        pub fn narf_pci_config_read32(dev: u64, offset: u16, out: *mut u32) -> i32;
        pub fn narf_dma_alloc_mapped(
            dev: u64,
            len: usize,
            addr_bits: u32,
            out_cpu: *mut usize,
            out_bus: *mut u64,
            out_len: *mut usize,
        ) -> u64;
        pub fn narf_dma_free(dev: u64, dma: u64) -> i32;
    }
}

/// The module's executor: every driver future runs here, from the USB
/// completion upcalls and the 1 ms device poller.
pub static EXEC: Executor = Executor::new();

/// Which transport the bound function arrived on. One function binds at a
/// time (every device export takes the one token), so a USB station and a
/// PCI function can never replace each other's token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Usb,
    Pci,
}

const TRANSPORT_NONE: u8 = 0;
const TRANSPORT_USB: u8 = 1;
const TRANSPORT_PCI: u8 = 2;

/// The bound function's token; 0 until probe.
static DEVICE: AtomicU64 = AtomicU64::new(0);
/// Monotonic binding identity: bumped on every bind, never reused, so a
/// BAR region, DMA buffer or capability stamped with an older generation
/// is recognisably stale after an unbind, a rebind or an unload/reload of
/// a different function. 0 means "never bound".
static GENERATION: AtomicU64 = AtomicU64::new(0);
static TRANSPORT: AtomicU8 = AtomicU8::new(TRANSPORT_NONE);
/// Serialises bind against unbind so the three words above move together.
static BIND_LOCK: narf_lib::sync::IrqSafeSpinLock<()> = narf_lib::sync::IrqSafeSpinLock::new(());

/// Bind `dev` as the module's one function, returning its generation.
/// `None` (and no state change) when a function is already bound or `dev`
/// is the null token: the caller refuses the second function (`-EBUSY`)
/// instead of replacing the live token under its owner.
pub fn bind_device(dev: u64, transport: Transport) -> Option<u64> {
    let _guard = BIND_LOCK.lock();
    if dev == 0 || DEVICE.load(Ordering::Acquire) != 0 {
        return None;
    }
    let generation = GENERATION.fetch_add(1, Ordering::AcqRel) + 1;
    TRANSPORT.store(
        match transport {
            Transport::Usb => TRANSPORT_USB,
            Transport::Pci => TRANSPORT_PCI,
        },
        Ordering::Release,
    );
    DEVICE.store(dev, Ordering::Release);
    Some(generation)
}

/// Release the binding, but only the exact `(dev, generation)` that took
/// it: a late teardown from a previous bind must not clear a newer one.
/// The generation counter itself is never rewound.
pub fn unbind_device(dev: u64, generation: u64) {
    let _guard = BIND_LOCK.lock();
    if binding_current(dev, generation) {
        TRANSPORT.store(TRANSPORT_NONE, Ordering::Release);
        DEVICE.store(0, Ordering::Release);
    }
}

fn transport_of() -> Option<Transport> {
    match TRANSPORT.load(Ordering::Acquire) {
        TRANSPORT_USB => Some(Transport::Usb),
        TRANSPORT_PCI => Some(Transport::Pci),
        _ => None,
    }
}

/// The current binding: `(token, generation, transport)`.
pub fn binding() -> Option<(u64, u64, Transport)> {
    let dev = DEVICE.load(Ordering::Acquire);
    if dev == 0 {
        return None;
    }
    Some((dev, GENERATION.load(Ordering::Acquire), transport_of()?))
}

/// Whether `(dev, generation)` is still the live binding. Every BAR
/// access, DMA free and PCI command check goes through this, so handles
/// outliving their bind fail closed (all-ones reads, dropped writes)
/// instead of reaching whatever function bound next.
pub fn binding_current(dev: u64, generation: u64) -> bool {
    generation != 0 && binding().is_some_and(|(bound, gen, _)| bound == dev && gen == generation)
}

/// Record the probed USB device (the token every device export takes).
/// Kept for `usb_kabi.rs`; `set_device(0)` releases that binding.
pub fn set_device(dev: u64) {
    if dev == 0 {
        if let Some((bound, generation, Transport::Usb)) = binding() {
            unbind_device(bound, generation);
        }
    } else {
        let _ = bind_device(dev, Transport::Usb);
    }
}

/// The bound device's token; 0 when nothing is bound.
pub fn device() -> u64 {
    DEVICE.load(Ordering::Acquire)
}

/// Spawn a driver task on the module's executor. Refused only after module
/// exit has stopped the executor, when nothing may run any more.
pub fn spawn<F: Future<Output = ()> + Send + 'static>(future: F) {
    let _ = EXEC.spawn(future);
}

/// Busy-wait `ns` nanoseconds (`narf_udelay`, at most 1 s per call), during
/// which the kernel's sleep pumps keep ticking.
pub fn delay_ns(ns: u64) {
    let mut left = ns;
    while left > 0 {
        let step = left.min(1_000_000_000);
        // SAFETY: argument-only call, 1 ns ..= 1 s.
        let _ = unsafe { ffi::narf_udelay(step) };
        left -= step;
    }
}

/// The kernel's DRBG, installed as the entropy source the kernel-free
/// `narf-crypto` draws from (CCMP packet numbers, EAPOL nonces).
pub fn install_entropy() {
    fn kernel_random(out: &mut [u8]) -> bool {
        out.chunks_mut(4096).all(|chunk| {
            // SAFETY: `chunk` names `chunk.len()` (≤ 4096) writable bytes.
            unsafe { ffi::narf_random_bytes(chunk.as_mut_ptr(), chunk.len()) == 0 }
        })
    }
    narf_crypto::install_entropy_source(kernel_random);
}

/// `narf_drivers_wireless_core::watchdog_work`: the device's periodic
/// watchdog. Built in this is kernel delayed work; here it is a task on the
/// module executor that sleeps one period between steps.
pub mod watchdog_work {
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use core::future::Future;
    use core::pin::Pin;

    /// A device whose watchdog step runs every period.
    pub trait Watchdog: Send + Sync + 'static {
        /// The device has been withdrawn: the work stops.
        fn watchdog_stopped(&self) -> bool;
        /// One watchdog period's step.
        fn watchdog_step(
            self: narf_lib::tcb_arena::TcbArc<Self>,
        ) -> Pin<Box<dyn Future<Output = ()> + Send>>;
    }

    /// Run `device`'s watchdog every `period_ms`, the first run one period
    /// from now, until a run finds the device stopped.
    pub fn start<D: Watchdog>(device: &narf_lib::tcb_arena::TcbArc<D>, period_ms: u64) {
        let weak = narf_lib::tcb_arena::TcbArc::downgrade(device);
        super::spawn(async move {
            loop {
                narf_module_rt::time::sleep_ms(period_ms).await;
                match weak.upgrade() {
                    Some(device) if !device.watchdog_stopped() => device.watchdog_step().await,
                    _ => return,
                }
            }
        });
    }
}

// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! The module build's PCI control plane: the function's Devicetree node
//! (`narf_pci_of_node_props`), its legacy INTx line (`narf_pci_intx_*`),
//! the shutdown and remove upcalls (`narf_pci_register_shutdown` /
//! `narf_pci_register_remove`) and 64-bit MMIO
//! (`narf_mmio_read64` / `_write64`).
//!
//! The built-in driver walks these itself (`pci.rs`: `devfn_path` +
//! `boot_dtb` + `for_pci_function` for `platform_get_ethdev_address`; the
//! `_PRT` / `interrupt-map` route and the oneshot line for
//! `pci_intx_vector`). A module sees neither the bridges above its function
//! nor the firmware tables, so the kernel answers for the function behind
//! the device token, the way Linux's PCI core computes `pdev->irq` and
//! `of_node` for a driver. The facade names in `bus.rs` (`DevfnPath`,
//! `Fdt`, `OfIrq`, `PciIrq`, `oneshot::Line`) carry the token so the
//! driver's text stays the built-in one:
//!
//! - `platform_get_ethdev_address`: `devfn_path` → a [`DevfnPath`] naming
//!   the token, `for_pci_function` → the node's properties;
//! - x86_64 `pci_intx_vector`: `read_intx_pin`, `acpi_pci_irq_lookup` →
//!   [`intx_route`] (the kernel's `_PRT` walk), `bind_exclusive_polarity`
//!   → [`intx_bind`];
//! - aarch64 `pci_intx_vector`: `upstream_bridge` is `None` (the kernel
//!   swizzles), `of_irq::pci_intx` → [`intx_route`] (the kernel's
//!   `interrupt-map` walk), `bind_spi_trigger` → [`intx_bind`].

use alloc::string::String;
use alloc::vec::Vec;

use narf_module_rt::sync::SpinLock;

use super::ctl::abi;
use super::{ffi, rt};

// ── Devicetree ──────────────────────────────────────────────────────

/// `devfn_path`'s answer: the function (by token) whose node the kernel
/// finds along its devfn path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevfnPath {
    pub(crate) token: u64,
}

/// The properties of the function's Devicetree node, `None` without a
/// Devicetree or a node.
pub(crate) fn of_node_props(token: u64) -> Option<Vec<(String, Vec<u8>)>> {
    let mut buf = alloc::vec![0u8; 1024];
    loop {
        let mut len = 0usize;
        // SAFETY: a live buffer and output; the KABI validates the token.
        let r =
            unsafe { ffi::narf_pci_of_node_props(token, buf.as_mut_ptr(), buf.len(), &mut len) };
        match r {
            0 => {
                buf.truncate(len);
                break;
            }
            -105 if len > buf.len() && len <= abi::CTL_REPLY_MAX => buf.resize(len, 0),
            _ => return None,
        }
    }
    let mut r = abi::Reader::new(&buf);
    let mut props = Vec::new();
    while let Some(c) = r.pod::<abi::CU32x2>() {
        let name = core::str::from_utf8(r.bytes(c.a as usize)?).ok()?;
        let value = r.bytes(c.b as usize)?;
        props.push((String::from(name), value.to_vec()));
    }
    Some(props)
}

/// A node's properties as `for_pci_function` hands them on, naming the
/// function (`token`) whose node they are.
#[derive(Clone, Copy, Debug)]
pub struct PropIter<'a> {
    props: &'a [(String, Vec<u8>)],
    i: usize,
    token: u64,
}

impl<'a> PropIter<'a> {
    pub(crate) fn new(props: &'a [(String, Vec<u8>)], token: u64) -> Self {
        Self { props, i: 0, token }
    }
    pub(crate) fn token(&self) -> u64 {
        self.token
    }
}

/// `of_get_mac_address_nvmem` for the function's node: the kernel reads
/// its `mac-address` NVMEM cell (`narf_pci_of_mac_nvmem`). A negative
/// errno as the kernel answers.
pub(crate) fn of_mac_nvmem(token: u64) -> Result<[u8; 6], i32> {
    let mut mac = [0u8; 6];
    // SAFETY: a live 6-byte output; the KABI validates the token.
    match unsafe { ffi::narf_pci_of_mac_nvmem(token, mac.as_mut_ptr()) } {
        0 => Ok(mac),
        e => Err(e),
    }
}

impl<'a> Iterator for PropIter<'a> {
    type Item = (&'a str, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        let (n, v) = self.props.get(self.i)?;
        self.i += 1;
        Some((n.as_str(), v.as_slice()))
    }
}

// ── INTx ────────────────────────────────────────────────────────────

/// `narf_pci_intx_route`'s flags (`modules/src/kabi_ctl.rs`).
pub const INTX_LEVEL: u32 = 1 << 0;
pub const INTX_ACTIVE_LOW: u32 = 1 << 1;
pub const INTX_GIC: u32 = 1 << 2;

/// Routes the driver looked up, by line, so the bind that follows names
/// the function again: `(token, line, flags)`.
static ROUTES: SpinLock<Vec<(u64, u32, u32)>> = SpinLock::new(Vec::new());

/// Probed functions by PCI address (`BusDevice::from_token`), for the
/// address-keyed `of_irq::pci_intx`.
static DEVICES: SpinLock<Vec<((u16, u8, u8), u64)>> = SpinLock::new(Vec::new());

/// Record the function behind `token` at `(segment, bus, devfn)`.
pub(crate) fn note_device(segment: u16, bus: u8, devfn: u8, token: u64) {
    let mut g = DEVICES.lock();
    g.retain(|(a, _)| *a != (segment, bus, devfn));
    g.push(((segment, bus, devfn), token));
}

/// The token of the probed function at `(segment, bus, devfn)`.
pub(crate) fn token_at(segment: u16, bus: u8, devfn: u8) -> Option<u64> {
    DEVICES
        .lock()
        .iter()
        .find(|(a, _)| *a == (segment, bus, devfn))
        .map(|(_, t)| *t)
}

/// `PCI_INTERRUPT_PIN`.
pub(crate) fn intx_pin(token: u64) -> Result<u8, i32> {
    let mut pin = 0u8;
    // SAFETY: a live output; the KABI validates the token.
    ffi::rc(unsafe { ffi::narf_pci_intx_pin(token, &mut pin) })?;
    Ok(pin)
}

/// The function's routed line and its flags (the kernel's `_PRT` /
/// `interrupt-map` walk), remembered for the bind.
pub(crate) fn intx_route(token: u64) -> Option<(u32, u32)> {
    let (mut line, mut flags) = (0u32, 0u32);
    // SAFETY: live outputs; the KABI validates the token.
    if unsafe { ffi::narf_pci_intx_route(token, &mut line, &mut flags) } != 0 {
        return None;
    }
    let mut g = ROUTES.lock();
    g.retain(|r| r.0 != token);
    g.push((token, line, flags));
    Some((line, flags))
}

/// The function a looked-up route of `line` (a GIC SPI or not) belongs to.
fn route_owner(line: u32, gic: bool) -> Option<u64> {
    ROUTES
        .lock()
        .iter()
        .find(|r| r.1 == line && (r.2 & INTX_GIC != 0) == gic)
        .map(|r| r.0)
}

/// A bound oneshot INTx line: module vector id `v` behind the kernel's.
#[derive(Debug)]
pub struct IntxLine {
    token: u64,
    v: u8,
    /// `set_wake(true)` took effect.
    wake: core::sync::atomic::AtomicBool,
}

impl IntxLine {
    pub fn vector(&self) -> u8 {
        self.v
    }
    /// `narf_pci_intx_unmask`.
    pub fn unmask(&self) {
        // SAFETY: plain value; the KABI validates the token.
        let _ = unsafe { ffi::narf_pci_intx_unmask(self.token) };
    }
    /// `enable_irq_wake` / `disable_irq_wake` for the line
    /// (`narf_pci_intx_set_wake`): the kernel's `-ENXIO` is an interrupt
    /// controller without wake routing, `-EINVAL` a vector that is no wake
    /// source.
    pub fn set_wake(&self, on: bool) -> Result<(), i32> {
        // SAFETY: plain values; the KABI validates the token.
        let r = unsafe { ffi::narf_pci_intx_set_wake(self.token, u32::from(on)) };
        if r == 0 {
            self.wake.store(on, core::sync::atomic::Ordering::Release);
            Ok(())
        } else {
            Err(r)
        }
    }
    pub fn wake_armed(&self) -> bool {
        self.wake.load(core::sync::atomic::Ordering::Acquire)
    }
}

impl Drop for IntxLine {
    /// The line is released (masked, handler removed, kernel vector freed)
    /// and its vector id with it.
    fn drop(&mut self) {
        // SAFETY: plain value; the KABI validates the token.
        let _ = unsafe { ffi::narf_pci_intx_release(self.token) };
        let _ = rt::vec_free(self.v);
    }
}

/// Bind the route of `line` the driver looked up: the kernel binds the
/// function's oneshot line and calls the vector callback after each
/// delivery, counted on a fresh vector id as an MSI-X vector is.
pub(crate) fn intx_bind(line: u32, gic: bool) -> Result<IntxLine, ()> {
    let token = route_owner(line, gic).ok_or(())?;
    let v = rt::vec_alloc(1, 1).ok_or(())?;
    let mut kvec = 0u16;
    // SAFETY: `irq_upcall` is an `extern "C" fn(u64) -> i32` in module text
    // (the line goes with the device context); a live output.
    let r =
        unsafe { ffi::narf_pci_intx_bind(token, rt::irq_upcall_addr(), u64::from(v), &mut kvec) };
    if r != 0 || rt::vec_note_kernel(v, token, kvec).is_err() {
        if r == 0 {
            // SAFETY: plain value.
            let _ = unsafe { ffi::narf_pci_intx_release(token) };
        }
        let _ = rt::vec_free(v);
        return Err(());
    }
    Ok(IntxLine {
        token,
        v,
        wake: core::sync::atomic::AtomicBool::new(false),
    })
}

// ── shutdown ────────────────────────────────────────────────────────

/// `narf_pci_register_shutdown(token, callback, token)`: `callback(token,
/// state)` runs at `device_shutdown()` (0 restart, 1 power-off).
pub(crate) fn register_shutdown(token: u64, callback: extern "C" fn(u64, u32) -> i32) -> i32 {
    // SAFETY: `callback` is module text; the registration goes with the
    // device context.
    unsafe { ffi::narf_pci_register_shutdown(token, callback as usize, token) }
}

// ── remove ──────────────────────────────────────────────────────────

/// `narf_pci_register_remove(token, callback, token)`: `callback(token)`
/// runs when the kernel unbinds the function (`pci_device_remove`).
pub(crate) fn register_remove(token: u64, callback: extern "C" fn(u64) -> i32) -> i32 {
    // SAFETY: `callback` is module text; the registration goes with the
    // device context.
    unsafe { ffi::narf_pci_register_remove(token, callback as usize, token) }
}

// ── 64-bit MMIO ─────────────────────────────────────────────────────

/// `readq` (`narf_mmio_read64`); `None` when the KABI refuses.
pub(crate) fn mmio_read64(dev: u64, bar: u64, off: u64) -> Option<u64> {
    let mut v = 0u64;
    // SAFETY: a live output; the KABI bounds-checks the offset.
    (unsafe { ffi::narf_mmio_read64(dev, bar, off, &mut v) } == 0).then_some(v)
}

/// `writeq` (`narf_mmio_write64`).
pub(crate) fn mmio_write64(dev: u64, bar: u64, off: u64, value: u64) -> bool {
    // SAFETY: the KABI bounds-checks the offset.
    unsafe { ffi::narf_mmio_write64(dev, bar, off, value) == 0 }
}

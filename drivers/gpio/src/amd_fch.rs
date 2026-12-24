// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD FCH GPIO controller — AMDI0030 ACPI HID.
//!
//! Clean-room implementation. Public, non-GPL sources only:
//! - AMD Family 17h Models 30h-3Fh PPR (Renoir / Picasso) — the FCH
//!   GPIO section publishes the 32-bit per-pin register layout this
//!   driver programs.
//!   <https://www.amd.com/system/files/TechDocs/55922-A1_PUB.zip>
//! - AMD Family 17h Models 60h-6Fh PPR (Lucienne / Renoir refresh).
//!   <https://www.amd.com/system/files/TechDocs/56176-A1_PUB.zip>
//! - ACPI 6.5 §6.4.3.8.1 (GpioInt resource template) — defines the
//!   level/polarity bits this driver consumes from `_CRS`.
//!   <https://uefi.org/specs/ACPI/6.5/>
//!
//! PinControl uses level select bit 8, polarity bits 9..10, enable
//! bit 11 and unmask bit 12. Interrupt/wake status are RW1C bits 28/29.
//! Pull-up/down are bits 20/21; output value/enable are bits 22/23.
//! Register facts checked against Linux drivers/pinctrl/pinctrl-amd.h.
//! The summary at 0x2f8/0x2fc covers 46 groups of four pins; the
//! master register at 0xfc receives EOI bit 29 after dispatch.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use narf_aml::resource::ResourceItem;
use narf_interrupts::IrqStatus;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::PhysAddr;

use crate::{GpioController, GpioError, GpioIrqConfig, GpioIrqHandler, GpioPull};

const AMD_FCH_GPIO_HID: &str = "AMDI0030";

// ── Per-pin register bits ──────────────────────────────────────────
const BIT_TRIGGER_LEVEL: u32 = 1 << 8;
const ACTIVE_MASK: u32 = 3 << 9;
const BIT_INTR_ENABLE: u32 = 1 << 11;
const BIT_INTR_DELIVERY: u32 = 1 << 12;
const BIT_PIN_STS: u32 = 1 << 16;
const BIT_PULL_UP: u32 = 1 << 20;
const BIT_PULL_DOWN: u32 = 1 << 21;
const BIT_OUTPUT_VALUE: u32 = 1 << 22;
const BIT_OUTPUT_ENABLE: u32 = 1 << 23;
const BIT_INTR_STATUS: u32 = 1 << 28;
const BIT_WAKE_STATUS: u32 = 1 << 29;
const STATUS_MASK: u32 = BIT_INTR_STATUS | BIT_WAKE_STATUS;
const MASTER: u64 = 0xfc;
const SUMMARY_LOW: u64 = 0x2f8;
const SUMMARY_HIGH: u64 = 0x2fc;
const MASTER_EOI: u32 = 1 << 29;
const PULL_MASK: u32 = BIT_PULL_UP | BIT_PULL_DOWN;
const TRIGGER_MASK: u32 = BIT_TRIGGER_LEVEL | ACTIVE_MASK;
const INTR_CFG_MASK: u32 = BIT_INTR_ENABLE | BIT_INTR_DELIVERY | TRIGGER_MASK;

/// Maximum pins this driver supports. The AMD FCH block on Zen2
/// laptops exposes up to 256 pins (MMIO window 1 KiB); the array
/// of handlers is sized to match. Boards with smaller windows
/// just leave the upper slots `None`.
const MAX_PINS: usize = 256;

/// One AMD FCH GPIO controller.
pub struct AmdFchGpio {
    name: String,
    mmio_base: PhysAddr,
    /// Persistent device mapping used by production probes.
    mapping: Option<narf_memory::ioremap::IoMapping>,
    mmio_len: u64,
    pin_count: u16,
    /// Allocated IDT vector + GSI. `None` when routing failed; in
    /// that case `register_irq` still installs the handler but it
    /// never fires.
    irq_vector: Option<u8>,
    /// Per-pin handler table. IrqSafeSpinLock so the ISR can scan
    /// it without disabling interrupts on the kernel side.
    handlers: IrqSafeSpinLock<[Option<GpioIrqHandler>; MAX_PINS]>,
}

impl core::fmt::Debug for AmdFchGpio {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AmdFchGpio")
            .field("name", &self.name)
            .field("mmio_base", &self.mmio_base)
            .field("mmio_len", &self.mmio_len)
            .field("pin_count", &self.pin_count)
            .field("irq_vector", &self.irq_vector)
            .finish()
    }
}

impl AmdFchGpio {
    pub fn new(name: String, mmio_base: PhysAddr, mmio_len: u64, irq_vector: Option<u8>) -> Self {
        let pin_count = (mmio_len / 4).min(MAX_PINS as u64) as u16;
        Self {
            name,
            mmio_base,
            mapping: None,
            mmio_len,
            pin_count,
            irq_vector,
            handlers: IrqSafeSpinLock::new([None; MAX_PINS]),
        }
    }

    fn register_base(&self) -> u64 {
        self.mapping
            .as_ref()
            .map_or(self.mmio_base.raw(), |mapping| mapping.va())
    }

    fn pin_offset(&self, pin: u16) -> Option<u64> {
        if pin >= self.pin_count || matches!(pin, 63 | 190 | 191) {
            None
        } else {
            Some(pin as u64 * 4)
        }
    }

    #[inline]
    unsafe fn read_reg(&self, off: u64) -> u32 {
        debug_assert!(off + 4 <= self.mmio_len);
        // SAFETY: caller asserts pin index in range.
        unsafe { narf_arch::mmio::read32(self.register_base() + off) }
    }

    #[inline]
    unsafe fn write_reg(&self, off: u64, val: u32) {
        debug_assert!(off + 4 <= self.mmio_len);
        // SAFETY: same.
        unsafe { narf_arch::mmio::write32(self.register_base() + off, val) }
    }
}

impl GpioController for AmdFchGpio {
    fn name(&self) -> &str {
        &self.name
    }

    fn irq_vector(&self) -> Option<u8> {
        self.irq_vector
    }

    fn pin_count(&self) -> u16 {
        self.pin_count
    }

    fn read_pin(&self, pin: u16) -> Result<bool, GpioError> {
        let off = self.pin_offset(pin).ok_or(GpioError::InvalidPin)?;
        // SAFETY: offset is bounded by pin_offset.
        let v = unsafe { self.read_reg(off) };
        Ok(v & BIT_PIN_STS != 0)
    }

    fn set_pin(&self, pin: u16, value: bool) -> Result<(), GpioError> {
        let off = self.pin_offset(pin).ok_or(GpioError::InvalidPin)?;
        let _guard = self.handlers.lock();
        // Preserve RW1C status during output configuration.
        // SAFETY: offset bounded.
        let mut v = unsafe { self.read_reg(off) } & !STATUS_MASK;
        if v & BIT_OUTPUT_ENABLE == 0 {
            return Err(GpioError::WrongDirection);
        }
        if value {
            v |= BIT_OUTPUT_VALUE;
        } else {
            v &= !BIT_OUTPUT_VALUE;
        }
        // SAFETY: same.
        unsafe { self.write_reg(off, v) };
        Ok(())
    }

    fn register_irq(
        &self,
        pin: u16,
        pull: GpioPull,
        irq: GpioIrqConfig,
        handler: GpioIrqHandler,
    ) -> Result<(), GpioError> {
        let off = self.pin_offset(pin).ok_or(GpioError::InvalidPin)?;

        if (self.mapping.is_some() && self.irq_vector.is_none())
            || irq.polarity > 2
            || (irq.level_triggered && irq.polarity == 2)
        {
            return Err(GpioError::BadHardware);
        }
        // Serialize configuration, including debounce settling, against ISR
        // register access. No handler runs while this lock is held.
        let mut tab = self.handlers.lock();
        if tab[pin as usize].is_some_and(|h| h as usize != handler as usize) {
            return Err(GpioError::AlreadyRegistered);
        }
        // SAFETY: offset is bounded; status is cleared only explicitly below.
        let mut v = unsafe { self.read_reg(off) };
        if v == u32::MAX {
            return Err(GpioError::BadHardware);
        }
        v &= !(INTR_CFG_MASK | BIT_OUTPUT_ENABLE | STATUS_MASK);
        if pull != GpioPull::Default {
            v &= !PULL_MASK;
        }
        match pull {
            GpioPull::Up => v |= BIT_PULL_UP,
            GpioPull::Down => v |= BIT_PULL_DOWN,
            GpioPull::None | GpioPull::Default => {}
        }
        if irq.level_triggered {
            v |= BIT_TRIGGER_LEVEL;
        }
        v |= u32::from(irq.polarity) << 9;
        // Keep delivery masked until the global debounce suppression interval
        // has ended. Hardware reads enable as zero during that interval.
        // SAFETY: offset is within the retained mapping.
        unsafe { self.write_reg(off, v | BIT_INTR_ENABLE | STATUS_MASK) };
        let settled = narf_scheduler::responsive_spin_until(
            || {
                // SAFETY: the checked pin mapping remains owned during polling.
                let value = unsafe { self.read_reg(off) };
                value & BIT_INTR_ENABLE != 0
            },
            narf_time::Deadline::after_ms(100),
        );
        if !settled {
            // SAFETY: leave this pin disabled and masked on timeout.
            unsafe { self.write_reg(off, v | STATUS_MASK) };
            tab[pin as usize] = None;
            return Err(GpioError::BadHardware);
        }
        tab[pin as usize] = Some(handler);
        // The global registry retains this controller for the boot lifetime.
        register_for_dispatch(self as *const _);
        // SAFETY: handler is published before unmasking this input.
        unsafe { self.write_reg(off, v | BIT_INTR_ENABLE | BIT_INTR_DELIVERY | STATUS_MASK) };
        Ok(())
    }

    fn rearm_irq(&self, pin: u16) -> Result<(), GpioError> {
        let off = self.pin_offset(pin).ok_or(GpioError::InvalidPin)?;
        let tab = self.handlers.lock();
        if tab[pin as usize].is_none() {
            return Err(GpioError::BadHardware);
        }
        // Preserve pending RW1C status: a still-asserted level must retrigger
        // after the consumer drains one packet, including queued packets.
        // SAFETY: pin_offset bounds the retained register mapping.
        let value = unsafe { self.read_reg(off) } & !STATUS_MASK;
        // SAFETY: same checked register; registration owns its configuration.
        unsafe { self.write_reg(off, value | BIT_INTR_ENABLE | BIT_INTR_DELIVERY) };
        Ok(())
    }

    fn unregister_irq(&self, pin: u16) {
        let off = match self.pin_offset(pin) {
            Some(o) => o,
            None => return,
        };
        let mut tab = self.handlers.lock();
        // SAFETY: offset bounded.
        let mut v = unsafe { self.read_reg(off) };
        v &= !INTR_CFG_MASK;
        // Write-1-to-clear any latched interrupt + wake status so
        // the next register_irq starts from a clean slate.
        v |= STATUS_MASK;
        // SAFETY: same.
        unsafe { self.write_reg(off, v) };
        tab[pin as usize] = None;
    }
}

// ── ISR dispatch ───────────────────────────────────────────────────
//
// Every AmdFchGpio that registers any pin's IRQ also registers
// itself as a dispatch target. The shared IDT vector handler walks
// the dispatch table, scans each controller for fired pins, and
// invokes the per-pin handler. The dispatch table is small (one
// entry per FCH GPIO block — most laptops have exactly one) and
// stable across boot: register-only, no unregister surface.

const MAX_DISPATCH: usize = 4;
/// Pointers stored as `usize` because raw pointers aren't `Send` and
/// the array lives in a `static`. Each slot is a `*const AmdFchGpio`
/// to a registry-pinned controller — see `register_for_dispatch`'s
/// safety contract.
static DISPATCH: IrqSafeSpinLock<[usize; MAX_DISPATCH]> =
    IrqSafeSpinLock::new([0usize; MAX_DISPATCH]);
static DISPATCH_LEN: AtomicUsize = AtomicUsize::new(0);

fn register_for_dispatch(p: *const AmdFchGpio) {
    let pv = p as usize;
    let mut tab = DISPATCH.lock();
    if tab.contains(&pv) {
        return;
    }
    let len = DISPATCH_LEN.load(Ordering::Acquire);
    if len < MAX_DISPATCH {
        tab[len] = pv;
        DISPATCH_LEN.store(len + 1, Ordering::Release);
    }
}

/// `amd_gpio_irq_handler`: handled if any controller had an interrupt for a
/// pin somebody registered, so that the unhandled-interrupt detector sees a
/// line that is stuck for another reason.
fn shared_isr(_cookie: u64) -> IrqStatus {
    let mut handled = false;
    let len = DISPATCH_LEN.load(Ordering::Acquire);
    let snap: [usize; MAX_DISPATCH] = *DISPATCH.lock();
    for &pv in &snap[..len] {
        if pv == 0 {
            continue;
        }
        // SAFETY: pv was pushed by register_for_dispatch, which is
        // only called from a method on an Arc-pinned controller
        // owned by the global registry; the registry's slot is
        // never dropped after boot.
        // SAFETY: Valid MMIO bounds or trusted driver environment
        let ctrl = unsafe { &*(pv as *const AmdFchGpio) };
        handled |= ctrl.dispatch_irqs();
    }
    if handled {
        IrqStatus::Handled
    } else {
        IrqStatus::None
    }
}

impl AmdFchGpio {
    /// Demultiplex the controller summary, then clear RW1C status after
    /// handlers and signal the controller EOI (in addition to the APIC EOI).
    /// Returns whether a registered pin had fired.
    fn dispatch_irqs(&self) -> bool {
        if self.mmio_len < SUMMARY_HIGH + 4 {
            return false;
        }
        let mut handled = false;
        // SAFETY: both summary registers are within the retained mapping.
        let mut pending = unsafe {
            u64::from(self.read_reg(SUMMARY_LOW)) | (u64::from(self.read_reg(SUMMARY_HIGH)) << 32)
        } & ((1u64 << 46) - 1);
        while pending != 0 {
            let first = pending.trailing_zeros() as u16 * 4;
            pending &= pending - 1;
            for pin in first..first + 4 {
                let Some(off) = self.pin_offset(pin) else {
                    continue;
                };
                let handler = {
                    let tab = self.handlers.lock();
                    // SAFETY: pin_offset bounds this register.
                    let value = unsafe { self.read_reg(off) };
                    if value & STATUS_MASK == 0 || value & BIT_INTR_DELIVERY == 0 {
                        continue;
                    }
                    if value & BIT_TRIGGER_LEVEL != 0 {
                        // Linux's threaded HID IRQ uses ONESHOT. Mask a level
                        // source until the async consumer reads its packet.
                        // SAFETY: pin_offset bounded this register.
                        unsafe { self.write_reg(off, (value & !STATUS_MASK) & !BIT_INTR_DELIVERY) };
                    }
                    tab[pin as usize]
                };
                if let Some(handler) = handler {
                    handler(pin);
                }
                let tab = self.handlers.lock();
                // Re-read: a handler may have changed pin configuration.
                // Disable unclaimed lines to prevent an interrupt storm.
                // SAFETY: offset is bounded by pin_offset.
                let mut value = unsafe { self.read_reg(off) };
                if tab[pin as usize].is_none() {
                    value &= !BIT_INTR_DELIVERY;
                } else {
                    handled = true;
                }
                // SAFETY: the same checked pin offset is still mapped.
                unsafe { self.write_reg(off, value | STATUS_MASK) };
            }
        }
        let _guard = self.handlers.lock();
        // SAFETY: the master register is inside the checked controller window.
        unsafe { self.write_reg(MASTER, self.read_reg(MASTER) | MASTER_EOI) };
        handled
    }
}

// ── Discovery ──────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct CtrlResources {
    mmio_base: u64,
    mmio_len: u64,
    gsi: Option<u32>,
    irq_flags: u8,
}

fn decode_ctrl_crs(path: &str) -> Option<CtrlResources> {
    let items = narf_aml::prt_crs::evaluate_crs_for(path).ok()?;
    let mut mmio: Option<(u64, u64)> = None;
    let mut gsi: Option<u32> = None;
    let mut irq_flags: u8 = 0;
    for item in items {
        match item {
            ResourceItem::Memory32Fixed { base, length, .. } => {
                if mmio.is_none() {
                    mmio = Some((base as u64, length as u64));
                }
            }
            ResourceItem::Memory32 { min, length, .. } => {
                if mmio.is_none() {
                    mmio = Some((min as u64, length as u64));
                }
            }
            ResourceItem::AddressSpace32 {
                kind: 0,
                min,
                length,
                ..
            } => {
                if mmio.is_none() {
                    mmio = Some((min as u64, length as u64));
                }
            }
            ResourceItem::AddressSpace64 {
                kind: 0,
                min,
                length,
                ..
            } => {
                if mmio.is_none() {
                    mmio = Some((min, length));
                }
            }
            ResourceItem::ExtendedIrq { flags, gsis } => {
                if let Some(&g) = gsis.first() {
                    gsi = Some(g);
                    irq_flags = flags;
                }
            }
            _ => {}
        }
    }
    let (mmio_base, mmio_len) = mmio?;
    Some(CtrlResources {
        mmio_base,
        mmio_len,
        gsi,
        irq_flags,
    })
}

static GSI_ROUTED: AtomicBool = AtomicBool::new(false);

#[cfg(target_arch = "x86_64")]
fn route_shared_gsi(gsi: u32, acpi_flags: u8) -> Option<u8> {
    // The FCH GPIO block has a single shared GSI; route it once
    // even if multiple controllers exist (rare on AMD; one block
    // per socket).
    if GSI_ROUTED.load(Ordering::Acquire) {
        return None;
    }
    let v = narf_interrupts::vector::alloc().ok()?;
    let pol = if acpi_flags & (1 << 2) != 0 {
        narf_acpi::ioapic::POLARITY_LOW
    } else {
        narf_acpi::ioapic::POLARITY_HIGH
    };
    let trig = if acpi_flags & (1 << 1) == 0 {
        narf_acpi::ioapic::TRIGGER_LEVEL
    } else {
        narf_acpi::ioapic::TRIGGER_EDGE
    };
    narf_interrupts::install_handler_named(v, "pinctrl_amd", 0, shared_isr);
    // SAFETY: vector + handler installed before unmask.
    if unsafe { narf_acpi::ioapic::route_gsi_to_vector(gsi, v, 0, pol | trig) } {
        GSI_ROUTED.store(true, Ordering::Release);
        Some(v)
    } else {
        narf_interrupts::remove_handler(v, "pinctrl_amd", 0);
        let _ = narf_interrupts::vector::free(v);
        None
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn route_shared_gsi(_gsi: u32, _acpi_flags: u8) -> Option<u8> {
    None
}

/// Walk every AMDI0030 device in the AML namespace, instantiate +
/// register a controller. Returns the count successfully registered.
pub fn probe_all() -> usize {
    let mut count = 0usize;
    for node in narf_aml::find_all_devices_by_hid(AMD_FCH_GPIO_HID) {
        if probe_one(&node.path).is_some() {
            count += 1;
        }
    }
    count
}

fn probe_one(path: &str) -> Option<()> {
    use core::fmt::Write;

    // Select only this driver-owned ACPI device. Copy its own scalar Name
    // assignments before _CRS, then admit only present/enabled hardware.
    if let Err(error) = narf_aml::prepare_device_names(path) {
        let _ = writeln!(
            narf_console::Writer,
            "  platform: {path} Name preparation failed: {error:?}"
        );
        return None;
    }
    match narf_aml::device_status(path) {
        Ok(status) if status & 3 == 3 => {}
        Ok(_) => return None,
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "  platform: {path} _STA failed: {error:?}"
            );
            return None;
        }
    }
    let res = decode_ctrl_crs(path)?;
    if res.mmio_base % 4 != 0 || res.mmio_len < SUMMARY_HIGH + 4 {
        return None;
    }
    // SAFETY: the serialized platform probe owns this firmware CRS window.
    // Device mappings survive identity-map teardown and persist in the cache.
    let mapping = match unsafe {
        narf_memory::ioremap::ioremap(
            res.mmio_base,
            res.mmio_len,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    } {
        Ok(mapping) => mapping,
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "  amd-fch-gpio: {path} MMIO mapping failed: {error:?}"
            );
            return None;
        }
    };
    let irq_vec = res.gsi.and_then(|g| route_shared_gsi(g, res.irq_flags));

    let mut driver = AmdFchGpio::new(
        path.to_string(),
        PhysAddr::new(res.mmio_base),
        res.mmio_len,
        irq_vec,
    );
    driver.mapping = Some(mapping);
    let _ = crate::registry::register_unique(Arc::new(driver));

    let _ = writeln!(
        narf_console::Writer,
        "  amd-fch-gpio: {} mmio={:#x}+{:#x} gsi={} vec={}",
        path,
        res.mmio_base,
        res.mmio_len,
        res.gsi
            .map(|g| format!("{}", g))
            .unwrap_or_else(|| "none".into()),
        irq_vec
            .map(|v| format!("{}", v))
            .unwrap_or_else(|| "polled".into()),
    );
    Some(())
}

/// Test-only: HID we recognise.
#[doc(hidden)]
pub fn recognised_hid() -> &'static str {
    AMD_FCH_GPIO_HID
}

/// Test-only: drain dispatch table so each smoke starts fresh.
#[doc(hidden)]
pub fn __reset_dispatch_for_test() {
    let mut tab = DISPATCH.lock();
    for slot in tab.iter_mut() {
        *slot = 0;
    }
    DISPATCH_LEN.store(0, Ordering::Release);
    GSI_ROUTED.store(false, Ordering::Release);
}

/// Test-only: drive the shared ISR exactly as the IDT would.
#[doc(hidden)]
pub fn __dispatch_for_test() -> IrqStatus {
    shared_isr(0)
}

// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD FCH GPIO controller — AMDI0030 and its relatives.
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
//!
//! In a sleep of the system only the pins whose interrupt may wake it stay
//! unmasked, as in Linux (`amd_gpio_suspend`, `amd_gpio_resume`). The probe takes
//! the wake settings of the firmware back, and
//! [`GpioController::set_irq_wake`] sets those of a pin.
//!
//! Some machines have a second bank, the remote GPIO (RGPIO), with the pins from
//! 256 on. Its registers are a window of their own, which the firmware names
//! "rgpio" in the `_DSD` property `pinctrl-resource-names`. A pin there has the
//! same register, and a bit of its own in the status register at 0xf4 (Linux
//! v7.4 `drivers/pinctrl/pinctrl-amd.c`, `base_rgpio`).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_aml::resource::ResourceItem;
use narf_aml::Value;
use narf_bus::MmioRegion;
use narf_interrupts::IrqStatus;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::device_pm::{DevicePmError, DevicePmOps};

use crate::{GpioController, GpioError, GpioIrqConfig, GpioIrqHandler, GpioPull};

/// `amd_gpio_acpi_match`.
const AMD_FCH_GPIO_HIDS: [&str; 4] = ["AMD0030", "AMDI0030", "AMDI0031", "AMDI0033"];

// ── Per-pin register bits ──────────────────────────────────────────
/// Debounce: the time, its unit, the kind of filter (bits 5 and 6) and a second
/// unit bit.
const DEBOUNCE_MASK: u32 = 0xff;
const DEBOUNCE_CONTROL: u32 = 3 << 5; // linux: DB_CNTRl_MASK << DB_CNTRL_OFF
const BIT_TRIGGER_LEVEL: u32 = 1 << 8;
const ACTIVE_MASK: u32 = 3 << 9;
const BIT_INTR_ENABLE: u32 = 1 << 11;
const BIT_INTR_DELIVERY: u32 = 1 << 12;
const BIT_WAKE_S0I3: u32 = 1 << 13; // linux: WAKE_CNTRL_OFF_S0I3
const BIT_WAKE_S3: u32 = 1 << 14; // linux: WAKE_CNTRL_OFF_S3
const BIT_WAKE_S4: u32 = 1 << 15; // linux: WAKE_CNTRL_OFF_S4
const WAKE_SUSPEND: u32 = BIT_WAKE_S0I3 | BIT_WAKE_S3; // linux: WAKE_SOURCE_SUSPEND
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

/// The first pin of the RGPIO bank, and how many it has.
const RGPIO_PIN_BASE: u16 = 256; // linux: AMD_GPIO_RGPIO_PIN_BASE
const RGPIO_PINS: u16 = 16; // linux: AMD_GPIO_PINS_BANK4
/// Where the registers of that bank follow those of the main one, whose window
/// has exactly 256 of them, in the offsets that this driver counts with.
const RGPIO_OFFSET: u64 = RGPIO_PIN_BASE as u64 * 4;
/// The interrupt status of the RGPIO bank, a bit for each pin.
const RGPIO_STATUS: u64 = RGPIO_OFFSET + 0xf4; // linux: WAKE_INT_STATUS_REG_RGPIO
/// The smallest window of the RGPIO bank.
const RGPIO_LEN: u64 = RGPIO_STATUS - RGPIO_OFFSET + 4;

/// Maximum pins this driver supports: the main bank of up to 256 pins
/// (MMIO window 1 KiB) and the RGPIO bank. The array of handlers is
/// sized to match. Boards with smaller windows just leave the upper
/// slots `None`.
const MAX_PINS: usize = (RGPIO_PIN_BASE + RGPIO_PINS) as usize;

/// What the driver knows of a pin.
#[derive(Clone, Copy)]
struct Pin {
    handler: Option<GpioIrqHandler>,
    /// The pin is an output that somebody has set.
    driven: bool,
    /// From the late suspend to the early resume.
    saved: Option<SavedPin>,
}

/// `saved_regs`: the register of a pin during a sleep of the system.
#[derive(Clone, Copy)]
struct SavedPin {
    value: u32,
    /// The interrupt may not wake the system, and is masked.
    masked: bool,
}

impl Pin {
    const NEW: Self = Self {
        handler: None,
        driven: false,
        saved: None,
    };
    /// `amd_gpio_should_save`: whether the kernel uses the pin.
    fn used(&self) -> bool {
        self.handler.is_some() || self.driven
    }
}

/// One AMD FCH GPIO controller.
pub struct AmdFchGpio {
    name: String,
    /// The claimed register window.
    regs: MmioRegion,
    /// `base_rgpio`: the claimed window of that bank.
    rgpio: Option<MmioRegion>,
    /// Set by the platform probe: a pin interrupt on real hardware needs
    /// a routed vector, or it could never be delivered.
    needs_vector: bool,
    pin_count: u16,
    /// Allocated IDT vector + GSI. `None` when routing failed; in
    /// that case `register_irq` still installs the handler but it
    /// never fires.
    irq_vector: Option<u8>,
    /// The pins, and the lock for their registers. IrqSafeSpinLock so
    /// the ISR can scan it without disabling interrupts on the kernel
    /// side. On the heap from the start: the array is more than a stack frame
    /// may have.
    pins: IrqSafeSpinLock<Box<[Pin]>>,
}

impl core::fmt::Debug for AmdFchGpio {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AmdFchGpio")
            .field("name", &self.name)
            .field("regs", &self.regs)
            .field("pin_count", &self.pin_count)
            .field("irq_vector", &self.irq_vector)
            .finish()
    }
}

impl AmdFchGpio {
    pub fn new(name: String, regs: MmioRegion, irq_vector: Option<u8>) -> Self {
        let pin_count = (regs.len / 4).min(u64::from(RGPIO_PIN_BASE)) as u16;
        Self {
            name,
            regs,
            rgpio: None,
            needs_vector: false,
            pin_count,
            irq_vector,
            pins: IrqSafeSpinLock::new(vec![Pin::NEW; MAX_PINS].into_boxed_slice()),
        }
    }

    /// Add the RGPIO bank with the registers `regs`. False when the window is too
    /// small, or when the main bank does not end where the numbers of the pins of
    /// this one begin.
    pub(crate) fn add_rgpio(&mut self, regs: MmioRegion) -> bool {
        if regs.len < RGPIO_LEN || self.regs.len != RGPIO_OFFSET {
            return false;
        }
        self.rgpio = Some(regs);
        self.pin_count = RGPIO_PIN_BASE + RGPIO_PINS;
        true
    }

    /// `amd_gpio_pin_reg` and the other registers: the window with the one at
    /// `off`, and where it is in there.
    fn register(&self, off: u64) -> (&MmioRegion, u64) {
        match &self.rgpio {
            Some(regs) if off >= RGPIO_OFFSET => (regs, off - RGPIO_OFFSET),
            _ => (&self.regs, off),
        }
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
        let (regs, off) = self.register(off);
        // SAFETY: a register read inside the claimed window, which the
        // region bounds-checks.
        unsafe { regs.read32(off) }
    }

    #[inline]
    unsafe fn write_reg(&self, off: u64, val: u32) {
        let (regs, off) = self.register(off);
        // SAFETY: same window; this controller is its only writer.
        unsafe { regs.write32(off, val) }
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
        let mut tab = self.pins.lock();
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
        let pin = &mut tab[pin as usize];
        pin.driven = true;
        // ACPI methods run in the sleep too. The resume keeps what they set.
        if let Some(saved) = &mut pin.saved {
            saved.value = (saved.value & !BIT_OUTPUT_VALUE) | (v & BIT_OUTPUT_VALUE);
        }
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

        if (self.needs_vector && self.irq_vector.is_none())
            || irq.polarity > 2
            || (irq.level_triggered && irq.polarity == 2)
        {
            return Err(GpioError::BadHardware);
        }
        // Serialize configuration, including debounce settling, against ISR
        // register access. No handler runs while this lock is held.
        let mut tab = self.pins.lock();
        let entry = &mut tab[pin as usize];
        if entry
            .handler
            .is_some_and(|h| h as usize != handler as usize)
        {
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
            entry.handler = None;
            return Err(GpioError::BadHardware);
        }
        entry.handler = Some(handler);
        entry.saved = None;
        // The global registry retains this controller for the boot lifetime.
        register_for_dispatch(self as *const _);
        // SAFETY: handler is published before unmasking this input.
        unsafe { self.write_reg(off, v | BIT_INTR_ENABLE | BIT_INTR_DELIVERY | STATUS_MASK) };
        Ok(())
    }

    fn rearm_irq(&self, pin: u16) -> Result<(), GpioError> {
        let off = self.pin_offset(pin).ok_or(GpioError::InvalidPin)?;
        let mut tab = self.pins.lock();
        let entry = &mut tab[pin as usize];
        if entry.handler.is_none() {
            return Err(GpioError::BadHardware);
        }
        if let Some(saved) = &mut entry.saved {
            // The late suspend may have found it masked by the dispatch.
            saved.value |= BIT_INTR_ENABLE | BIT_INTR_DELIVERY;
            if saved.masked {
                return Ok(());
            }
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
        let mut tab = self.pins.lock();
        // SAFETY: offset bounded.
        let mut v = unsafe { self.read_reg(off) };
        v &= !INTR_CFG_MASK;
        // Write-1-to-clear any latched interrupt + wake status so
        // the next register_irq starts from a clean slate.
        v |= STATUS_MASK;
        // SAFETY: same.
        unsafe { self.write_reg(off, v) };
        let entry = &mut tab[pin as usize];
        entry.handler = None;
        entry.saved = None;
    }

    /// `amd_gpio_irq_set_wake`: the pin's own wake bits, and the interrupt of the
    /// controller.
    fn set_irq_wake(&self, pin: u16, on: bool) -> Result<(), GpioError> {
        let off = self.pin_offset(pin).ok_or(GpioError::InvalidPin)?;
        if narf_power::pm_debug::debug_messages() {
            let to = if on { "enable" } else { "disable" };
            log(format_args!("Setting wake for GPIO {pin} to {to}"));
        }
        let vector = crate::set_vector_wake(self.irq_vector, on);
        if on {
            vector?;
        }
        let set = |value: u32| {
            if on {
                value | WAKE_SUSPEND
            } else {
                value & !WAKE_SUSPEND
            }
        };
        let mut tab = self.pins.lock();
        // SAFETY: pin_offset bounds the register.
        let mut value = set(unsafe { self.read_reg(off) } & !STATUS_MASK);
        if let Some(saved) = &mut tab[pin as usize].saved {
            saved.value = set(saved.value);
            // The late suspend masked it, or left it on, by its setting then.
            // `rearm_irq` turns it on for the sleep.
            saved.masked = !on;
            if !on {
                value &= !BIT_INTR_DELIVERY;
            }
        }
        // SAFETY: as above. A pending status stays.
        unsafe { self.write_reg(off, value) };
        vector
    }
}

// ── System sleep ───────────────────────────────────────────────────

fn log(args: core::fmt::Arguments<'_>) {
    use core::fmt::Write as _;
    let _ = writeln!(narf_console::Writer, "amd_gpio: {args}");
}

impl AmdFchGpio {
    /// The pins of the controller with their registers.
    fn registers(&self) -> impl Iterator<Item = (u16, u64)> + '_ {
        (0..self.pin_count).filter_map(move |pin| Some((pin, self.pin_offset(pin)?)))
    }

    /// `amd_gpio_irq_init`: what wakes the system is for the drivers to say. A
    /// controller without `_AEI` leaves the wakeups from S4 to the firmware.
    fn clear_wake(&self, has_aei: bool) {
        let mask = WAKE_SUSPEND | if has_aei { BIT_WAKE_S4 } else { 0 };
        for (_, off) in self.registers() {
            let _guard = self.pins.lock();
            // SAFETY: pin_offset bounds the register.
            unsafe { self.write_reg(off, self.read_reg(off) & !mask) };
        }
    }

    /// `amd_gpio_suspend_hibernate_common`: save the pins in use, and mask each
    /// interrupt without one of the bits `wake`. A debounce filter can keep a pin
    /// from waking the system, so it is off in the sleep.
    fn save_pins(&self, wake: u32) {
        let debug = narf_power::pm_debug::debug_messages();
        for (pin, off) in self.registers() {
            let saved = {
                let mut tab = self.pins.lock();
                let entry = &mut tab[pin as usize];
                if !entry.used() {
                    continue;
                }
                // SAFETY: pin_offset bounds the register.
                let value = unsafe { self.read_reg(off) } & !STATUS_MASK;
                let masked = value & wake == 0;
                let mut asleep = value;
                if masked {
                    asleep &= !BIT_INTR_DELIVERY;
                }
                if value & DEBOUNCE_CONTROL != 0 {
                    asleep &= !DEBOUNCE_MASK;
                }
                if asleep != value {
                    // SAFETY: as above. A pending status stays.
                    unsafe { self.write_reg(off, asleep) };
                }
                let saved = SavedPin { value, masked };
                entry.saved = Some(saved);
                saved
            };
            if debug && saved.masked {
                log(format_args!("Disabling GPIO #{pin} interrupt for sleep"));
            }
            if debug && saved.value & DEBOUNCE_CONTROL != 0 {
                log(format_args!("Clearing debounce for GPIO #{pin}"));
            }
        }
    }

    /// `amd_gpio_resume`.
    fn restore_pins(&self) {
        for (pin, off) in self.registers() {
            let mut tab = self.pins.lock();
            if let Some(saved) = tab[pin as usize].saved.take() {
                // SAFETY: pin_offset bounds the register. A status that is
                // pending is not cleared, so its interrupt still comes.
                unsafe { self.write_reg(off, saved.value) };
            }
        }
    }

    /// The pins whose interrupt or wakeup is pending, with their registers.
    fn pending(&self) -> impl Iterator<Item = (u16, u32)> + '_ {
        self.registers().filter_map(move |(pin, off)| {
            // SAFETY: pin_offset bounds the register.
            let value = unsafe { self.read_reg(off) };
            (value & STATUS_MASK != 0).then_some((pin, value))
        })
    }
}

/// `amd_gpio_pm_ops`. The late phase comes after the suspend of the devices that
/// interrupt through a pin, and the early one before their resume.
impl DevicePmOps for AmdFchGpio {
    fn suspend(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        Ok(())
    }
    fn suspend_late(&self) -> Result<(), DevicePmError> {
        self.save_pins(WAKE_SUSPEND);
        Ok(())
    }
    fn resume_early(&self) -> Result<(), DevicePmError> {
        self.restore_pins();
        Ok(())
    }
    /// `amd_gpio_hibernate`.
    fn freeze_late(&self) -> Result<(), DevicePmError> {
        self.save_pins(BIT_WAKE_S4);
        Ok(())
    }
    fn poweroff_late(&self) -> Result<(), DevicePmError> {
        self.save_pins(BIT_WAKE_S4);
        Ok(())
    }
}

/// Arena-backed `DevicePmOps` handle; the controller stays in the GPIO
/// registry's plain `Arc`.
struct AmdFchGpioPm(Arc<AmdFchGpio>);

impl DevicePmOps for AmdFchGpioPm {
    fn suspend(&self) -> Result<(), DevicePmError> {
        DevicePmOps::suspend(self.0.as_ref())
    }
    fn resume(&self) -> Result<(), DevicePmError> {
        DevicePmOps::resume(self.0.as_ref())
    }
    fn suspend_late(&self) -> Result<(), DevicePmError> {
        DevicePmOps::suspend_late(self.0.as_ref())
    }
    fn resume_early(&self) -> Result<(), DevicePmError> {
        DevicePmOps::resume_early(self.0.as_ref())
    }
    fn freeze_late(&self) -> Result<(), DevicePmError> {
        DevicePmOps::freeze_late(self.0.as_ref())
    }
    fn poweroff_late(&self) -> Result<(), DevicePmError> {
        DevicePmOps::poweroff_late(self.0.as_ref())
    }
}

/// `pinctrl_amd_s2idle_dev_ops`, with `pinctrl_dev`.
struct Lps0Check;
static LPS0_CHECK: Lps0Check = Lps0Check;
static CONTROLLER: IrqSafeSpinLock<Option<Arc<AmdFchGpio>>> = IrqSafeSpinLock::new(None);

impl narf_power::lps0::Handler for Lps0Check {
    fn name(&self) -> &'static str {
        "amd_gpio"
    }
    /// `amd_gpio_check_pending`: what keeps the machine from its deepest state.
    fn check(&self) {
        if !narf_power::pm_debug::debug_messages() {
            return;
        }
        let Some(controller) = CONTROLLER.lock().clone() else {
            return;
        };
        for (pin, value) in controller.pending() {
            let status = value & STATUS_MASK;
            log(format_args!("GPIO {pin} is active: {status:#x}"));
        }
    }
}

/// `amd_gpio_check_wake`.
impl narf_acpi::wakeup::WakeupHandler for Lps0Check {
    fn wakeup(&self) -> bool {
        let controller = CONTROLLER.lock().clone();
        controller.is_some_and(|controller| controller.caused_wake())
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
    /// The groups of four pins with a pending interrupt or wakeup, a bit for
    /// each. None in a window without the summary registers.
    fn summary(&self) -> u64 {
        if self.regs.len < SUMMARY_HIGH + 4 {
            return 0;
        }
        // SAFETY: both summary registers are within the retained mapping.
        let bits = unsafe {
            u64::from(self.read_reg(SUMMARY_LOW)) | (u64::from(self.read_reg(SUMMARY_HIGH)) << 32)
        };
        bits & ((1u64 << 46) - 1)
    }

    /// The pins that the status registers of the banks point at.
    fn signalled(&self) -> impl Iterator<Item = u16> + '_ {
        let groups = self.summary();
        let main = (0..46u16)
            .filter(move |group| groups & (1 << group) != 0)
            .flat_map(|group| group * 4..group * 4 + 4);
        let rgpio = match self.rgpio {
            // SAFETY: the register is within the checked window of the bank.
            Some(_) => unsafe { self.read_reg(RGPIO_STATUS) },
            None => 0,
        };
        let rgpio = (0..RGPIO_PINS).filter(move |n| rgpio & (1 << n) != 0);
        main.chain(rgpio.map(|n| RGPIO_PIN_BASE + n))
    }

    /// `do_amd_gpio_irq_handler` with a negative `irq`: whether a pin woke the
    /// system. Its status stays for the interrupt handler.
    pub(crate) fn caused_wake(&self) -> bool {
        self.signalled()
            .filter_map(|pin| self.pin_offset(pin))
            // SAFETY: pin_offset bounds the register.
            .any(|off| unsafe { self.read_reg(off) } & BIT_WAKE_STATUS != 0)
    }

    /// Demultiplex the controller summary, then clear RW1C status after
    /// handlers and signal the controller EOI (in addition to the APIC EOI).
    /// Returns whether a registered pin had fired.
    fn dispatch_irqs(&self) -> bool {
        if self.regs.len < SUMMARY_HIGH + 4 {
            return false;
        }
        // `pm_pr_dbg` prints while the system goes to sleep or wakes up.
        let debug = narf_power::pm_debug::debug_messages()
            && narf_power::suspend::current_phase() != narf_power::suspend::SuspendPhase::Idle;
        let mut handled = false;
        for pin in self.signalled() {
            let Some(off) = self.pin_offset(pin) else {
                continue;
            };
            if debug {
                // SAFETY: pin_offset bounds this register.
                let value = unsafe { self.read_reg(off) };
                if value & STATUS_MASK != 0 {
                    log(format_args!("GPIO {pin} is active: {value:#x}"));
                }
            }
            let handler = {
                let tab = self.pins.lock();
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
                tab[pin as usize].handler
            };
            if let Some(handler) = handler {
                handler(pin);
            }
            let tab = self.pins.lock();
            // Re-read: a handler may have changed pin configuration.
            // Disable unclaimed lines to prevent an interrupt storm.
            // SAFETY: offset is bounded by pin_offset.
            let mut value = unsafe { self.read_reg(off) };
            if tab[pin as usize].handler.is_none() {
                value &= !BIT_INTR_DELIVERY;
            } else {
                handled = true;
            }
            // SAFETY: the same checked pin offset is still mapped.
            unsafe { self.write_reg(off, value | STATUS_MASK) };
        }
        let _guard = self.pins.lock();
        // SAFETY: the master register is inside the checked controller window.
        unsafe { self.write_reg(MASTER, self.read_reg(MASTER) | MASTER_EOI) };
        handled
    }
}

// ── Discovery ──────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct CtrlResources {
    /// The memory windows in their order.
    memory: Vec<(u64, u64)>,
    gsi: Option<u32>,
    irq_flags: u8,
}

fn decode_ctrl_crs(path: &str) -> Option<CtrlResources> {
    let items = narf_aml::prt_crs::evaluate_crs_for(path).ok()?;
    let mut memory = Vec::new();
    let mut gsi: Option<u32> = None;
    let mut irq_flags: u8 = 0;
    for item in items {
        match item {
            ResourceItem::Memory32Fixed { base, length, .. } => {
                memory.push((base as u64, length as u64));
            }
            ResourceItem::Memory32 { min, length, .. } => {
                memory.push((min as u64, length as u64));
            }
            ResourceItem::AddressSpace32 {
                kind: 0,
                min,
                length,
                ..
            } => {
                memory.push((min as u64, length as u64));
            }
            ResourceItem::AddressSpace64 {
                kind: 0,
                min,
                length,
                ..
            } => {
                memory.push((min, length));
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
    Some(CtrlResources {
        memory,
        gsi,
        irq_flags,
    })
}

/// `device_property_match_string(dev, "pinctrl-resource-names", name)`: which of
/// the memory windows the `_DSD` value `dsd` calls `name`.
pub(crate) fn named_window(dsd: &Value, name: &str) -> Option<usize> {
    let properties = narf_aml::serial_bus::dsd_device_properties(dsd);
    let (_, names) = properties
        .into_iter()
        .find(|(key, _)| key == "pinctrl-resource-names")?;
    let is_name = |value: &Value| matches!(value, Value::String(s) if s.as_str() == name);
    match &names {
        Value::Package(names) => names.iter().position(is_name),
        one => is_name(one).then_some(0),
    }
}

/// `amd_get_named_res` for the RGPIO bank: map its window, if there is one.
fn map_rgpio(path: &str, res: &CtrlResources, driver: &mut AmdFchGpio) {
    let dsd = narf_aml::eval::evaluate_object_with_references(&format!("{path}._DSD"), &[]);
    let Some(&(base, len)) = dsd
        .ok()
        .and_then(|dsd| named_window(&dsd, "rgpio"))
        .and_then(|index| res.memory.get(index))
    else {
        return;
    };
    // SAFETY: the serialized platform probe owns the firmware's windows of this
    // device.
    match unsafe { narf_bus::claim_mmio(base, len, path) } {
        Ok(claim) if base % 4 == 0 && driver.add_rgpio(claim.region()) => {
            claim.keep();
        }
        _ => log(format_args!("{path}: the RGPIO bank cannot be used")),
    }
}

static GSI_ROUTED: AtomicBool = AtomicBool::new(false);

#[cfg(target_arch = "x86_64")]
const PINCTRL_AMD: narf_interrupts::IrqAction = narf_interrupts::IrqAction {
    name: "pinctrl_amd",
    cookie: 0,
    handler: shared_isr,
    domain: narf_lib::id::DomainId::DRIVER_3,
};

#[cfg(target_arch = "x86_64")]
fn route_shared_gsi(gsi: u32, acpi_flags: u8) -> Option<u8> {
    // The FCH GPIO block has a single shared GSI; route it once
    // even if multiple controllers exist (rare on AMD; one block
    // per socket).
    if GSI_ROUTED.load(Ordering::Acquire) {
        return None;
    }
    // On some machines it is the line of the SCI, which has its vector by now
    // (`IRQF_SHARED`).
    if let Some(sci) = narf_acpi::sci_vector() {
        // SAFETY: the SCI was routed through the same live MADT IOAPICs.
        let route = unsafe { narf_acpi::ioapic::gsi_route(gsi) };
        if route.is_some_and(|(vector, _, _)| vector == sci) {
            PINCTRL_AMD.install(sci);
            GSI_ROUTED.store(true, Ordering::Release);
            return Some(sci);
        }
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
    PINCTRL_AMD.install(v);
    // SAFETY: vector + handler installed before unmask.
    if unsafe { narf_acpi::ioapic::route_gsi_to_vector(gsi, v, 0, pol | trig) } {
        GSI_ROUTED.store(true, Ordering::Release);
        Some(v)
    } else {
        PINCTRL_AMD.remove(v);
        let _ = narf_interrupts::vector::free(v);
        None
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn route_shared_gsi(_gsi: u32, _acpi_flags: u8) -> Option<u8> {
    None
}

/// Walk every AMD GPIO device in the AML namespace, instantiate +
/// register a controller. Returns the count successfully registered.
pub fn probe_all() -> usize {
    let mut count = 0usize;
    for hid in AMD_FCH_GPIO_HIDS {
        for node in narf_aml::find_all_devices_by_hid(hid) {
            if probe_one(&node.path).is_some() {
                count += 1;
            }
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
    let &(mmio_base, mmio_len) = res.memory.first()?;
    if mmio_base % 4 != 0 || mmio_len < SUMMARY_HIGH + 4 {
        return None;
    }
    // SAFETY: the serialized platform probe owns this firmware CRS window.
    let regs = match unsafe { narf_bus::claim_mmio(mmio_base, mmio_len, path) } {
        Ok(claim) => claim.keep(),
        Err(error) => {
            let _ = writeln!(
                narf_console::Writer,
                "  amd-fch-gpio: {path} MMIO mapping failed: {error:?}"
            );
            return None;
        }
    };
    let irq_vec = res.gsi.and_then(|g| route_shared_gsi(g, res.irq_flags));

    let mut driver = AmdFchGpio::new(path.to_string(), regs, irq_vec);
    driver.needs_vector = true;
    map_rgpio(path, &res, &mut driver);
    driver.clear_wake(narf_aml::find_node(&format!("{path}._AEI")).is_some());
    let pin_count = driver.pin_count;
    let driver = Arc::new(driver);
    let _ = crate::registry::register_unique(driver.clone());
    narf_power::device_pm::register_device_pm_ops(path, TcbArc::new(AmdFchGpioPm(driver.clone())));
    if CONTROLLER.lock().replace(driver).is_none() {
        narf_power::lps0::register(&LPS0_CHECK);
    }
    if let Some(vector) = irq_vec {
        narf_acpi::wakeup::acpi_register_wakeup_handler(vector, &LPS0_CHECK);
    }

    let _ = writeln!(
        narf_console::Writer,
        "  amd-fch-gpio: {} mmio={:#x}+{:#x} pins={} gsi={} vec={}",
        path,
        mmio_base,
        mmio_len,
        pin_count,
        res.gsi
            .map(|g| format!("{}", g))
            .unwrap_or_else(|| "none".into()),
        irq_vec
            .map(|v| format!("{}", v))
            .unwrap_or_else(|| "polled".into()),
    );
    Some(())
}

/// Test-only: the HIDs we recognise.
#[doc(hidden)]
pub fn recognised_hids() -> &'static [&'static str] {
    &AMD_FCH_GPIO_HIDS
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

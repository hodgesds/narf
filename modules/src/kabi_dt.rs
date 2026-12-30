// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Devicetree leaf-framework KABI family (tracker #3944, Lane 8).
//!
//! The kernel-side implementation behind the `narf_dt_*`,
//! `narf_clk_*`, `narf_pwm_*` and `narf_serial_*` exports (see
//! `kabi.rs`): a loadable DT driver's node properties, clock
//! provider/consumer, PWM controller and serial-port registration,
//! following the LED family in `kabi_platform.rs` — per-owner
//! registries here, module callbacks through the call gate, and an
//! explicit `retire_owner` backstop the loader runs on unload.
//!
//! Provider identity is never module-supplied: a clock/PWM provider
//! registers under the phandle of the DT node its device token was
//! minted for, and a serial entry's base/virt come from that node's
//! `reg`. A module cannot claim another node's phandle or publish a
//! port at an address it does not own.
//!
//! Clock consumer references are ledgered per owner: the framework
//! refcounts are shared by every consumer of a clock, so an
//! unbalanced `disable_unprepare` from one module must not drop
//! another consumer's gate. Only transitions the owner actually
//! holds are forwarded.

use alloc::boxed::Box;
use alloc::vec::Vec;
use narf_clk::{ClockError, ClockProvider};
use narf_lib::sync::IrqSafeSpinLock;
use narf_pwm::{Polarity, PwmConfig, PwmDevice, PwmError};

/// Clock provider callback ops (`narf_clk_register_provider`).
pub mod clk_op {
    pub const RATE: u32 = 0;
    pub const SET_RATE: u32 = 1;
    pub const ROUND_RATE: u32 = 2;
    pub const PREPARE: u32 = 3;
    pub const UNPREPARE: u32 = 4;
    pub const ENABLE: u32 = 5;
    pub const DISABLE: u32 = 6;
}

/// PWM controller callback ops (`narf_pwm_register_controller`).
pub mod pwm_op {
    pub const SET_CONFIG: u32 = 0;
    pub const ENABLE: u32 = 1;
    pub const DISABLE: u32 = 2;
}

type ClkCallback = extern "C" fn(u64, u32, *const u32, usize, *mut u64) -> i32;
type PwmCallback = extern "C" fn(u64, u32, u32, u32, u64, u32) -> i32;

fn clock_errno(e: ClockError) -> i32 {
    match e {
        ClockError::Deferred => -517, // -EPROBE_DEFER
        ClockError::NotFound => -2,
        ClockError::InvalidSpecifier => -22,
        ClockError::Unsupported => -95,
        ClockError::NotPrepared => -22,
        ClockError::RateUnknown => -61, // -ENODATA: no rate stated
        ClockError::Hardware => -5,
    }
}

fn clock_error(rc: i32) -> ClockError {
    match rc {
        -517 => ClockError::Deferred,
        -2 => ClockError::NotFound,
        -95 => ClockError::Unsupported,
        -61 => ClockError::RateUnknown,
        -22 => ClockError::InvalidSpecifier,
        _ => ClockError::Hardware,
    }
}

// ── Clock provider ────────────────────────────────────────────────

struct ModuleClkProvider {
    owner: u64,
    callback: ClkCallback,
    cookie: u64,
}

impl core::fmt::Debug for ModuleClkProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModuleClkProvider")
            .field("owner", &self.owner)
            .finish_non_exhaustive()
    }
}

impl ModuleClkProvider {
    fn call(&self, op: u32, specifier: &[u32], value: &mut u64) -> Result<(), ClockError> {
        let callback = self.callback;
        let cookie = self.cookie;
        // The specifier/value pointers name this stack frame; the gate
        // call is synchronous, so they stay valid for the callback.
        let spec_ptr = specifier.as_ptr();
        let spec_len = specifier.len();
        let value_ptr = value as *mut u64;
        let rc = crate::call_in_module_context(self.owner, move || {
            callback(cookie, op, spec_ptr, spec_len, value_ptr)
        });
        if rc == 0 {
            Ok(())
        } else {
            Err(clock_error(rc))
        }
    }
}

impl ClockProvider for ModuleClkProvider {
    fn rate(&self, specifier: &[u32]) -> Result<u64, ClockError> {
        let mut value = 0;
        self.call(clk_op::RATE, specifier, &mut value)?;
        Ok(value)
    }
    fn set_rate(&self, specifier: &[u32], rate_hz: u64) -> Result<u64, ClockError> {
        let mut value = rate_hz;
        self.call(clk_op::SET_RATE, specifier, &mut value)?;
        Ok(value)
    }
    fn round_rate(&self, specifier: &[u32], rate_hz: u64) -> Result<u64, ClockError> {
        let mut value = rate_hz;
        self.call(clk_op::ROUND_RATE, specifier, &mut value)?;
        Ok(value)
    }
    // Module code never runs in an interrupt handler, from which a consumer
    // may call `enable`. So the module's gate moves here, as that of a clock
    // whose firmware is slow does in Linux (`scmi_clk_ops_select`).
    fn prepare(&self, specifier: &[u32]) -> Result<(), ClockError> {
        self.call(clk_op::PREPARE, specifier, &mut 0)?;
        self.call(clk_op::ENABLE, specifier, &mut 0)
            .inspect_err(|_| {
                let _ = self.call(clk_op::UNPREPARE, specifier, &mut 0);
            })
    }
    fn unprepare(&self, specifier: &[u32]) {
        let _ = self.call(clk_op::DISABLE, specifier, &mut 0);
        let _ = self.call(clk_op::UNPREPARE, specifier, &mut 0);
    }
}

/// `(owner, dev token, phandle)` of every module clock provider.
static CLK_PROVIDERS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u64, u64, u32)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Register the calling module as clock provider for its DT node.
/// The phandle comes from the node's own `phandle` property.
pub fn register_clk_provider(owner: u64, dev: u64, callback: usize, cookie: u64) -> i32 {
    if callback == 0 {
        return -22;
    }
    let Some(info) = narf_bus::driver_match::module_dt_info(owner, dev) else {
        return -19;
    };
    if info.phandle == 0 {
        return -22;
    }
    {
        let mut g = CLK_PROVIDERS.lock();
        if g.iter()
            .any(|(o, _, ph)| *ph == info.phandle && *o != owner)
        {
            return -16; // -EBUSY: another module provides this node
        }
        g.retain(|(o, d, _)| !(*o == owner && *d == dev));
        g.push((owner, dev, info.phandle));
    }
    // SAFETY: the caller promises `callback` is a valid clock-provider
    // callback that stays mapped while registered; `retire_owner`
    // unregisters it before the owner's text is unmapped.
    let callback: ClkCallback = unsafe { core::mem::transmute(callback) };
    narf_clk::register_provider(
        info.phandle,
        narf_lib::sync::shared_arc(ModuleClkProvider {
            owner,
            callback,
            cookie,
        }),
    );
    0
}

pub fn unregister_clk_provider(owner: u64, dev: u64) -> i32 {
    let phandle = {
        let mut g = CLK_PROVIDERS.lock();
        let Some(pos) = g.iter().position(|(o, d, _)| *o == owner && *d == dev) else {
            return -19;
        };
        g.remove(pos).2
    };
    narf_clk::unregister_provider(phandle);
    0
}

// ── Clock consumer (per-owner ledger) ─────────────────────────────

/// `(owner, phandle, specifier, held prepare_enable count)`.
type ClkLedgerEntry = (u64, u32, Vec<u32>, u32);

static CLK_LEDGER: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<ClkLedgerEntry>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

pub fn clk_prepare_enable(owner: u64, phandle: u32, specifier: &[u32]) -> i32 {
    let clock = match narf_clk::lookup(phandle, specifier) {
        Ok(c) => c,
        Err(e) => return clock_errno(e),
    };
    if let Err(e) = clock.prepare_enable() {
        return clock_errno(e);
    }
    let mut g = CLK_LEDGER.lock();
    if let Some(entry) = g
        .iter_mut()
        .find(|(o, ph, spec, _)| *o == owner && *ph == phandle && spec.as_slice() == specifier)
    {
        entry.3 += 1;
    } else {
        g.push((owner, phandle, Vec::from(specifier), 1));
    }
    0
}

pub fn clk_disable_unprepare(owner: u64, phandle: u32, specifier: &[u32]) -> i32 {
    {
        let mut g = CLK_LEDGER.lock();
        let Some(entry) = g
            .iter_mut()
            .find(|(o, ph, spec, _)| *o == owner && *ph == phandle && spec.as_slice() == specifier)
        else {
            return -22; // unbalanced: this owner holds no reference
        };
        entry.3 -= 1;
        if entry.3 == 0 {
            g.retain(|(o, ph, spec, _)| {
                !(*o == owner && *ph == phandle && spec.as_slice() == specifier)
            });
        }
    }
    match narf_clk::lookup(phandle, specifier) {
        Ok(clock) => {
            clock.disable_unprepare();
            0
        }
        Err(e) => clock_errno(e),
    }
}

pub fn clk_rate(phandle: u32, specifier: &[u32]) -> Result<u64, i32> {
    narf_clk::lookup(phandle, specifier)
        .and_then(|c| c.rate())
        .map_err(clock_errno)
}

pub fn clk_set_rate(phandle: u32, specifier: &[u32], rate_hz: u64) -> Result<u64, i32> {
    narf_clk::lookup(phandle, specifier)
        .and_then(|c| c.set_rate(rate_hz))
        .map_err(clock_errno)
}

pub fn clk_round_rate(phandle: u32, specifier: &[u32], rate_hz: u64) -> Result<u64, i32> {
    narf_clk::lookup(phandle, specifier)
        .and_then(|c| c.round_rate(rate_hz))
        .map_err(clock_errno)
}

// ── PWM controller ────────────────────────────────────────────────

struct ModulePwm {
    owner: u64,
    callback: PwmCallback,
    cookie: u64,
    channels: u32,
}

impl core::fmt::Debug for ModulePwm {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ModulePwm")
            .field("owner", &self.owner)
            .field("channels", &self.channels)
            .finish_non_exhaustive()
    }
}

impl ModulePwm {
    fn call(&self, op: u32, channel: u32, config: Option<&PwmConfig>) -> Result<(), PwmError> {
        if channel >= self.channels {
            return Err(PwmError::InvalidChannel);
        }
        let (frequency_hz, duty_ns, polarity) = match config {
            Some(c) => (
                c.frequency_hz,
                c.duty_cycle_ns,
                u32::from(c.polarity == Polarity::Inversed),
            ),
            None => (0, 0, 0),
        };
        let callback = self.callback;
        let cookie = self.cookie;
        let rc = crate::call_in_module_context(self.owner, move || {
            callback(cookie, op, channel, frequency_hz, duty_ns, polarity)
        });
        match rc {
            0 => Ok(()),
            -22 => Err(PwmError::InvalidConfig),
            _ => Err(PwmError::HardwareError),
        }
    }
}

#[async_trait::async_trait]
impl PwmDevice for ModulePwm {
    async fn set_config(&self, channel: u32, config: &PwmConfig) -> Result<(), PwmError> {
        self.call(pwm_op::SET_CONFIG, channel, Some(config))
    }
    async fn enable(&self, channel: u32) -> Result<(), PwmError> {
        self.call(pwm_op::ENABLE, channel, None)
    }
    async fn disable(&self, channel: u32) -> Result<(), PwmError> {
        self.call(pwm_op::DISABLE, channel, None)
    }
    fn channel_count(&self) -> u32 {
        self.channels
    }
}

/// `(owner, dev token, phandle)` of every module PWM controller.
static PWM_CONTROLLERS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u64, u64, u32)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

pub fn register_pwm_controller(
    owner: u64,
    dev: u64,
    channels: u32,
    callback: usize,
    cookie: u64,
) -> i32 {
    if callback == 0 || channels == 0 || channels > 64 {
        return -22;
    }
    let Some(info) = narf_bus::driver_match::module_dt_info(owner, dev) else {
        return -19;
    };
    if info.phandle == 0 {
        return -22;
    }
    {
        let mut g = PWM_CONTROLLERS.lock();
        if g.iter()
            .any(|(o, _, ph)| *ph == info.phandle && *o != owner)
        {
            return -16;
        }
        g.retain(|(o, d, _)| !(*o == owner && *d == dev));
        g.push((owner, dev, info.phandle));
    }
    // SAFETY: as the clock provider callback.
    let callback: PwmCallback = unsafe { core::mem::transmute(callback) };
    narf_pwm::register_controller(
        info.phandle,
        narf_lib::sync::shared_arc(ModulePwm {
            owner,
            callback,
            cookie,
            channels,
        }),
    );
    0
}

pub fn unregister_pwm_controller(owner: u64, dev: u64) -> i32 {
    let phandle = {
        let mut g = PWM_CONTROLLERS.lock();
        let Some(pos) = g.iter().position(|(o, d, _)| *o == owner && *d == dev) else {
            return -19;
        };
        g.remove(pos).2
    };
    narf_pwm::unregister_controller(phandle);
    0
}

// ── Serial port ───────────────────────────────────────────────────

/// `(owner, dev token, base phys, interned name)` of module ports.
static SERIAL_PORTS: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<(u64, u64, u64, &'static str)>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Register the module's DT node as a serial port. `family`:
/// 0 = 8250, 1 = PL011, 2 = BCM2835 mini-UART. Base and kernel VA
/// come from the node's `reg` context, never from the module.
#[allow(clippy::too_many_arguments)]
pub fn register_serial_port(
    owner: u64,
    dev: u64,
    family: u32,
    reg_shift: u32,
    clock_hz: u32,
    baud: u32,
    name: &str,
) -> i32 {
    use narf_drivers_serial::registry::{self, UartFamily, UartInfo};
    use narf_drivers_serial::uart_8250::UartBase;
    let kind = match family {
        0 => UartFamily::Uart8250,
        1 => UartFamily::Pl011,
        2 => UartFamily::Bcm2835Aux,
        _ => return -22,
    };
    if reg_shift > 4 || name.is_empty() || name.len() > 32 {
        return -22;
    }
    let Some(info) = narf_bus::driver_match::module_dt_info(owner, dev) else {
        return -19;
    };
    let base = UartBase::Mmio(narf_memory::PhysAddr::new(info.reg_phys));
    if registry::uarts().iter().any(|u| u.base == base) {
        return -16; // already published (builtin or another module)
    }
    // The registry name is &'static; intern a leaked copy, as the
    // bus intern table does for module driver names.
    let name: &'static str = crate::leak_tcb_str(name);
    SERIAL_PORTS.lock().push((owner, dev, info.reg_phys, name));
    registry::register(UartInfo {
        base,
        reg_shift: reg_shift as u8,
        clock_hz,
        irq: None,
        name,
        baud,
        kind,
        regs: Some(narf_bus::MmioRegion {
            phys: narf_memory::PhysAddr::new(info.reg_phys),
            virt: info.reg_virt,
            len: info.reg_len,
            kind: narf_bus::BarKind::Mmio64 {
                prefetchable: false,
            },
        }),
    });
    0
}

pub fn unregister_serial_port(owner: u64, dev: u64) -> i32 {
    use narf_drivers_serial::registry;
    use narf_drivers_serial::uart_8250::UartBase;
    let entry = {
        let mut g = SERIAL_PORTS.lock();
        let Some(pos) = g.iter().position(|(o, d, _, _)| *o == owner && *d == dev) else {
            return -19;
        };
        g.remove(pos)
    };
    registry::unregister(UartBase::Mmio(narf_memory::PhysAddr::new(entry.2)), entry.3);
    0
}

// ── Unload backstop ───────────────────────────────────────────────

/// Withdraw everything `owner` registered through this family and
/// drop its held clock references. Runs on unload (and failed init)
/// after the module's exit hook, before its text is unmapped.
pub fn retire_owner(owner: u64) {
    let clk_devs: Vec<u64> = CLK_PROVIDERS
        .lock()
        .iter()
        .filter(|(o, _, _)| *o == owner)
        .map(|(_, d, _)| *d)
        .collect();
    for dev in clk_devs {
        unregister_clk_provider(owner, dev);
    }
    let pwm_devs: Vec<u64> = PWM_CONTROLLERS
        .lock()
        .iter()
        .filter(|(o, _, _)| *o == owner)
        .map(|(_, d, _)| *d)
        .collect();
    for dev in pwm_devs {
        unregister_pwm_controller(owner, dev);
    }
    let serial_devs: Vec<u64> = SERIAL_PORTS
        .lock()
        .iter()
        .filter(|(o, _, _, _)| *o == owner)
        .map(|(_, d, _, _)| *d)
        .collect();
    for dev in serial_devs {
        unregister_serial_port(owner, dev);
    }
    // Held clock references: forward exactly the counts the ledger
    // proves this owner held, so no gate leaks past unload and no
    // other consumer's reference is dropped.
    let held: Vec<(u32, Vec<u32>, u32)> = {
        let mut g = CLK_LEDGER.lock();
        let held = g
            .iter()
            .filter(|(o, _, _, _)| *o == owner)
            .map(|(_, ph, spec, n)| (*ph, spec.clone(), *n))
            .collect();
        g.retain(|(o, _, _, _)| *o != owner);
        held
    };
    for (phandle, specifier, count) in held {
        if let Ok(clock) = narf_clk::lookup(phandle, &specifier) {
            for _ in 0..count {
                clock.disable_unprepare();
            }
        }
    }
}

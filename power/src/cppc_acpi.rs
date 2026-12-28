// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// (C) Copyright 2014, 2015 Linaro Ltd.
// Linux sources for portions of this file:
// - drivers/acpi/cppc_acpi.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/drivers/acpi/cppc_acpi.c
//   Original author: Ashwin Chaugule
// - arch/arm64/kernel/topology.c (GPL-2.0), cpc_read_ffh
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/arch/arm64/kernel/topology.c
// - drivers/acpi/bus.c (GPL-2.0-or-later), acpi_bus_osc_negotiate_platform_control
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.0/drivers/acpi/bus.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. The writes to a PCC subspace that come at the
// same time are batched by the queue of one lock in place of a read-write lock.

//! The registers of ACPI's Collaborative Processor Performance Control on Arm: what
//! a CPU can do, what it is asked to do, and the counters that tell what it did.
//!
//! The `_CPC` of a CPU says where each register is ([`crate::acpi_cpc`]): in
//! memory, in a PCC subspace, where the platform puts and takes the values at a
//! command ([`Subspace`]), or in functional fixed hardware, which on Arm are the
//! activity monitors of the CPU and can only be read. [`crate::cppc_cpufreq`]
//! drives them. x86's drivers have MSRs in place of this module.

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_aml::Value;
use narf_filesystem::sysfs::{get_or_create_child, kobject_add_fallible_attr, Kobject};
use narf_filesystem::FsError;
use narf_lib::cpumask::CpuMask;
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::{IrqSafeSpinLock, OnceLock};

use crate::acpi_cpc::{
    is_null, perf_caps_with, Cpc, CpcEntry, CpcReg, CppcError, PerfCaps, AUTO_ACT_WINDOW,
    AUTO_SEL_ENABLE, CAPABILITY_FILES, CPC_REGS, CTR_WRAP_TIME, DELIVERED_CTR, DESIRED_PERF,
    ENERGY_PERF, GUARANTEED_PERF, HIGHEST_PERF, LOWEST_FREQ, LOWEST_PERF, LOW_NON_LINEAR_PERF,
    NOMINAL_FREQ, NOMINAL_PERF, REFERENCE_CTR, REFERENCE_PERF, SPACE_FFH, SPACE_PLATFORM_COMM,
    SPACE_SYSTEM_MEMORY,
};
use crate::cpufreq_common::wait_for;
use crate::pcc::{PccChannel, PccError};

/// `REG_OPTIONAL`: the registers that a CPU need not have.
const OPTIONAL: u32 = 0x001f_c7d0;

// ── A PCC subspace ─────────────────────────────────────────────────

/// `CMD_READ` and `CMD_WRITE`.
const CMD_READ: u16 = 0;
const CMD_WRITE: u16 = 1;

/// A PCC subspace with the registers of some CPUs (`struct cppc_pcc_data`).
#[derive(Debug)]
pub struct Subspace {
    id: u8,
    channel: Arc<PccChannel>,
    /// `pcc_lock`. Those who wait for it get it in turn.
    state: Mutex<SubspaceState>,
}

#[derive(Debug, Default)]
struct SubspaceState {
    /// `platform_owns_pcc`: a command has not ended.
    platform_owns: bool,
    /// `pending_pcc_write_cmd`: there are new values that the platform has not been
    /// told of.
    pending_write: bool,
    /// `pcc_write_cnt`: how many commands told it.
    writes: u32,
    /// Which of the last 64 of them failed, the last one in the lowest bit
    /// (`write_cmd_status`).
    failed: u64,
    /// `last_cmd_cmpl_time`, in ns.
    completed: u64,
    /// `last_mpar_reset` and `mpar_count`.
    rate_since: u64,
    rate_left: u32,
}

impl Subspace {
    /// `register_pcc_channel`. `None` if the platform takes no commands there.
    pub fn new(id: u8, channel: Arc<PccChannel>) -> Option<Arc<Self>> {
        channel.takes_commands().then(|| {
            Arc::new(Self {
                id,
                channel,
                state: Mutex::new(SubspaceState::default()),
            })
        })
    }

    /// `check_pcc_chan`: wait until the space is ours.
    fn check(&self, state: &mut SubspaceState) -> Result<(), PccError> {
        if !state.platform_owns {
            return Ok(());
        }
        let ended = self.channel.finish();
        if let Err(error) = ended {
            let _ = writeln!(
                narf_console::Writer,
                "  ACPI CPPC: PCC check channel failed for ss: {}. ret={error:?}",
                self.id
            );
        }
        state.platform_owns = matches!(ended, Err(PccError::Timeout));
        ended
    }

    /// The space is ours, whatever became of the last command.
    fn own(&self, state: &mut SubspaceState) -> Result<(), CppcError> {
        match self.check(state) {
            Ok(()) | Err(PccError::Platform) => Ok(()),
            Err(_) => Err(CppcError::Io),
        }
    }

    /// `send_pcc_cmd` for one command, with the pauses that the platform wants.
    fn send(&self, state: &mut SubspaceState, command: u16) -> Result<(), CppcError> {
        const MINUTE_NS: u64 = 60_000_000_000;
        let subspace = self.channel.subspace();
        // The Minimum Request Turnaround Time.
        let pause = u64::from(subspace.min_turnaround_us);
        if pause != 0 {
            let passed = narf_time::monotonic_ns().saturating_sub(state.completed) / 1000;
            if passed < pause {
                let deadline = narf_time::Deadline::after_us(pause - passed);
                narf_scheduler::responsive_spin_until(|| deadline.expired(), deadline);
            }
        }
        // The Maximum Periodic Access Rate.
        if subspace.max_access_rate != 0 {
            if state.rate_left == 0 {
                let now = narf_time::monotonic_ns();
                if state.rate_since != 0 && now.saturating_sub(state.rate_since) < MINUTE_NS {
                    return Err(CppcError::Io);
                }
                state.rate_since = now;
                state.rate_left = subspace.max_access_rate;
            }
            state.rate_left -= 1;
        }
        state.platform_owns = true;
        self.channel.start(command).map_err(|_| CppcError::Io)?;
        let ended = self.check(state).map_err(|_| CppcError::Io);
        if pause != 0 {
            state.completed = narf_time::monotonic_ns();
        }
        ended
    }

    /// Tell the platform of new values.
    fn write_command(&self, state: &mut SubspaceState) -> Result<(), CppcError> {
        state.pending_write = false;
        let ended = self.send(state, CMD_WRITE);
        state.failed = (state.failed << 1) | u64::from(ended.is_err());
        state.writes = state.writes.wrapping_add(1);
        ended
    }

    /// Have the platform put in the values as they are now. The space is ours until
    /// the guard goes.
    fn read_command(&self) -> Result<MutexGuard<'_, SubspaceState>, CppcError> {
        let mut state = wait_for(&self.state);
        // What was written must not be lost.
        if state.pending_write {
            let _ = self.write_command(&mut state);
        }
        self.own(&mut state)?;
        self.send(&mut state, CMD_READ)?;
        Ok(state)
    }

    /// Phase I and II of `cppc_set_perf`: `write` the new values and have the
    /// platform take them. CPUs that come at the same time share one command: each
    /// writes in its turn, and the first one whose turn comes again sends it.
    fn write(&self, write: impl FnOnce() -> Result<(), CppcError>) -> Result<(), CppcError> {
        let command = {
            let mut state = wait_for(&self.state);
            self.own(&mut state)?;
            write()?;
            state.pending_write = true;
            state.writes
        };
        let mut state = wait_for(&self.state);
        if state.pending_write {
            let _ = self.write_command(&mut state);
        }
        // Which of the commands since then was that one.
        let since = state.writes.wrapping_sub(command).wrapping_sub(1);
        match state.failed.checked_shr(since).unwrap_or(0) & 1 {
            0 => Ok(()),
            _ => Err(CppcError::Io),
        }
    }
}

// ── The registers of a CPU ─────────────────────────────────────────

/// `cpc_read_ffh`: read a register in functional fixed hardware of a CPU.
pub type ReadFixed = fn(cpu: u32, reg: &CpcReg) -> Result<u64, CppcError>;

/// Where the registers are that are not in the CPU.
pub struct Places<'a> {
    /// Map so many bytes at a physical address (`ioremap`).
    pub map: &'a dyn Fn(u64, u64) -> Option<u64>,
    /// The PCC subspace with this number.
    pub subspace: &'a dyn Fn(u8) -> Option<Arc<Subspace>>,
    /// `cpc_ffh_supported`: `None` without activity monitors.
    pub fixed: Option<ReadFixed>,
}

impl core::fmt::Debug for Places<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Places").finish_non_exhaustive()
    }
}

/// What a CPU did (`struct cppc_perf_fb_ctrs`): both counters run while it is not
/// idle, one of them with its performance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Feedback {
    pub reference: u64,
    pub delivered: u64,
    /// The performance at which both run equally fast.
    pub reference_perf: u64,
    pub wraparound_time: u64,
}

/// The registers of a CPU (`struct cpc_desc`).
pub struct CpuCpc {
    cpu: u32,
    cpc: Cpc,
    /// Where each register in memory is mapped (`sys_mem_vaddr`), or 0.
    memory: [u64; CPC_REGS],
    subspace: Option<Arc<Subspace>>,
    fixed: Option<ReadFixed>,
    /// `rmw_lock`.
    modify: IrqSafeSpinLock<()>,
    /// `domain_info`.
    psd: Psd,
    /// The efficiency class of the CPU in the MADT.
    class: u8,
}

impl core::fmt::Debug for CpuCpc {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CpuCpc")
            .field("cpu", &self.cpu)
            .field("cpc", &self.cpc)
            .field("psd", &self.psd)
            .finish_non_exhaustive()
    }
}

/// `GET_BIT_WIDTH`.
fn access_bits(reg: &CpcReg) -> u32 {
    match reg.access_width {
        0 => u32::from(reg.bit_width),
        width => 8u32.checked_shl(u32::from(width) - 1).unwrap_or(0),
    }
}

/// `GENMASK(bit_width - 1, 0)`.
fn value_mask(reg: &CpcReg) -> u64 {
    match u32::from(reg.bit_width) {
        width @ 1..=63 => (1 << width) - 1,
        _ => u64::MAX,
    }
}

/// `MASK_VAL_READ`.
fn field(reg: &CpcReg, raw: u64) -> u64 {
    raw.checked_shr(u32::from(reg.bit_offset)).unwrap_or(0) & value_mask(reg)
}

/// Read `bits` at `va`.
///
/// # Safety
/// They are mapped, and `va` is aligned to them.
unsafe fn load(va: u64, bits: u32) -> Option<u64> {
    // SAFETY: the caller's.
    Some(unsafe {
        match bits {
            8 => u64::from(core::ptr::read_volatile(va as *const u8)),
            16 => u64::from(core::ptr::read_volatile(va as *const u16)),
            32 => u64::from(core::ptr::read_volatile(va as *const u32)),
            64 => core::ptr::read_volatile(va as *const u64),
            _ => return None,
        }
    })
}

/// Write `bits` at `va`.
///
/// # Safety
/// As for [`load`].
unsafe fn store(va: u64, bits: u32, value: u64) -> Option<()> {
    // SAFETY: the caller's.
    unsafe {
        match bits {
            8 => core::ptr::write_volatile(va as *mut u8, value as u8),
            16 => core::ptr::write_volatile(va as *mut u16, value as u16),
            32 => core::ptr::write_volatile(va as *mut u32, value as u32),
            64 => core::ptr::write_volatile(va as *mut u64, value),
            _ => return None,
        }
    }
    Some(())
}

impl CpuCpc {
    /// The part of `acpi_cppc_processor_probe` after the package: every register is
    /// where it can be reached. `None` if one is not.
    pub fn new(cpu: u32, cpc: Cpc, psd: Psd, class: u8, places: &Places<'_>) -> Option<Self> {
        let mut memory = [0; CPC_REGS];
        let mut subspace_id = None;
        for (entry, mapped) in cpc.regs.iter().zip(memory.iter_mut()) {
            let Some(CpcEntry::Register(reg)) = entry else {
                continue;
            };
            match reg.space_id {
                SPACE_PLATFORM_COMM => {
                    // All of them are in the same one, whose number is here.
                    if *subspace_id.get_or_insert(reg.access_width) != reg.access_width {
                        return None;
                    }
                }
                SPACE_SYSTEM_MEMORY if reg.address == 0 => {}
                SPACE_SYSTEM_MEMORY => {
                    *mapped = (places.map)(reg.address, u64::from(access_bits(reg) / 8))?;
                }
                SPACE_FFH => {
                    places.fixed?;
                }
                _ => return None,
            }
        }
        let subspace = match subspace_id {
            Some(id) => Some((places.subspace)(id)?),
            None => None,
        };
        Some(Self {
            cpu,
            cpc,
            memory,
            subspace,
            fixed: places.fixed,
            modify: IrqSafeSpinLock::new(()),
            psd,
            class,
        })
    }

    pub fn cpu(&self) -> u32 {
        self.cpu
    }

    pub fn psd(&self) -> Psd {
        self.psd
    }

    pub fn class(&self) -> u8 {
        self.class
    }

    fn is_in(&self, at: usize, space: u8) -> bool {
        matches!(self.cpc.regs[at], Some(CpcEntry::Register(reg)) if reg.space_id == space)
    }

    /// `CPC_SUPPORTED`.
    fn has(&self, at: usize) -> bool {
        self.cpc.regs[at].is_some_and(CpcEntry::supported)
    }

    /// `cpc_read`: a register as it is now. In a PCC subspace that is the value of
    /// the last command.
    fn read(&self, at: usize) -> Result<u64, CppcError> {
        let reg = match self.cpc.regs[at] {
            None => return Ok(0),
            Some(CpcEntry::Integer(value)) => return Ok(value),
            Some(CpcEntry::Register(reg)) => reg,
        };
        match reg.space_id {
            SPACE_PLATFORM_COMM => {
                let subspace = self.subspace.as_ref().ok_or(CppcError::Unreadable)?;
                // The size is the bit width: the access size is the number of the
                // subspace.
                let bytes = register_bytes(u32::from(reg.bit_width))?;
                let mut raw = [0; 8];
                subspace
                    .channel
                    .read_space(reg.address, &mut raw[..bytes])
                    .ok_or(CppcError::Invalid)?;
                Ok(u64::from_le_bytes(raw))
            }
            SPACE_SYSTEM_MEMORY if self.memory[at] != 0 => {
                // SAFETY: `new` mapped that much, and the firmware aligns registers.
                let raw = unsafe { load(self.memory[at], access_bits(&reg)) };
                Ok(field(&reg, raw.ok_or(CppcError::Invalid)?))
            }
            SPACE_FFH => {
                let read = self.fixed.ok_or(CppcError::Unsupported)?;
                Ok(field(&reg, read(self.cpu, &reg)?))
            }
            _ => Err(CppcError::Unreadable),
        }
    }

    /// `cpc_write`.
    fn write(&self, at: usize, value: u64) -> Result<(), CppcError> {
        let Some(CpcEntry::Register(reg)) = self.cpc.regs[at] else {
            return Err(CppcError::Unsupported);
        };
        match reg.space_id {
            SPACE_PLATFORM_COMM => {
                let subspace = self.subspace.as_ref().ok_or(CppcError::Unreadable)?;
                let bytes = register_bytes(u32::from(reg.bit_width))?;
                subspace
                    .channel
                    .write_space(reg.address, &value.to_le_bytes()[..bytes])
                    .ok_or(CppcError::Invalid)
            }
            SPACE_SYSTEM_MEMORY if self.memory[at] != 0 => {
                let (va, bits) = (self.memory[at], access_bits(&reg));
                let _one = self.modify.lock();
                // `MASK_VAL_WRITE`: other registers can be beside it.
                let offset = u32::from(reg.bit_offset);
                let mask = value_mask(&reg);
                let place = |value: u64| value.checked_shl(offset).unwrap_or(0);
                // SAFETY: as in `read`.
                let written = unsafe {
                    load(va, bits).and_then(|before| {
                        let value = place(value & mask) | (before & !place(mask));
                        store(va, bits, value)
                    })
                };
                written.ok_or(CppcError::Invalid)
            }
            // `cpc_write_ffh`: the activity monitors take nothing.
            _ => Err(CppcError::Unsupported),
        }
    }

    /// Whether one of `registers` is in the PCC subspace, and then that one.
    fn subspace_of(&self, registers: &[usize]) -> Option<&Subspace> {
        let in_pcc = |&at: &usize| self.is_in(at, SPACE_PLATFORM_COMM);
        let used = registers.iter().any(in_pcc);
        self.subspace.as_deref().filter(|_| used)
    }

    /// `cppc_get_reg_val`. In a task that may sleep.
    pub fn get(&self, at: usize) -> Result<u64, CppcError> {
        let supported = match self.cpc.regs[at] {
            None | Some(CpcEntry::Integer(0)) => OPTIONAL & (1 << at) == 0,
            Some(CpcEntry::Integer(_)) => true,
            Some(CpcEntry::Register(reg)) => !is_null(reg),
        };
        if !supported {
            return Err(CppcError::Unsupported);
        }
        let _ours = match self.subspace_of(&[at]) {
            Some(subspace) => Some(subspace.read_command()?),
            None => None,
        };
        self.read(at)
    }

    /// `cppc_set_reg_val`. In a task that may sleep, or in any context where the
    /// register is in memory.
    pub fn set(&self, at: usize, value: u64) -> Result<(), CppcError> {
        match self.cpc.regs[at] {
            Some(CpcEntry::Register(reg)) if !is_null(reg) => {}
            _ => return Err(CppcError::Unsupported),
        }
        match self.subspace_of(&[at]) {
            Some(subspace) => subspace.write(|| self.write(at, value)),
            None => self.write(at, value),
        }
    }

    /// `cppc_set_perf`, for a driver that sets the desired performance only.
    pub fn set_desired(&self, perf: u64) -> Result<(), CppcError> {
        self.set(DESIRED_PERF, perf)
    }

    /// `cppc_get_perf_caps`.
    pub fn caps(&self) -> Result<PerfCaps, CppcError> {
        const USED: [usize; 7] = [
            HIGHEST_PERF,
            LOWEST_PERF,
            LOW_NON_LINEAR_PERF,
            NOMINAL_PERF,
            LOWEST_FREQ,
            NOMINAL_FREQ,
            GUARANTEED_PERF,
        ];
        // One command for all.
        let _ours = match self.subspace_of(&USED) {
            Some(subspace) => Some(subspace.read_command()?),
            None => None,
        };
        perf_caps_with(&self.cpc, &|reg| {
            let entry = Some(CpcEntry::Register(reg));
            let at = self.cpc.regs.iter().position(|other| *other == entry);
            self.read(at.ok_or(CppcError::Unreadable)?)
        })
    }

    /// The register with the reference performance: the nominal one if the CPU has
    /// none.
    fn reference_register(&self) -> usize {
        match self.has(REFERENCE_PERF) {
            true => REFERENCE_PERF,
            false => NOMINAL_PERF,
        }
    }

    /// The registers of [`Self::feedback`].
    fn feedback_registers(&self) -> [usize; 4] {
        let reference = self.reference_register();
        [DELIVERED_CTR, REFERENCE_CTR, CTR_WRAP_TIME, reference]
    }

    /// `cppc_perf_ctrs_in_pcc_cpu`: reading the counters takes a command.
    pub fn feedback_is_in_pcc(&self) -> bool {
        self.subspace_of(&self.feedback_registers()).is_some()
    }

    /// `cppc_get_perf_ctrs`. `Invalid` if a counter is 0. In a task that may sleep,
    /// or on the CPU itself where the counters are not in a PCC subspace.
    pub fn feedback(&self) -> Result<Feedback, CppcError> {
        let _ours = match self.subspace_of(&self.feedback_registers()) {
            Some(subspace) => Some(subspace.read_command()?),
            None => None,
        };
        let feedback = Feedback {
            delivered: self.read(DELIVERED_CTR)?,
            reference: self.read(REFERENCE_CTR)?,
            reference_perf: self.read(self.reference_register())?,
            // Without the register they never wrap.
            wraparound_time: match self.has(CTR_WRAP_TIME) {
                true => self.read(CTR_WRAP_TIME)?,
                false => u64::MAX,
            },
        };
        let Feedback {
            reference,
            delivered,
            reference_perf,
            ..
        } = feedback;
        if reference == 0 || delivered == 0 || reference_perf == 0 {
            return Err(CppcError::Invalid);
        }
        Ok(feedback)
    }

    /// `cppc_allow_fast_switch` for this CPU: its performance can be set in any
    /// context.
    pub fn allows_fast_switch(&self) -> bool {
        self.is_in(DESIRED_PERF, SPACE_SYSTEM_MEMORY)
    }

    /// `cppc_get_transition_latency`, in ns. `None` if nothing says it.
    pub fn transition_latency_ns(&self) -> Option<u32> {
        if self.is_in(DESIRED_PERF, SPACE_SYSTEM_MEMORY) {
            return Some(0);
        }
        let subspace = self.subspace_of(&[DESIRED_PERF])?.channel.subspace();
        let between = 1_000_000_000u32
            .checked_div(subspace.max_access_rate)
            .map_or(0, |ns| ns.saturating_mul(60));
        let nominal = subspace.latency_us.saturating_mul(1000);
        let turnaround = subspace.min_turnaround_us.saturating_mul(1000);
        Some(between.max(nominal).max(turnaround))
    }

    /// `cppc_get_auto_sel`.
    pub fn autonomous(&self) -> Result<bool, CppcError> {
        Ok(self.get(AUTO_SEL_ENABLE)? != 0)
    }

    /// `cppc_set_auto_sel`.
    pub fn set_autonomous(&self, on: bool) -> Result<(), CppcError> {
        self.set(AUTO_SEL_ENABLE, u64::from(on))
    }

    /// `cppc_get_auto_act_window`, in µs.
    pub fn activity_window(&self) -> Result<u64, CppcError> {
        self.get(AUTO_ACT_WINDOW).map(decode_window)
    }

    /// `cppc_set_auto_act_window`.
    pub fn set_activity_window(&self, us: u64) -> Result<(), CppcError> {
        self.set(
            AUTO_ACT_WINDOW,
            encode_window(us).ok_or(CppcError::Invalid)?,
        )
    }

    /// `cppc_get_epp_perf`.
    pub fn energy_preference(&self) -> Result<u64, CppcError> {
        self.get(ENERGY_PERF)
    }

    /// `cppc_set_epp`.
    pub fn set_energy_preference(&self, preference: u64) -> Result<(), CppcError> {
        /// `CPPC_EPP_ENERGY_EFFICIENCY_PREF`.
        const HIGHEST: u64 = 0xff;
        if preference > HIGHEST {
            return Err(CppcError::Invalid);
        }
        self.set(ENERGY_PERF, preference)
    }

    /// `cppc_get_desired_perf`.
    pub fn desired(&self) -> Result<u64, CppcError> {
        self.get(DESIRED_PERF)
    }

    /// `cppc_attrs`: `cpu<N>/acpi_cppc/`.
    pub fn add_files(self: &Arc<Self>, cpu_dir: &Arc<Kobject>) {
        let dir = get_or_create_child(cpu_dir, "acpi_cppc");
        for (name, value) in CAPABILITY_FILES {
            if name == "reference_perf" {
                continue;
            }
            let of = self.clone();
            kobject_add_fallible_attr(&dir, name, move || {
                let caps = of.caps().map_err(CppcError::errno)?;
                Ok(format!("{}\n", value(&caps)))
            });
        }
        let feedback = |name, show: fn(&Feedback) -> alloc::string::String| {
            let of = self.clone();
            kobject_add_fallible_attr(&dir, name, move || {
                let feedback = of.feedback().map_err(CppcError::errno)?;
                Ok::<_, FsError>(show(&feedback))
            });
        };
        feedback("reference_perf", |of| format!("{}\n", of.reference_perf));
        feedback("wraparound_time", |of| format!("{}\n", of.wraparound_time));
        feedback("feedback_ctrs", |of| {
            format!("ref:{} del:{}\n", of.reference, of.delivered)
        });
    }
}

/// The bytes of a register in a PCC subspace.
fn register_bytes(bits: u32) -> Result<usize, CppcError> {
    match bits {
        8 | 16 | 32 | 64 => Ok(bits as usize / 8),
        _ => Err(CppcError::Invalid),
    }
}

/// `CPPC_AUTO_ACT_WINDOW_MAX_SIG`, `_SIG_BIT_SIZE`, `_MAX_EXP` and
/// `_SIG_CARRY_THRESH`: a window is `digits * 10^exponent` µs.
const WINDOW_DIGITS: u64 = 0x7f;
const WINDOW_DIGIT_BITS: u32 = 7;
const WINDOW_EXPONENT: u64 = 7;
const WINDOW_CARRY: u64 = 129;

/// The window in the register, in µs.
pub fn decode_window(value: u64) -> u64 {
    let exponent = (value >> WINDOW_DIGIT_BITS) & WINDOW_EXPONENT;
    (value & WINDOW_DIGITS) * 10u64.pow(exponent as u32)
}

/// What the register is to hold for a window. `None` if that is too long.
pub fn encode_window(us: u64) -> Option<u64> {
    if us > WINDOW_DIGITS * 10u64.pow(WINDOW_EXPONENT as u32) {
        return None;
    }
    let (mut digits, mut exponent) = (us, 0);
    while digits > WINDOW_CARRY {
        digits /= 10;
        exponent += 1;
    }
    Some((exponent << WINDOW_DIGIT_BITS) + digits.min(WINDOW_DIGITS))
}

// ── Which CPUs go together ─────────────────────────────────────────

/// `struct acpi_psd_package`: which CPUs change their performance together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Psd {
    domain: u64,
    coordination: u64,
    processors: u64,
}

/// `DOMAIN_COORD_TYPE_SW_ALL`, `_SW_ANY` and `_HW_ALL`.
const SW_ALL: u64 = 0xfc;
const SW_ANY: u64 = 0xfd;
const HW_ALL: u64 = 0xfe;

/// `policy->shared_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shared {
    /// The CPU is alone.
    None,
    /// The hardware coordinates what the CPUs ask for.
    Hardware,
    /// Every CPU of the domain has to ask for the same.
    All,
    /// One CPU asks for all.
    Any,
}

/// `acpi_get_psd`. `None` if it makes no sense.
pub fn decode_psd(value: &Value) -> Option<Psd> {
    /// `ACPI_PSD_REV0_ENTRIES` and `ACPI_PSD_REV0_REVISION`.
    const ENTRIES: u64 = 5;
    const REVISION: u64 = 0;
    let Value::Package(domains) = value else {
        return None;
    };
    let [Value::Package(package)] = &domains[..] else {
        return None;
    };
    let number = |at: usize| match package.get(at) {
        Some(Value::Integer(number)) => Some(*number),
        _ => None,
    };
    let psd = Psd {
        domain: number(2)?,
        coordination: number(3)?,
        processors: number(4)?,
    };
    let known = number(0)? == ENTRIES
        && number(1)? == REVISION
        && matches!(psd.coordination, SW_ALL | SW_ANY | HW_ALL);
    known.then_some(psd)
}

/// `acpi_get_psd_map`: the CPUs of the domain of `cpu`, and who coordinates them.
/// `None` if the CPUs do not agree about it.
pub fn shared_cpus(cpu: usize, psds: &[Psd]) -> Option<(CpuMask, Shared)> {
    let Some(own) = psds.get(cpu).filter(|own| own.processors > 1) else {
        return Some((CpuMask::single(cpu), Shared::None));
    };
    let members = || {
        let all = psds.iter().enumerate();
        all.filter(move |(_, psd)| psd.domain == own.domain)
    };
    if members().any(|(_, psd)| psd != own) {
        return None;
    }
    let shared = match own.coordination {
        SW_ALL => Shared::All,
        HW_ALL => Shared::Hardware,
        _ => Shared::Any,
    };
    Some((members().map(|(at, _)| at).collect(), shared))
}

// ── The CPUs of this machine ───────────────────────────────────────

/// `cpc_desc_ptr` of every possible CPU.
static CPUS: OnceLock<Vec<Option<Arc<CpuCpc>>>> = OnceLock::new();

/// `acpi_cpc_valid`: whether every CPU that is online has a `_CPC` that works.
pub fn valid() -> bool {
    machine().is_some_and(|cpus| {
        let online = narf_lib::smp::online_bitmap();
        let mut online = online.iter();
        online.all(|cpu| cpus.get(cpu).is_some_and(Option::is_some))
    })
}

/// What ACPI says of the CPUs, by their numbers. `None` on a machine without ACPI,
/// or before `discover`.
pub fn machine() -> Option<&'static [Option<Arc<CpuCpc>>]> {
    CPUS.get().map(Vec::as_slice)
}

#[cfg(target_arch = "aarch64")]
pub(crate) use found::discover;

#[cfg(target_arch = "aarch64")]
mod found {
    use alloc::format;
    use alloc::sync::Arc;
    use alloc::vec::Vec;

    use narf_acpi::madt_gic::MadtGic;
    use narf_aml::Value;
    use narf_arch::aarch64::amu;
    use narf_arch::aarch64::cpu::{aff_of_mpidr, mpidr_aff_of};
    use narf_filesystem::sysfs::{get_or_create_child, get_root};
    use narf_lib::smp_call::call_on_cpu;

    use super::{decode_psd, CpuCpc, Places, Psd, Subspace, CPUS};
    use crate::acpi_cpc::{decode_cpc, processor_objects, CpcEntry, CpcReg, CppcError};

    /// `OSC_SB_CPC_SUPPORT`, `OSC_SB_CPCV2_SUPPORT` and
    /// `OSC_SB_CPC_FLEXIBLE_ADR_SPACE`: we know `_CPC`, its second revision, and
    /// registers outside of PCC subspaces.
    const SUPPORT_CPC: u32 = 1 << 5;
    const SUPPORT_CPC_V2: u32 = 1 << 6;
    const SUPPORT_CPC_FLEXIBLE: u32 = 1 << 14;

    /// `acpi_bus_osc_negotiate_platform_control` for what the CPPC needs: tell the
    /// firmware that we know `_CPC`, and return what it acknowledges.
    fn tell_firmware() -> u32 {
        /// `sb_uuid_str`: 0811B06E-4A27-44F9-8D60-3CBBC22E7B48.
        const UUID: [u8; 16] = [
            0x6e, 0xb0, 0x11, 0x08, 0x27, 0x4a, 0xf9, 0x44, 0x8d, 0x60, 0x3c, 0xbb, 0xc2, 0x2e,
            0x7b, 0x48,
        ];
        /// `OSC_QUERY_ENABLE`, and the errors but `OSC_CAPABILITIES_MASK_ERROR`.
        const QUERY: u32 = 1;
        const ERRORS: u32 = 0x0e;
        let call = |status: u32, support: u32| {
            let words = [status, support];
            let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            let arguments = [
                Value::Buffer(narf_aml::shared_bytes(&UUID)),
                Value::Integer(1),
                Value::Integer(words.len() as u64),
                Value::Buffer(narf_aml::shared_bytes(&bytes)),
            ];
            let answer = narf_aml::eval::evaluate_method("\\_SB._OSC", &arguments).ok()?;
            let Value::Buffer(answer) = answer else {
                return None;
            };
            let word = |at: usize| Some(u32::from_le_bytes(*answer.get(at..)?.first_chunk()?));
            (word(0)? & ERRORS == 0).then_some(())?;
            word(4)
        };
        let wanted = SUPPORT_CPC | SUPPORT_CPC_V2 | SUPPORT_CPC_FLEXIBLE;
        let Some(known) = call(QUERY, wanted) else {
            return 0;
        };
        call(0, wanted & known).unwrap_or(0) & known
    }

    /// Whether any CPU has activity monitors (`cpc_ffh_supported`).
    fn monitors_somewhere() -> bool {
        let has = |_: u64| u64::from(amu::supported());
        narf_lib::smp::online_bitmap()
            .iter()
            .any(|cpu| call_on_cpu(cpu as u32, has, 0) == Ok(1))
    }

    /// `cpc_read_ffh`: the cycles of the CPU are at address 0, those of the constant
    /// counter at address 1. In a tick only of the running CPU.
    fn read_monitor(cpu: u32, reg: &CpcReg) -> Result<u64, CppcError> {
        /// On the CPU: whether it has monitors.
        fn has(_: u64) -> u64 {
            u64::from(amu::supported())
        }
        /// On a CPU with monitors.
        fn read(address: u64) -> u64 {
            // SAFETY: the kernel runs at EL1, and `has` said that it has them.
            unsafe {
                match address {
                    0 => amu::core_cycles(),
                    // `read_constcnt`.
                    _ if amu::constant_cycles_wrong(amu::midr()) => 0,
                    _ => amu::constant_cycles(),
                }
            }
        }
        if reg.address > 1 || call_on_cpu(cpu, has, 0) != Ok(1) {
            return Err(CppcError::Unsupported);
        }
        call_on_cpu(cpu, read, reg.address).map_err(|_| CppcError::Unsupported)
    }

    /// `ioremap` for a register.
    fn map(address: u64, bytes: u64) -> Option<u64> {
        if bytes == 0 {
            return None;
        }
        // SAFETY: the firmware says that the register is there.
        let mapping = unsafe {
            narf_memory::ioremap::ioremap(address, bytes, narf_memory::ioremap::MmioAttrs::Device)
        };
        mapping.ok().map(|mapping| mapping.va())
    }

    /// `acpi_cppc_processor_probe` for every possible CPU, once. The files are in
    /// `/sys/devices/system/cpu/cpu<N>/acpi_cppc/`.
    pub(crate) fn discover(madt: &MadtGic) {
        if CPUS.get().is_some() {
            return;
        }
        let acknowledged = tell_firmware();
        if acknowledged & SUPPORT_CPC_V2 == 0 {
            return;
        }
        let flexible = acknowledged & SUPPORT_CPC_FLEXIBLE != 0;
        let mut subspaces: Vec<Arc<Subspace>> = Vec::new();
        let fixed: Option<super::ReadFixed> = monitors_somewhere().then_some(read_monitor);
        let objects = processor_objects();
        let mut probe = |cpu: u32| {
            let aff = mpidr_aff_of(cpu)?;
            let gicc = madt
                .cpu_interfaces
                .iter()
                .find(|gicc| aff_of_mpidr(gicc.mpidr) == aff)?;
            let (path, _) = objects
                .iter()
                .find(|(_, uid)| *uid == gicc.acpi_processor_uid)?;
            let evaluate = |name: &str| {
                narf_aml::eval::strict::evaluate_object(&format!("{path}.{name}"), &[]).ok()
            };
            let cpc = decode_cpc(&evaluate("_CPC")?)?;
            // `_PSD` need not be there. A bad one makes the `_CPC` useless too.
            let psd = match evaluate("_PSD") {
                Some(value) => decode_psd(&value)?,
                None => Psd::default(),
            };
            let in_memory = |entry: &Option<CpcEntry>| match entry {
                Some(CpcEntry::Register(reg)) => {
                    reg.space_id == crate::acpi_cpc::SPACE_SYSTEM_MEMORY && reg.address != 0
                }
                _ => false,
            };
            if !flexible && cpc.regs.iter().any(in_memory) {
                return None;
            }
            // Several CPUs can have their registers in one subspace.
            let known = subspaces.clone();
            let subspace = |id: u8| {
                let known = known.iter().find(|subspace| subspace.id == id).cloned();
                known.or_else(|| Subspace::new(id, crate::pcc::channel(id).ok()?))
            };
            let places = Places {
                map: &map,
                subspace: &subspace,
                fixed,
            };
            let class = gicc.processor_power_efficiency_class;
            let found = Arc::new(CpuCpc::new(cpu, cpc, psd, class, &places)?);
            if let Some(new) = &found.subspace {
                if !subspaces.iter().any(|subspace| subspace.id == new.id) {
                    subspaces.push(new.clone());
                }
            }
            Some(found)
        };
        let cpus: Vec<_> = (0..narf_lib::smp::cpu_count()).map(&mut probe).collect();
        let child = get_or_create_child;
        let cpu_dir = child(&child(&child(&get_root(), "devices"), "system"), "cpu");
        for found in cpus.iter().flatten() {
            found.add_files(&child(&cpu_dir, &format!("cpu{}", found.cpu)));
        }
        let _ = CPUS.set(cpus);
    }
}

#[cfg(feature = "kernel-test")]
#[path = "cppc_acpi_tests.rs"]
pub(crate) mod tests;

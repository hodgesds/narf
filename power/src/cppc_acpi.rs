// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// (C) Copyright 2014, 2015 Linaro Ltd.
// Linux sources for portions of this file:
// - drivers/acpi/cppc_acpi.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/acpi/cppc_acpi.c
//   Original author: Ashwin Chaugule
// - arch/arm64/kernel/topology.c (GPL-2.0), cpc_read_ffh and cpc_read_ffh_fb_ctrs
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/arch/arm64/kernel/topology.c
// - drivers/acpi/bus.c (GPL-2.0-or-later), acpi_bus_osc_negotiate_platform_control
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/acpi/bus.c
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. The writes to a PCC subspace that come at the
// same time are batched by the queue of one lock in place of a read-write lock.

//! The registers of ACPI's Collaborative Processor Performance Control on Arm: what
//! a CPU can do, what it is asked to do, and the counters that tell what it did.
//!
//! The `_CPC` of a CPU says where each register is ([`crate::acpi_cpc`]): in
//! memory, in a PCC subspace, where the platform puts and takes the values at a
//! command ([`Subspace`]), or in functional fixed hardware, which on Arm are the
//! activity monitors of the CPU and can only be read. Which of them are of use is
//! in `layout`. [`crate::cppc_cpufreq`] drives them. x86's drivers have MSRs in
//! place of this module.

mod layout;

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt::Write as _;
use narf_lib::tcb_arena::TcbArc;

use narf_aml::Value;
use narf_filesystem::sysfs::{get_or_create_child, kobject_add_fallible_attr, Kobject};
use narf_filesystem::FsError;
use narf_lib::cpumask::CpuMask;
use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::{IrqSafeSpinLock, OnceLock};

use self::layout::{access_bits, is_partial, is_write_only, Checked, Claims};
use crate::acpi_cpc::{
    is_null, perf_caps_with, Cpc, CpcEntry, CpcReg, CppcError, PerfCaps, AUTO_ACT_WINDOW,
    AUTO_SEL_ENABLE, CAPABILITY_FILES, CPC_REGS, CTR_WRAP_TIME, DELIVERED_CTR, DESIRED_PERF,
    ENABLE, ENERGY_PERF, GUARANTEED_PERF, HIGHEST_PERF, LOWEST_FREQ, LOWEST_PERF,
    LOW_NON_LINEAR_PERF, MAX_PERF, MIN_PERF, NOMINAL_FREQ, NOMINAL_PERF, OPTIONAL, PERF_LIMITED,
    REFERENCE_CTR, SPACE_FFH, SPACE_PLATFORM_COMM, SPACE_SYSTEM_MEMORY,
};
use crate::cpufreq_common::wait_for;
use crate::pcc::{PccChannel, PccError};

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

    /// The same where `write` also changes registers in memory. That takes effect at
    /// once, so what other CPUs have written before goes to the platform first, and
    /// nobody else's values go with these. `send`: there are values for the platform.
    fn write_alone(
        &self,
        send: bool,
        write: impl FnOnce() -> Result<(), CppcError>,
    ) -> Result<(), CppcError> {
        let mut state = wait_for(&self.state);
        if state.pending_write {
            self.write_command(&mut state)?;
        }
        self.own(&mut state)?;
        write()?;
        match send {
            true => self.write_command(&mut state),
            false => Ok(()),
        }
    }
}

// ── The registers of a CPU ─────────────────────────────────────────

/// How to read the registers in functional fixed hardware of a CPU.
#[derive(Clone, Copy, Debug)]
pub struct Fixed {
    /// `cpc_read_ffh`: all bits at the address of a register.
    pub read: fn(cpu: u32, address: u64) -> Result<u64, CppcError>,
    /// `cpc_read_ffh_fb_ctrs`: what is at addresses 0 and 1, taken together, for the
    /// time between two reads would count for one of them only.
    pub read_both: fn(cpu: u32) -> Result<[u64; 2], CppcError>,
}

/// Where the registers are that are not in the CPU.
pub struct Places<'a> {
    /// Map so many bytes at a physical address (`ioremap`).
    pub map: &'a dyn Fn(u64, u64) -> Option<u64>,
    /// The PCC subspace with this number.
    pub subspace: &'a dyn Fn(u8) -> Option<Arc<Subspace>>,
    /// `cpc_ffh_supported`: `None` without activity monitors.
    pub fixed: Option<Fixed>,
    /// Where the registers of the CPUs before this one are.
    pub taken: &'a Taken,
}

/// The places of the registers of all CPUs so far (`cpc_sysmem_tree` and
/// `cpc_pcc_trees`).
#[derive(Debug, Default)]
pub struct Taken(RefCell<Claims>);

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
    pub wraparound_time: u64,
}

/// What a CPU is asked for (`struct cppc_perf_ctrls`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Controls {
    pub desired: u64,
    /// The limits for a CPU that chooses its performance itself. `None` for one that
    /// stays as it is.
    pub min: Option<u64>,
    pub max: Option<u64>,
    /// The CPU chooses its performance itself (`auto_sel`).
    pub autonomous: bool,
}

/// `CPPC_PERF_LIMITED_DESIRED_EXCURSION`: the CPU was slower than it was asked to be,
/// and `CPPC_PERF_LIMITED_MASK`: or slower than its minimum.
pub const LIMITED_BELOW_DESIRED: u64 = 1 << 0;
const LIMITED: u64 = LIMITED_BELOW_DESIRED | (1 << 1);

/// The registers of a CPU (`struct cpc_desc`).
pub struct CpuCpc {
    cpu: u32,
    regs: Checked,
    /// Where each register in memory is mapped (`sys_mem_vaddr`), or 0.
    memory: [u64; CPC_REGS],
    subspace: Option<Arc<Subspace>>,
    fixed: Option<Fixed>,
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
            .field("regs", &self.regs)
            .field("psd", &self.psd)
            .finish_non_exhaustive()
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
    /// The part of `acpi_cppc_processor_probe` after the package: every register that
    /// the CPU needs is where it can be reached. `None` if one is not.
    pub fn new(cpu: u32, cpc: Cpc, psd: Psd, class: u8, places: &Places<'_>) -> Option<Self> {
        let mut regs = Checked::new(cpu, cpc, places.fixed.is_some())?;
        // All registers in a PCC subspace are in the same one, whose number is in the
        // place of the access size.
        let in_pcc: Vec<(usize, CpcReg)> = regs.used_in(SPACE_PLATFORM_COMM).collect();
        let subspace = match in_pcc.first() {
            Some(&(
                _,
                CpcReg {
                    access_width: id, ..
                },
            )) => {
                if in_pcc.iter().any(|(_, reg)| reg.access_width != id) {
                    return None;
                }
                Some((places.subspace)(id)?)
            }
            None => None,
        };
        // `cpc_validate_pcc_bounds`.
        if let Some(subspace) = &subspace {
            let inside = |reg: &CpcReg| {
                let bytes = usize::from(reg.bit_width / 8);
                subspace.channel.has_space(reg.address, bytes)
            };
            let outside = in_pcc.iter().filter(|(_, reg)| !inside(reg));
            let outside = outside.fold(0, |all, &(at, _)| all | (1 << at));
            regs.do_without(cpu, outside)?;
        }
        if !regs.has_both_bounds() {
            return None;
        }
        places.taken.0.borrow_mut().register(cpu, &mut regs)?;
        let mut memory = [0; CPC_REGS];
        for (at, reg) in regs.used_in(SPACE_SYSTEM_MEMORY) {
            memory[at] = (places.map)(reg.address, u64::from(access_bits(&reg) / 8))?;
        }
        Some(Self {
            cpu,
            regs,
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
        matches!(self.regs.cpc.regs[at], Some(CpcEntry::Register(reg)) if reg.space_id == space)
    }

    /// `CPC_SUPPORTED`.
    fn has(&self, at: usize) -> bool {
        self.regs.cpc.regs[at].is_some_and(CpcEntry::supported)
    }

    /// `cpc_read`: a register as it is now. In a PCC subspace that is the value of
    /// the last command.
    fn read(&self, at: usize) -> Result<u64, CppcError> {
        if !self.regs.can_read(at) {
            return Err(CppcError::Unsupported);
        }
        let reg = match self.regs.cpc.regs[at] {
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
                let fixed = self.fixed.ok_or(CppcError::Unsupported)?;
                fixed_field(&reg, (fixed.read)(self.cpu, reg.address)?)
            }
            _ => Err(CppcError::Unreadable),
        }
    }

    /// `cpc_write`.
    fn write(&self, at: usize, value: u64) -> Result<(), CppcError> {
        let reg = match self.regs.cpc.regs[at] {
            Some(CpcEntry::Register(reg)) if self.regs.can_write(at) => reg,
            _ => return Err(CppcError::Unsupported),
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
                // `MASK_VAL_WRITE`: other registers can be beside it. One that has all
                // that is written at once is not read.
                let before = if is_partial(&reg) {
                    // SAFETY: as in `read`.
                    unsafe { load(va, bits) }.ok_or(CppcError::Invalid)?
                } else {
                    0
                };
                let offset = u32::from(reg.bit_offset);
                let mask = value_mask(&reg);
                let place = |value: u64| value.checked_shl(offset).unwrap_or(0);
                let value = place(value & mask) | (before & !place(mask));
                // SAFETY: as in `read`.
                unsafe { store(va, bits, value) }.ok_or(CppcError::Invalid)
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
        // Two that every CPU has can still be of no use (`layout`).
        let may_miss = OPTIONAL & (1 << at) != 0 || matches!(at, DESIRED_PERF | PERF_LIMITED);
        let supported = match self.regs.cpc.regs[at] {
            None | Some(CpcEntry::Integer(0)) => !may_miss,
            Some(CpcEntry::Integer(_)) => true,
            Some(CpcEntry::Register(reg)) => !is_null(reg) && self.regs.can_read(at),
        };
        if !supported || is_write_only(self.regs.cpc.revision, at) {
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
        if at == AUTO_SEL_ENABLE && self.regs.always_autonomous() && value == 1 {
            return Ok(());
        }
        if !self.regs.can_write(at) {
            return Err(CppcError::Unsupported);
        }
        match self.subspace_of(&[at]) {
            Some(subspace) => subspace.write(|| self.write(at, value)),
            None => self.write(at, value),
        }
    }

    /// `cppc_set_enable`. `Unsupported` if the CPU has no such register: it is always
    /// on.
    pub fn enable(&self, on: bool) -> Result<(), CppcError> {
        self.set(ENABLE, u64::from(on))
    }

    /// `cppc_get_perf`: the limits, and whether the CPU chooses its performance itself.
    pub fn controls(&self) -> Result<Controls, CppcError> {
        const USED: [usize; 3] = [MIN_PERF, MAX_PERF, AUTO_SEL_ENABLE];
        let _ours = match self.subspace_of(&USED) {
            Some(subspace) => Some(subspace.read_command()?),
            None => None,
        };
        let limit = |at: usize| match self.has(at) {
            true => match self.read(at)? {
                limit if limit > u64::from(u32::MAX) => Err(CppcError::Invalid),
                limit => Ok(Some(limit)),
            },
            false => Ok(None),
        };
        Ok(Controls {
            desired: 0,
            min: limit(MIN_PERF)?,
            max: limit(MAX_PERF)?,
            autonomous: self.has(AUTO_SEL_ENABLE) && self.read(AUTO_SEL_ENABLE)? != 0,
        })
    }

    /// `cppc_set_perf`: the registers that the CPU does not have are left out, and a
    /// maximum of 0. In a task that may sleep, or in any context if
    /// [`Self::allows_fast_switch`].
    pub fn set_controls(&self, wanted: &Controls) -> Result<(), CppcError> {
        const USED: [usize; 3] = [DESIRED_PERF, MIN_PERF, MAX_PERF];
        let values = [
            Some(wanted.desired),
            wanted.min,
            wanted.max.filter(|&max| max != 0),
        ];
        let in_pcc = |at: usize| self.is_in(at, SPACE_PLATFORM_COMM);
        let write = |pcc: bool| {
            let mut all = USED.into_iter().zip(values);
            all.try_for_each(|(at, value)| match value {
                Some(value) if self.regs.can_write(at) && in_pcc(at) == pcc => {
                    self.write(at, value)
                }
                _ => Ok(()),
            })
        };
        let there = |pcc: bool| {
            let mut all = USED.into_iter();
            all.any(|at| self.regs.can_write(at) && in_pcc(at) == pcc)
        };
        let staged = USED
            .into_iter()
            .zip(values)
            .any(|(at, value)| value.is_some() && self.regs.can_write(at) && in_pcc(at));
        match self.subspace.as_deref() {
            Some(subspace) if there(true) && there(false) => {
                subspace.write_alone(staged, || write(false).and_then(|()| write(true)))
            }
            Some(subspace) if staged => subspace.write(|| write(true)),
            _ => write(false),
        }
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
        perf_caps_with(&self.regs.cpc, &|reg| {
            let entry = Some(CpcEntry::Register(reg));
            let at = self.regs.cpc.regs.iter().position(|other| *other == entry);
            self.read(at.ok_or(CppcError::Unreadable)?)
        })
    }

    /// `cppc_perf_ctrs_in_pcc_cpu`: reading the counters takes a command.
    pub fn feedback_is_in_pcc(&self) -> bool {
        self.subspace_of(&FEEDBACK).is_some()
    }

    /// `cppc_read_fb_ctrs`: how much was delivered, and the reference.
    fn counters(&self) -> Result<(u64, u64), CppcError> {
        let fixed = |at: usize| match self.regs.cpc.regs[at] {
            Some(CpcEntry::Register(reg)) if reg.space_id == SPACE_FFH => Some(reg),
            _ => None,
        };
        let both = (self.fixed, fixed(DELIVERED_CTR), fixed(REFERENCE_CTR));
        let (Some(from), Some(delivered), Some(reference)) = both else {
            return Ok((self.read(DELIVERED_CTR)?, self.read(REFERENCE_CTR)?));
        };
        let raw = (from.read_both)(self.cpu)?;
        let of = |reg: &CpcReg| {
            let at = usize::try_from(reg.address).ok();
            let raw = at.and_then(|at| raw.get(at));
            fixed_field(reg, *raw.ok_or(CppcError::Unsupported)?)
        };
        Ok((of(&delivered)?, of(&reference)?))
    }

    /// `cppc_get_perf_ctrs`. `Invalid` if a counter is 0. In a task that may sleep,
    /// or on the CPU itself where the counters are not in a PCC subspace.
    pub fn feedback(&self) -> Result<Feedback, CppcError> {
        let _ours = match self.subspace_of(&FEEDBACK) {
            Some(subspace) => Some(subspace.read_command()?),
            None => None,
        };
        let (delivered, reference) = self.counters()?;
        // Without the register they never wrap.
        let wraparound_time = match self.has(CTR_WRAP_TIME) {
            true => self.read(CTR_WRAP_TIME)?,
            false => u64::MAX,
        };
        if reference == 0 || delivered == 0 {
            return Err(CppcError::Invalid);
        }
        Ok(Feedback {
            reference,
            delivered,
            wraparound_time,
        })
    }

    /// `cppc_allow_fast_switch` for this CPU: its performance can be set in any
    /// context.
    pub fn allows_fast_switch(&self) -> bool {
        let direct = |at: usize| self.is_in(at, SPACE_SYSTEM_MEMORY);
        let limits = [MIN_PERF, MAX_PERF];
        self.regs.can_write(DESIRED_PERF)
            && direct(DESIRED_PERF)
            && limits.into_iter().all(|at| !self.has(at) || direct(at))
    }

    /// `cppc_get_transition_latency`, in ns. `None` if nothing says it.
    pub fn transition_latency_ns(&self) -> Option<u32> {
        if !self.regs.can_write(DESIRED_PERF) {
            return None;
        }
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

    /// `cppc_get_desired_perf`. `Unsupported` since revision 4.
    pub fn desired(&self) -> Result<u64, CppcError> {
        self.get(DESIRED_PERF)
    }

    /// `cppc_get_perf_limited`: whether something kept the CPU slower than it was to
    /// be ([`LIMITED_BELOW_DESIRED`]) since the last [`Self::clear_limited`].
    pub fn limited(&self) -> Result<u64, CppcError> {
        self.get(PERF_LIMITED)
    }

    /// `cppc_set_perf_limited`: only all bits can be cleared, for the platform may set
    /// one meanwhile.
    pub fn clear_limited(&self, bits: u64) -> Result<(), CppcError> {
        match bits {
            0 => Ok(()),
            LIMITED => self.set(PERF_LIMITED, 0),
            bits if bits & !LIMITED != 0 => Err(CppcError::Invalid),
            _ => Err(CppcError::Unsupported),
        }
    }

    /// `cppc_attrs`: `cpu<N>/acpi_cppc/`.
    pub fn add_files(self: &Arc<Self>, cpu_dir: &TcbArc<Kobject>) {
        let dir = get_or_create_child(cpu_dir, "acpi_cppc");
        for (name, value) in CAPABILITY_FILES {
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
        feedback("wraparound_time", |of| format!("{}\n", of.wraparound_time));
        feedback("feedback_ctrs", |of| {
            format!("ref:{} del:{}\n", of.reference, of.delivered)
        });
    }
}

/// The registers of [`CpuCpc::feedback`].
const FEEDBACK: [usize; 3] = [DELIVERED_CTR, REFERENCE_CTR, CTR_WRAP_TIME];

/// The bytes of a register in a PCC subspace.
fn register_bytes(bits: u32) -> Result<usize, CppcError> {
    match bits {
        8 | 16 | 24 | 32 | 40 | 48 | 56 | 64 => Ok(bits as usize / 8),
        _ => Err(CppcError::Invalid),
    }
}

/// `cpc_ffh_reg_valid` and `cpc_ffh_extract_bits`.
fn fixed_field(reg: &CpcReg, raw: u64) -> Result<u64, CppcError> {
    let end = u32::from(reg.bit_offset) + u32::from(reg.bit_width);
    match reg.bit_width {
        0 => Err(CppcError::Unsupported),
        _ if end > 64 => Err(CppcError::Unsupported),
        _ => Ok(field(reg, raw)),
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
    use core::sync::atomic::{AtomicU64, Ordering};

    use narf_acpi::madt_gic::MadtGic;
    use narf_aml::eval::strict;
    use narf_aml::Value;
    use narf_arch::aarch64::amu;
    use narf_arch::aarch64::cpu::{aff_of_mpidr, mpidr_aff_of};
    use narf_filesystem::sysfs::{get_or_create_child, get_root};
    use narf_lib::smp_call::call_on_cpu;

    use super::{decode_psd, CpuCpc, Fixed, Places, Psd, Subspace, Taken, CPUS};
    use crate::acpi_cpc::{
        decode_cpc, is_null, processor_objects, Cpc, CpcEntry, CppcError, PERF_LIMITED,
        SPACE_SYSTEM_MEMORY,
    };

    /// `OSC_SB_CPC_SUPPORT`, `OSC_SB_CPCV2_SUPPORT` and
    /// `OSC_SB_CPC_FLEXIBLE_ADR_SPACE`: we know `_CPC`, its second revision, and
    /// registers outside of PCC subspaces.
    const SUPPORT_CPC: u32 = 1 << 5;
    const SUPPORT_CPC_V2: u32 = 1 << 6;
    const SUPPORT_CPC_FLEXIBLE: u32 = 1 << 14;

    /// `acpi_bus_osc_negotiate_platform_control` and `acpi_osc_handshake` for what the
    /// CPPC needs: tell the firmware that we know `_CPC`, and return what it
    /// acknowledges.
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
            // An error of the second call does not take back what it acknowledges.
            (word(0)? & ERRORS == 0 || status != QUERY).then_some(())?;
            word(4)
        };
        let wanted = SUPPORT_CPC | SUPPORT_CPC_V2 | SUPPORT_CPC_FLEXIBLE;
        match call(QUERY, wanted).unwrap_or(0) & wanted {
            0 => 0,
            known => call(0, known).unwrap_or(0) & known,
        }
    }

    /// `cpc_apply_platform_quirks`: on this platform the register that says how the
    /// performance was limited has all of its word, though it says 2 bits. Those could
    /// not be cleared.
    fn owns_limited_word() -> bool {
        let Some(at) = narf_acpi::dsdt_phys() else {
            return false;
        };
        // SAFETY: the FADT, which was checked, says that the DSDT is there.
        let header = unsafe { narf_acpi::read_table_header(at) };
        header.is_ok_and(|of| &of.oem_id == b"NVIDIA" && of.oem_table_id.starts_with(b"T41\0"))
    }

    /// The register that [`owns_limited_word`] is about.
    fn widen_limited(cpc: &mut Cpc) {
        if let Some(CpcEntry::Register(reg)) = &mut cpc.regs[PERF_LIMITED] {
            let word = matches!((reg.access_width, reg.bit_width), (3, 2));
            if reg.space_id == SPACE_SYSTEM_MEMORY && word && reg.bit_offset == 0 {
                reg.bit_width = 32;
            }
        }
    }

    /// Whether any CPU has activity monitors (`cpc_ffh_supported`).
    fn monitors_somewhere() -> bool {
        narf_lib::smp::online_bitmap()
            .iter()
            .any(|cpu| call_on_cpu(cpu as u32, has_monitors, 0) == Ok(1))
    }

    /// On the CPU: whether it has monitors.
    fn has_monitors(_: u64) -> u64 {
        u64::from(amu::supported())
    }

    /// `read_constcnt`: 0 where it counts wrongly. On a CPU with monitors.
    fn constant_cycles() -> u64 {
        if amu::constant_cycles_wrong(amu::midr()) {
            return 0;
        }
        // SAFETY: the kernel runs at EL1, and the caller says that the CPU has them.
        unsafe { amu::constant_cycles() }
    }

    /// `read_corecnt`. On a CPU with monitors.
    fn core_cycles() -> u64 {
        // SAFETY: the kernel runs at EL1, and the caller says that the CPU has them.
        unsafe { amu::core_cycles() }
    }

    /// `counters_read_on_cpu`. In a tick only of the running CPU.
    fn on_cpu(cpu: u32, read: fn(u64) -> u64, argument: u64) -> Result<u64, CppcError> {
        if call_on_cpu(cpu, has_monitors, 0) != Ok(1) {
            return Err(CppcError::Unsupported);
        }
        call_on_cpu(cpu, read, argument).map_err(|_| CppcError::Unsupported)
    }

    /// `cpc_read_ffh`: the cycles of the CPU are at address 0, those of the constant
    /// counter at address 1.
    fn read_monitor(cpu: u32, address: u64) -> Result<u64, CppcError> {
        match address {
            0 => on_cpu(cpu, |_| core_cycles(), 0),
            1 => on_cpu(cpu, |_| constant_cycles(), 0),
            _ => Err(CppcError::Unsupported),
        }
    }

    /// `cpc_read_ffh_fb_ctrs`.
    fn read_monitors(cpu: u32) -> Result<[u64; 2], CppcError> {
        /// `amu_read_core_const_ctrs`: the constant one first, for finding out whether
        /// it is right takes a while.
        fn read(out: u64) -> u64 {
            // SAFETY: the caller below keeps the array until this returns, or withdraws
            // the call before it runs.
            let out = unsafe { &*(out as *const [AtomicU64; 2]) };
            out[1].store(constant_cycles(), Ordering::Relaxed);
            out[0].store(core_cycles(), Ordering::Relaxed);
            0
        }
        let counts = [const { AtomicU64::new(0) }; 2];
        on_cpu(cpu, read, core::ptr::from_ref(&counts) as u64)?;
        Ok(counts.map(AtomicU64::into_inner))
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
        let fixed = monitors_somewhere().then_some(Fixed {
            read: read_monitor,
            read_both: read_monitors,
        });
        let (taken, widen) = (Taken::default(), owns_limited_word());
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
            let evaluate = |name: &str| strict::evaluate_object(&format!("{path}.{name}"), &[]);
            let mut cpc = decode_cpc(&evaluate("_CPC").ok()?)?;
            if widen {
                widen_limited(&mut cpc);
            }
            // `_PSD` need not be there. A bad one makes the `_CPC` useless too.
            let psd = match evaluate("_PSD") {
                Ok(value) => decode_psd(&value)?,
                Err(strict::Error::Missing) => Psd::default(),
                Err(_) => return None,
            };
            let in_memory = |entry: &Option<CpcEntry>| match entry {
                Some(CpcEntry::Register(reg)) => {
                    reg.space_id == SPACE_SYSTEM_MEMORY && !is_null(*reg)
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
                taken: &taken,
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

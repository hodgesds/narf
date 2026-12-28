// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// (C) Copyright 2014, 2015 Linaro Ltd.
// Linux sources for portions of this file:
// - drivers/acpi/cppc_acpi.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4/drivers/acpi/cppc_acpi.c
//   Original author: Ashwin Chaugule
// Linux kernel credits: see LICENSES.md.
// Modified for NARF, 2026-12-28. Adapted from cpc_validate_sysmem_reg,
// cpc_resolve_unsupported, cpc_validate_required_controls,
// cpc_validate_bound_controls, cpc_validate_sysmem_pair and
// cpc_validate_non_mmio_pair. Ordered maps are in place of the interval trees.

//! Whether the registers of a `_CPC` can be used where the firmware says that they
//! are.
//!
//! A register that cannot be read or written as it is described makes the `_CPC`
//! useless, unless the CPU can do without it: then it counts as not there. The
//! register that says how the performance was limited is only for information, so
//! one that is out of reach stays, for nothing else to use its place. No register
//! that is written may have bits in common with another one, of any CPU.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::acpi_cpc::{
    is_null, Cpc, CpcEntry, CpcReg, AUTO_ACT_WINDOW, AUTO_SEL_ENABLE, CPC_REGS, DESIRED_PERF,
    ENABLE, ENERGY_PERF, MAX_PERF, MIN_PERF, OPTIONAL, OSPM_NOMINAL_PERF, PERF_LIMITED, SPACE_FFH,
    SPACE_PLATFORM_COMM, SPACE_SYSTEM_MEMORY,
};

/// The ACPI address space id of I/O ports.
const SPACE_SYSTEM_IO: u8 = 1;

/// The registers of a CPU that can be used.
#[derive(Clone, Copy, Debug)]
pub(super) struct Checked {
    pub(super) cpc: Cpc,
    /// Those that cannot be read (`read_unsupported`).
    pub(super) unreadable: u32,
    /// Those that cannot be written (`write_unsupported`).
    pub(super) unwritable: u32,
}

fn say(cpu: u32, what: core::fmt::Arguments<'_>) {
    let _ = writeln!(narf_console::Writer, "  ACPI CPPC: CPU{cpu}: {what}");
}

/// `cpc_reg_access_width`: how many bits are read or written at once.
pub(super) fn access_bits(reg: &CpcReg) -> u32 {
    match reg.access_width {
        0 => u32::from(reg.bit_width),
        width @ 1..=4 => 8 << (width - 1),
        _ => 0,
    }
}

/// `cpc_sysmem_access_size`: the same in bytes, or 0 for a size that there is not.
fn access_bytes(reg: &CpcReg) -> u64 {
    match access_bits(reg) {
        bits @ (8 | 16 | 32 | 64) => u64::from(bits / 8),
        _ => 0,
    }
}

/// `cpc_sysmem_field_size`: the bytes up to the last bit of the register. 0 for one
/// without bits.
fn field_bytes(reg: &CpcReg) -> u64 {
    match u64::from(reg.bit_width) {
        0 => 0,
        width => (u64::from(reg.bit_offset) + width).div_ceil(8),
    }
}

/// `cpc_sysmem_reg_needs_rmw`: there are other bits in what is written at once.
pub(super) fn is_partial(reg: &CpcReg) -> bool {
    reg.bit_offset != 0 || u32::from(reg.bit_width) != access_bits(reg)
}

/// `cpc_reg_is_writable`: the registers that a driver writes.
fn is_control(at: usize) -> bool {
    matches!(
        at,
        DESIRED_PERF
            | MIN_PERF
            | MAX_PERF
            | PERF_LIMITED
            | ENABLE
            | AUTO_SEL_ENABLE
            | AUTO_ACT_WINDOW
            | ENERGY_PERF
    )
}

/// `cpc_reg_is_write_only`: what is read there means nothing since revision 4.
pub(super) fn is_write_only(revision: u8, at: usize) -> bool {
    revision >= 4 && (at == DESIRED_PERF || at == OSPM_NOMINAL_PERF)
}

/// The registers, by their positions in [`Cpc::regs`].
fn registers(cpc: &Cpc) -> impl Iterator<Item = (usize, CpcReg)> + '_ {
    let all = cpc.regs.iter().enumerate();
    all.filter_map(|(at, entry)| match entry {
        Some(CpcEntry::Register(reg)) if !is_null(*reg) => Some((at, *reg)),
        _ => None,
    })
}

impl Checked {
    /// The checks of `acpi_cppc_processor_probe` for each register by itself.
    /// `None` if the `_CPC` is of no use. `fixed`: the CPUs have counters in fixed
    /// hardware (`cpc_ffh_supported`).
    pub(super) fn new(cpu: u32, cpc: Cpc, fixed: bool) -> Option<Self> {
        let mut this = Self {
            cpc,
            unreadable: 0,
            unwritable: 0,
        };
        let mut unsupported = 0;
        for (at, reg) in registers(&cpc) {
            let fits = match reg.space_id {
                SPACE_SYSTEM_MEMORY => this.check_memory(at, &reg),
                SPACE_PLATFORM_COMM => fits_in_pcc(at, &reg),
                // Nobody has I/O ports here.
                SPACE_SYSTEM_IO => false,
                SPACE_FFH if fixed => true,
                _ => return None,
            };
            if !fits && !this.keep_place(cpu, at, &reg) {
                unsupported |= 1 << at;
            }
        }
        this.do_without(cpu, unsupported)?;
        this.has_required()?;
        Some(this)
    }

    /// `cpc_validate_sysmem_reg`.
    fn check_memory(&mut self, at: usize, reg: &CpcReg) -> bool {
        let (size, bits) = (access_bytes(reg), access_bits(reg));
        let end = u32::from(reg.bit_offset) + u32::from(reg.bit_width);
        let fits = size != 0
            && reg.bit_width != 0
            && end <= bits
            && reg.address != 0
            && reg.address.checked_add(size - 1).is_some()
            && reg.address.is_multiple_of(size);
        // The platform sets bits there at any time, so a part cannot be written.
        if fits && at == PERF_LIMITED && is_partial(reg) {
            self.unwritable |= 1 << at;
        }
        fits
    }

    /// Nobody uses the register, but nothing else may be in its place either
    /// (`cpc_retain_pcc_status`, `cpc_retain_sysio_status` and the end of
    /// `cpc_validate_sysmem_reg`). False if the place makes no sense.
    fn keep_place(&mut self, cpu: u32, at: usize, reg: &CpcReg) -> bool {
        let memory = reg.space_id == SPACE_SYSTEM_MEMORY;
        let kept = at == PERF_LIMITED || (memory && is_write_only(self.cpc.revision, at));
        let size = match memory {
            true => access_bytes(reg).max(field_bytes(reg)),
            false => field_bytes(reg),
        };
        let fits = size != 0
            && reg.address.checked_add(size - 1).is_some()
            && (!memory || reg.address != 0)
            && (reg.space_id != SPACE_SYSTEM_IO || u16::try_from(reg.address).is_ok());
        if !kept || !fits {
            return false;
        }
        self.unreadable |= 1 << at;
        self.unwritable |= 1 << at;
        say(
            cpu,
            format_args!("register {at} of the _CPC is out of reach"),
        );
        true
    }

    /// `cpc_is_writable`.
    pub(super) fn can_write(&self, at: usize) -> bool {
        let there = matches!(self.cpc.regs[at], Some(CpcEntry::Register(reg)) if !is_null(reg));
        there && self.unwritable & (1 << at) == 0
    }

    /// `cpc_is_readable`.
    pub(super) fn can_read(&self, at: usize) -> bool {
        self.unreadable & (1 << at) == 0
    }

    /// The registers in `space` that can be read or written.
    pub(super) fn used_in(&self, space: u8) -> impl Iterator<Item = (usize, CpcReg)> + '_ {
        registers(&self.cpc).filter(move |&(at, reg)| {
            reg.space_id == space && (self.can_read(at) || self.can_write(at))
        })
    }

    /// `cppc_auto_sel_is_immutable`: the CPU always chooses its performance itself.
    pub(super) fn always_autonomous(&self) -> bool {
        self.cpc.regs[AUTO_SEL_ENABLE] == Some(CpcEntry::Integer(1))
    }

    /// `cpc_disable_reg`.
    fn drop_register(&mut self, at: usize) {
        self.cpc.regs[at] = Some(CpcEntry::Integer(0));
        self.unreadable &= !(1 << at);
        self.unwritable &= !(1 << at);
    }

    /// `cpc_resolve_unsupported`: the registers of `unsupported` count as not there.
    /// `None` if the CPU needs one of them.
    pub(super) fn do_without(&mut self, cpu: u32, mut unsupported: u32) -> Option<()> {
        // Both limits, or none.
        let bounds = (1 << MIN_PERF) | (1 << MAX_PERF);
        let useless = |at: usize| unsupported & (1 << at) != 0 || !self.can_write(at);
        if unsupported & bounds != 0 && useless(MIN_PERF) && useless(MAX_PERF) {
            self.drop_register(MIN_PERF);
            self.drop_register(MAX_PERF);
            unsupported &= !bounds;
        }
        for at in (0..CPC_REGS).filter(|&at| unsupported & (1 << at) != 0) {
            let spared = match at {
                PERF_LIMITED => true,
                DESIRED_PERF => self.always_autonomous(),
                // Without them the CPU could do other than it is thought to.
                ENABLE | AUTO_SEL_ENABLE | MIN_PERF | MAX_PERF => false,
                _ => OPTIONAL & (1 << at) != 0,
            };
            if !spared {
                say(cpu, format_args!("cannot access register {at} of the _CPC"));
                return None;
            }
            say(cpu, format_args!("ignoring register {at} of the _CPC"));
            self.drop_register(at);
        }
        Some(())
    }

    /// `cpc_validate_required_controls`.
    fn has_required(&self) -> Option<()> {
        let there = |at: usize| match self.cpc.regs[at] {
            Some(CpcEntry::Integer(_)) => true,
            Some(CpcEntry::Register(reg)) => !is_null(reg),
            None => false,
        };
        let needed =
            |at: &usize| *at != DESIRED_PERF && *at != PERF_LIMITED && OPTIONAL & (1 << *at) == 0;
        let all = (0..CPC_REGS).filter(needed).all(there);
        (all && (self.can_write(DESIRED_PERF) || self.always_autonomous())).then_some(())
    }

    /// `cpc_validate_bound_controls`: both limits of the performance, or none.
    pub(super) fn has_both_bounds(&self) -> bool {
        self.can_write(MIN_PERF) == self.can_write(MAX_PERF)
    }
}

/// The geometry of a register in a PCC subspace, which has whole bytes.
fn fits_in_pcc(at: usize, reg: &CpcReg) -> bool {
    let bits = u32::from(reg.bit_width);
    // Those that hold a performance have 32 bits at most.
    let wide = matches!(at, PERF_LIMITED | ENABLE | AUTO_SEL_ENABLE);
    let written = matches!(bits, 8 | 16 | 32) || (wide && bits == 64);
    let whole = (1..=64).contains(&bits) && bits.is_multiple_of(8) && reg.bit_offset == 0;
    whole && (written || !is_control(at))
}

// ── Registers that have bits in common ─────────────────────────────

/// A register of a CPU, and the bytes that nobody else may write
/// (`struct cpc_sysmem_node` and `struct cpc_non_mmio_node`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Claim {
    cpu: u32,
    at: usize,
    reg: CpcReg,
    /// `node->start` and `last`.
    first: u64,
    last: u64,
    /// `cpc_reg_is_writable` and `cpc_is_writable`.
    written: bool,
    readable: bool,
    write_only: bool,
}

/// What the registers of all CPUs take. Those in memory are in one map, those of a
/// PCC subspace in one of its own.
#[derive(Debug, Default)]
pub(super) struct Claims {
    /// By the space, the number of the subspace, and the first byte.
    taken: BTreeMap<(u8, u8, u64), Vec<Claim>>,
}

impl Claim {
    fn new(cpu: u32, of: &Checked, at: usize, reg: CpcReg) -> Self {
        let size = match reg.space_id {
            // `cpc_sysmem_claim_size`.
            SPACE_SYSTEM_MEMORY => access_bytes(&reg).max(field_bytes(&reg)),
            _ => field_bytes(&reg),
        };
        Self {
            cpu,
            at,
            reg,
            first: reg.address,
            last: reg.address.saturating_add(size.max(1) - 1),
            written: is_control(at) && of.can_write(at),
            readable: of.can_read(at),
            write_only: is_write_only(of.cpc.revision, at),
        }
    }

    /// The PCC subspace, whose number is in the place of the access size.
    fn subspace(&self) -> u8 {
        match self.reg.space_id {
            SPACE_PLATFORM_COMM => self.reg.access_width,
            _ => 0,
        }
    }

    fn key(&self) -> (u8, u8, u64) {
        (self.reg.space_id, self.subspace(), self.first)
    }

    fn overlaps(&self, other: &Self) -> bool {
        self.first <= other.last && other.first <= self.last
    }

    /// The first and the last bit in the address space.
    fn bits(&self) -> (u128, u128) {
        let first = u128::from(self.reg.address) * 8 + u128::from(self.reg.bit_offset);
        (first, first + u128::from(self.reg.bit_width) - 1)
    }

    /// `cpc_sysmem_fields_overlap`.
    fn shares_bits(&self, other: &Self) -> bool {
        if self.reg.bit_width == 0 || other.reg.bit_width == 0 {
            return true;
        }
        let (own, others) = (self.bits(), other.bits());
        own.0 <= others.1 && others.0 <= own.1
    }

    /// `cpc_sysmem_access_overlaps_field`: a write of this register also writes a
    /// byte with bits of `other`.
    fn rewrites(&self, other: &Self) -> bool {
        if other.reg.bit_width == 0 {
            return true;
        }
        let last = self.first + access_bytes(&self.reg).max(1) - 1;
        let field = other.bits();
        u128::from(self.first) <= field.1 / 8 && field.0 / 8 <= u128::from(last)
    }

    /// `cpc_same_sysmem_register` and `cpc_same_non_mmio_register`: the same register
    /// of several CPUs.
    fn is_same(&self, other: &Self) -> bool {
        let size = |reg: &CpcReg| match reg.space_id {
            SPACE_SYSTEM_MEMORY => access_bits(reg),
            _ => 0,
        };
        self.at == other.at
            && self.first == other.first
            && self.reg.bit_width == other.reg.bit_width
            && self.reg.bit_offset == other.reg.bit_offset
            && size(&self.reg) == size(&other.reg)
    }

    /// `cpc_validate_sysmem_pair` and `cpc_validate_non_mmio_pair`: whether both can
    /// be used though they have bytes in common.
    fn agrees_with(&self, other: &Self) -> bool {
        if self.reg.space_id == SPACE_PLATFORM_COMM {
            return self.is_same(other) || !(self.written || other.written);
        }
        // What is read of a register must not be the undefined bits of another one.
        if self.write_only != other.write_only {
            let read = if self.write_only { other } else { self };
            if read.readable && self.shares_bits(other) {
                return false;
            }
        }
        if !self.written && !other.written {
            return true;
        }
        if self.is_same(other) {
            return true;
        }
        // The platform can set bits there between the read and the write of a part.
        if (self.at == PERF_LIMITED && other.written) || (other.at == PERF_LIMITED && self.written)
        {
            return false;
        }
        let whole = |claim: &Self| claim.written && !is_partial(&claim.reg);
        if self.shares_bits(other)
            && ((self.written && other.written) || whole(self) || whole(other))
        {
            return false;
        }
        // The CPUs have a lock each.
        if self.cpu != other.cpu && self.written && other.written {
            return false;
        }
        // A write of a part puts back what it has read of the rest.
        let spoils = |writer: &Self, victim: &Self| {
            victim.write_only
                && writer.written
                && is_partial(&writer.reg)
                && writer.rewrites(victim)
        };
        !spoils(self, other) && !spoils(other, self)
    }

    /// `cpc_optional_writer_can_be_disabled`.
    fn can_go(&self) -> bool {
        let wanted = [MIN_PERF, MAX_PERF, ENABLE, AUTO_SEL_ENABLE].contains(&self.at);
        self.written && !wanted && OPTIONAL & (1 << self.at) != 0
    }
}

impl Claims {
    /// Those that have bytes in common with `claim`.
    fn beside(&self, claim: Claim) -> impl Iterator<Item = &Claim> {
        /// More than any register takes.
        const LONGEST: u64 = 64;
        let (space, subspace, first) = claim.key();
        let from = (space, subspace, first.saturating_sub(LONGEST));
        let near = self.taken.range(from..=(space, subspace, claim.last));
        near.flat_map(|(_, claims)| claims)
            .filter(move |other| other.overlaps(&claim))
    }

    fn add(&mut self, claim: Claim) {
        let there = self.taken.entry(claim.key()).or_default();
        // Many CPUs can have the same one.
        let known = |other: &Claim| {
            other.is_same(&claim)
                && (other.written, other.readable, other.write_only)
                    == (claim.written, claim.readable, claim.write_only)
        };
        if !there.iter().any(known) {
            there.push(claim);
        }
    }

    /// `cpc_register_sysmem_desc` and `cpc_register_non_mmio_desc`: the registers of
    /// `cpu` get their places. `None` if one of them is in the way of another one. An
    /// optional one goes that would only be in the way of [`PERF_LIMITED`].
    pub(super) fn register(&mut self, cpu: u32, checked: &mut Checked) -> Option<()> {
        let mut own = Self::default();
        let registers: Vec<(usize, CpcReg)> = registers(&checked.cpc).collect();
        for (at, reg) in registers {
            if !matches!(reg.space_id, SPACE_SYSTEM_MEMORY | SPACE_PLATFORM_COMM) {
                continue;
            }
            let claim = Claim::new(cpu, checked, at, reg);
            let others = || self.beside(claim).chain(own.beside(claim));
            // `cpc_disable_new_sysmem_writer`.
            let limited = || others().filter(|other| other.at == PERF_LIMITED);
            if reg.space_id == SPACE_SYSTEM_MEMORY
                && claim.can_go()
                && limited().next().is_some()
                && !limited().any(|other| claim.shares_bits(other))
            {
                say(cpu, format_args!("ignoring register {at} of the _CPC"));
                checked.drop_register(at);
                continue;
            }
            if let Some(other) = others().find(|other| !claim.agrees_with(other)) {
                say(
                    cpu,
                    format_args!(
                        "register {at} of the _CPC conflicts with CPU{} register {}",
                        other.cpu, other.at
                    ),
                );
                return None;
            }
            own.add(claim);
        }
        for claim in own.taken.into_values().flatten() {
            self.add(claim);
        }
        Some(())
    }
}

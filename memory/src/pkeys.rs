// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) 2015, Intel Corporation.
// Linux sources for portions of this file:
// - arch/x86/mm/pkeys.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/mm/pkeys.c
// - arch/x86/include/asm/pkeys.h (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/include/asm/pkeys.h
// Modified for NARF, 2026-12-11. The allocation map and the execute-only key
// of an address space (mm_pkey_alloc, mm_pkey_free, mm_pkey_is_allocated,
// __execute_only_pkey, arch_dup_pkeys) and the key of a mapping whose
// protection changes (__arch_override_mprotect_pkey) are adapted from those
// files. One atomic word for the address space's state is NARF's own.

//! The protection keys of an address space.
//!
//! Which keys a program has allocated is state of its address space, and what
//! each key allows is state of each thread: its PKRU register, which
//! `narf_arch::x86_64::pku` and the scheduler own.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::address_space::RegionPerms;

/// `arch_max_pkey`: how many keys a page can have. Without hardware support
/// there is only key 0, which allows everything.
pub fn max_keys() -> u32 {
    #[cfg(target_arch = "x86_64")]
    if narf_arch::x86_64::pku::enabled() {
        return 16;
    }
    1
}

/// `pkey_allocation_map` and `execute_only_pkey` of Linux's `mm->context`.
///
/// Bits 0 to 15 are the map. The key of the execute-only mappings, which is in
/// the map too, is in bits 16 to 19, with bit 20 to say that there is one. Bit
/// 21 says that a key was allocated once: a mapping can have one from then on,
/// also after the program freed it.
#[derive(Debug)]
pub struct ProtectionKeys(AtomicU32);

const EXECUTE_ONLY_SHIFT: u32 = 16;
const HAS_EXECUTE_ONLY: u32 = 1 << 20;
const USED: u32 = 1 << 21;

const fn execute_only_of(state: u32) -> Option<u8> {
    if state & HAS_EXECUTE_ONLY == 0 {
        return None;
    }
    Some((state >> EXECUTE_ONLY_SHIFT & 0xF) as u8)
}

/// The lowest free key of `state` (`mm_pkey_alloc`).
fn lowest_free(state: u32, max: u32) -> Option<u32> {
    let key = state.trailing_ones();
    (key < max).then_some(key)
}

impl Default for ProtectionKeys {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtectionKeys {
    /// Those of a new program: key 0 exists from the start.
    pub const fn new() -> Self {
        Self(AtomicU32::new(1))
    }

    /// `arch_dup_pkeys`, for the address space of a forked child.
    pub fn copy_from(&self, parent: &Self) {
        self.0
            .store(parent.0.load(Ordering::Acquire), Ordering::Release);
    }

    /// Whether a mapping can have another key than 0.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn in_use(&self) -> bool {
        self.0.load(Ordering::Relaxed) & USED != 0
    }

    /// Whether a program may name `key` (`mm_pkey_is_allocated`). The
    /// execute-only key is the kernel's.
    pub fn is_allocated(&self, key: i32) -> bool {
        self.allocated(self.0.load(Ordering::Acquire), key)
    }

    fn allocated(&self, state: u32, key: i32) -> bool {
        (0..max_keys() as i32).contains(&key)
            && execute_only_of(state) != Some(key as u8)
            && state & 1 << key != 0
    }

    /// Take the lowest free key.
    pub fn alloc(&self) -> Option<u8> {
        let max = max_keys();
        let take = |state| Some(state | 1 << lowest_free(state, max)? | USED);
        let before = self
            .0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, take)
            .ok()?;
        lowest_free(before, max).map(|key| key as u8)
    }

    /// Give a key back, if it is the program's to give. Pages that have it keep
    /// it, as on Linux.
    pub fn free(&self, key: i32) -> bool {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                self.allocated(state, key).then(|| state & !(1 << key))
            })
            .is_ok()
    }

    /// The key of the mappings that can only be executed, if one has it.
    pub fn execute_only(&self) -> Option<u8> {
        execute_only_of(self.0.load(Ordering::Acquire))
    }

    /// The same, allocating it the first time (`__execute_only_pkey`). Every
    /// thread that makes such a mapping has to close the key in its PKRU.
    pub fn execute_only_or_alloc(&self) -> Option<u8> {
        let max = max_keys();
        if max == 1 {
            return None;
        }
        let after = |state| {
            if state & HAS_EXECUTE_ONLY != 0 {
                return Some(state);
            }
            let key = lowest_free(state, max)?;
            Some(state | 1 << key | USED | HAS_EXECUTE_ONLY | key << EXECUTE_ONLY_SHIFT)
        };
        let before = self
            .0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, after)
            .ok()?;
        after(before).and_then(execute_only_of)
    }
}

/// What `mprotect` gives each mapping of its range.
///
/// Made from the permissions alone, it leaves every mapping its key.
#[derive(Copy, Clone, Debug)]
pub struct Protection {
    prot: RegionPerms,
    key: Option<u8>,
    execute_only: Option<u8>,
    /// `RLIMIT_DATA`, soft and hard, for what the call makes writable.
    data: (u64, u64),
    /// `RLIMIT_AS`.
    address_space: u64,
    /// Each mapping that may be executed becomes executable (`READ_IMPLIES_EXEC`).
    implies_exec: bool,
    /// Nobody showed a capability for memory that is written and then executed.
    without_jit: bool,
}

impl From<RegionPerms> for Protection {
    fn from(perms: RegionPerms) -> Self {
        Self {
            prot: perms.prot_only(),
            key: None,
            execute_only: None,
            data: (u64::MAX, u64::MAX),
            address_space: u64::MAX,
            implies_exec: false,
            without_jit: false,
        }
    }
}

impl Protection {
    /// `key` is that of `pkey_mprotect`, and `execute_only` the address space's
    /// ([`ProtectionKeys::execute_only`]).
    pub fn with_keys(self, key: Option<u8>, execute_only: Option<u8>) -> Self {
        Self {
            key,
            execute_only,
            ..self
        }
    }

    /// Hold the call to `RLIMIT_DATA`: `soft` and `hard` bytes of private
    /// writable mappings (`mprotect_fixup`'s `may_expand_vm`).
    pub fn with_data_limit(self, soft: u64, hard: u64) -> Self {
        Self {
            data: (soft, hard),
            ..self
        }
    }

    /// `RLIMIT_AS` of the caller, `bytes`. The call adds nothing to it, but a mapping
    /// that would not fit a second time is not held to `RLIMIT_DATA`
    /// (`mprotect_fixup`: "&& may_expand_vm(mm, &old_vma_flags, nrpages)").
    pub fn with_address_space_limit(self, bytes: u64) -> Self {
        Self {
            address_space: bytes,
            ..self
        }
    }

    /// Whether `bytes` of mappings in all stay within `RLIMIT_AS`.
    pub(crate) fn address_space_holds(&self, bytes: u64) -> bool {
        bytes >> 12 <= self.address_space >> 12
    }

    pub(crate) fn bounds_data(&self) -> bool {
        self.data.0 != u64::MAX
    }

    pub(crate) fn data_limits(&self) -> crate::MremapLimits {
        crate::MremapLimits {
            data_bytes: self.data.0,
            data_max_bytes: self.data.1,
            ..crate::MremapLimits::UNLIMITED
        }
    }

    /// With `implied`, give execution too to each mapping that may have it
    /// (`do_mprotect_pkey`: "Does the application expect PROT_READ to imply PROT_EXEC").
    pub fn with_implied_exec(self, implied: bool) -> Self {
        Self {
            implies_exec: implied,
            ..self
        }
    }

    /// The caller has no `Cap<Jit, Grant>`.
    pub(crate) fn without_jit(self) -> Self {
        Self {
            without_jit: true,
            ..self
        }
    }

    /// The access that was asked for. A mapping may get execution on top of it
    /// ([`Self::prot_for`]).
    pub fn prot(&self) -> RegionPerms {
        self.prot
    }

    /// The access that a mapping with `old` gets.
    pub fn prot_for(&self, old: RegionPerms) -> RegionPerms {
        if self.implies_exec && old.may(RegionPerms::EXEC) {
            self.prot | RegionPerms::EXEC
        } else {
            self.prot
        }
    }

    /// Whether the execution that is implied for a mapping with `old` needs a capability
    /// that the caller did not show. Which mappings get it is known only where they
    /// change, so it is asked there.
    pub(crate) fn needs_jit(&self, old: RegionPerms) -> bool {
        self.implies_exec
            && self.without_jit
            && crate::wx::classify_mprotect(old.prot_only(), self.prot_for(old))
                != crate::wx::WxTransition::Allow
    }

    /// `__arch_override_mprotect_pkey`.
    fn key_of(&self, old: RegionPerms) -> u8 {
        if let Some(key) = self.key {
            return key;
        }
        let execute_only = self.execute_only.filter(|&key| key != 0);
        if self.prot == RegionPerms::EXEC {
            return execute_only.unwrap_or(old.pkey());
        }
        let was_execute_only =
            old.prot_only() == RegionPerms::EXEC && execute_only == Some(old.pkey());
        if was_execute_only {
            0
        } else {
            old.pkey()
        }
    }

    /// The flags of a mapping that had `old`.
    pub(crate) fn of(&self, old: RegionPerms) -> RegionPerms {
        let others = RegionPerms(old.0 & !RegionPerms::PROT_MASK.0);
        let mut new = (others | self.prot_for(old)).with_pkey(self.key_of(old));
        // `mprotect_fixup`: one that becomes writable counts in `vm_committed_as`
        // from then on, unless it was writable and did not.
        if new.accountable() && !old.contains(RegionPerms::WRITE) {
            new.0 |= RegionPerms::ACCOUNT.0;
        }
        new
    }
}

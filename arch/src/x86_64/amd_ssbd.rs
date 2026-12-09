// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 1994 Linus Torvalds
// Copyright (C) 2018 Chengdu Haiguang IC Design Co., Ltd.
// Linux sources for portions of this file:
// - arch/x86/kernel/process.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/process.c
// - arch/x86/kernel/cpu/bugs.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/cpu/bugs.c
//   Original authors: Linus Torvalds
// - arch/x86/kernel/cpu/amd.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/cpu/amd.c
// - arch/x86/kernel/cpu/hygon.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.1-rc5/arch/x86/kernel/cpu/hygon.c
//   Original authors: Pu Wen
// Modified for NARF, 2026-12-08.

//! Where SSBD lives: `SPEC_CTRL`, or one of AMD's two older registers.
//!
//! Speculative Store Bypass Disable is bit 2 of `IA32_SPEC_CTRL` on Intel
//! CPUs and on AMD CPUs that enumerate `AMD_SSBD` (Zen 2 and later). AMD
//! CPUs before that have the control somewhere else, and Linux drives both
//! places (`arch/x86/kernel/cpu/amd.c`, `bugs.c`, `process.c`):
//!
//! | form | register | enumerated by |
//! |---|---|---|
//! | [`SsbdForm::SpecCtrl`] | `IA32_SPEC_CTRL` (48h) bit 2 | CPUID 7.0 EDX[31], or 8000_0008h EBX[24] |
//! | [`SsbdForm::VirtSpecCtrl`] | `VIRT_SPEC_CTRL` (C001_011Fh) bit 2 | CPUID 8000_0008h EBX[25] |
//! | [`SsbdForm::LsCfg`] | `LS_CFG` (C001_1020h) bit 54, 33 or 10 | AMD family 15h, 16h or 17h; Hygon |
//!
//! `VIRT_SPEC_CTRL` is a hypervisor's stand-in for whatever its host has.
//! `LS_CFG` is not enumerated at all: the family says which bit, and the
//! boot CPU finds out whether the register is there.
//!
//! On Zen (family 17h, and Hygon) the `LS_CFG` bit belongs to the core: a
//! write by one thread changes it for both. Per-task SSBD on such a core is
//! Linux's `amd_set_core_ssb_state`: each thread says whether its task wants
//! SSBD, the core counts, the first thread to want it sets the bit and the
//! last one to stop wanting it clears the bit ([`CoreSsb`]).
//!
//! The form is one value for the system, selected on the boot CPU
//! ([`select_form`]). `spec_ctrl` owns the `SPEC_CTRL` form; this module
//! carries the other two for it.

#![cfg(target_arch = "x86_64")]

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};

use narf_lib::percpu::MAX_CPUS;
use narf_lib::sync::IrqSafeSpinLock;

use super::ident::Vendor;
use super::msr::MsrFault;
use super::pm_msr::MSR_AMD64_LS_CFG;
use super::spec_ctrl::{MSR_IA32_SPEC_CTRL, SPEC_CTRL_SSBD};

/// AMD `VIRT_SPEC_CTRL`: the paravirtual SSBD control. Bit 2 is SSBD, as in
/// `IA32_SPEC_CTRL`.
pub const MSR_AMD64_VIRT_SPEC_CTRL: u32 = 0xC001_011F;

/// The register that carries SSBD on this system.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SsbdForm {
    /// The CPU has no SSBD control (Linux: no `X86_FEATURE_SSBD`).
    None,
    /// `IA32_SPEC_CTRL` bit 2: Linux `X86_FEATURE_SPEC_CTRL_SSBD` or
    /// `X86_FEATURE_AMD_SSBD`. Per logical CPU.
    SpecCtrl,
    /// `VIRT_SPEC_CTRL` bit 2: Linux `X86_FEATURE_VIRT_SSBD`. Per virtual
    /// CPU; the hypervisor does what its host needs.
    VirtSpecCtrl,
    /// A bit of `LS_CFG`: Linux `X86_FEATURE_LS_CFG_SSBD`.
    LsCfg {
        /// Which bit: 54 on family 15h, 33 on 16h, 10 on 17h and on Hygon.
        bit: u8,
        /// The threads of a core share the bit (Linux `X86_FEATURE_ZEN`).
        core_shared: bool,
    },
}

impl SsbdForm {
    /// The MSR SSBD is a bit of.
    #[must_use]
    pub const fn msr(self) -> Option<u32> {
        match self {
            Self::None => None,
            Self::SpecCtrl => Some(MSR_IA32_SPEC_CTRL),
            Self::VirtSpecCtrl => Some(MSR_AMD64_VIRT_SPEC_CTRL),
            Self::LsCfg { .. } => Some(MSR_AMD64_LS_CFG),
        }
    }

    /// The SSBD bit in [`Self::msr`]; zero without a control.
    #[must_use]
    pub const fn mask(self) -> u64 {
        match self {
            Self::None => 0,
            Self::SpecCtrl | Self::VirtSpecCtrl => SPEC_CTRL_SSBD,
            Self::LsCfg { bit, .. } => 1 << (bit & 0x3f),
        }
    }

    /// One of the two forms outside `IA32_SPEC_CTRL`, which this module
    /// carries.
    #[must_use]
    pub const fn is_amd(self) -> bool {
        matches!(self, Self::VirtSpecCtrl | Self::LsCfg { .. })
    }

    const fn core_shared(self) -> bool {
        matches!(
            self,
            Self::LsCfg {
                core_shared: true,
                ..
            }
        )
    }

    const fn pack(self) -> u16 {
        match self {
            Self::None => 0,
            Self::SpecCtrl => 1,
            Self::VirtSpecCtrl => 2,
            Self::LsCfg { bit, core_shared } => {
                3 | ((bit as u16 & 0x3f) << 2) | ((core_shared as u16) << 8)
            }
        }
    }

    const fn unpack(packed: u16) -> Self {
        match packed & 0b11 {
            1 => Self::SpecCtrl,
            2 => Self::VirtSpecCtrl,
            3 => Self::LsCfg {
                bit: ((packed >> 2) & 0x3f) as u8,
                core_shared: packed & (1 << 8) != 0,
            },
            _ => Self::None,
        }
    }
}

/// Which form a CPU has. Linux spreads this over `init_speculation_control`
/// (`AMD_SSBD` takes precedence over `VIRT_SSBD`), `bsp_init_amd` and
/// `bsp_init_hygon` (`LS_CFG` when neither is enumerated, the bit by
/// family).
///
/// `ls_cfg_works` is asked whether `LS_CFG` carries the given bit. Linux
/// asks only whether the register reads; NARF also wants the bit to take
/// and drop ([`Msrs::probe_ls_cfg`]), because every mode it reports is one
/// it verified, and a hypervisor that swallows the write is not a
/// mitigation.
pub(crate) fn form_for(
    vendor: Vendor,
    family: u16,
    spec_ctrl_ssbd: bool,
    virt_ssbd: bool,
    ls_cfg_works: impl FnOnce(u8) -> bool,
) -> SsbdForm {
    if spec_ctrl_ssbd {
        return SsbdForm::SpecCtrl;
    }
    if virt_ssbd {
        return SsbdForm::VirtSpecCtrl;
    }
    let (bit, core_shared) = match (vendor, family) {
        (Vendor::Amd, 0x15) => (54, false),
        (Vendor::Amd, 0x16) => (33, false),
        (Vendor::Amd, 0x17) => (10, true),
        (Vendor::Hygon, _) => (10, true),
        _ => return SsbdForm::None,
    };
    if ls_cfg_works(bit) {
        SsbdForm::LsCfg { bit, core_shared }
    } else {
        SsbdForm::None
    }
}

/// The MSRs of the executing CPU, passed in so that tests can stand in for
/// them.
pub(crate) struct Msrs<R, W> {
    pub read: R,
    pub write: W,
}

impl<R, W> Msrs<R, W>
where
    R: Fn(u32) -> Result<u64, MsrFault>,
    W: Fn(u32, u64) -> Result<(), MsrFault>,
{
    /// Write `value` and read its `mask` bits back as written.
    fn put(&self, msr: u32, value: u64, mask: u64) -> bool {
        (self.write)(msr, value).is_ok()
            && matches!((self.read)(msr), Ok(seen) if seen & mask == value & mask)
    }

    /// Write `mask` set on top of `base` and read it back set, then clear
    /// and read it back clear. The register is left at `base`.
    fn toggles(&self, msr: u32, base: u64, mask: u64) -> bool {
        self.put(msr, base | mask, mask) && self.put(msr, base, mask)
    }

    /// Whether `LS_CFG` reads, and takes and drops bit `bit`. The register
    /// is left as it was found.
    pub(crate) fn probe_ls_cfg(&self, bit: u8) -> bool {
        let Ok(found) = (self.read)(MSR_AMD64_LS_CFG) else {
            return false;
        };
        let mask = 1u64 << bit;
        let works = self.toggles(MSR_AMD64_LS_CFG, found & !mask, mask);
        let _ = (self.write)(MSR_AMD64_LS_CFG, found);
        works
    }
}

type ReadMsr = fn(u32) -> Result<u64, MsrFault>;
type WriteMsr = fn(u32, u64) -> Result<(), MsrFault>;

/// The executing CPU's own MSRs, with a fault reported instead of taken.
fn current_msrs() -> Msrs<ReadMsr, WriteMsr> {
    Msrs {
        read: super::msr::rdmsr_or_gp,
        write: super::msr::wrmsr_or_gp,
    }
}

const FORM_SELECTED: u16 = 1 << 15;

/// The system's form, packed. Written once, on the boot CPU.
static FORM: AtomicU16 = AtomicU16::new(0);

/// Find the executing CPU's form and make it the system's. The boot CPU
/// calls this once, from `spec_ctrl::select_ssb_mitigation`, before any CPU
/// applies its policy. On an `LS_CFG` CPU it toggles the bit once to see
/// that the register works.
pub fn select_form() -> SsbdForm {
    use super::cpuid::cpuid;
    let id = super::ident::read();
    // SAFETY: the extended maximum is always defined.
    let virt_ssbd = if unsafe { cpuid(0x8000_0000, 0) }.0 >= 0x8000_0008 {
        // SAFETY: the leaf is enumerated.
        unsafe { cpuid(0x8000_0008, 0) }.1 & (1 << 25) != 0
    } else {
        false
    };
    let form = form_for(
        id.vendor,
        id.family,
        super::spec_ctrl::SpecCtrlFeatures::probe().ssbd,
        virt_ssbd,
        |bit| current_msrs().probe_ls_cfg(bit),
    );
    FORM.store(form.pack() | FORM_SELECTED, Ordering::Release);
    form
}

/// The system's form. Selects it from the executing CPU if the boot CPU
/// never did.
#[must_use]
pub fn form() -> SsbdForm {
    let packed = FORM.load(Ordering::Acquire);
    if packed & FORM_SELECTED == 0 {
        return select_form();
    }
    SsbdForm::unpack(packed)
}

/// A slot of [`CoreSsb`] that is not linked to a core yet.
const UNLINKED: u16 = u16::MAX;

/// One CPU's share of a core's `LS_CFG` SSBD bit: Linux `struct ssb_state`.
pub(crate) struct CoreSsb {
    /// The CPU whose slot counts for this core (Linux `shared_state`): the
    /// first of the core's threads to come up. [`UNLINKED`] until this CPU
    /// first applies a policy; never changed afterwards.
    shared: AtomicU16,
    /// The core this CPU is a thread of, once linked.
    core: AtomicU32,
    /// This thread wants SSBD and is counted (Linux `local_state`,
    /// `LSTATE_SSB`). Only its own CPU writes it, with interrupts masked.
    local: AtomicBool,
    /// How many of the core's threads want SSBD (Linux `disable_state`),
    /// in the slot `shared` names; the lock is Linux's `ssb_state.lock`.
    /// The core's bit is set exactly while this is not zero.
    wanted: IrqSafeSpinLock<u32>,
}

impl CoreSsb {
    pub(crate) const fn new() -> Self {
        Self {
            shared: AtomicU16::new(UNLINKED),
            core: AtomicU32::new(0),
            local: AtomicBool::new(false),
            wanted: IrqSafeSpinLock::new(0),
        }
    }

    /// Linux `speculative_store_bypass_ht_init`: link `cpu` to the count of
    /// its core, which is the slot of a sibling that is linked already, or
    /// its own if it is the first of the core to come up. `core` identifies
    /// the core ([`core_key`]). Done once per CPU; the link survives the
    /// CPU going offline.
    pub(crate) fn link(cores: &[Self], cpu: usize, core: u32) {
        let Some(me) = cores.get(cpu) else {
            return;
        };
        // Linux brings CPUs up one at a time; NARF does not promise that.
        let _linking = LINKING.lock();
        if me.shared.load(Ordering::Relaxed) != UNLINKED {
            return;
        }
        me.core.store(core, Ordering::Relaxed);
        // Go over the other CPUs for a thread of this core that has set
        // the shared state up already, and link to its state.
        let sibling = cores.iter().enumerate().find(|&(other, slot)| {
            other != cpu
                && slot.shared.load(Ordering::Relaxed) != UNLINKED
                && slot.core.load(Ordering::Relaxed) == core
        });
        // Otherwise this is the first thread of the core to come up: the
        // ones that come up later will find it.
        let shared = match sibling {
            Some((_, slot)) => slot.shared.load(Ordering::Relaxed),
            None => u16::try_from(cpu).unwrap_or(UNLINKED),
        };
        me.shared.store(shared, Ordering::Release);
    }

    fn shared(cores: &[Self], cpu: usize) -> Option<(&Self, &Self)> {
        let me = cores.get(cpu)?;
        let shared = cores.get(usize::from(me.shared.load(Ordering::Acquire)))?;
        Some((me, shared))
    }

    /// Linux `amd_set_core_ssb_state` for a Zen core: this thread's task
    /// wants SSBD, or stopped wanting it. `write` is called to write
    /// `LS_CFG` when that changes the core's bit: by the first thread to
    /// want it and by the last one to stop. An unlinked CPU does nothing.
    #[inline]
    pub(crate) fn set(cores: &[Self], cpu: usize, ssbd: bool, write: impl FnOnce()) {
        let Some((me, shared)) = Self::shared(cores, cpu) else {
            return;
        };
        // Linux blocks reentry on the same CPU with this bit.
        if me.local.swap(ssbd, Ordering::Relaxed) == ssbd {
            return;
        }
        let mut wanted = shared.wanted.lock();
        if ssbd {
            // First sibling enables SSBD.
            if *wanted == 0 {
                write();
            }
            *wanted += 1;
        } else {
            *wanted = wanted.saturating_sub(1);
            if *wanted == 0 {
                write();
            }
        }
    }

    /// The policy transition's form of [`Self::set`]: record whether this
    /// thread wants SSBD, write the core's bit as the count now says, and
    /// confirm it by read-back. Unlike the task switch it always writes, so
    /// it also takes a bit firmware left set, and puts back one a sleep
    /// lost while a sibling's task wanted it.
    ///
    /// With `verify` and nothing wanting the bit, it is toggled first, to
    /// see that the register takes and drops it; while a sibling's task
    /// wants it, the bit stays set throughout.
    fn settle<R, W>(
        cores: &[Self],
        cpu: usize,
        (ssbd, verify): (bool, bool),
        (base, mask): (u64, u64),
        msrs: &Msrs<R, W>,
    ) -> bool
    where
        R: Fn(u32) -> Result<u64, MsrFault>,
        W: Fn(u32, u64) -> Result<(), MsrFault>,
    {
        let Some((me, shared)) = Self::shared(cores, cpu) else {
            return false;
        };
        let mut wanted = shared.wanted.lock();
        if verify && *wanted == 0 && !msrs.toggles(MSR_AMD64_LS_CFG, base, mask) {
            return false;
        }
        match (me.local.swap(ssbd, Ordering::Relaxed), ssbd) {
            (false, true) => *wanted += 1,
            (true, false) => *wanted = wanted.saturating_sub(1),
            _ => {}
        }
        let value = base | if *wanted != 0 { mask } else { 0 };
        msrs.put(MSR_AMD64_LS_CFG, value, mask)
    }

    /// Whether this thread is counted as wanting SSBD.
    pub(crate) fn local(cores: &[Self], cpu: usize) -> bool {
        cores
            .get(cpu)
            .is_some_and(|slot| slot.local.load(Ordering::Relaxed))
    }

    /// How many threads of `cpu`'s core want SSBD.
    pub(crate) fn wanted(cores: &[Self], cpu: usize) -> u32 {
        Self::shared(cores, cpu).map_or(0, |(_, shared)| *shared.wanted.lock())
    }
}

/// Serialises [`CoreSsb::link`].
static LINKING: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

static CORES: [CoreSsb; MAX_CPUS] = [const { CoreSsb::new() }; MAX_CPUS];

/// The physical core a CPU is a thread of: its APIC ID without the SMT
/// bits, which is what Linux builds `topology_sibling_cpumask` from.
///
/// `smt_level` is sub-leaf 0 of the extended topology leaf, as
/// `(EAX, ECX, EDX)`, where the CPU has one; `topoext` is CPUID
/// 8000_001Eh as `(EAX, EBX)`, which Zen 1 has instead; `initial_apic` is
/// the last resort and makes every CPU its own core.
pub(crate) fn core_key(
    smt_level: Option<(u32, u32, u32)>,
    topoext: Option<(u32, u32)>,
    initial_apic: u32,
) -> u32 {
    match (smt_level, topoext) {
        // Level type 1 is the thread level in leaves 0Bh, 1Fh and
        // 8000_0026h; EAX[4:0] shifts the APIC ID in EDX to the next level.
        (Some((eax, ecx, edx)), _) if (ecx >> 8) & 0xff == 1 => edx >> (eax & 0x1f),
        // EAX is the extended APIC ID, EBX[15:8] the threads per core
        // minus one.
        (_, Some((eax, ebx))) => {
            let threads = ((ebx >> 8) & 0xff) + 1;
            eax >> threads.next_power_of_two().trailing_zeros()
        }
        _ => initial_apic,
    }
}

fn current_core_key() -> u32 {
    use super::cpuid::cpuid;
    let smt_level = super::smt_topology::extended_topo_leaf().map(|leaf| {
        // SAFETY: `extended_topo_leaf` found the leaf enumerated.
        let (eax, _, ecx, edx) = unsafe { cpuid(leaf, 0) };
        (eax, ecx, edx)
    });
    // SAFETY: the extended maximum is always defined.
    let max_ext = unsafe { cpuid(0x8000_0000, 0) }.0;
    // CPUID 8000_0001h ECX[22]: TOPOEXT.
    // SAFETY: leaf 8000_0001h is enumerated when the maximum covers it.
    let has_topoext = max_ext >= 0x8000_001E && unsafe { cpuid(0x8000_0001, 0) }.2 & (1 << 22) != 0;
    let topoext = has_topoext.then(|| {
        // SAFETY: TOPOEXT enumerates the leaf.
        let (eax, ebx, _, _) = unsafe { cpuid(0x8000_001E, 0) };
        (eax, ebx)
    });
    // SAFETY: leaf 1 is always defined.
    let initial_apic = unsafe { cpuid(1, 0) }.1 >> 24;
    core_key(smt_level, topoext, initial_apic)
}

/// What a policy transition wants of this thread's SSBD.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum Hold {
    /// Own the bit and leave it clear.
    Clear,
    /// As [`Hold::Clear`], after showing that the register takes and drops
    /// the bit: what a per-task mode needs before it arms the switch.
    ClearVerified,
    /// Set it, for every task (Linux `x86_amd_ssb_disable`) or for the
    /// running one.
    Set,
}

/// Put this thread's SSBD, in a form outside `IA32_SPEC_CTRL`, where a
/// policy transition wants it, and confirm by read-back. Returns the
/// register with the bit clear (the base the task switch writes on top
/// of), or `None` if the register did not do as told. `core` identifies
/// the executing CPU's core ([`core_key`]); it is asked only where the
/// threads of a core share the bit.
pub(crate) fn hold_thread<R, W>(
    cores: &[CoreSsb],
    cpu: usize,
    core: impl FnOnce() -> u32,
    form: SsbdForm,
    hold: Hold,
    msrs: &Msrs<R, W>,
) -> Option<u64>
where
    R: Fn(u32) -> Result<u64, MsrFault>,
    W: Fn(u32, u64) -> Result<(), MsrFault>,
{
    let msr = form.msr().filter(|_| form.is_amd())?;
    let mask = form.mask();
    let (on, verify) = (hold == Hold::Set, hold == Hold::ClearVerified);
    // `VIRT_SPEC_CTRL` holds nothing else, and Linux writes it whole.
    let base = match form {
        SsbdForm::VirtSpecCtrl => 0,
        _ => (msrs.read)(msr).ok()? & !mask,
    };
    let done = if form.core_shared() {
        CoreSsb::link(cores, cpu, core());
        CoreSsb::settle(cores, cpu, (on, verify), (base, mask), msrs)
    } else {
        (!verify || msrs.toggles(msr, base, mask))
            && msrs.put(msr, base | if on { mask } else { 0 }, mask)
    };
    done.then_some(base)
}

/// [`hold_thread`] on the executing CPU.
///
/// # Safety
///
/// As `crate::speculation::configure_current_cpu`: CPL0 on `cpu`, inside
/// its policy transition, interrupts masked.
pub(crate) unsafe fn hold_current_thread(cpu: usize, form: SsbdForm, hold: Hold) -> Option<u64> {
    hold_thread(&CORES, cpu, current_core_key, form, hold, &current_msrs())
}

/// The task switch's write for a form outside `IA32_SPEC_CTRL`: Linux
/// `amd_set_ssb_virt_state` and `amd_set_core_ssb_state`. `value` is the
/// armed base with the form's bit as the incoming task (`ssbd`) wants it.
///
/// # Safety
///
/// CPL0 on `cpu` itself with interrupts masked, on a CPU whose policy
/// transition verified `form`'s register and armed the switch with its base.
#[inline]
pub(crate) unsafe fn switch_thread(cpu: usize, form: SsbdForm, ssbd: bool, value: u64) {
    let Some(msr) = form.msr() else {
        return;
    };
    // SAFETY: the transition that armed this CPU read and wrote `msr`
    // without a fault; the caller is on that CPU at CPL0.
    let write = || unsafe { super::msr::wrmsr(msr, value) };
    if form.core_shared() {
        CoreSsb::set(&CORES, cpu, ssbd, write);
    } else {
        write();
    }
}

/// Whether SSBD is in force for the thread executing this, read from the
/// form's own register; `None` without a control. On a shared core the bit
/// alone cannot say whose it is, so the answer is this thread's own hold,
/// and a hold the register does not show reads as `false`.
///
/// # Safety
///
/// CPL0 on `cpu` itself.
pub unsafe fn thread_ssbd(cpu: usize) -> Option<bool> {
    let form = form();
    let msr = form.msr()?;
    let set = super::msr::rdmsr_or_gp(msr).ok()? & form.mask() != 0;
    Some(if form.core_shared() {
        set && CoreSsb::local(&CORES, cpu)
    } else {
        set
    })
}

/// Test hook: replace the system's form and return the previous one.
/// Reconfigures no CPU.
#[doc(hidden)]
pub fn __set_form_for_test(form: SsbdForm) -> SsbdForm {
    let previous = self::form();
    FORM.store(form.pack() | FORM_SELECTED, Ordering::Release);
    previous
}

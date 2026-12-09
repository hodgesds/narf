// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Machine-check core: Linux `arch/x86/kernel/cpu/mce/core.c`'s
//! `mca_config` tunables, per-CPU bank control (`mce_banks_array`), the
//! corrected-error poller (`machine_check_poll` and `mce_timer_fn`'s
//! interval) and the decoder chain (`mce_register_decode_chain`).
//!
//! Polling runs on the CPU that owns the banks, through
//! [`narf_lib::smp_call::call_on_cpu`] (interrupt context: no locks, no
//! allocation). The records it collects go back to the calling task, which
//! hands each one to the registered decoders and then the default notifier.
//!
//! The `#MC` exception itself is [`super::mce_exc`] (frame/ calls it from
//! the vector-18 IST entry). Bank setup is Linux's
//! (`__mcheck_cpu_init_prepare_banks`: each `MCi_CTL` all-ones, read back),
//! after which each CPU sets `CR4.MCE` as `mcheck_cpu_init` does.
//!
//! LINUX-GAP: CMCI (Intel) and the AMD threshold interrupt need an APIC LVT
//! vector NARF does not route: corrected errors are found by polling only,
//! and `cmci_disabled` is stored but has nothing to switch.

use core::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering,
};

use narf_lib::percpu::MAX_CPUS;

use crate::x86_64::ident::{self, Vendor};
use crate::x86_64::mce::{is_supported, MSR_MCG_CAP, MSR_MCG_STATUS};
use crate::x86_64::msr::{rdmsr_or_gp_nested, wrmsr_or_gp_nested};
use crate::x86_64::smca;

/// `MAX_NR_BANKS`.
pub const MAX_NR_BANKS: usize = 64;
/// `INITIAL_CHECK_INTERVAL`, seconds.
pub const INITIAL_CHECK_INTERVAL: u64 = 5 * 60;
/// Most records one poll of one CPU returns; the rest stay latched for the
/// next poll (Linux's gen-pool limit plays the same part).
pub const POLL_RECORDS: usize = 16;

pub const MSR_MCG_CTL: u32 = 0x17B;
pub const MCG_CTL_P: u64 = 1 << 8;
pub const MCG_SER_P: u64 = 1 << 24;

pub const MCI_STATUS_VAL: u64 = 1 << 63;
pub const MCI_STATUS_OVER: u64 = 1 << 62;
pub const MCI_STATUS_UC: u64 = 1 << 61;
pub const MCI_STATUS_EN: u64 = 1 << 60;
pub const MCI_STATUS_MISCV: u64 = 1 << 59;
pub const MCI_STATUS_ADDRV: u64 = 1 << 58;
pub const MCI_STATUS_PCC: u64 = 1 << 57;
pub const MCI_STATUS_S: u64 = 1 << 56;
pub const MCI_STATUS_PADDRV: u64 = 1 << 54;
pub const MCI_STATUS_SYNDV: u64 = 1 << 53;
pub const MCI_STATUS_DEFERRED: u64 = 1 << 44;
pub const MCI_STATUS_POISON: u64 = 1 << 43;
/// `MCI_CONFIG_PADDRV`: the bank reports `MCI_STATUS_PADDRV`.
pub const MCI_CONFIG_PADDRV: u64 = 1 << 11;

/// `mce::kflags`: the record came from `MCA_DESTAT`/`MCA_DEADDR`.
pub const MCE_CHECK_DFR_REGS: u64 = 1 << 8;

/// `machine_check_poll` flags.
pub const MCP_UC: u32 = 1 << 1;

/// One logged error: the fields of Linux `struct mce` NARF fills.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct McRecord {
    pub cpu: u32,
    pub bank: u8,
    pub status: u64,
    pub addr: u64,
    pub misc: u64,
    pub synd: u64,
    pub ipid: u64,
    pub mcgstatus: u64,
    pub kflags: u64,
    /// Where the `#MC` interrupted (`mce_gather_info`: only with `RIPV` or
    /// `EIPV`); 0 for a polled record.
    pub ip: u64,
    pub cs: u64,
    /// `rdtsc()` at the `#MC`; 0 for a polled record.
    pub tsc: u64,
    /// `mce_severity`'s grade (`MCE_*_SEVERITY`) of a `#MC` record.
    pub severity: u8,
    /// The CPU's vendor is AMD or Hygon.
    pub amd: bool,
    /// The banks are SMCA banks.
    pub smca: bool,
}

impl McRecord {
    pub const ZERO: Self = Self {
        cpu: 0,
        bank: 0,
        status: 0,
        addr: 0,
        misc: 0,
        synd: 0,
        ipid: 0,
        mcgstatus: 0,
        kflags: 0,
        ip: 0,
        cs: 0,
        tsc: 0,
        severity: 0,
        amd: false,
        smca: false,
    };

    /// `mce_usable_address`: the record carries a physical address.
    pub fn usable_address(&self) -> bool {
        if self.status & MCI_STATUS_ADDRV == 0 {
            return false;
        }
        if self.amd {
            // `amd_mce_usable_address`; legacy northbridge DRAM ECC is
            // bank 4 with extended error code 8.
            if !self.smca {
                if self.bank == 4 {
                    return (self.status >> 16) & 0x1f == 8;
                }
            } else if bank_paddrv(self.cpu, self.bank) {
                return self.status & MCI_STATUS_PADDRV != 0;
            }
            return self.status & MCI_STATUS_POISON != 0;
        }
        // `intel_mce_usable_address`: MISCV, LSB <= PAGE_SHIFT, physical
        // address mode.
        self.status & MCI_STATUS_MISCV != 0 && self.misc & 0x3f <= 12 && (self.misc >> 6) & 7 == 2
    }

    /// `mce_is_correctable`.
    pub fn is_correctable(&self) -> bool {
        if self.amd && self.status & MCI_STATUS_DEFERRED != 0 {
            return false;
        }
        self.status & MCI_STATUS_UC == 0
    }
}

// ── Tunables (`mca_config`, `check_interval`) ──────────────────────────

static CHECK_INTERVAL: AtomicU64 = AtomicU64::new(INITIAL_CHECK_INTERVAL);
static MONARCH_TIMEOUT: AtomicI32 = AtomicI32::new(-1);
static DONT_LOG_CE: AtomicBool = AtomicBool::new(false);
static PRINT_ALL: AtomicBool = AtomicBool::new(false);
static IGNORE_CE: AtomicBool = AtomicBool::new(false);
static CMCI_DISABLED: AtomicBool = AtomicBool::new(false);
pub(crate) static SER: AtomicBool = AtomicBool::new(false);
pub(crate) static SMCA: AtomicBool = AtomicBool::new(false);
pub(crate) static AMD: AtomicBool = AtomicBool::new(false);
/// `mce_flags.succor` / `mce_flags.overflow_recov` (CPUID 0x80000007 EBX
/// bits 1 and 0).
pub(crate) static SUCCOR: AtomicBool = AtomicBool::new(false);
pub(crate) static OVERFLOW_RECOV: AtomicBool = AtomicBool::new(false);
/// `mce_flags.zen_ifu_quirk` / `snb_ifu_quirk`.
pub(crate) static ZEN_IFU_QUIRK: AtomicBool = AtomicBool::new(false);
pub(crate) static SNB_IFU_QUIRK: AtomicBool = AtomicBool::new(false);
/// The vendor is Intel or Zhaoxin, whose `#MC` is broadcast unless
/// `MCG_STATUS.LMCES` says otherwise (`do_machine_check`'s `lmce`).
pub(crate) static LMCES_VENDOR: AtomicBool = AtomicBool::new(false);
/// `cpu_vfm` + stepping of the boot CPU, for the Skylake-X severity row.
pub(crate) static VFM: AtomicU32 = AtomicU32::new(0);
/// The CPU advertises `CR4.MCE` (CPUID 1 EDX bit 7): NARF takes `#MC`, so
/// bank setup is Linux's.
static LINUX_BANK_SETUP: AtomicBool = AtomicBool::new(false);
static GLOBAL_DONE: AtomicU8 = AtomicU8::new(0);
/// Bumped by [`restart`] and the CE switches, so a poller re-arms.
static GENERATION: AtomicU64 = AtomicU64::new(0);
static POLLS: AtomicU64 = AtomicU64::new(0);

/// `check_interval`, seconds (an `unsigned long` in Linux).
pub fn check_interval() -> u64 {
    CHECK_INTERVAL.load(Ordering::Relaxed)
}

/// `store_int_with_restart`: store, and [`restart`] when it changed.
pub fn set_check_interval(secs: u64) {
    if CHECK_INTERVAL.swap(secs, Ordering::Relaxed) != secs {
        restart();
    }
}

/// `mca_cfg.monarch_timeout`, microseconds. -1 until [`init`] applies the
/// vendor default (1 s on Intel Core and later, otherwise 0).
pub fn monarch_timeout() -> i32 {
    MONARCH_TIMEOUT.load(Ordering::Relaxed)
}

/// LINUX-GAP: stored only; NARF's `#MC` path (frame/) does no monarch
/// rendezvous for it to bound.
pub fn set_monarch_timeout(us: i32) {
    MONARCH_TIMEOUT.store(us, Ordering::Relaxed);
}

/// `mca_cfg.dont_log_ce`: corrected errors without a usable address are
/// cleared without being logged.
pub fn dont_log_ce() -> bool {
    DONT_LOG_CE.load(Ordering::Relaxed)
}

pub fn set_dont_log_ce(v: bool) {
    DONT_LOG_CE.store(v, Ordering::Relaxed);
}

/// `mca_cfg.print_all`: the default notifier prints every record, not only
/// those no decoder handled.
pub fn print_all() -> bool {
    PRINT_ALL.load(Ordering::Relaxed)
}

pub fn set_print_all(v: bool) {
    PRINT_ALL.store(v, Ordering::Relaxed);
}

/// `mca_cfg.ignore_ce`: no corrected-error polling.
pub fn ignore_ce() -> bool {
    IGNORE_CE.load(Ordering::Relaxed)
}

/// `set_ignore_ce`: turning it off restarts every CPU's poll interval.
pub fn set_ignore_ce(v: bool) {
    if IGNORE_CE.swap(v, Ordering::Relaxed) != v {
        if !v {
            for b in BANKS.iter() {
                b.next_interval_ms
                    .store(check_interval().saturating_mul(1000), Ordering::Relaxed);
            }
        }
        GENERATION.fetch_add(1, Ordering::Release);
    }
}

/// `mca_cfg.cmci_disabled`.
pub fn cmci_disabled() -> bool {
    CMCI_DISABLED.load(Ordering::Relaxed)
}

/// LINUX-GAP: stored only; NARF routes no CMCI vector (see the module doc).
pub fn set_cmci_disabled(v: bool) {
    CMCI_DISABLED.store(v, Ordering::Relaxed);
}

/// Bumped whenever poll intervals restart.
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

/// Polls run so far (Linux's `MCE_POLL` irq stat).
pub fn polls() -> u64 {
    POLLS.load(Ordering::Relaxed)
}

/// `mce_flags.smca`.
pub fn smca() -> bool {
    SMCA.load(Ordering::Relaxed)
}

// ── Register access (hardware, or the test bank set) ───────────────────

/// A fake bank set for smokes: [`fake_enable`] routes `MCG_CAP`,
/// `MCG_STATUS` and every bank register to it on all CPUs. Lock-free, so
/// a poll in interrupt context can read it.
#[derive(Debug)]
pub struct FakeBanks {
    pub count: AtomicU8,
    pub ctl: [AtomicU64; 8],
    pub status: [AtomicU64; 8],
    pub addr: [AtomicU64; 8],
    pub misc: [AtomicU64; 8],
    /// `MCG_STATUS`.
    pub mcgstatus: AtomicU64,
    /// `MCi_CTL` writes the fake took.
    pub ctl_writes: AtomicU32,
}

static FAKE: FakeBanks = FakeBanks {
    count: AtomicU8::new(0),
    ctl: [const { AtomicU64::new(0) }; 8],
    status: [const { AtomicU64::new(0) }; 8],
    addr: [const { AtomicU64::new(0) }; 8],
    misc: [const { AtomicU64::new(0) }; 8],
    mcgstatus: AtomicU64::new(0),
    ctl_writes: AtomicU32::new(0),
};
pub(crate) static FAKE_ON: AtomicBool = AtomicBool::new(false);
static FAKE_CPU: AtomicU32 = AtomicU32::new(0);

/// The test bank set.
pub fn fake() -> &'static FakeBanks {
    &FAKE
}

/// Route bank access to [`fake`] (`count` legacy Intel-style banks, SER and
/// SMCA off) on `cpu`, give every other CPU no banks, and set them all up
/// again. A poller should leave the CPUs alone meanwhile ([`fake_active`]).
pub fn fake_enable(count: u8, cpu: u32) {
    let count = count.min(8);
    FAKE.count.store(count, Ordering::Relaxed);
    for i in 0..8 {
        FAKE.ctl[i].store(0, Ordering::Relaxed);
        FAKE.status[i].store(0, Ordering::Relaxed);
        FAKE.addr[i].store(0, Ordering::Relaxed);
        FAKE.misc[i].store(0, Ordering::Relaxed);
    }
    FAKE.mcgstatus.store(0, Ordering::Relaxed);
    FAKE.ctl_writes.store(0, Ordering::Relaxed);
    FAKE_CPU.store(cpu, Ordering::Relaxed);
    FAKE_ON.store(true, Ordering::Release);
    SER.store(false, Ordering::Relaxed);
    SMCA.store(false, Ordering::Relaxed);
    for b in BANKS.iter() {
        b.ready.store(false, Ordering::Relaxed);
    }
    restart();
}

/// Back to the hardware banks; every CPU is set up again.
pub fn fake_disable() {
    FAKE_ON.store(false, Ordering::Release);
    GLOBAL_DONE.store(0, Ordering::Relaxed);
    for b in BANKS.iter() {
        b.ready.store(false, Ordering::Relaxed);
    }
    init();
}

/// A fake bank set is installed.
pub fn fake_active() -> bool {
    FAKE_ON.load(Ordering::Acquire)
}

fn on_fake_cpu() -> bool {
    narf_lib::percpu::current_cpu() == FAKE_CPU.load(Ordering::Relaxed) as usize
}

fn fake_reg(msr: u32) -> Option<(usize, u32)> {
    let n = msr.checked_sub(0x400)?;
    let (bank, reg) = ((n / 4) as usize, n % 4);
    (bank < FAKE.count.load(Ordering::Relaxed) as usize).then_some((bank, reg))
}

pub(crate) fn rd(msr: u32) -> Option<u64> {
    if FAKE_ON.load(Ordering::Acquire) {
        if !on_fake_cpu() {
            return (msr == MSR_MCG_CAP || msr == MSR_MCG_STATUS).then_some(0);
        }
        return match msr {
            MSR_MCG_CAP => Some(u64::from(FAKE.count.load(Ordering::Relaxed))),
            MSR_MCG_STATUS => Some(FAKE.mcgstatus.load(Ordering::Relaxed)),
            _ => fake_reg(msr).map(|(b, r)| match r {
                0 => FAKE.ctl[b].load(Ordering::Relaxed),
                1 => FAKE.status[b].load(Ordering::Relaxed),
                2 => FAKE.addr[b].load(Ordering::Relaxed),
                _ => FAKE.misc[b].load(Ordering::Relaxed),
            }),
        };
    }
    rdmsr_or_gp_nested(msr).ok()
}

pub(crate) fn wr(msr: u32, v: u64) -> bool {
    if FAKE_ON.load(Ordering::Acquire) {
        if !on_fake_cpu() {
            return false;
        }
        if msr == MSR_MCG_STATUS {
            FAKE.mcgstatus.store(v, Ordering::Relaxed);
            return true;
        }
        let Some((b, r)) = fake_reg(msr) else {
            return msr == MSR_MCG_CTL;
        };
        match r {
            0 => {
                FAKE.ctl[b].store(v, Ordering::Relaxed);
                FAKE.ctl_writes.fetch_add(1, Ordering::Relaxed);
            }
            1 => FAKE.status[b].store(v, Ordering::Relaxed),
            2 => FAKE.addr[b].store(v, Ordering::Relaxed),
            _ => FAKE.misc[b].store(v, Ordering::Relaxed),
        }
        return true;
    }
    wrmsr_or_gp_nested(msr, v).is_ok()
}

/// `mca_msr_reg(bank, reg)`; `reg` is 0 CTL, 1 STATUS, 2 ADDR, 3 MISC.
pub(crate) fn bank_reg(bank: usize, reg: u32) -> u32 {
    if SMCA.load(Ordering::Relaxed) && !FAKE_ON.load(Ordering::Relaxed) {
        smca::bank_reg(bank as u8, reg)
    } else {
        0x400 + 4 * bank as u32 + reg
    }
}

// ── Per-CPU banks (`mce_banks_array`) ──────────────────────────────────

pub(crate) struct CpuBanks {
    pub(crate) ready: AtomicBool,
    pub(crate) num: AtomicU8,
    /// Banks whose `b->init` is set.
    init: AtomicU64,
    /// SMCA banks whose `MCA_CONFIG` reports `PADDRV`.
    paddrv: AtomicU64,
    pub(crate) ctl: [AtomicU64; MAX_NR_BANKS],
    /// `mce_next_interval`, milliseconds.
    next_interval_ms: AtomicU64,
}

pub(crate) static BANKS: [CpuBanks; MAX_CPUS] = [const {
    CpuBanks {
        ready: AtomicBool::new(false),
        num: AtomicU8::new(0),
        init: AtomicU64::new(0),
        paddrv: AtomicU64::new(0),
        ctl: [const { AtomicU64::new(u64::MAX) }; MAX_NR_BANKS],
        next_interval_ms: AtomicU64::new(INITIAL_CHECK_INTERVAL * 1000),
    }
}; MAX_CPUS];

fn bank_paddrv(cpu: u32, bank: u8) -> bool {
    BANKS
        .get(cpu as usize)
        .is_some_and(|b| b.paddrv.load(Ordering::Relaxed) & (1u64 << (bank & 63)) != 0)
}

/// Why a `bank<N>` access failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BankError {
    /// `bank >= mce_num_banks` (`-EINVAL`).
    Invalid,
    /// `!b->init` (`-ENODEV`).
    NoDevice,
}

/// `mce_num_banks` of `cpu`; 0 before the CPU was set up.
pub fn num_banks(cpu: usize) -> usize {
    BANKS.get(cpu).map_or(0, |b| {
        if b.ready.load(Ordering::Acquire) {
            usize::from(b.num.load(Ordering::Relaxed))
        } else {
            0
        }
    })
}

/// `show_bank`'s value: `b->ctl`.
pub fn bank_ctl(cpu: usize, bank: usize) -> Result<u64, BankError> {
    if bank >= num_banks(cpu) {
        return Err(BankError::Invalid);
    }
    let b = &BANKS[cpu];
    if b.init.load(Ordering::Relaxed) & (1u64 << bank) == 0 {
        return Err(BankError::NoDevice);
    }
    Ok(b.ctl[bank].load(Ordering::Relaxed))
}

/// `set_bank`: store `b->ctl`, then [`restart`] programs it.
pub fn set_bank_ctl(cpu: usize, bank: usize, v: u64) -> Result<(), BankError> {
    bank_ctl(cpu, bank)?;
    BANKS[cpu].ctl[bank].store(v, Ordering::Relaxed);
    restart();
    Ok(())
}

// ── Setup ──────────────────────────────────────────────────────────────

/// Global setup (`mcheck_init` + `__mcheck_cpu_apply_quirks`' config part),
/// then every online CPU's banks ([`restart`]). Runs once; a CPU that comes
/// online later is set up by its first [`poll_cpu`].
pub fn init() {
    if !is_supported() {
        return;
    }
    if GLOBAL_DONE.swap(1, Ordering::AcqRel) != 0 {
        return;
    }
    {
        let id = ident::read();
        let amd = matches!(id.vendor, Vendor::Amd | Vendor::Hygon);
        AMD.store(amd, Ordering::Relaxed);
        if !FAKE_ON.load(Ordering::Relaxed) {
            SMCA.store(amd && smca::supported(), Ordering::Relaxed);
        }
        // `intel_apply_global_quirks` / `mce_centaur_feature_init` /
        // `zhaoxin_apply_global_quirks`: broadcast MCEs, 1 s monarch timeout.
        let broadcast = match id.vendor {
            Vendor::Intel => id.family > 6 || (id.family == 6 && id.model >= 0x0E),
            Vendor::Zhaoxin => id.family > 6 || id.model == 0x19 || id.model == 0x1f,
            Vendor::Centaur => id.family > 6 || (id.family == 6 && id.model == 0xf),
            _ => false,
        };
        if MONARCH_TIMEOUT.load(Ordering::Relaxed) < 0 {
            MONARCH_TIMEOUT.store(if broadcast { 1_000_000 } else { 0 }, Ordering::Relaxed);
        }
        // `__mcheck_cpu_init_early` (CPUID 0x80000007 EBX: overflow_recov
        // bit 0, succor bit 1) and `amd_apply_global_quirks` /
        // `intel_apply_global_quirks`' severity flags.
        // SAFETY: CPUID leaf 0x80000000 is always defined on x86_64.
        let max_ext = unsafe { crate::x86_64::cpuid::cpuid(0x8000_0000, 0).0 };
        let ebx = if max_ext >= 0x8000_0007 {
            // SAFETY: the leaf is within the reported extended range.
            unsafe { crate::x86_64::cpuid::cpuid(0x8000_0007, 0).1 }
        } else {
            0
        };
        OVERFLOW_RECOV.store(
            ebx & 1 != 0 || (amd && id.family == 0x15 && id.model <= 0xf),
            Ordering::Relaxed,
        );
        SUCCOR.store(ebx & 2 != 0, Ordering::Relaxed);
        ZEN_IFU_QUIRK.store(amd && (0x17..=0x1A).contains(&id.family), Ordering::Relaxed);
        // INTEL_SANDYBRIDGE_X.
        SNB_IFU_QUIRK.store(
            id.vendor == Vendor::Intel && id.family == 6 && id.model == 0x2D,
            Ordering::Relaxed,
        );
        let vfm = if id.vendor == Vendor::Intel {
            (u32::from(id.family) << 16) | (u32::from(id.model) << 8) | u32::from(id.stepping)
        } else {
            0
        };
        VFM.store(vfm, Ordering::Relaxed);
        LMCES_VENDOR.store(
            matches!(id.vendor, Vendor::Intel | Vendor::Zhaoxin),
            Ordering::Relaxed,
        );
        // CPUID 1 EDX bit 7: the CPU has `CR4.MCE`, which every CPU sets
        // once its banks are programmed (`cpu_restart_ipi`).
        LINUX_BANK_SETUP.store(mce_available(), Ordering::Relaxed);
    }
    restart();
}

/// `mce_available`: `X86_FEATURE_MCE` and `X86_FEATURE_MCA`.
fn mce_available() -> bool {
    // SAFETY: CPUID leaf 1 is always defined.
    let edx = unsafe { crate::x86_64::cpuid::cpuid(1, 0).3 };
    edx & (1 << 7) != 0 && is_supported()
}

/// `cr4_set_bits(X86_CR4_MCE)`: from here this CPU takes a machine check as
/// `#MC` instead of shutting down. Runs on the CPU, interrupts masked.
fn enable_mce_exception() {
    const CR4_MCE: u64 = 1 << 6;
    // SAFETY: CPL 0 with interrupts masked (a cross-CPU call's target), so
    // nothing else on this CPU rewrites CR4 between the read and the write;
    // CR4.MCE exists when CPUID reports MCE (`mce_available`), and the IDT's
    // vector 18 (its own IST stack) is installed before any initcall runs.
    unsafe {
        let cr4 = crate::x86_64::cr::read_cr4();
        if cr4 & CR4_MCE == 0 {
            crate::x86_64::cr::write_cr4(cr4 | CR4_MCE);
        }
    }
}

/// `mce_restart`: on every online CPU, log what the banks hold (Linux's
/// bootlog poll), program the banks again and restart the poll interval.
pub fn restart() {
    if GLOBAL_DONE.load(Ordering::Acquire) == 0 {
        init();
        return;
    }
    let mut buf = PollBuf::new();
    for cpu in 0..MAX_CPUS as u32 {
        if !narf_lib::smp::is_online(cpu) {
            continue;
        }
        buf.n = 0;
        let arg = &mut buf as *mut PollBuf as u64;
        if narf_lib::smp_call::call_on_cpu(cpu, cpu_restart_ipi, arg).is_ok() {
            for rec in &buf.recs[..buf.n] {
                process(rec);
            }
        }
    }
    GENERATION.fetch_add(1, Ordering::Release);
}

fn bank_setup_linux() -> bool {
    LINUX_BANK_SETUP.load(Ordering::Relaxed) || FAKE_ON.load(Ordering::Relaxed)
}

/// `__mcheck_cpu_cap_init` + `__mcheck_cpu_mce_banks_init` on this CPU.
fn cpu_setup(b: &CpuBanks) -> bool {
    let Some(cap) = rd(MSR_MCG_CAP) else {
        return false;
    };
    let n = ((cap & 0xff) as usize).min(MAX_NR_BANKS);
    if !FAKE_ON.load(Ordering::Relaxed) {
        SER.store(cap & MCG_SER_P != 0, Ordering::Relaxed);
    }
    b.num.store(n as u8, Ordering::Relaxed);
    let linux = bank_setup_linux();
    let smca = SMCA.load(Ordering::Relaxed) && !FAKE_ON.load(Ordering::Relaxed);
    let mut init = 0u64;
    let mut paddrv = 0u64;
    for i in 0..n {
        // Linux: every bank starts `ctl = -1, init = true`. Without CR4.MCE
        // the bank keeps firmware's control value instead.
        let ctl = if linux {
            Some(u64::MAX)
        } else {
            rd(bank_reg(i, 0))
        };
        if let Some(ctl) = ctl {
            b.ctl[i].store(ctl, Ordering::Relaxed);
            init |= 1u64 << i;
        }
        if smca
            && rd(smca::bank_reg(i as u8, smca::REG_CONFIG)).unwrap_or(0) & MCI_CONFIG_PADDRV != 0
        {
            paddrv |= 1u64 << i;
        }
    }
    b.init.store(init, Ordering::Relaxed);
    b.paddrv.store(paddrv, Ordering::Relaxed);
    b.ready.store(true, Ordering::Release);
    true
}

/// `mce_cpu_restart`: set the CPU up if it is new, then
/// `__mcheck_cpu_init_generic` and `__mcheck_cpu_init_prepare_banks`
/// (bootlog poll, each bank's control written, status cleared and control
/// read back) and the interval reset of `__mcheck_cpu_init_timer`.
fn cpu_restart_ipi(arg: u64) -> u64 {
    let cpu = narf_lib::percpu::current_cpu();
    let b = &BANKS[cpu];
    if !b.ready.load(Ordering::Acquire) && !cpu_setup(b) {
        return 0;
    }
    // SAFETY: `arg` is the caller's `PollBuf`, which it keeps alive and
    // untouched until `call_on_cpu` returns (a claimed call is always
    // waited for).
    let buf = unsafe { &mut *(arg as *mut PollBuf) };
    poll_banks(cpu, b, MCP_UC, buf);
    b.next_interval_ms
        .store(check_interval().saturating_mul(1000), Ordering::Relaxed);
    program_banks(b);
    if LINUX_BANK_SETUP.load(Ordering::Relaxed) && !FAKE_ON.load(Ordering::Relaxed) {
        enable_mce_exception();
    }
    1
}

fn program_banks(b: &CpuBanks) {
    let linux = bank_setup_linux();
    if linux && rd(MSR_MCG_CAP).unwrap_or(0) & MCG_CTL_P != 0 {
        wr(MSR_MCG_CTL, u64::MAX);
    }
    let n = usize::from(b.num.load(Ordering::Relaxed));
    let mut init = b.init.load(Ordering::Relaxed);
    for i in 0..n {
        if init & (1u64 << i) == 0 {
            continue;
        }
        wr(bank_reg(i, 0), b.ctl[i].load(Ordering::Relaxed));
        wr(bank_reg(i, 1), 0);
        // `b->init = !!msrval`.
        if linux && rd(bank_reg(i, 0)).unwrap_or(0) == 0 {
            init &= !(1u64 << i);
        }
    }
    b.init.store(init, Ordering::Relaxed);
}

// ── Polling (`machine_check_poll`) ─────────────────────────────────────

/// The records one poll returns.
#[derive(Debug)]
pub struct PollBuf {
    pub n: usize,
    pub recs: [McRecord; POLL_RECORDS],
}

impl PollBuf {
    pub const fn new() -> Self {
        Self {
            n: 0,
            recs: [McRecord::ZERO; POLL_RECORDS],
        }
    }
}

impl Default for PollBuf {
    fn default() -> Self {
        Self::new()
    }
}

fn poll_ipi(arg: u64) -> u64 {
    let cpu = narf_lib::percpu::current_cpu();
    let b = &BANKS[cpu];
    if !b.ready.load(Ordering::Acquire) {
        // A CPU that came online after `init`: set it up as `restart` does.
        return cpu_restart_ipi(arg);
    }
    // SAFETY: as in `cpu_restart_ipi`.
    let buf = unsafe { &mut *(arg as *mut PollBuf) };
    poll_banks(cpu, b, 0, buf);
    1
}

/// `should_log_poll_error`; may switch `status` to `MCA_DESTAT`.
fn should_log(flags: u32, bank: usize, rec: &mut McRecord) -> bool {
    if rec.smca {
        if rec.status & MCI_STATUS_VAL != 0 {
            return true;
        }
        rec.status = rd(smca::bank_reg(bank as u8, smca::REG_DESTAT)).unwrap_or(0);
        if rec.status & MCI_STATUS_VAL != 0 && rec.status & MCI_STATUS_DEFERRED != 0 {
            rec.kflags |= MCE_CHECK_DFR_REGS;
            return true;
        }
        return false;
    }
    if rec.status & MCI_STATUS_VAL == 0 {
        return false;
    }
    if flags & MCP_UC != 0 || rec.status & MCI_STATUS_UC == 0 {
        return true;
    }
    if SER.load(Ordering::Relaxed) {
        // `ser_should_log_poll_error`: speculative, or UCNA.
        return rec.status & MCI_STATUS_EN == 0
            || (rec.status & MCI_STATUS_PCC == 0 && rec.status & MCI_STATUS_S == 0);
    }
    false
}

/// `mce_read_aux`.
pub(crate) fn read_aux(bank: usize, rec: &mut McRecord) {
    if rec.status & MCI_STATUS_MISCV != 0 {
        rec.misc = rd(bank_reg(bank, 3)).unwrap_or(0);
    }
    if rec.status & MCI_STATUS_ADDRV != 0 {
        rec.addr = if rec.kflags & MCE_CHECK_DFR_REGS != 0 {
            // `MSR_AMD64_SMCA_MCx_DEADDR`.
            rd(smca::bank_reg(bank as u8, 0x9)).unwrap_or(0)
        } else {
            rd(bank_reg(bank, 2)).unwrap_or(0)
        };
        if SER.load(Ordering::Relaxed) && rec.status & MCI_STATUS_MISCV != 0 {
            let shift = (rec.misc & 0x3f) as u32;
            if shift < 64 {
                rec.addr = (rec.addr >> shift) << shift;
            }
        }
        // `smca_extract_err_addr`: bits [55:0] of the address, the low
        // `AddrLsb` bits (MCA_ADDR[61:56]) masked.
        if rec.smca {
            let lsb = ((rec.addr >> 56) & 0x3f) as u32;
            rec.addr &= 0x00FF_FFFF_FFFF_FFFF;
            if lsb < 56 {
                rec.addr &= !((1u64 << lsb) - 1);
            }
        }
    }
    if rec.smca {
        rec.ipid = rd(smca::bank_reg(bank as u8, smca::REG_IPID)).unwrap_or(0);
        if rec.status & MCI_STATUS_SYNDV != 0 {
            rec.synd = rd(smca::bank_reg(bank as u8, smca::REG_SYND)).unwrap_or(0);
        }
    }
}

/// `clear_bank` (`amd_clear_bank` on AMD).
fn clear_bank(bank: usize, rec: &McRecord) {
    if rec.smca {
        if rec.status & MCI_STATUS_DEFERRED != 0 {
            wr(smca::bank_reg(bank as u8, smca::REG_DESTAT), 0);
        }
        if rec.kflags & MCE_CHECK_DFR_REGS != 0 {
            return;
        }
    }
    wr(bank_reg(bank, 1), 0);
}

fn poll_banks(cpu: usize, b: &CpuBanks, flags: u32, buf: &mut PollBuf) {
    POLLS.fetch_add(1, Ordering::Relaxed);
    let mcgstatus = rd(MSR_MCG_STATUS).unwrap_or(0);
    let smca = SMCA.load(Ordering::Relaxed) && !FAKE_ON.load(Ordering::Relaxed);
    let n = usize::from(b.num.load(Ordering::Relaxed));
    for i in 0..n {
        if b.ctl[i].load(Ordering::Relaxed) == 0 {
            continue;
        }
        if buf.n == POLL_RECORDS {
            break;
        }
        let mut rec = McRecord {
            cpu: cpu as u32,
            bank: i as u8,
            status: rd(bank_reg(i, 1)).unwrap_or(0),
            mcgstatus,
            amd: AMD.load(Ordering::Relaxed) && !FAKE_ON.load(Ordering::Relaxed),
            smca,
            ..McRecord::default()
        };
        if !should_log(flags, i, &mut rec) {
            continue;
        }
        read_aux(i, &mut rec);
        if !DONT_LOG_CE.load(Ordering::Relaxed) || rec.usable_address() {
            buf.recs[buf.n] = rec;
            buf.n += 1;
        }
        clear_bank(i, &rec);
    }
}

/// Poll `cpu`'s banks (`mce_timer_fn`), hand what it logged to the
/// decoders, and step its interval: halved (to 10 ms) after an error,
/// doubled up to `check_interval` otherwise. Returns the records logged
/// and the next interval in milliseconds; an interval of 0 means polling
/// is off (`ignore_ce`, or `check_interval` 0).
pub fn poll_cpu(cpu: u32) -> (usize, u64) {
    let Some(b) = BANKS.get(cpu as usize) else {
        return (0, 0);
    };
    let mut buf = PollBuf::new();
    let arg = &mut buf as *mut PollBuf as u64;
    if narf_lib::smp_call::call_on_cpu(cpu, poll_ipi, arg).is_err() {
        return (0, b.next_interval_ms.load(Ordering::Relaxed));
    }
    for rec in &buf.recs[..buf.n] {
        process(rec);
    }
    let iv = b.next_interval_ms.load(Ordering::Relaxed);
    let iv = if buf.n > 0 {
        (iv / 2).max(10)
    } else {
        iv.saturating_mul(2)
            .min(check_interval().saturating_mul(1000))
    };
    if ignore_ce() || iv == 0 {
        return (buf.n, 0);
    }
    b.next_interval_ms.store(iv, Ordering::Relaxed);
    (buf.n, iv)
}

/// `cpu`'s current poll interval (`mce_next_interval`), milliseconds; 0
/// when polling is off.
pub fn next_interval_ms(cpu: u32) -> u64 {
    if ignore_ce() {
        return 0;
    }
    BANKS
        .get(cpu as usize)
        .map_or(0, |b| b.next_interval_ms.load(Ordering::Relaxed))
}

// ── Decoder chain (`mce_register_decode_chain`) ────────────────────────

/// A decoder: returns `true` when it handled the record (Linux's
/// `MCE_HANDLED_*` kflags).
pub type Decoder = fn(&McRecord) -> bool;
/// The default notifier (`mce_default_notifier`): told whether a decoder
/// handled the record.
pub type DefaultNotifier = fn(&McRecord, bool);

static DECODERS: [AtomicUsize; 8] = [const { AtomicUsize::new(0) }; 8];
static DEFAULT_NOTIFIER: AtomicUsize = AtomicUsize::new(0);
static LOGGED: AtomicU64 = AtomicU64::new(0);

/// Add `f` to the chain; `false` when it is full.
pub fn register_decoder(f: Decoder) -> bool {
    let p = f as usize;
    if DECODERS.iter().any(|d| d.load(Ordering::Acquire) == p) {
        return true;
    }
    DECODERS.iter().any(|d| {
        d.compare_exchange(0, p, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    })
}

pub fn unregister_decoder(f: Decoder) {
    let p = f as usize;
    for d in &DECODERS {
        let _ = d.compare_exchange(p, 0, Ordering::AcqRel, Ordering::Relaxed);
    }
}

pub fn set_default_notifier(f: DefaultNotifier) {
    DEFAULT_NOTIFIER.store(f as usize, Ordering::Release);
}

/// Records handed to the chain so far.
pub fn logged() -> u64 {
    LOGGED.load(Ordering::Relaxed)
}

/// Records logged before [`late_init`], when the decoders are not all
/// registered yet (Linux keeps them in the gen pool until
/// `mcheck_late_init`).
static EARLY: narf_lib::sync::IrqSafeSpinLock<([McRecord; POLL_RECORDS], usize)> =
    narf_lib::sync::IrqSafeSpinLock::new((PollBuf::new().recs, 0));
static LATE: AtomicBool = AtomicBool::new(false);

/// `mcheck_late_init`: from now on records go straight to the chain; the
/// ones queued before are processed now.
pub fn late_init() {
    LATE.store(true, Ordering::Release);
    let (recs, n) = {
        let mut q = EARLY.lock();
        let n = q.1;
        q.1 = 0;
        (q.0, n)
    };
    for rec in &recs[..n] {
        dispatch(rec);
    }
}

/// `mce_log` + `mce_gen_pool_process`: run the chain over `rec` (task
/// context).
pub fn process(rec: &McRecord) {
    LOGGED.fetch_add(1, Ordering::Relaxed);
    if !LATE.load(Ordering::Acquire) {
        let mut q = EARLY.lock();
        if !LATE.load(Ordering::Acquire) {
            let n = q.1;
            if n < POLL_RECORDS {
                q.0[n] = *rec;
                q.1 = n + 1;
            }
            return;
        }
    }
    dispatch(rec);
}

fn dispatch(rec: &McRecord) {
    let mut handled = false;
    for d in &DECODERS {
        let p = d.load(Ordering::Acquire);
        if p != 0 {
            // SAFETY: only `register_decoder` stores here, from a `Decoder`.
            let f: Decoder = unsafe { core::mem::transmute::<usize, Decoder>(p) };
            handled |= f(rec);
        }
    }
    let p = DEFAULT_NOTIFIER.load(Ordering::Acquire);
    if p != 0 {
        // SAFETY: only `set_default_notifier` stores here, from a
        // `DefaultNotifier`.
        let f: DefaultNotifier = unsafe { core::mem::transmute::<usize, DefaultNotifier>(p) };
        f(rec, handled);
    }
}

// ── Smokes ─────────────────────────────────────────────────────────────

static CAPTURED: narf_lib::sync::IrqSafeSpinLock<([McRecord; 4], usize)> =
    narf_lib::sync::IrqSafeSpinLock::new(([McRecord::ZERO; 4], 0));

fn capture(rec: &McRecord) -> bool {
    let mut c = CAPTURED.lock();
    let n = c.1;
    if n < 4 {
        c.0[n] = *rec;
        c.1 = n + 1;
    }
    true
}

fn fake_poll_checks(cpu: u32) -> Result<(), &'static str> {
    let c = cpu as usize;
    if num_banks(c) != 3 {
        return Err("fake MCG_CAP count not taken");
    }
    // Linux bank setup: ctl all-ones written and read back.
    if bank_ctl(c, 0) != Ok(u64::MAX) || FAKE.ctl[2].load(Ordering::Relaxed) != u64::MAX {
        return Err("bank control not programmed to all-ones");
    }
    if bank_ctl(c, 3) != Err(BankError::Invalid) {
        return Err("bank past MCG_CAP.Count is not EINVAL");
    }
    // A corrected error with a physical address in bank 1.
    let ce = MCI_STATUS_VAL | MCI_STATUS_EN | MCI_STATUS_ADDRV | MCI_STATUS_MISCV | 0x009f;
    FAKE.status[1].store(ce, Ordering::Relaxed);
    FAKE.addr[1].store(0x1234_5678, Ordering::Relaxed);
    FAKE.misc[1].store((2 << 6) | 6, Ordering::Relaxed);
    // An uncorrected one in bank 2 a regular poll leaves alone.
    let uc = MCI_STATUS_VAL | MCI_STATUS_UC | MCI_STATUS_EN | MCI_STATUS_PCC;
    FAKE.status[2].store(uc, Ordering::Relaxed);
    CAPTURED.lock().1 = 0;
    let iv0 = next_interval_ms(cpu);
    let (n, iv) = poll_cpu(cpu);
    if n != 1 {
        return Err("poll did not log exactly the corrected error");
    }
    let (rec, seen) = {
        let g = CAPTURED.lock();
        (g.0[0], g.1)
    };
    if seen != 1 || rec.bank != 1 || rec.status != ce || rec.addr != 0x1234_5678 || rec.cpu != cpu {
        return Err("decoder saw a different record");
    }
    if !rec.usable_address() || !rec.is_correctable() {
        return Err("record address/correctable decode wrong");
    }
    if FAKE.status[1].load(Ordering::Relaxed) != 0 || FAKE.status[2].load(Ordering::Relaxed) != uc {
        return Err("poll cleared the wrong banks");
    }
    if iv != (iv0 / 2).max(10) {
        return Err("interval not halved after an error");
    }
    let (n, iv2) = poll_cpu(cpu);
    if n != 0 || iv2 != (iv * 2).min(check_interval() * 1000) {
        return Err("quiet poll did not double the interval");
    }
    // `dont_log_ce`: a CE without a usable address is cleared, not logged.
    set_dont_log_ce(true);
    FAKE.status[0].store(MCI_STATUS_VAL | MCI_STATUS_EN | 0x0005, Ordering::Relaxed);
    let (n, _) = poll_cpu(cpu);
    set_dont_log_ce(false);
    if n != 0 || FAKE.status[0].load(Ordering::Relaxed) != 0 {
        return Err("dont_log_ce did not drop the address-less error");
    }
    // `set_bank`: the value is programmed; 0 stops polling the bank.
    let writes = FAKE.ctl_writes.load(Ordering::Relaxed);
    if set_bank_ctl(c, 1, 0).is_err()
        || FAKE.ctl[1].load(Ordering::Relaxed) != 0
        || FAKE.ctl_writes.load(Ordering::Relaxed) == writes
    {
        return Err("bank control write not programmed");
    }
    // Read back 0: Linux marks the bank uninitialised (ENODEV).
    if bank_ctl(c, 1) != Err(BankError::NoDevice) {
        return Err("bank reading back 0 is not ENODEV");
    }
    // The restart's bootlog poll logged the latched UC error (MCP_UC).
    let g = CAPTURED.lock();
    if !g.0[..g.1].iter().any(|r| r.bank == 2 && r.status == uc) {
        return Err("restart did not log the latched uncorrected error");
    }
    Ok(())
}

fn smoke_mce_fake_bank_poll() -> narf_kernel_test::TestResult {
    use narf_kernel_test::TestResult;
    if !is_supported() {
        return TestResult::Skip("MCA not advertised");
    }
    if !LATE.load(Ordering::Acquire) {
        late_init();
    }
    let saved_iv = check_interval();
    register_decoder(capture);
    let cpu = narf_lib::percpu::current_cpu() as u32;
    fake_enable(3, cpu);
    let r = fake_poll_checks(cpu);
    unregister_decoder(capture);
    fake_disable();
    CHECK_INTERVAL.store(saved_iv, Ordering::Relaxed);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("arch/mce", smoke_mce_fake_bank_poll);

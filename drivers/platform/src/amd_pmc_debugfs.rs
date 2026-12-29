// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/debug/amd_pmc` (Linux 7.4-rc6
//! `drivers/platform/x86/amd/pmc/pmc.c::amd_pmc_dbgfs_register`), created
//! when the PMC binds:
//!
//! - `smu_fw_info` (0644, `smu_fw_info_show`): the SMU metrics table —
//!   table version, hint count, the last S0i3 status, the times to, in and
//!   out of S0i3 — then, for each IP block PMFW reports as a constraint
//!   (`active_ips`), the time its condition was not met. Reading it sets
//!   SMU logging up the first time, as `get_metrics_table` does; -EINVAL
//!   when the table cannot be read (Picasso has none).
//! - `s0ix_stats` (0644, `s0ix_stats_show`): the FCH S0i3 entry and exit
//!   timestamps and the residency between them (48 MHz ticks → µs).
//! - `amd_pmc_idlemask` (0644, `amd_pmc_idlemask_show`), on a CPU with an
//!   idle-mask scratch register: `SMU idlemask : 0x<mask>`.
//! - `stb_read` (0644), with `amd_pmc.enable_stb`: the smart trace buffer
//!   (`amd_pmc_stb.rs`).
//! - `stb_read_previous_boot` (0644), on a machine whose MP2 keeps that buffer
//!   over a reset (`amd_pmc_mp2.rs`).
//!
//! Every read is a live mailbox, metrics-table or FCH register read;
//! nothing is cached but the mappings. `smu_fw_info` and `amd_pmc_idlemask`
//! take `pmc.lock` as Linux's do (`amd_pmc_send_cmd`'s mutex): the read
//! sleeps until the lock is free (also for a suspend-to-idle's whole
//! duration, which holds it) and in each mailbox wait. None of the files
//! takes a write (Linux's fops have no `.write`).

use alloc::boxed::Box;
use alloc::string::String;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_filesystem::debugfs::{DebugDir, DebugFile};
use narf_filesystem::{FsError, FsFuture};

use super::stb::{self, Cpu, Source};
use super::{cpu_id, metrics, Mailbox, PmcError, State, PMC};

/// `FCH_BASE_PHY_ADDR_LOW` / `_HIGH` and `FCH_SSC_MAPPING_SIZE`.
const FCH_BASE: u64 = 0xFED8_1100; // linux: FCH_BASE_PHY_ADDR_LOW
const FCH_SSC_MAPPING_SIZE: u64 = 0x800; // linux: FCH_SSC_MAPPING_SIZE
const FCH_S0I3_ENTRY_TIME_L: u64 = 0x30; // linux: FCH_S0I3_ENTRY_TIME_L_OFFSET
const FCH_S0I3_ENTRY_TIME_H: u64 = 0x34; // linux: FCH_S0I3_ENTRY_TIME_H_OFFSET
const FCH_S0I3_EXIT_TIME_L: u64 = 0x38; // linux: FCH_S0I3_EXIT_TIME_L_OFFSET
const FCH_S0I3_EXIT_TIME_H: u64 = 0x3C; // linux: FCH_S0I3_EXIT_TIME_H_OFFSET

// struct smu_metrics offsets (pmc.h; packed).
const TABLE_VERSION: u64 = 0;
const HINT_COUNT: u64 = 4;
const S0I3_LAST_ENTRY_STATUS: u64 = 8;
const TIMEENTERING_S0I3_LASTCAPTURE: u64 = 16;
const TIMETO_RESUME_TO_OS_LASTCAPTURE: u64 = 32;
const TIMEIN_S0I3_LASTCAPTURE: u64 = 48;
const TIMECONDITION_NOTMET_LASTCAPTURE: u64 = 80;
/// `timecondition_notmet_lastcapture[32]`.
const MAX_IPS: usize = 32;

/// `soc15_ip_blk`.
const SOC15_IP_BLK: [&str; 22] = [
    "DISPLAY", "CPU", "GFX", "VDD", "ACP", "VCN", "ISP", "NBIO", "DF", "USB3_0", "USB3_1", "LAPIC",
    "USB3_2", "USB3_3", "USB3_4", "USB4_0", "USB4_1", "MPM", "JPEG", "IPU", "UMSCH", "VPE",
];
/// `soc15_ip_blk_v2` (1Ah model 70h).
const SOC15_IP_BLK_V2: [&str; 25] = [
    "DISPLAY", "CPU", "GFX", "VDD", "VDD_CCX", "ACP", "VCN_0", "VCN_1", "ISP", "NBIO", "DF",
    "USB3_0", "USB3_1", "LAPIC", "USB3_2", "USB4_RT0", "USB4_RT1", "USB4_0", "USB4_1", "MPM",
    "JPEG_0", "JPEG_1", "IPU", "UMSCH", "VPE",
];
/// `soc15_ip_blk_v3` (1Ah M80h).
const SOC15_IP_BLK_V3: [&str; 19] = [
    "VDDCR",
    "VDDCR_LP",
    "LSOCV",
    "DISPLAY",
    "VCN",
    "JPEG",
    "UMSCH",
    "VPE",
    "MPM",
    "NPU",
    "USB_HC0",
    "eUSB_HC0",
    "RT0_ADP_HC1",
    "RT1_ADP_HC1",
    "RT2_ADP_HC2",
    "USB4_RT0",
    "USB4_RT1",
    "USB4-RT2",
    "LAPIC",
];

/// `cpu_info->ips_ptr` and `num_ips` of root complex `cpu` on a CPU of
/// `x86_model` (`amd_pmc_set_cpu_info`'s 1Ah M20H/M60H special case). Entry
/// `i` is the block of constraint bit `i`.
pub(super) fn ip_blocks(cpu: u16, x86_model: u8) -> &'static [&'static str] {
    use cpu_id::*;
    match cpu {
        PCO | CZN | VG | YC | CB => &SOC15_IP_BLK[..12],
        PS => &SOC15_IP_BLK[..21],
        M20H_ROOT | M60H_ROOT if x86_model == 0x70 => &SOC15_IP_BLK_V2,
        M20H_ROOT | M60H_ROOT => &SOC15_IP_BLK,
        M80H_ROOT => &SOC15_IP_BLK_V3,
        _ => &[],
    }
}

/// `boot_cpu_data.x86` and `x86_model`.
pub(super) fn boot_cpu() -> Cpu {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: CPUID leaf 1 exists on every x86_64 CPU.
        let sig = unsafe { core::arch::x86_64::__cpuid(1) }.eax;
        let mut family = (sig >> 8) & 0xf;
        let mut model = (sig >> 4) & 0xf;
        if family >= 0x6 {
            model |= ((sig >> 16) & 0xf) << 4;
        }
        if family == 0xf {
            family += (sig >> 20) & 0xff;
        }
        Cpu {
            family: family as u8,
            model: model as u8,
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Cpu {
            family: 0,
            model: 0,
        }
    }
}

/// The `struct smu_metrics` fields `smu_fw_info_show` prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Table {
    pub table_version: u32,
    pub hint_count: u32,
    pub s0i3_last_entry_status: u32,
    pub timeentering_s0i3_lastcapture: u64,
    pub timein_s0i3_lastcapture: u64,
    pub timeto_resume_to_os_lastcapture: u64,
    pub timecondition_notmet_lastcapture: [u64; MAX_IPS],
}

fn read64(mb: &mut impl Mailbox, offset: u64) -> u64 {
    let lo = mb.table_read32(offset);
    let hi = mb.table_read32(offset + 4);
    (u64::from(hi) << 32) | u64::from(lo)
}

/// `get_metrics_table`: the whole table, setting logging up first if it
/// never was.
pub(super) fn table(mb: &mut impl Mailbox, st: &mut State) -> Result<Table, PmcError> {
    metrics(mb, st)?;
    let mut notmet = [0; MAX_IPS];
    for (i, slot) in notmet.iter_mut().enumerate() {
        *slot = read64(mb, TIMECONDITION_NOTMET_LASTCAPTURE + 8 * i as u64);
    }
    Ok(Table {
        table_version: mb.table_read32(TABLE_VERSION),
        hint_count: mb.table_read32(HINT_COUNT),
        s0i3_last_entry_status: mb.table_read32(S0I3_LAST_ENTRY_STATUS),
        timeentering_s0i3_lastcapture: read64(mb, TIMEENTERING_S0I3_LASTCAPTURE),
        timein_s0i3_lastcapture: read64(mb, TIMEIN_S0I3_LASTCAPTURE),
        timeto_resume_to_os_lastcapture: read64(mb, TIMETO_RESUME_TO_OS_LASTCAPTURE),
        timecondition_notmet_lastcapture: notmet,
    })
}

/// `smu_fw_info_show`'s text (`%d` of the u32s, `%lld` of the u64s, as
/// Linux prints them).
pub(super) fn smu_fw_info_text(t: &Table, ips: &[&str], active_ips: u32) -> String {
    let mut s = String::from("\n=== SMU Statistics ===\n");
    let _ = writeln!(s, "Table Version: {}", t.table_version as i32);
    let _ = writeln!(s, "Hint Count: {}", t.hint_count as i32);
    let _ = writeln!(
        s,
        "Last S0i3 Status: {}",
        if t.s0i3_last_entry_status != 0 {
            "Success"
        } else {
            "Unknown/Fail"
        }
    );
    let _ = writeln!(
        s,
        "Time (in us) to S0i3: {}",
        t.timeentering_s0i3_lastcapture as i64
    );
    let _ = writeln!(
        s,
        "Time (in us) in S0i3: {}",
        t.timein_s0i3_lastcapture as i64
    );
    let _ = writeln!(
        s,
        "Time (in us) to resume from S0i3: {}",
        t.timeto_resume_to_os_lastcapture as i64
    );
    s.push_str("\n=== Active time (in us) ===\n");
    for (idx, name) in ips.iter().enumerate().take(MAX_IPS) {
        if (1u32 << idx) & active_ips != 0 {
            let _ = writeln!(
                s,
                "{name:<8} : {}",
                t.timecondition_notmet_lastcapture[idx] as i64
            );
        }
    }
    s
}

/// `s0ix_stats_show`'s text: the FCH timestamps and the residency between
/// them in µs (the counter runs at 48 MHz).
pub(super) fn s0ix_stats_text(entry_time: u64, exit_time: u64) -> String {
    let residency = exit_time.wrapping_sub(entry_time) / 48;
    let mut s = String::from("=== S0ix statistics ===\n");
    let _ = writeln!(s, "S0ix Entry Time: {}", entry_time as i64);
    let _ = writeln!(s, "S0ix Exit Time: {}", exit_time as i64);
    let _ = writeln!(s, "Residency Time: {}", residency as i64);
    s
}

/// `amd_pmc_idlemask_read`'s line.
pub(super) fn idlemask_text(mask: u32) -> String {
    alloc::format!("SMU idlemask : {mask:#x}\n")
}

/// The errno a mailbox failure reads as.
pub(super) fn fs_error(error: PmcError) -> FsError {
    match error {
        PmcError::Timeout => FsError::TimedOut,
        PmcError::Busy => FsError::Busy,
        PmcError::Absent => FsError::NoDevice,
        _ => FsError::InvalidData,
    }
}

/// `smu_fw_info_show`, under `pmc.lock`.
fn show_smu_fw_info() -> FsFuture<'static, String> {
    Box::pin(async {
        PMC.with_lock_async(|bound| {
            // smu_fw_info_show: any failure to read the table is -EINVAL.
            let t = table(&mut bound.mmio, &mut bound.state).map_err(|_| FsError::InvalidData)?;
            let ips = ip_blocks(bound.state.cpu, boot_cpu().model);
            Ok(smu_fw_info_text(
                &t,
                ips,
                bound.state.active_ips.unwrap_or(0),
            ))
        })
        .await
        .unwrap_or(Err(FsError::NoDevice))
    })
}

/// `dev->fch_virt_addr`: the FCH SSC window, mapped on the first read and
/// kept (`devm_ioremap`).
static FCH_VA: AtomicU64 = AtomicU64::new(0);

fn fch_va() -> Result<u64, FsError> {
    let va = FCH_VA.load(Ordering::Acquire);
    if va != 0 {
        return Ok(va);
    }
    // Not reserved, as in Linux (`devm_ioremap` in `s0ix_stats_show`): the
    // block has registers of other drivers, and two readers may map it.
    // SAFETY: the FCH SSC registers are chipset MMIO that is only read;
    // Device attributes keep the reads uncached.
    let mapping = unsafe { narf_bus::map_mmio_shared(FCH_BASE, FCH_SSC_MAPPING_SIZE) }
        .map_err(|_| FsError::OutOfMemory)?;
    match FCH_VA.compare_exchange(0, mapping.virt, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Ok(mapping.virt),
        // Another reader mapped it first; this mapping stays unused.
        Err(theirs) => Ok(theirs),
    }
}

fn fch_read64(va: u64, lo: u64, hi: u64) -> u64 {
    // SAFETY: `lo` and `hi` lie within the FCH_SSC_MAPPING_SIZE window.
    let (lo, hi) = unsafe {
        (
            core::ptr::read_volatile((va + lo) as *const u32),
            core::ptr::read_volatile((va + hi) as *const u32),
        )
    };
    (u64::from(hi) << 32) | u64::from(lo)
}

fn show_s0ix_stats(out: &mut String) -> Result<(), FsError> {
    let va = fch_va()?;
    let entry = fch_read64(va, FCH_S0I3_ENTRY_TIME_L, FCH_S0I3_ENTRY_TIME_H);
    let exit = fch_read64(va, FCH_S0I3_EXIT_TIME_L, FCH_S0I3_EXIT_TIME_H);
    out.push_str(&s0ix_stats_text(entry, exit));
    Ok(())
}

/// `amd_pmc_idlemask_show`, under `pmc.lock`.
fn show_idlemask() -> FsFuture<'static, String> {
    Box::pin(async {
        PMC.with_lock_async(|bound| {
            super::idle_mask(&mut bound.mmio, &mut bound.state)
                .map(idlemask_text)
                .map_err(fs_error)
        })
        .await
        .unwrap_or(Err(FsError::NoDevice))
    })
}

/// `amd_pmc_dbgfs_register`, once the PMC bound; `idlemask` when its CPU
/// has an idle-mask scratch register, `stb_read` when `stb` says where that log
/// is, `stb_read_previous_boot` when `mp2` has the one of the boot before.
pub(super) fn register(idlemask: bool, stb: Option<Source>, mp2: bool) {
    let root = DebugDir::root();
    root.remove("amd_pmc");
    let Ok(dir) = root.create_dir("amd_pmc") else {
        return;
    };
    let _ = dir.create_file(
        "smu_fw_info",
        DebugFile::show_async(0o644, show_smu_fw_info),
    );
    let _ = dir.create_file("s0ix_stats", DebugFile::show(0o644, show_s0ix_stats));
    if idlemask {
        let _ = dir.create_file(
            "amd_pmc_idlemask",
            DebugFile::show_async(0o644, show_idlemask),
        );
    }
    let stb_read = stb.map(|source| match source {
        Source::Fifo => DebugFile::capture(0o644, || Box::pin(stb::read_fifo(&PMC))),
        Source::Dram => {
            DebugFile::capture(0o644, || Box::pin(stb::read_dram(&PMC, stb::dump_whole())))
        }
    });
    if let Some(file) = stb_read {
        let _ = dir.create_file("stb_read", file);
    }
    if mp2 {
        let _ = dir.create_file(
            "stb_read_previous_boot",
            DebugFile::capture(0o644, super::mp2::read),
        );
    }
}

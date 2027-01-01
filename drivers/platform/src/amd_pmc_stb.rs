// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The smart trace buffer (STB), a log of the SoC's firmware into which the
//! kernel writes its own marks: Linux v7.4
//! `drivers/platform/x86/amd/pmc/mp1_stb.c`.
//!
//! The marks around suspend-to-idle are always written. With
//! `amd_pmc.enable_stb` at the probe, `/sys/kernel/debug/amd_pmc/stb_read` (0644)
//! reads the log: from its FIFO, or on newer SoCs from the DRAM that the firmware
//! spills it to. There `amd_pmc.dump_custom_stb` gives all of that DRAM and not
//! only the last 1 MiB.
//!
//! The spill answers on a mailbox of its own in the same window. Its messages go
//! out under `pmc.lock` like all others.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_filesystem::sysfs::{add_builtin_param_rw, param_bool_text, param_set_bool};
use narf_filesystem::FsError;

use super::{cpu_id, log, Bound, Mailbox, Pmc, PmcError, State, DELAY_MAX_US, DELAY_MIN_US};
use crate::amd_smu::{self, MailboxRegs};

/// `AMD_STB_PMI_0`: a write adds a word to the log and a read takes one.
pub(super) const STB_PMI_0: u32 = 0x03e3_0600;
// The marks.
pub(super) const S2IDLE_PREPARE: u32 = 0xc600_0001; // linux: AMD_PMC_STB_S2IDLE_PREPARE
pub(super) const S2IDLE_RESTORE: u32 = 0xc600_0002; // linux: AMD_PMC_STB_S2IDLE_RESTORE
pub(super) const S2IDLE_CHECK: u32 = 0xc600_0003; // linux: AMD_PMC_STB_S2IDLE_CHECK
pub(super) const DUMMY_PC: u32 = 0xc600_0007; // linux: AMD_PMC_STB_DUMMY_PC

const FIFO_SIZE: usize = 4096; // linux: FIFO_SIZE (words)
const DRAMBYTES_MAX: u32 = 0x100_0000; // linux: S2D_TELEMETRY_DRAMBYTES_MAX
const BYTES_MAX: u32 = 0x10_0000; // linux: S2D_TELEMETRY_BYTES_MAX
const RSVD_RAM_SPACE: u32 = 0x10_0000; // linux: S2D_RSVD_RAM_SPACE
const FORCE_FLUSH_DATA: u32 = 0xcf; // linux: STB_FORCE_FLUSH_DATA
/// How much one hold of `pmc.lock` copies.
const CHUNK: usize = 0x1_0000;

/// `AMD_S2D_REGISTER_*`.
const S2D_REGS: MailboxRegs = MailboxRegs {
    message: 0xa20,
    argument: 0xa88,
    response: 0xa80,
};
/// `AMD_GNR_REGISTER_*`, for model 44h of the Zen 5 family.
const GNR_REGS: MailboxRegs = MailboxRegs {
    message: 0x524,
    argument: 0xa40,
    response: 0x570,
};

// `enum s2d_arg`.
const S2D_TELEMETRY_SIZE: u32 = 1; // linux: S2D_TELEMETRY_SIZE
const S2D_PHYS_ADDR_LOW: u32 = 2; // linux: S2D_PHYS_ADDR_LOW
const S2D_PHYS_ADDR_HIGH: u32 = 3; // linux: S2D_PHYS_ADDR_HIGH
const S2D_NUM_SAMPLES: u32 = 4; // linux: S2D_NUM_SAMPLES
const S2D_DRAM_SIZE: u32 = 5; // linux: S2D_DRAM_SIZE

static ENABLE_STB: AtomicBool = AtomicBool::new(false);
static DUMP_CUSTOM_STB: AtomicBool = AtomicBool::new(false);

/// `module_param(enable_stb, bool, 0644)` and `dump_custom_stb`, with what the
/// command line says.
pub(super) fn install_params() {
    let bool_param = |name, value: &'static AtomicBool| {
        add_builtin_param_rw(
            "amd_pmc",
            name,
            0o644,
            move || param_bool_text(value.load(Ordering::Acquire)),
            move |buf| {
                value.store(param_set_bool(buf)?, Ordering::Release);
                Ok(())
            },
        );
    };
    bool_param("enable_stb", &ENABLE_STB);
    bool_param("dump_custom_stb", &DUMP_CUSTOM_STB);
}

/// The family and model of the boot CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Cpu {
    pub family: u8,
    pub model: u8,
}

/// `dev->stb_arg`, `stb_virt_addr` and `dram_size`: the log in DRAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spill {
    message: u32,
    regs: MailboxRegs,
    dram_size: u32,
}

/// How `stb_read` gets the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Source {
    Fifo,
    Dram,
}

/// `amd_stb_write`. A failure only shows in the log.
pub(super) fn mark(mb: &mut impl Mailbox, value: u32) {
    if !mb.smn_write(STB_PMI_0, value) {
        log(format_args!("error writing to STB: {STB_PMI_0:#x}"));
    }
}

/// `amd_is_stb_supported` and `amd_stb_update_args`: the message and the
/// registers of the spill to DRAM, on an SoC that has it.
fn spill_mailbox(root: u16, cpu: Cpu) -> Option<(u32, MailboxRegs)> {
    use cpu_id::*;
    let message = match (root, cpu.model) {
        (YC | CB, 0x44) => 0x9b,
        (YC | CB, _) => 0xbe,
        (PS, _) => 0x85,
        (M20H_ROOT | M60H_ROOT, 0x70) => 0xf1,
        (M20H_ROOT | M60H_ROOT, _) => 0xde,
        _ => return None,
    };
    let zen5_44h = cpu.family == 0x1a && cpu.model == 0x44;
    Some((message, if zen5_44h { GNR_REGS } else { S2D_REGS }))
}

/// `amd_pmc_send_cmd` on `MSG_PORT_S2D`, with a data reply.
fn ask(mb: &mut impl Mailbox, regs: &MailboxRegs, arg: u32, message: u32) -> Result<u32, PmcError> {
    amd_smu::send_read(mb, regs, arg, message, DELAY_MIN_US, 10 * DELAY_MAX_US)
        .map_err(PmcError::from)
}

/// `amd_stb_s2d_init`: where the log is, and map it if it is in DRAM.
pub(super) fn init(mb: &mut impl Mailbox, st: &mut State, cpu: Cpu) -> Result<Source, PmcError> {
    let Some((message, regs)) = spill_mailbox(st.cpu, cpu) else {
        return Ok(Source::Fifo);
    };
    if ask(mb, &regs, S2D_TELEMETRY_SIZE, message)? != BYTES_MAX {
        return Err(PmcError::Unsupported);
    }
    let dram_size = match ask(mb, &regs, S2D_DRAM_SIZE, message) {
        Ok(size) if size != 0 => size,
        _ => DRAMBYTES_MAX,
    };
    let lo = ask(mb, &regs, S2D_PHYS_ADDR_LOW, message)?;
    let hi = ask(mb, &regs, S2D_PHYS_ADDR_HIGH, message)?;
    let phys = (u64::from(hi) << 32) | u64::from(lo);
    if phys == 0 {
        log(format_args!("S2D phys addr query returned invalid address"));
        return Err(PmcError::Absent);
    }
    if !mb.map_stb(phys, u64::from(dram_size)) {
        return Err(PmcError::Absent);
    }
    st.stb = Some(Spill {
        message,
        regs,
        dram_size,
    });
    Ok(Source::Dram)
}

/// A piece of the DRAM: its offset and length.
type Piece = (u32, u32);

/// `amd_stb_debugfs_open_v2`: ask for the log, and tell the pieces it is made of,
/// the oldest first. `whole` is `dump_custom_stb`.
fn collect(mb: &mut impl Mailbox, st: &State, whole: bool) -> Result<[Piece; 2], PmcError> {
    let Spill {
        message,
        regs,
        dram_size,
    } = st.stb.ok_or(PmcError::Absent)?;
    // A mark for the read itself.
    mark(mb, DUMMY_PC);
    // Older firmware does not know this message.
    let _ = ask(mb, &regs, 0, FORCE_FLUSH_DATA);
    let pieces = if whole {
        // amd_stb_handle_efr.
        [(0, dram_size.saturating_sub(RSVD_RAM_SPACE)), (0, 0)]
    } else {
        let samples = ask(mb, &regs, S2D_NUM_SAMPLES, message)?;
        if samples > BYTES_MAX {
            // The ring has wrapped: from the last push to its end, and then the
            // newer ones from its start.
            let last = samples % BYTES_MAX;
            [(last, BYTES_MAX - last), (0, last)]
        } else {
            [(0, samples), (0, 0)]
        }
    };
    let fits = |(at, len): Piece| at.checked_add(len).is_some_and(|end| end <= dram_size);
    if pieces.into_iter().all(fits) {
        Ok(pieces)
    } else {
        Err(PmcError::Unsupported)
    }
}

fn reserve(len: usize) -> Result<Vec<u8>, FsError> {
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|_| FsError::OutOfMemory)?;
    Ok(out)
}

/// `amd_stb_debugfs_open`: the whole FIFO.
pub(super) async fn read_fifo<M: Mailbox + Send + 'static>(
    pmc: &Pmc<M>,
) -> Result<Vec<u8>, FsError> {
    let mut out = reserve(FIFO_SIZE * 4)?;
    pmc.with_lock_async(|Bound { mmio, .. }| {
        for _ in 0..FIFO_SIZE {
            let word = mmio.smn_read(STB_PMI_0).ok_or(FsError::NoDevice)?;
            out.extend_from_slice(&word.to_le_bytes());
        }
        Ok(())
    })
    .await
    .unwrap_or(Err(FsError::NoDevice))?;
    Ok(out)
}

/// `amd_stb_debugfs_open_v2`: the log from the DRAM. The other users of the
/// mailbox get their turn between two chunks.
pub(super) async fn read_dram<M: Mailbox + Send + 'static>(
    pmc: &Pmc<M>,
    whole: bool,
) -> Result<Vec<u8>, FsError> {
    let pieces = pmc
        .with_lock_async(|Bound { mmio, state }| collect(mmio, state, whole))
        .await
        .ok_or(FsError::NoDevice)?
        .map_err(super::debugfs::fs_error)?;
    let mut out = reserve(pieces.iter().map(|(_, len)| *len as usize).sum())?;
    for (at, len) in pieces {
        for offset in (0..len).step_by(CHUNK) {
            let start = out.len();
            out.resize(start + CHUNK.min((len - offset) as usize), 0);
            let chunk = &mut out[start..];
            pmc.with_lock_async(|Bound { mmio, .. }| {
                mmio.copy_stb(u64::from(at + offset), chunk);
            })
            .await
            .ok_or(FsError::NoDevice)?;
            narf_scheduler::yield_now().await;
        }
    }
    Ok(out)
}

/// The part of the probe for the log, if `enable_stb` asks for it. A failure
/// leaves the rest of the driver alone.
pub(super) fn probe<M: Mailbox + Send + 'static>(pmc: &Pmc<M>, cpu: Cpu) -> Option<Source> {
    if !ENABLE_STB.load(Ordering::Acquire) {
        return None;
    }
    let source = pmc.with_lock(amd_smu::WaitMode::current(), |Bound { mmio, state }| {
        init(mmio, state, cpu)
    })?;
    source
        .inspect_err(|error| {
            log(format_args!(
                "STB initialization failed ({error:?}), continuing without STB support"
            ));
        })
        .ok()
}

/// `dump_custom_stb`.
pub(super) fn dump_whole() -> bool {
    DUMP_CUSTOM_STB.load(Ordering::Acquire)
}

// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Clock gating of Phoenix's system blocks: NBIO, HDP, MMHUB, ATHUB and IH.
//! `amdgpu_device_set_cg_state` gates them at the end of the bring-up and of
//! each resume, and ungates them, in the reverse order, before a suspend and a
//! reset. GFX and SDMA have an owner of their own
//! ([`crate::amdgpu_gc11_gating`]), and s0ix leaves them alone.
//!
//! Registers are those of `hdp_5_2_1`, `mmhub_3_0_1`, `athub_v3_0.c` (its own
//! offset for ATHUB 3.0.1), `osssys_6_0_0` and `nbio_7_7_0`. As in Linux no
//! write is read back: a block that keeps its clocks costs power and nothing
//! else.
use crate::{
    amdgpu::AmdGpu,
    amdgpu_discovery as ip,
    amdgpu_navi22_gating::cg,
    amdgpu_nbio77_boot::{self as nbio, Error, Io, Layout},
    amdgpu_psp_ring::bank,
};

const HDP_MEM_POWER_CTRL: u32 = 0xd4; // linux: regHDP_MEM_POWER_CTRL
const HDP_CLK_CNTL: u32 = 0xd8; // linux: regHDP_CLK_CNTL
const MM_ATC_L2_MISC_CG: u32 = 0x6cd; // linux: regMM_ATC_L2_MISC_CG
const ATHUB_MISC_CNTL: u32 = 0xd7; // linux: regATHUB_MISC_CNTL_V3_0_1
const IH_CLK_CTRL: u32 = 0xdb; // linux: regIH_CLK_CTRL

/// ATOMIC_MEM_CLK and RC_MEM_CLK_SOFT_OVERRIDE.
const HDP_MEM_CLOCKS: u32 = 0x0c00_0000;
/// These two and the overrides of the DBUS, DYN, XDP_REG and HDP_REG clocks.
const HDP_CLOCKS: u32 = 0xfc00_0000;
/// CTRL_EN, LS_EN, DS_EN and SD_EN of the ATOMIC and the RC memory.
const HDP_MEM_POWER: u32 = 0x000f_000f;
/// CTRL_EN and LS_EN of both.
const HDP_LIGHT_SLEEP: u32 = 0x0003_0003;
const MMHUB_CG: u32 = 0x0004_0000; // linux: MM_ATC_L2_MISC_CG__ENABLE_MASK
const MMHUB_LS: u32 = 0x0008_0000; // linux: MM_ATC_L2_MISC_CG__MEM_LS_ENABLE_MASK
const ATHUB_CG: u32 = 0x40; // linux: ATHUB_MISC_CNTL__CG_ENABLE_MASK
const ATHUB_LS: u32 = 0x80; // linux: ATHUB_MISC_CNTL__CG_MEM_LS_ENABLE_MASK
/// The overrides of the DBUS_MUX, OSSSYS_SHARE, LIMIT_SMN, DYN and REG clocks.
const IH_CLOCKS: u32 = 0xf800_0000;

/// Byte bases in the register BAR.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Banks {
    hdp: u32,
    mmhub: u32,
    athub: u32,
    ih: u32,
}
impl Banks {
    /// `None` on a chip that is not laid out as Phoenix.
    pub(crate) fn resolve(gpu: &AmdGpu) -> Option<Self> {
        let find = |id, versions: &[(u8, u8, u8)], index, last| {
            u32::try_from(bank(gpu, id, versions, index, last).ok()?).ok()
        };
        Some(Self {
            hdp: find(ip::HW_ID_HDP, &[(5, 2, 1)], 0, HDP_CLK_CNTL)?,
            mmhub: find(ip::HW_ID_MMHUB, &[(3, 0, 1)], 1, MM_ATC_L2_MISC_CG)?,
            athub: find(ip::HW_ID_ATHUB, &[(3, 0, 1)], 0, ATHUB_MISC_CNTL)?,
            ih: find(
                ip::HW_ID_OSSSYS,
                crate::amdgpu_ih_phoenix::PHOENIX_OSSSYS_VERSIONS,
                0,
                IH_CLK_CTRL,
            )?,
        })
    }
}

/// `soc21_common_set_clockgating_state`.
fn common(
    io: &mut impl Io,
    layout: Layout,
    banks: Banks,
    flags: u64,
    gate: bool,
) -> Result<(), Error> {
    let nbio = nbio::set_clock_gating(
        io,
        layout,
        flags & cg::BIF_MGCG != 0,
        flags & cg::BIF_LS != 0,
        gate,
    );
    nbio.and(hdp(io, banks, flags, gate))
}
/// `hdp_v5_2_update_clock_gating`. The memories' clocks run while their power
/// mode changes.
fn hdp(io: &mut impl Io, banks: Banks, flags: u64, gate: bool) -> Result<(), Error> {
    let clocks = banks.hdp + HDP_CLK_CNTL * 4;
    let power = banks.hdp + HDP_MEM_POWER_CTRL * 4;
    if flags & cg::HDP_LS != 0 {
        nbio::set_bits(io, "hdp-clock", clocks, HDP_MEM_CLOCKS, HDP_MEM_CLOCKS)?;
        nbio::set_bits(io, "hdp-power", power, HDP_MEM_POWER, 0)?;
        if gate {
            nbio::set_bits(io, "hdp-power", power, HDP_MEM_POWER, HDP_LIGHT_SLEEP)?;
        }
        nbio::set_bits(io, "hdp-clock", clocks, HDP_MEM_CLOCKS, 0)?;
    }
    if flags & cg::HDP_MGCG != 0 {
        let forced = if gate { 0 } else { HDP_CLOCKS };
        nbio::set_bits(io, "hdp-clock", clocks, HDP_CLOCKS, forced)?;
    }
    Ok(())
}
/// `gmc_v11_0_set_clockgating_state`: MMHUB, which follows no flag, and ATHUB,
/// whose gating goes off without one.
fn hubs(io: &mut impl Io, banks: Banks, flags: u64, gate: bool) -> Result<(), Error> {
    let on = |bit: u32, wanted: bool| if gate && wanted { bit } else { 0 };
    let mmhub = nbio::set_bits(
        io,
        "mmhub-clock",
        banks.mmhub + MM_ATC_L2_MISC_CG * 4,
        MMHUB_CG | MMHUB_LS,
        on(MMHUB_CG | MMHUB_LS, true),
    );
    mmhub.and(nbio::set_bits(
        io,
        "athub-clock",
        banks.athub + ATHUB_MISC_CNTL * 4,
        ATHUB_CG | ATHUB_LS,
        on(ATHUB_CG, flags & cg::ATHUB_MGCG != 0) | on(ATHUB_LS, flags & cg::ATHUB_LS != 0),
    ))
}
/// `ih_v6_0_update_clockgating_state`.
fn interrupts(io: &mut impl Io, banks: Banks, flags: u64, gate: bool) -> Result<(), Error> {
    if flags & cg::IH_CG == 0 {
        return Ok(());
    }
    let forced = if gate { 0 } else { IH_CLOCKS };
    nbio::set_bits(
        io,
        "ih-clock",
        banks.ih + IH_CLK_CTRL * 4,
        IH_CLOCKS,
        forced,
    )
}
/// `amdgpu_device_set_cg_state` for these blocks. `flags` is `cg_flags` after
/// `amdgpu.cg_mask`. Each block gets its turn, and the first error is returned.
pub(crate) fn set(
    io: &mut impl Io,
    layout: Layout,
    banks: Banks,
    flags: u64,
    gate: bool,
) -> Result<(), Error> {
    if gate {
        let common = common(io, layout, banks, flags, true);
        let hubs = hubs(io, banks, flags, true);
        common.and(hubs).and(interrupts(io, banks, flags, true))
    } else {
        let interrupts = interrupts(io, banks, flags, false);
        let hubs = hubs(io, banks, flags, false);
        interrupts
            .and(hubs)
            .and(common(io, layout, banks, flags, false))
    }
}

#[cfg(feature = "kernel-test")]
#[path = "amdgpu_phoenix_gating_tests.rs"]
mod tests;

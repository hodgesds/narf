// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/realtek/. See LICENSES.md.
// Linux sources for portions of this file:
// - drivers/net/ethernet/realtek/r8169_phy_config.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/cbbddb6/drivers/net/ethernet/realtek/r8169_phy_config.c
//   Original authors: ShuChen, Francois Romieu
// - drivers/net/ethernet/realtek/r8169_main.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/cbbddb6/drivers/net/ethernet/realtek/r8169_main.c
//   Original authors: ShuChen, Francois Romieu
// Modified for NARF. Attribution updated 2026-12-04.

//! RTL8168 / RTL8111-family PHY init tables for the r8169 driver.
//!
//! The r8169 bring-up decodes the MAC version from TxConfig's XID
//! field but programs no PHY registers today; this module closes
//! that gap for every 8168-lineage revision the driver binds
//! (VER 17–52 in Linux's dispatch, minus the revisions whose config
//! is NULL). Each revision gets the sequence Linux's
//! `r8169_phy_config.c` runs for it, expressed as an ordered list
//! of [`PhyStep`]s plus, where Linux itself branches on hardware
//! state, a small amount of code ([`configure_phy_8168`] handles
//! the efuse branch, the conditional firmware load, and the two
//! read-modify branches).
//!
//! ## Grounding — read before reusing a value
//!
//! No public RTL8168 datasheet with these tables could be found;
//! every value below is grounded in Linux's `r8169_phy_config.c`
//! (local tree `linux2` @ cbbddb6) and re-expressed here as data
//! in NARF's own step model — never copied as code. The second
//! source for the *mechanisms* (not the values) is the public
//! register documentation: the PHYAR Clause-22 window and the OCP
//! paged-address arithmetic are described in
//! [`crate::phy_access`], and the single Clause-45 write (MMD 7,
//! register 60 = EEE Advertisement, IEEE 802.3az) is confirmed by
//! public PHY register maps (Microchip AN6475/AN4286, TI
//! DP83826/DP83825 datasheets: MMD 7, 0x3C = EEE Advertisement).
//! Tables that exist only in Linux are marked as such in the
//! per-table comments; a future datasheet find should re-verify
//! them against silicon.
//!
//! ## Two windows onto the same register file
//!
//! Linux's `rtl_writephy` / `rtl_readphy` (r8169_main.c:1364-1388)
//! pick the window by MAC version: before VER_40 every `phy_*` op
//! travels the PHYAR Clause-22 window (BAR2 0x60), where the page is
//! PHY state selected by writing register 0x1F; from VER_40 on they
//! travel only the GPHY_OCP window (BAR2 0xB8, `r8168g_mdio_*`), where
//! register 0x1F is a *software* page that only changes the OCP base,
//! and PHYAR is never touched. The OCP window reaches each register by
//! absolute `(page, reg)` address — but only for registers at or above
//! 0x10 in a non-zero page (page 0 takes any register). So each Linux
//! op becomes:
//!
//! - an OCP step ([`PhyStep::Ocp`]) when its `(page, reg)` is
//!   OCP-expressible, or
//! - a PHYAR step ([`PhyStep::Write`] / [`PhyStep::Modify`] /
//!   [`PhyStep::PagedWrite`] / [`PhyStep::PagedModify`]) when it
//!   is not — page-5 registers 0x05/0x06, and low registers in a
//!   non-zero page. Only pre-VER_40 tables contain these.
//!
//! Page-select writes (`phy_write(0x1F, X)`) are emitted as
//! [`PhyStep::Select`] steps. Before VER_40 they write PHYAR so the
//! PHY's page register holds the page the following PHYAR steps
//! assume; from VER_40 on the executor is OCP-only and a select only
//! moves its software tracker, exactly as `r8168g_mdio_write` does.
//! The tracker starts at an explicit page-0 select, so every function
//! starts and ends with the page at 0 — the same invariant Linux's
//! sequences maintain (each ends with a select back to page 0,
//! directly or through a restore).
//!
//! ## Firmware
//!
//! Revisions that load firmware do so through the same registry
//! mechanism as the 8125 driver: the blob name comes from the
//! chip's XID (Linux's chip table), a missing blob is logged and
//! skipped, and a failed load is logged and skipped — the table
//! still programs the registers it names. Blobs are deployment
//! data, not in the repo.

use alloc::vec::Vec;
use core::fmt::Write as _;

use narf_bus::MmioRegion;

use crate::features::RegFile;
use crate::phy_access::{PhyAccess, PhyConfigEntry, PhyConfigKind, PhyError};

// ── Step model ────────────────────────────────────────────────────

/// One PHY programming step, in source order. OCP steps and PHYAR
/// steps may interleave freely: both windows address the same
/// register file, and the order of steps is the order of
/// transactions on the wire.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PhyStep {
    /// One OCP transaction: a paged write/modify, or a
    /// `r8168g_phy_param` (page 0x0a43, reg 0x13 = parm, modify
    /// reg 0x14 — already an OCP form in [`crate::phy_access`]).
    Ocp(PhyConfigEntry),
    /// Write `0x1F = page` through PHYAR: selects the page for
    /// subsequent PHYAR steps.
    Select(u16),
    /// PHYAR write to `reg` in the currently selected page.
    Write { reg: u16, val: u16 },
    /// PHYAR read-modify-write in the currently selected page:
    /// `(current & !mask) | val`.
    Modify { reg: u16, mask: u16, val: u16 },
    /// PHYAR select-`page`, write, restore previous page
    /// (Linux `phy_write_paged` for a low register).
    PagedWrite { page: u16, reg: u16, val: u16 },
    /// PHYAR select-`page`, modify, restore previous page
    /// (Linux `phy_modify_paged` for a low register).
    PagedModify {
        page: u16,
        reg: u16,
        mask: u16,
        val: u16,
    },
    /// `r8168d_phy_param(parm, mask, val)`: select page 5, write
    /// reg 0x05 = parm, modify reg 0x06, restore previous page.
    DParam { parm: u16, mask: u16, val: u16 },
    /// `r8168d_modify_extpage(ext, reg, mask, val)`: select page
    /// 7, write reg 0x1E = ext, modify reg, restore previous page.
    ExtPage {
        ext: u16,
        reg: u16,
        mask: u16,
        val: u16,
    },
    /// `phy_write_mmd(AN, EEE_ADV, 0)`: Clause-45 write clearing
    /// the MMD 7 EEE advertisement register, via the Clause-22
    /// MMD access protocol (0x0D = devad, 0x0E = regnum, 0x0D =
    /// 0x4000 | devad, 0x0E = data). Only the 8168e/8111e table
    /// uses it, where the tracked page is 0.
    MmdAnEeeAdvClear,
    /// `r8169_apply_firmware`: load this chip's blob by XID, or
    /// log-and-continue when the registry has no blob for it.
    Firmware,
}

/// OCP paged write: `phy_write_paged(page, reg, val)`.
const fn wp(page: u16, reg: u16, val: u16) -> PhyStep {
    PhyStep::Ocp(PhyConfigEntry {
        page,
        reg,
        mask: 0xFFFF,
        val,
        kind: PhyConfigKind::WritePaged,
    })
}

/// OCP paged modify: `phy_modify_paged(page, reg, mask, val)`.
const fn mp(page: u16, reg: u16, mask: u16, val: u16) -> PhyStep {
    PhyStep::Ocp(PhyConfigEntry {
        page,
        reg,
        mask,
        val,
        kind: PhyConfigKind::ModifyPaged,
    })
}

/// OCP `r8168g_phy_param(parm, mask, val)`.
const fn gp(parm: u16, mask: u16, val: u16) -> PhyStep {
    PhyStep::Ocp(PhyConfigEntry {
        page: parm,
        reg: 0x14,
        mask,
        val,
        kind: PhyConfigKind::R8168gParam,
    })
}

/// PHYAR page select: `phy_write(0x1F, page)`.
const fn sel(page: u16) -> PhyStep {
    PhyStep::Select(page)
}

/// PHYAR write in the currently selected page.
const fn wr(reg: u16, val: u16) -> PhyStep {
    PhyStep::Write { reg, val }
}

/// PHYAR modify in the currently selected page.
const fn md(reg: u16, mask: u16, val: u16) -> PhyStep {
    PhyStep::Modify { reg, mask, val }
}

/// PHYAR paged write for a low register.
const fn pwr(page: u16, reg: u16, val: u16) -> PhyStep {
    PhyStep::PagedWrite { page, reg, val }
}

/// PHYAR paged modify for a low register.
const fn pmd(page: u16, reg: u16, mask: u16, val: u16) -> PhyStep {
    PhyStep::PagedModify {
        page,
        reg,
        mask,
        val,
    }
}

/// `r8168d_phy_param`.
const fn dp(parm: u16, mask: u16, val: u16) -> PhyStep {
    PhyStep::DParam { parm, mask, val }
}

/// `r8168d_modify_extpage`.
const fn ep(ext: u16, reg: u16, mask: u16, val: u16) -> PhyStep {
    PhyStep::ExtPage {
        ext,
        reg,
        mask,
        val,
    }
}

// ── Executor ──────────────────────────────────────────────────────

/// Runs [`PhyStep`] lists against one controller, tracking the
/// PHY page in software. The tracker starts at 0 and
/// [`configure_phy_8168`] selects page 0 first, so the tracker's
/// value always equals the page the PHYAR steps assume: OCP steps
/// never touch it, and every select goes through [`Self::select`]
/// (directly, or via the save/restore helpers).
///
/// On VER_40 and later the executor is OCP-only, as Linux's
/// `rtl_writephy` / `rtl_readphy` are there (r8169_main.c:1364-1388:
/// `r8168g_mdio_*`, where register 0x1f is a *software* page,
/// :1244-1258): a select only moves the tracker and no PHYAR (0x60)
/// transaction is ever issued; a PHYAR-only step on such a chip is a
/// table error. Before VER_40 every select and PHYAR step travels the
/// PHYAR window, with Linux's completion handshake.
struct Seq<'a, R: RegFile> {
    regs: &'a mut R,
    /// The BAR for the firmware interpreter and EFUSE reads (`None`
    /// in register-model fixtures, whose tables need neither).
    mmio: Option<&'a MmioRegion>,
    page: u16,
    ocp_only: bool,
}

impl<'a, R: RegFile> Seq<'a, R> {
    fn new(regs: &'a mut R, mmio: Option<&'a MmioRegion>, ver: u32) -> Self {
        Self {
            regs,
            mmio,
            page: 0,
            ocp_only: ver >= 40,
        }
    }

    fn select(&mut self, page: u16) -> Result<(), PhyError> {
        if !self.ocp_only {
            // SAFETY: the caller of `configure_phy_8168` owns the BAR.
            unsafe { gphy::phyar_write(self.regs, 0x1F, page) }?;
        }
        self.page = page;
        Ok(())
    }

    fn phyar_write(&mut self, reg: u16, val: u16) -> Result<(), PhyError> {
        if self.ocp_only {
            return Err(PhyError::BadPagedRegister(reg));
        }
        // SAFETY: as in `select`.
        unsafe { gphy::phyar_write(self.regs, reg, val) }
    }

    fn phyar_read(&mut self, reg: u16) -> Result<u16, PhyError> {
        if self.ocp_only {
            return Err(PhyError::BadPagedRegister(reg));
        }
        // SAFETY: as in `select`.
        unsafe { gphy::phyar_read(self.regs, reg) }
    }

    fn phyar_modify(&mut self, reg: u16, mask: u16, val: u16) -> Result<(), PhyError> {
        let cur = self.phyar_read(reg)?;
        self.phyar_write(reg, (cur & !mask) | val)
    }

    fn apply(&mut self, e: PhyConfigEntry) -> Result<(), PhyError> {
        // SAFETY: as in `select` (every OCP access below).
        unsafe {
            match e.kind {
                PhyConfigKind::ModifyPaged => gphy::ocp_modify(
                    self.regs,
                    PhyAccess::paged_addr(e.page, e.reg)?,
                    e.mask,
                    e.val,
                ),
                PhyConfigKind::WritePaged => {
                    gphy::ocp_write(self.regs, PhyAccess::paged_addr(e.page, e.reg)?, e.val)
                }
                PhyConfigKind::R8168gParam => {
                    // `r8168g_phy_param`: page 0x0a43 reg 0x13 = parm,
                    // modify reg 0x14.
                    let sel = PhyAccess::paged_addr(
                        crate::phy_access::R8168G_PARAM_PAGE,
                        crate::phy_access::R8168G_PARAM_SEL_REG,
                    )?;
                    gphy::ocp_write(self.regs, sel, e.page)?;
                    let addr = PhyAccess::paged_addr(crate::phy_access::R8168G_PARAM_PAGE, e.reg)?;
                    gphy::ocp_modify(self.regs, addr, e.mask, e.val)
                }
                PhyConfigKind::Rtl8125Param => {
                    gphy::ocp_write(self.regs, crate::phy_access::RTL8125_PARAM_SEL_ADDR, e.page)?;
                    gphy::ocp_modify(self.regs, e.reg as u32, e.mask, e.val)
                }
            }
        }
    }

    fn firmware(&mut self, txcfg: u32) {
        if let Some(mmio) = self.mmio {
            load_8168_firmware(&mut PhyAccess::new(mmio), txcfg);
        }
    }

    fn mac_ocp_write(&mut self, addr: u32, val: u16) -> Result<(), PhyError> {
        if !crate::phy_access::ocp_addr_ok(addr) {
            return Err(PhyError::BadOcpAddress(addr));
        }
        // SAFETY: as in `select`.
        unsafe { mac::mac_ocp_write(self.regs, addr, val) };
        Ok(())
    }

    fn mac_ocp_read(&mut self, addr: u32) -> Result<u16, PhyError> {
        if !crate::phy_access::ocp_addr_ok(addr) {
            return Err(PhyError::BadOcpAddress(addr));
        }
        // SAFETY: as in `select`.
        Ok(unsafe { mac::mac_ocp_read(self.regs, addr) })
    }

    fn run(&mut self, steps: &[PhyStep], txcfg: u32) -> Result<(), PhyError> {
        for step in steps {
            match *step {
                PhyStep::Ocp(e) => {
                    self.apply(e)?;
                }
                PhyStep::Select(page) => self.select(page)?,
                PhyStep::Write { reg, val } => {
                    self.phyar_write(reg, val)?;
                }
                PhyStep::Modify { reg, mask, val } => {
                    self.phyar_modify(reg, mask, val)?;
                }
                PhyStep::PagedWrite { page, reg, val } => {
                    let prev = self.page;
                    self.select(page)?;
                    self.phyar_write(reg, val)?;
                    self.select(prev)?;
                }
                PhyStep::PagedModify {
                    page,
                    reg,
                    mask,
                    val,
                } => {
                    let prev = self.page;
                    self.select(page)?;
                    self.phyar_modify(reg, mask, val)?;
                    self.select(prev)?;
                }
                PhyStep::DParam { parm, mask, val } => {
                    let prev = self.page;
                    self.select(5)?;
                    self.phyar_write(0x05, parm)?;
                    self.phyar_modify(0x06, mask, val)?;
                    self.select(prev)?;
                }
                PhyStep::ExtPage {
                    ext,
                    reg,
                    mask,
                    val,
                } => {
                    let prev = self.page;
                    self.select(7)?;
                    self.phyar_write(0x1E, ext)?;
                    self.phyar_modify(reg, mask, val)?;
                    self.select(prev)?;
                }
                PhyStep::MmdAnEeeAdvClear => {
                    // Clause-45 write via Clause-22 MMD access
                    // registers, at the current page (0 in the
                    // only table that uses this step).
                    self.phyar_write(0x0D, MDIO_MMD_AN)?;
                    self.phyar_write(0x0E, MDIO_AN_EEE_ADV)?;
                    self.phyar_write(0x0D, 0x4000 | MDIO_MMD_AN)?;
                    self.phyar_write(0x0E, 0)?;
                }
                PhyStep::Firmware => self.firmware(txcfg),
            }
        }
        Ok(())
    }

    /// PHYAR read in the currently selected page.
    fn read(&mut self, reg: u16) -> Result<u16, PhyError> {
        self.phyar_read(reg)
    }

    /// OCP read of one paged register (Linux `phy_read_paged`).
    fn read_paged(&mut self, page: u16, reg: u16) -> Result<u16, PhyError> {
        let addr = PhyAccess::paged_addr(page, reg)?;
        // SAFETY: as in `select`.
        unsafe { gphy::ocp_read(self.regs, addr) }
    }
}

/// MMD device address for auto-negotiation (IEEE 802.3 Clause 45).
const MDIO_MMD_AN: u16 = 7;
/// EEE advertisement register within MMD 7 (IEEE 802.3az).
const MDIO_AN_EEE_ADV: u16 = 60;

// ── Firmware ──────────────────────────────────────────────────────

/// `(mask, value, blob)` rows mirroring Linux's chip table for
/// the 8168 range. The `(mask, value)` pairs are the same ones
/// [`crate::features::mac_version_from_xid`] matches on; only
/// rows that name a blob are listed, and a chip with no row here
/// loads no firmware (matching Linux, where `tp->rtl_fw` is NULL
/// for those chips).
const FW_TABLE: &[(u32, u32, &str)] = &[
    (0x7cf, 0x54a, "rtl_nic/rtl8168fp-3.fw"),
    (0x7cf, 0x541, "rtl_nic/rtl8168h-2.fw"),
    (0x7cf, 0x6c0, "rtl_nic/rtl8168h-2.fw"),
    (0x7cf, 0x5c8, "rtl_nic/rtl8411-2.fw"),
    (0x7cf, 0x509, "rtl_nic/rtl8168g-3.fw"),
    (0x7cf, 0x4c0, "rtl_nic/rtl8168g-2.fw"),
    (0x7c8, 0x488, "rtl_nic/rtl8411-1.fw"),
    (0x7cf, 0x481, "rtl_nic/rtl8168f-2.fw"),
    (0x7cf, 0x480, "rtl_nic/rtl8168f-1.fw"),
    (0x7c8, 0x2c8, "rtl_nic/rtl8168e-3.fw"),
    (0x7cf, 0x2c1, "rtl_nic/rtl8168e-1.fw"),
    (0x7c8, 0x2c0, "rtl_nic/rtl8168e-2.fw"),
    (0x7cf, 0x281, "rtl_nic/rtl8168d-1.fw"),
    (0x7c8, 0x280, "rtl_nic/rtl8168d-2.fw"),
];

/// Blob name for an extracted XID (`(txcfg >> 20) & 0xfcf`, the
/// same extraction [`crate::features::mac_version_from_xid`]
/// uses), or `None` when the chip loads no firmware.
pub const fn firmware_name_for_xid(xid: u32) -> Option<&'static str> {
    let mut i = 0;
    while i < FW_TABLE.len() {
        let (mask, val, name) = FW_TABLE[i];
        if xid & mask == val {
            return Some(name);
        }
        i += 1;
    }
    None
}

/// Fetch, parse, and run this chip's firmware blob, if the
/// firmware registry has it. Missing, malformed, or failed blobs
/// are logged and skipped — never fatal to bring-up, matching
/// Linux (`r8169_apply_firmware` runs only `if (tp->rtl_fw)`)
/// and the 8125 driver's precedent.
pub(super) fn load_8168_firmware(phy: &mut PhyAccess, txcfg: u32) {
    let xid = (txcfg >> 20) & 0xfcf;
    let Some(name) = firmware_name_for_xid(xid) else {
        return;
    };
    let Some(auth) = narf_firmware::trusted_loader_authority() else {
        let _ = writeln!(
            narf_console::Writer,
            "  rtl8168: no firmware authority; skipping {}",
            name,
        );
        return;
    };
    let Some(auth) = auth.derive().ok() else {
        return;
    };
    let code = (|| -> Option<Vec<u32>> {
        let cap = narf_firmware::open(name, &auth).ok()?;
        let view = narf_firmware::view_of(&cap).ok()?;
        match crate::phy_access::parse_firmware(view.bytes) {
            Ok(c) => Some(c),
            Err(e) => {
                let _ = writeln!(
                    narf_console::Writer,
                    "  rtl8168: {} failed its format check: {:?}",
                    name,
                    e,
                );
                None
            }
        }
    })();
    let Some(code) = code else { return };
    if let Err(e) = crate::phy_access::validate_firmware(&code) {
        let _ = writeln!(
            narf_console::Writer,
            "  rtl8168: {} rejected: {:?}",
            name,
            e,
        );
        return;
    }
    match phy.run_firmware(&code) {
        Ok(()) => {
            let _ = writeln!(
                narf_console::Writer,
                "  rtl8168: applied firmware ({} opcodes)",
                code.len(),
            );
        }
        Err(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  rtl8168: firmware aborted at an opcode: {:?}; PHY may be partly patched",
                e,
            );
        }
    }
}

// ── EFUSE ─────────────────────────────────────────────────────────

/// `EFUSEAR` — MAC EFUSE access register (BAR2 offset 0xDC).
const REG_EFUSEAR: u64 = 0xDC;
/// `EFUSEAR_FLAG` — set by the device when the read is done.
const EFUSEAR_FLAG: u32 = 0x8000_0000;
/// `EFUSEAR_REG_MASK` — register-address field mask.
const EFUSEAR_REG_MASK: u32 = 0x03FF;
/// `EFUSEAR_REG_SHIFT` — register-address field shift.
const EFUSEAR_REG_SHIFT: u32 = 8;

/// `rtl8168d_efuse_read`: write the register address (a read
/// command, flag bit clear), wait up to 100 × 300 µs for the done
/// flag, return the low byte — or 0xFF on timeout (Linux's `~0`
/// for its `u8` return).
fn efuse_read(mmio: &MmioRegion, reg_addr: u16) -> u8 {
    // SAFETY: `mmio` is the controller's mapped BAR2 and
    // `REG_EFUSEAR` is inside it — the caller checked the BAR
    // length at bring-up.
    unsafe {
        mmio.write32(
            REG_EFUSEAR,
            ((reg_addr as u32) & EFUSEAR_REG_MASK) << EFUSEAR_REG_SHIFT,
        )
    };
    let done = narf_scheduler::responsive_spin_until(
        || {
            // SAFETY: as above.
            let v = unsafe { mmio.read32(REG_EFUSEAR) };
            v & EFUSEAR_FLAG != 0
        },
        narf_time::Deadline::after_ms(30),
    );
    if !done {
        return 0xFF;
    }
    // SAFETY: as above.
    (unsafe { mmio.read32(REG_EFUSEAR) } & 0xFF) as u8
}

// ── Shared subsequences ─────────────────────────────────────────────
// Linux-only values (see module docs). Each is one Linux helper
// inlined once and reused by every revision that calls it.

// `rtl8168f_config_eee_phy`: extpage 0x20 reg 0x15 bit 8 set,
// then `d_param` 0x8b85 bit 13 set.
// Only referenced by the cfg(test) shared_helpers_pinned pin below; clippy-kernel
// never compiles that helper, so the const reads as dead there. Kept (not deleted
// or cfg-gated) so the documented rtl8168f_config_eee_phy subsequence stays
// available to the test pin in every build.
#[allow(dead_code)]
const F_EEE: &[PhyStep] = &[ep(0x0020, 0x15, 0x0000, 0x0100), dp(0x8b85, 0x0000, 0x2000)];

// `rtl8168g_config_eee_phy`: page 0x0a43 reg 0x11 bit 4 set.
const G_EEE: &[PhyStep] = &[mp(0x0a43, 0x11, 0x0000, 0x0010)];

// `rtl8168h_config_eee_phy`: the G EEE step, then page 0xa4a
// reg 0x11 bit 9 set and page 0xa42 reg 0x14 bit 7 set.
const H_EEE: &[PhyStep] = &[
    mp(0x0a43, 0x11, 0x0000, 0x0010),
    mp(0x0a4a, 0x11, 0x0000, 0x0200),
    mp(0x0a42, 0x14, 0x0000, 0x0080),
];

// `rtl8168g_phy_adjust_10m_aldps`.
const G_10M_ALDPS: &[PhyStep] = &[
    mp(0x0bcc, 0x14, 0x0100, 0x0000),
    mp(0x0a44, 0x11, 0x0000, 0x00c0),
    gp(0x8084, 0x6000, 0x0000),
    mp(0x0a43, 0x10, 0x0000, 0x1003),
];

// `rtl8168g_disable_aldps`: page 0x0a43 reg 0x10 bit 2 clear.
const G_DISABLE_ALDPS: &[PhyStep] = &[mp(0x0a43, 0x10, 0x0004, 0x0000)];

// `rtl8168g_enable_gphy_10m`: page 0x0a44 reg 0x11 bit 11 set.
const G_ENABLE_10M: &[PhyStep] = &[mp(0x0a44, 0x11, 0x0000, 0x0800)];

// `rtl8168f_hw_phy_config`, the F core shared by the 8168f/8111f
// revisions and RTL8411: delay-cap param, auto-speed-down
// extpage, 10M EEE waveform param, then the F EEE helper.
const F_CORE: &[PhyStep] = &[
    dp(0x8b80, 0x0000, 0x0006),
    ep(0x002d, 0x18, 0x0000, 0x0010),
    mp(0x0000, 0x14, 0x0000, 0x8000),
    dp(0x8b86, 0x0000, 0x0001),
    ep(0x0020, 0x15, 0x0000, 0x0100),
    dp(0x8b85, 0x0000, 0x2000),
];

// ── Per-revision tables (Linux-only values) ───────────────────────
// Page tracking: every list starts with the PHYAR page at 0
// (established by `configure_phy_8168`'s opening select) and
// leaves it at 0. Low registers in a non-zero page become PHYAR
// steps (`wr`/`md` after the preceding `sel`, `pwr`/`pmd` for
// paged ops); everything else becomes an OCP step with its page
// explicit. Batch page-select entries become `sel` steps.

// RTL8168b/8111b (VER 17): one paged write.
const BEF: &[PhyStep] = &[wp(0x0001, 0x10, 0xf41b)];

// RTL8168cp/8111cp step 1 (VER 18): a page-0 write, then a low
// paged write.
const CP1: &[PhyStep] = &[wp(0x0000, 0x1d, 0x0f00), pwr(0x0002, 0x0c, 0x1ec8)];

// RTL8168cp/8111cp step 2 (VER 23, 24): two page-0 bit sets,
// then a paged write.
const CP2: &[PhyStep] = &[
    mp(0x0000, 0x14, 0x0000, 0x0020),
    mp(0x0000, 0x0d, 0x0000, 0x0020),
    wp(0x0001, 0x1d, 0x3d98),
];

// RTL8168c/8111c step 1 (VER 19): batch plus two page-0 bit sets.
// The batch's page-2 low registers travel PHYAR (after `sel(2)`);
// the page-1 register 0x12 and page-3 registers travel OCP.
const C1: &[PhyStep] = &[
    sel(0x0001),
    wp(0x0001, 0x12, 0x2300),
    sel(0x0002),
    wr(0x00, 0x88d4),
    wr(0x01, 0x82b1),
    wr(0x03, 0x7002),
    wr(0x08, 0x9e30),
    wr(0x09, 0x01f0),
    wr(0x0a, 0x5500),
    wr(0x0c, 0x00c8),
    sel(0x0003),
    wp(0x0003, 0x12, 0xc096),
    wp(0x0003, 0x16, 0x000a),
    sel(0x0000),
    sel(0x0000),
    wp(0x0000, 0x09, 0x2000),
    wp(0x0000, 0x09, 0x0000),
    mp(0x0000, 0x14, 0x0000, 0x0020),
    mp(0x0000, 0x0d, 0x0000, 0x0020),
];

// RTL8168c/8111c step 2 (VER 20): batch plus three page-0 bit
// sets. Page-1 low registers travel PHYAR; 0x1d and the page-3
// register travel OCP.
const C2: &[PhyStep] = &[
    sel(0x0001),
    wp(0x0001, 0x12, 0x2300),
    wr(0x03, 0x802f),
    wr(0x02, 0x4f02),
    wr(0x01, 0x0409),
    wr(0x00, 0xf099),
    wr(0x04, 0x9800),
    wr(0x04, 0x9000),
    wp(0x0001, 0x1d, 0x3d98),
    sel(0x0002),
    wr(0x0c, 0x7eb8),
    wr(0x06, 0x0761),
    sel(0x0003),
    wp(0x0003, 0x16, 0x0f0a),
    sel(0x0000),
    mp(0x0000, 0x16, 0x0000, 0x0001),
    mp(0x0000, 0x14, 0x0000, 0x0020),
    mp(0x0000, 0x0d, 0x0000, 0x0020),
];

// RTL8168c/8111c step 3 (VER 21, 22): batch plus three page-0
// bit sets.
const C3: &[PhyStep] = &[
    sel(0x0001),
    wp(0x0001, 0x12, 0x2300),
    wp(0x0001, 0x1d, 0x3d98),
    sel(0x0002),
    wr(0x0c, 0x7eb8),
    wr(0x06, 0x5461),
    sel(0x0003),
    wp(0x0003, 0x16, 0x0f0a),
    sel(0x0000),
    mp(0x0000, 0x16, 0x0000, 0x0001),
    mp(0x0000, 0x14, 0x0000, 0x0020),
    mp(0x0000, 0x0d, 0x0000, 0x0020),
];

// RTL8168dp/8111dp (VER 28): paged write, extpage, page-0 bit
// set. No firmware for this chip.
const D4: &[PhyStep] = &[
    wp(0x0001, 0x17, 0x0cc0),
    ep(0x002d, 0x18, 0xffff, 0x0040),
    mp(0x0000, 0x0d, 0x0000, 0x0020),
];

// RTL8168e/8111e step 1 (VER 32, 33): firmware first, then the
// delay-cap param, the channel-estimation batch (page-1 low
// registers via PHYAR), three extpages, a low paged modify,
// auto-speed-down, two params, an extpage, a low paged write,
// and the MMD EEE-advertisement clear.
const E1: &[PhyStep] = &[
    PhyStep::Firmware,
    dp(0x8b80, 0xffff, 0xc896),
    sel(0x0001),
    wr(0x0b, 0x6c20),
    wr(0x07, 0x2872),
    wp(0x0001, 0x1c, 0xefff),
    sel(0x0003),
    wp(0x0003, 0x14, 0x6420),
    sel(0x0000),
    ep(0x002f, 0x15, 0xffff, 0x1919),
    ep(0x00ac, 0x18, 0xffff, 0x0006),
    ep(0x0023, 0x17, 0x0000, 0x0006),
    pmd(0x0002, 0x08, 0x7f00, 0x8000),
    ep(0x002d, 0x18, 0x0000, 0x0050),
    mp(0x0000, 0x14, 0x0000, 0x8000),
    dp(0x8b86, 0x0000, 0x0001),
    dp(0x8b85, 0x2000, 0x0000),
    ep(0x0020, 0x15, 0x1100, 0x0000),
    pwr(0x0006, 0x00, 0x5a00),
    PhyStep::MmdAnEeeAdvClear,
];

// RTL8168evl/8111evl (VER 34): firmware first, then an extpage,
// a low paged write, three green params, the 4-corner block
// (page-5 param write plus a page-5 bit set), auto-speed-down,
// two params, the F EEE helper, and the green-feature block.
const E2: &[PhyStep] = &[
    PhyStep::Firmware,
    ep(0x00ac, 0x18, 0xffff, 0x0006),
    pwr(0x0003, 0x09, 0xa20f),
    dp(0x8b5b, 0xffff, 0x9222),
    dp(0x8b6d, 0xffff, 0x8000),
    dp(0x8b76, 0xffff, 0x8000),
    sel(0x0005),
    wr(0x05, 0x8b80),
    mp(0x0005, 0x17, 0x0000, 0x0006),
    sel(0x0000),
    ep(0x002d, 0x18, 0x0000, 0x0010),
    mp(0x0000, 0x14, 0x0000, 0x8000),
    dp(0x8b86, 0x0000, 0x0001),
    dp(0x8b85, 0x0000, 0x4000),
    ep(0x0020, 0x15, 0x0000, 0x0100),
    dp(0x8b85, 0x0000, 0x2000),
    sel(0x0003),
    mp(0x0003, 0x19, 0x0000, 0x0001),
    mp(0x0003, 0x10, 0x0000, 0x0400),
    sel(0x0000),
    pmd(0x0005, 0x01, 0x0000, 0x0100),
];

// RTL8168f/8111f step 1 (VER 35): firmware, channel-estimation
// paged write, four green params, two green extpages, a 10M
// green param, an RTCT paged write, the F core, and the 2-pair
// param. The F core itself ends with the F EEE helper.
const F1_PRE: &[PhyStep] = &[
    PhyStep::Firmware,
    pwr(0x0003, 0x09, 0xa20f),
    dp(0x8b55, 0xffff, 0x0000),
    dp(0x8b5e, 0xffff, 0x0000),
    dp(0x8b67, 0xffff, 0x0000),
    dp(0x8b70, 0xffff, 0x0000),
    ep(0x0078, 0x17, 0xffff, 0x0000),
    ep(0x0078, 0x19, 0xffff, 0x00fb),
    dp(0x8b79, 0xffff, 0xaa00),
    pwr(0x0003, 0x01, 0x328a),
];
const F1_POST: &[PhyStep] = &[dp(0x8b85, 0x0000, 0x4000)];

// RTL8168f/8111f step 2 (VER 36): firmware, then the F core.
const F2_PRE: &[PhyStep] = &[PhyStep::Firmware];

// RTL8411 (VER 38): firmware, the F core, the 2-pair param,
// channel-estimation paged write, four green params, two green
// extpages (0x00aa on reg 0x19, not the F1 value 0x00fb), a 10M
// green param, an RTCT paged write, seven more green params,
// the same-seed param, and the green-feature block (bits
// *cleared*, opposite to the E2 block). The firmware step is
// run separately so the F core lands between it and the rest.
const M8411_PRE: &[PhyStep] = &[
    dp(0x8b85, 0x0000, 0x4000),
    pwr(0x0003, 0x09, 0xa20f),
    dp(0x8b55, 0xffff, 0x0000),
    dp(0x8b5e, 0xffff, 0x0000),
    dp(0x8b67, 0xffff, 0x0000),
    dp(0x8b70, 0xffff, 0x0000),
    ep(0x0078, 0x17, 0xffff, 0x0000),
    ep(0x0078, 0x19, 0xffff, 0x00aa),
    dp(0x8b79, 0xffff, 0xaa00),
    pwr(0x0003, 0x01, 0x328a),
    dp(0x8b54, 0x0800, 0x0000),
    dp(0x8b5d, 0x0800, 0x0000),
    dp(0x8a7c, 0x0100, 0x0000),
    dp(0x8a7f, 0x0000, 0x0100),
    dp(0x8a82, 0x0100, 0x0000),
    dp(0x8a85, 0x0100, 0x0000),
    dp(0x8a88, 0x0100, 0x0000),
    dp(0x8b85, 0x0000, 0x8000),
];
const M8411_POST: &[PhyStep] = &[
    sel(0x0003),
    mp(0x0003, 0x19, 0x0001, 0x0000),
    mp(0x0003, 0x10, 0x0400, 0x0000),
    sel(0x0000),
];

// RTL8168g/8111g step 2, RTL8168gu/8111gu, RTL8411b (VER 42,
// 43, 44): firmware, then the G EEE helper.
const G2: &[PhyStep] = &[PhyStep::Firmware, mp(0x0a43, 0x11, 0x0000, 0x0010)];

// RTL8168ep/8111ep step 2 (VER 51): 10M/ALDPS adjust, UC LPF
// param, RGMII page modify, 21 channel-estimation params, the
// force-PWM block, ALDPS disable, and the G EEE helper. No
// firmware for this chip.
const EP2_MID: &[PhyStep] = &[
    gp(0x8012, 0x0000, 0x8000),
    mp(0x0c42, 0x11, 0x2000, 0x4000),
    gp(0x80f3, 0xff00, 0x8b00),
    gp(0x80f0, 0xff00, 0x3a00),
    gp(0x80ef, 0xff00, 0x0500),
    gp(0x80f6, 0xff00, 0x6e00),
    gp(0x80ec, 0xff00, 0x6800),
    gp(0x80ed, 0xff00, 0x7c00),
    gp(0x80f2, 0xff00, 0xf400),
    gp(0x80f4, 0xff00, 0x8500),
    gp(0x8110, 0xff00, 0xa800),
    gp(0x810f, 0xff00, 0x1d00),
    gp(0x8111, 0xff00, 0xf500),
    gp(0x8113, 0xff00, 0x6100),
    gp(0x8115, 0xff00, 0x9200),
    gp(0x810e, 0xff00, 0x0400),
    gp(0x810c, 0xff00, 0x7c00),
    gp(0x810b, 0xff00, 0x5a00),
    gp(0x80d1, 0xff00, 0xff00),
    gp(0x80cd, 0xff00, 0x9e00),
    gp(0x80d3, 0xff00, 0x0e00),
    gp(0x80d5, 0xff00, 0xca00),
    gp(0x80d7, 0xff00, 0x8400),
];
const EP2_PWM: &[PhyStep] = &[
    sel(0x0bcd),
    wp(0x0bcd, 0x14, 0x5065),
    wp(0x0bcd, 0x14, 0xd065),
    sel(0x0bc8),
    wp(0x0bc8, 0x12, 0x00ed),
    sel(0x0bcd),
    wp(0x0bcd, 0x14, 0x1065),
    wp(0x0bcd, 0x14, 0x9065),
    wp(0x0bcd, 0x14, 0x1065),
    sel(0x0000),
];

// RTL8117 (VER 52): 21 channel-estimation params, the enable
// param, 10M enable, another param, ALDPS disable, and the H
// EEE helper. No firmware for this chip.
const M8117_CHN: &[PhyStep] = &[
    gp(0x808e, 0xff00, 0x4800),
    gp(0x8090, 0xff00, 0xcc00),
    gp(0x8092, 0xff00, 0xb000),
    gp(0x8088, 0xff00, 0x6000),
    gp(0x808b, 0x3f00, 0x0b00),
    gp(0x808d, 0x1f00, 0x0600),
    gp(0x808c, 0xff00, 0xb000),
    gp(0x80a0, 0xff00, 0x2800),
    gp(0x80a2, 0xff00, 0x5000),
    gp(0x809b, 0xf800, 0xb000),
    gp(0x809a, 0xff00, 0x4b00),
    gp(0x809d, 0x3f00, 0x0800),
    gp(0x80a1, 0xff00, 0x7000),
    gp(0x809f, 0x1f00, 0x0300),
    gp(0x809e, 0xff00, 0x8800),
    gp(0x80b2, 0xff00, 0x2200),
    gp(0x80ad, 0xf800, 0x9800),
    gp(0x80af, 0x3f00, 0x0800),
    gp(0x80b3, 0xff00, 0x6f00),
    gp(0x80b1, 0x1f00, 0x0300),
    gp(0x80b0, 0xff00, 0x9300),
    gp(0x8011, 0x0000, 0x0800),
];
const M8117_TAIL: &[PhyStep] = &[gp(0x8016, 0x0000, 0x0400)];

// ── Conditional revisions ───────────────────────────────────────────
// These share the d_1 batch and branch on hardware state, so they
// are code, not tables. The batch itself is a table.

// `rtl8168d_1_phy_reg_init_0`, shared by the d_1 and d_2
// revisions: channel estimation (page-1 low registers via
// PHYAR), the Tx-error page-2 write, the page-5 param segment
// (plain PHYAR writes, not a read-modify `d_param`), the
// bad-cable SNR register, and the final page-0 write.
const D1_BATCH: &[PhyStep] = &[
    sel(0x0001),
    wr(0x06, 0x4064),
    wr(0x07, 0x2863),
    wr(0x08, 0x059c),
    wr(0x09, 0x26b4),
    wr(0x0a, 0x6a19),
    wr(0x0b, 0xdcc8),
    wp(0x0001, 0x10, 0xf06d),
    wp(0x0001, 0x14, 0x7f68),
    wp(0x0001, 0x18, 0x7fd9),
    wp(0x0001, 0x1c, 0xf0ff),
    wp(0x0001, 0x1d, 0x3d9c),
    sel(0x0003),
    wp(0x0003, 0x12, 0xf49f),
    wp(0x0003, 0x13, 0x070b),
    wp(0x0003, 0x1a, 0x05ad),
    wp(0x0003, 0x14, 0x94c0),
    sel(0x0002),
    wr(0x06, 0x5561),
    sel(0x0005),
    wr(0x05, 0x8332),
    wr(0x06, 0x5561),
    sel(0x0001),
    wp(0x0001, 0x17, 0x0cc0),
    sel(0x0000),
    wp(0x0000, 0x0d, 0xf880),
];

// `rtl8168d_1_common`: a paged write, a param, then — only when
// the low byte of page-2 register 0x0D is not already 0x6C —
// eight writes stepping that register's low byte 0x65..0x6C.
fn d_1_common<R: RegFile>(seq: &mut Seq<'_, R>, txcfg: u32) -> Result<(), PhyError> {
    seq.run(
        &[pwr(0x0002, 0x05, 0x669a), dp(0x8330, 0xffff, 0x669a)],
        txcfg,
    )?;
    seq.select(2)?;
    let val = seq.read(0x0d)?;
    if val & 0x00ff != 0x006c {
        let base = val & 0xff00;
        for set in [
            0x0065, 0x0066, 0x0067, 0x0068, 0x0069, 0x006a, 0x006b, 0x006c,
        ] {
            seq.phyar_write(0x0d, base | set)?;
        }
    }
    Ok(())
}

// `rtl8168d_apply_firmware_cond`: read page-5 register 0x06
// (after selecting the param 0x001B); load firmware only when
// it equals `expected`, otherwise warn. The page register is
// left at 0 either way.
fn apply_firmware_cond<R: RegFile>(
    seq: &mut Seq<'_, R>,
    expected: u16,
    txcfg: u32,
) -> Result<(), PhyError> {
    seq.run(&[sel(0x0005), wr(0x05, 0x001b)], txcfg)?;
    let reg_val = seq.read(0x06)?;
    seq.select(0)?;
    if reg_val == expected {
        seq.firmware(txcfg);
    } else {
        let _ = writeln!(
            narf_console::Writer,
            "  rtl8168: chipset not ready for firmware (page-5 reg 0x06 = {:#06x}, expected {:#06x})",
            reg_val, expected,
        );
    }
    Ok(())
}

// RTL8168d/8111d step 1 (VER 25).
fn config_d_1<R: RegFile>(
    seq: &mut Seq<'_, R>,
    mmio: Option<&MmioRegion>,
    txcfg: u32,
) -> Result<(), PhyError> {
    seq.run(D1_BATCH, txcfg)?;
    seq.run(
        &[
            sel(0x0002),
            md(0x0b, 0x00ef, 0x0010),
            md(0x0c, 0x5d00, 0xa200),
        ],
        txcfg,
    )?;
    if mmio.map(|m| efuse_read(m, 0x01)) == Some(0xb1) {
        d_1_common(seq, txcfg)?;
    } else {
        seq.run(
            &[pwr(0x0002, 0x05, 0x6662), dp(0x8330, 0xffff, 0x6662)],
            txcfg,
        )?;
    }
    seq.run(
        &[
            sel(0x0002),
            md(0x0d, 0x0000, 0x0300),
            md(0x0f, 0x0000, 0x0010),
            sel(0x0002),
            md(0x02, 0x0600, 0x0100),
            md(0x03, 0xe000, 0x0000),
            sel(0x0000),
        ],
        txcfg,
    )?;
    apply_firmware_cond(seq, 0xbf00, txcfg)
}

// RTL8168d/8111d step 2 (VER 26).
fn config_d_2<R: RegFile>(
    seq: &mut Seq<'_, R>,
    mmio: Option<&MmioRegion>,
    txcfg: u32,
) -> Result<(), PhyError> {
    seq.run(D1_BATCH, txcfg)?;
    if mmio.map(|m| efuse_read(m, 0x01)) == Some(0xb1) {
        d_1_common(seq, txcfg)?;
    } else {
        seq.run(
            &[pwr(0x0002, 0x05, 0x2642), dp(0x8330, 0xffff, 0x2642)],
            txcfg,
        )?;
    }
    seq.run(
        &[
            sel(0x0002),
            md(0x02, 0x0600, 0x0100),
            md(0x03, 0xe000, 0x0000),
            sel(0x0000),
            pmd(0x0002, 0x0f, 0x0000, 0x0017),
        ],
        txcfg,
    )?;
    apply_firmware_cond(seq, 0xb300, txcfg)
}

// The 8168g/8111g SWR-efficiency block (shared by G1 only):
// two page 0x0bcd writes, one page 0x0bc8 write, three more page
// 0x0bcd writes, then back to page 0.
const G1_SWR: &[PhyStep] = &[
    sel(0x0bcd),
    wp(0x0bcd, 0x14, 0x5065),
    wp(0x0bcd, 0x14, 0xd065),
    sel(0x0bc8),
    wp(0x0bc8, 0x11, 0x5655),
    sel(0x0bcd),
    wp(0x0bcd, 0x14, 0x1065),
    wp(0x0bcd, 0x14, 0x9065),
    wp(0x0bcd, 0x14, 0x1065),
    sel(0x0000),
];

// RTL8168g/8111g step 1 (VER 40): firmware, two read-branches
// off page 0x0a46, auto-speed-down, 10M/ALDPS adjust, EEE
// auto-fallback, UC LPF param, RGMII modify, the SWR block,
// ALDPS disable, and the G EEE helper.
fn config_g_1<R: RegFile>(seq: &mut Seq<'_, R>, txcfg: u32) -> Result<(), PhyError> {
    seq.run(&[PhyStep::Firmware], txcfg)?;
    let v = seq.read_paged(0x0a46, 0x10)?;
    seq.run(
        &[if v & 0x0100 != 0 {
            mp(0x0bcc, 0x12, 0x8000, 0x0000)
        } else {
            mp(0x0bcc, 0x12, 0x0000, 0x8000)
        }],
        txcfg,
    )?;
    let v = seq.read_paged(0x0a46, 0x13)?;
    seq.run(
        &[if v & 0x0100 != 0 {
            mp(0x0c41, 0x15, 0x0000, 0x0002)
        } else {
            mp(0x0c41, 0x15, 0x0002, 0x0000)
        }],
        txcfg,
    )?;
    seq.run(&[mp(0x0a44, 0x11, 0x0000, 0x000c)], txcfg)?;
    seq.run(G_10M_ALDPS, txcfg)?;
    seq.run(&[mp(0x0a4b, 0x11, 0x0000, 0x0004)], txcfg)?;
    seq.run(&[gp(0x8012, 0x0000, 0x8000)], txcfg)?;
    seq.run(&[mp(0x0c42, 0x11, 0x2000, 0x4000)], txcfg)?;
    seq.run(G1_SWR, txcfg)?;
    seq.run(G_DISABLE_ALDPS, txcfg)?;
    seq.run(G_EEE, txcfg)
}

// RTL8168h/8111h step 2 (VER 46, 48): firmware, two params, a
// page modify, 10M enable, the ADC-bias ioffset block (MAC OCP
// reads 0xdd02/0xdd00; skipped when the computed ioffset is
// 0xFFFF), the rlen block (TX LPF corner from page 0x0bcd
// register 0x16's low nibble), two disables, ALDPS disable, and
// the G EEE helper.
fn config_h_2<R: RegFile>(seq: &mut Seq<'_, R>, txcfg: u32) -> Result<(), PhyError> {
    seq.run(&[PhyStep::Firmware], txcfg)?;
    seq.run(
        &[
            gp(0x808a, 0x003f, 0x000a),
            gp(0x0811, 0x0000, 0x0800),
            mp(0x0a42, 0x16, 0x0000, 0x0002),
        ],
        txcfg,
    )?;
    seq.run(G_ENABLE_10M, txcfg)?;
    seq.mac_ocp_write(0xdd02, 0x807d)?;
    let data1 = seq.mac_ocp_read(0xdd02)?;
    let data2 = seq.mac_ocp_read(0xdd00)?;
    let mut ioffset = (data2 >> 1) & 0x7ff8;
    ioffset |= data2 & 0x0007;
    if data1 & 0x0080 != 0 {
        ioffset |= 0x8000;
    }
    if ioffset != 0xffff {
        seq.run(&[wp(0x0bcf, 0x16, ioffset)], txcfg)?;
    }
    let data = seq.read_paged(0x0bcd, 0x16)? & 0x000f;
    let rlen = data.saturating_sub(3);
    let data = rlen | (rlen << 4) | (rlen << 8) | (rlen << 12);
    seq.run(&[wp(0x0bcd, 0x17, data)], txcfg)?;
    seq.run(
        &[
            mp(0x0a44, 0x11, 0x0080, 0x0000),
            mp(0x0a43, 0x10, 0x0001, 0x0000),
        ],
        txcfg,
    )?;
    seq.run(G_DISABLE_ALDPS, txcfg)?;
    seq.run(G_EEE, txcfg)
}

// ── Dispatch ──────────────────────────────────────────────────────

/// The per-revision program for a MAC version number. Pure-table
/// revisions are named by their table; revisions that branch on
/// hardware state are named by their config function.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Revision {
    Bef,
    Cp1,
    Cp2,
    C1,
    C2,
    C3,
    D1,
    D2,
    D4,
    E1,
    E2,
    F1,
    F2,
    M8411,
    G1,
    G2,
    H2,
    Ep2,
    M8117,
}

/// Linux's `r8169_phy_config` dispatch, restricted to the
/// revisions this driver binds. `None` covers the NULL entries
/// (VER 10, 31) and every version with no 8168 table — those
/// chips get no PHY programming, not an error.
pub const fn revision_for(ver: u32) -> Option<Revision> {
    match ver {
        17 => Some(Revision::Bef),
        18 => Some(Revision::Cp1),
        19 => Some(Revision::C1),
        20 => Some(Revision::C2),
        21 | 22 => Some(Revision::C3),
        23 | 24 => Some(Revision::Cp2),
        25 => Some(Revision::D1),
        26 => Some(Revision::D2),
        28 => Some(Revision::D4),
        32 | 33 => Some(Revision::E1),
        34 => Some(Revision::E2),
        35 => Some(Revision::F1),
        36 => Some(Revision::F2),
        38 => Some(Revision::M8411),
        40 => Some(Revision::G1),
        42..=44 => Some(Revision::G2),
        46 | 48 => Some(Revision::H2),
        51 => Some(Revision::Ep2),
        52 => Some(Revision::M8117),
        _ => None,
    }
}

/// Program the PHY for this chip's MAC version, in Linux's
/// order. `mac_version` is the already-decoded
/// [`crate::features::mac_version_from_xid`] result; `txcfg` is
/// the raw TxConfig value the firmware lookup extracts the XID
/// from. Unknown versions and chips without a table are logged
/// and skipped — bring-up continues without PHY programming, as
/// it does today. A step error aborts the sequence and is
/// returned; the wire-in logs it and continues bring-up.
pub fn configure_phy_8168(
    mmio: &MmioRegion,
    mac_version: Option<u32>,
    txcfg: u32,
) -> Result<(), PhyError> {
    let Some(ver) = mac_version else {
        let _ = writeln!(
            narf_console::Writer,
            "  rtl8168: unknown MAC version; skipping PHY tables",
        );
        return Ok(());
    };
    let Some(rev) = revision_for(ver) else {
        let _ = writeln!(
            narf_console::Writer,
            "  rtl8168: no PHY table for MAC version {}; skipping",
            ver,
        );
        return Ok(());
    };
    let mut regs = crate::features::MmioRegs(mmio);
    run_phy_program(&mut regs, Some(mmio), ver, rev, txcfg)
}

/// Run revision `rev`'s program for MAC version `ver` over `regs`
/// (the driver's BAR, or a register model). `mmio` carries the BAR
/// for the firmware interpreter and EFUSE reads.
fn run_phy_program<R: RegFile>(
    regs: &mut R,
    mmio: Option<&MmioRegion>,
    ver: u32,
    rev: Revision,
    txcfg: u32,
) -> Result<(), PhyError> {
    let mut seq = Seq::new(regs, mmio, ver);
    // Establish the page-0 invariant the tracker assumes.
    seq.select(0)?;
    match rev {
        Revision::Bef => seq.run(BEF, txcfg),
        Revision::Cp1 => seq.run(CP1, txcfg),
        Revision::Cp2 => seq.run(CP2, txcfg),
        Revision::C1 => seq.run(C1, txcfg),
        Revision::C2 => seq.run(C2, txcfg),
        Revision::C3 => seq.run(C3, txcfg),
        Revision::D1 => config_d_1(&mut seq, mmio, txcfg),
        Revision::D2 => config_d_2(&mut seq, mmio, txcfg),
        Revision::D4 => seq.run(D4, txcfg),
        Revision::E1 => seq.run(E1, txcfg),
        Revision::E2 => seq.run(E2, txcfg),
        Revision::F1 => {
            seq.run(F1_PRE, txcfg)?;
            seq.run(F_CORE, txcfg)?;
            seq.run(F1_POST, txcfg)
        }
        Revision::F2 => {
            seq.run(F2_PRE, txcfg)?;
            seq.run(F_CORE, txcfg)
        }
        Revision::M8411 => {
            seq.run(&[PhyStep::Firmware], txcfg)?;
            seq.run(F_CORE, txcfg)?;
            seq.run(M8411_PRE, txcfg)?;
            seq.run(M8411_POST, txcfg)
        }
        Revision::G1 => config_g_1(&mut seq, txcfg),
        Revision::G2 => seq.run(G2, txcfg),
        Revision::H2 => config_h_2(&mut seq, txcfg),
        Revision::Ep2 => {
            seq.run(G_10M_ALDPS, txcfg)?;
            seq.run(EP2_MID, txcfg)?;
            seq.run(EP2_PWM, txcfg)?;
            seq.run(G_DISABLE_ALDPS, txcfg)?;
            seq.run(G_EEE, txcfg)
        }
        Revision::M8117 => {
            seq.run(M8117_CHN, txcfg)?;
            seq.run(G_ENABLE_10M, txcfg)?;
            seq.run(M8117_TAIL, txcfg)?;
            seq.run(G_DISABLE_ALDPS, txcfg)?;
            seq.run(H_EEE, txcfg)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy_access::PhyAccess;

    #[test]
    fn phyar_command_packing() {
        // Write: FLAG | (reg << 16) | data; read: (reg << 16).
        assert_eq!(PhyAccess::phyar_write_cmd(0x05, 0x8332), 0x8005_8332);
        assert_eq!(PhyAccess::phyar_read_cmd(0x1f), 0x001f_0000);
        // The register field is 5 bits; wider values are masked.
        assert_eq!(PhyAccess::phyar_write_cmd(0x3f, 0xffff), 0x801f_ffff);
        assert_eq!(PhyAccess::phyar_read_cmd(0x20), 0x0000_0000);
    }

    #[test]
    fn revision_dispatch_covers_the_bound_family() {
        // (VER, expected revision), mirroring Linux's dispatch.
        let cases: &[(u32, Revision)] = &[
            (17, Revision::Bef),
            (18, Revision::Cp1),
            (19, Revision::C1),
            (20, Revision::C2),
            (21, Revision::C3),
            (22, Revision::C3),
            (23, Revision::Cp2),
            (24, Revision::Cp2),
            (25, Revision::D1),
            (26, Revision::D2),
            (28, Revision::D4),
            (32, Revision::E1),
            (33, Revision::E1),
            (34, Revision::E2),
            (35, Revision::F1),
            (36, Revision::F2),
            (38, Revision::M8411),
            (40, Revision::G1),
            (42, Revision::G2),
            (43, Revision::G2),
            (44, Revision::G2),
            (46, Revision::H2),
            (48, Revision::H2),
            (51, Revision::Ep2),
            (52, Revision::M8117),
        ];
        for (ver, want) in cases {
            assert_eq!(revision_for(*ver), Some(*want), "VER {}", ver);
        }
    }

    #[test]
    fn revision_dispatch_rejects_non_8168_versions() {
        // NULL-config entries in Linux's dispatch.
        assert_eq!(revision_for(10), None);
        assert_eq!(revision_for(31), None);
        // Fast-Ethernet families: different PCI IDs, never bound
        // by this driver, so no table here.
        for ver in [7, 8, 9, 29, 30, 37, 39] {
            assert_eq!(revision_for(ver), None, "VER {}", ver);
        }
        // 8125/8126/8127 territory and nonsense.
        for ver in [0, 1, 60, 61, 63, 64, 100] {
            assert_eq!(revision_for(ver), None, "VER {}", ver);
        }
    }

    #[test]
    fn bef_table_is_one_paged_write() {
        assert_eq!(BEF, &[wp(0x0001, 0x10, 0xf41b)]);
    }

    #[test]
    fn c3_table_pinned_value_for_value() {
        assert_eq!(
            C3,
            &[
                sel(0x0001),
                wp(0x0001, 0x12, 0x2300),
                wp(0x0001, 0x1d, 0x3d98),
                sel(0x0002),
                wr(0x0c, 0x7eb8),
                wr(0x06, 0x5461),
                sel(0x0003),
                wp(0x0003, 0x16, 0x0f0a),
                sel(0x0000),
                mp(0x0000, 0x16, 0x0000, 0x0001),
                mp(0x0000, 0x14, 0x0000, 0x0020),
                mp(0x0000, 0x0d, 0x0000, 0x0020),
            ]
        );
    }

    #[test]
    fn e1_table_shape() {
        // Firmware first, MMD clear last.
        assert_eq!(E1.len(), 20);
        assert_eq!(E1[0], PhyStep::Firmware);
        assert_eq!(E1[E1.len() - 1], PhyStep::MmdAnEeeAdvClear);
        assert_eq!(E1[1], dp(0x8b80, 0xffff, 0xc896));
        assert_eq!(E1[E1.len() - 2], pwr(0x0006, 0x00, 0x5a00));
    }

    #[test]
    fn ep2_channel_params_count() {
        // UC LPF param + RGMII modify + 21 channel params.
        assert_eq!(EP2_MID.len(), 23);
        assert_eq!(EP2_MID[0], gp(0x8012, 0x0000, 0x8000));
        assert_eq!(EP2_MID[1], mp(0x0c42, 0x11, 0x2000, 0x4000));
        assert_eq!(EP2_MID[EP2_MID.len() - 1], gp(0x80d7, 0xff00, 0x8400));
    }

    #[test]
    fn f1_and_8411_differ_on_the_green_extpage() {
        // The one value that separates the F1 and 8411 green
        // tables: reg 0x19 of extpage 0x78.
        assert!(F1_PRE.contains(&ep(0x0078, 0x19, 0xffff, 0x00fb)));
        assert!(M8411_PRE.contains(&ep(0x0078, 0x19, 0xffff, 0x00aa)));
        assert!(!M8411_PRE.contains(&ep(0x0078, 0x19, 0xffff, 0x00fb)));
        // The 8411 middle slice carries no firmware step: the
        // dispatch runs firmware, then the F core, then this.
        assert!(!M8411_PRE.contains(&PhyStep::Firmware));
    }

    #[test]
    fn g2_table_is_firmware_plus_g_eee() {
        assert_eq!(G2, &[PhyStep::Firmware, mp(0x0a43, 0x11, 0x0000, 0x0010),]);
    }

    #[test]
    fn shared_helpers_pinned() {
        assert_eq!(
            F_EEE,
            &[ep(0x0020, 0x15, 0x0000, 0x0100), dp(0x8b85, 0x0000, 0x2000),]
        );
        assert_eq!(
            H_EEE,
            &[
                mp(0x0a43, 0x11, 0x0000, 0x0010),
                mp(0x0a4a, 0x11, 0x0000, 0x0200),
                mp(0x0a42, 0x14, 0x0000, 0x0080),
            ]
        );
        assert_eq!(F_CORE.len(), 6);
        assert_eq!(F_CORE[0], dp(0x8b80, 0x0000, 0x0006));
        assert_eq!(F_CORE[F_CORE.len() - 1], dp(0x8b85, 0x0000, 0x2000));
    }

    #[test]
    fn d1_batch_shape() {
        assert_eq!(D1_BATCH.len(), 26);
        assert_eq!(D1_BATCH[0], sel(0x0001));
        assert_eq!(D1_BATCH[D1_BATCH.len() - 1], wp(0x0000, 0x0d, 0xf880));
        // The page-5 param segment inside the batch: plain
        // writes, not a read-modify `d_param`.
        assert_eq!(D1_BATCH[19], sel(0x0005));
        assert_eq!(D1_BATCH[20], wr(0x05, 0x8332));
        assert_eq!(D1_BATCH[21], wr(0x06, 0x5561));
    }

    #[test]
    fn firmware_names_follow_the_chip_table() {
        // Masked XIDs, as `mac_version_from_xid` produces them.
        assert_eq!(firmware_name_for_xid(0x54a), Some("rtl_nic/rtl8168fp-3.fw"));
        assert_eq!(firmware_name_for_xid(0x54b), None);
        assert_eq!(firmware_name_for_xid(0x541), Some("rtl_nic/rtl8168h-2.fw"));
        assert_eq!(firmware_name_for_xid(0x6c0), Some("rtl_nic/rtl8168h-2.fw"));
        assert_eq!(firmware_name_for_xid(0x5c8), Some("rtl_nic/rtl8411-2.fw"));
        assert_eq!(firmware_name_for_xid(0x488), Some("rtl_nic/rtl8411-1.fw"));
        assert_eq!(firmware_name_for_xid(0x481), Some("rtl_nic/rtl8168f-2.fw"));
        assert_eq!(firmware_name_for_xid(0x480), Some("rtl_nic/rtl8168f-1.fw"));
        assert_eq!(firmware_name_for_xid(0x2c8), Some("rtl_nic/rtl8168e-3.fw"));
        assert_eq!(firmware_name_for_xid(0x2c1), Some("rtl_nic/rtl8168e-1.fw"));
        assert_eq!(firmware_name_for_xid(0x2c0), Some("rtl_nic/rtl8168e-2.fw"));
        assert_eq!(firmware_name_for_xid(0x281), Some("rtl_nic/rtl8168d-1.fw"));
        assert_eq!(firmware_name_for_xid(0x280), Some("rtl_nic/rtl8168d-2.fw"));
        // Chips with no blob row: 8168ep, 8168dp, 8168c/cp.
        assert_eq!(firmware_name_for_xid(0x502), None);
        assert_eq!(firmware_name_for_xid(0x28a), None);
        assert_eq!(firmware_name_for_xid(0x3c0), None);
    }
}

#[path = "rtl8168_mac.rs"]
mod mac_revisions;

// ── MAC-side register conversations (r8169 VER_17..52) ──────────────

/// RTL8168 MAC-side register conversations Linux's `r8169_main.c`
/// performs outside the PHY: the MAC-OCP and EPHY windows, the OOB /
/// DASH hand-over, `rtl_hw_start` and its revision tables, reset,
/// receive filter, WoL and ASPM programming.
///
/// Every sequence is written over [`crate::features::RegFile`], so
/// the production driver runs it against BAR2 through
/// [`crate::features::MmioRegs`] and the fixtures run the same code
/// against [`fake::Fake8168`], a register model with the device
/// semantics the sequences depend on (ERIAR / EPHYAR / OCP flag
/// handshakes, the MAC-OCP space, CmdReset self-clear). Values are
/// Linux's, cited per function; they are never derived from this
/// module's own constants in the tests.
pub mod mac {
    use crate::features::{self, RegFile};

    /// A PCI or firmware operation interleaved with the MAC register program.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum PlatformOp {
        /// Set/clear PCI Express Link Control CLKREQ_EN, not Config2.ClkReqEn.
        ClockRequest(bool),
        /// RTL8117 MAC firmware, after the MAC setup and before enabling TX/RX.
        MacFirmware,
    }

    /// An initialization failure leaves TX/RX disabled and config registers locked.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum HwConfigError {
        /// Not an RTL8168/8111-lineage entry in Linux's revision dispatch.
        UnsupportedRevision,
        /// RTL8411B needs its external MAC patch before starting RX.
        MissingMacPatch,
        /// The external MAC patch must contain exactly 111 little-endian words.
        InvalidMacPatch,
        /// The device's PCI Express Link Control could not be updated.
        PciConfiguration,
        /// A live PHY measurement did not complete.
        Phy(crate::phy_access::PhyError),
    }

    /// External RTL8411B MAC instruction payload (Linux rtl8411b_fix_phy_down).
    pub const MAC_PATCH_NAME: &str = super::mac_revisions::MAC_PATCH_NAME;
    /// Required RTL8411B MAC instruction payload length in bytes.
    pub const MAC_PATCH_LEN: usize = super::mac_revisions::MAC_PATCH_LEN;

    // ── Register offsets (Linux `enum rtl_registers` and friends,
    //    r8169_main.c:233-430) ─────────────────────────────────────
    /// `MAC0` — station address bytes 0..3.
    pub const MAC0: u64 = 0x00;
    /// `MAC4` — station address bytes 4..5.
    pub const MAC4: u64 = 0x04;
    /// `MAR0` — multicast hash filter, 64 bits.
    pub const MAR0: u64 = 0x08;
    /// `CounterAddrLow` — tally-counter dump address + command bits.
    pub const COUNTER_ADDR_LOW: u64 = 0x10;
    /// `CounterAddrHigh`.
    pub const COUNTER_ADDR_HIGH: u64 = 0x14;
    /// `EEE_LED`.
    pub const EEE_LED: u64 = 0x1b;
    /// `TxDescStartAddrLow`.
    pub const TX_DESC_LO: u64 = 0x20;
    /// `TxDescStartAddrHigh`.
    pub const TX_DESC_HI: u64 = 0x24;
    /// `ChipCmd`.
    pub const CHIP_CMD: u64 = 0x37;
    /// `TxPoll`.
    pub const TX_POLL: u64 = 0x38;
    /// `IntrMask` (16-bit on the 8168).
    pub const INTR_MASK: u64 = 0x3c;
    /// `IntrStatus` (16-bit, write-1-to-clear).
    pub const INTR_STATUS: u64 = 0x3e;
    /// `TxConfig`.
    pub const TX_CONFIG: u64 = 0x40;
    /// `RxConfig`.
    pub const RX_CONFIG: u64 = 0x44;
    /// `Cfg9346` — config-register write lock.
    pub const CFG9346: u64 = 0x50;
    /// `Config2`.
    pub const CONFIG2: u64 = 0x53;
    /// `Config3`.
    pub const CONFIG3: u64 = 0x54;
    /// `Config5`.
    pub const CONFIG5: u64 = 0x56;
    /// `PHYstatus`.
    pub const PHY_STATUS: u64 = 0x6c;
    /// `PMCH` — D3 PLL power-down control.
    pub const PMCH: u64 = 0x6f;
    /// `EPHYAR` — PCIe PHY (SerDes) access register.
    pub const EPHYAR: u64 = 0x80;
    /// `OCPDR` — MAC OCP window.
    pub const OCPDR: u64 = 0xb0;
    /// `GPHY_OCP` — PHY OCP window.
    pub const GPHY_OCP: u64 = 0xb8;
    /// `DLLPR`.
    pub const DLLPR: u64 = 0xd0;
    /// `MCU`.
    pub const MCU: u64 = 0xd3;
    /// `RxMaxSize`.
    pub const RX_MAX_SIZE: u64 = 0xda;
    /// `CPlusCmd`.
    pub const CPLUS_CMD: u64 = 0xe0;
    /// `IntrMitigate`.
    pub const INTR_MITIGATE: u64 = 0xe2;
    /// `RxDescAddrLow`.
    pub const RX_DESC_LO: u64 = 0xe4;
    /// `RxDescAddrHigh`.
    pub const RX_DESC_HI: u64 = 0xe8;
    /// `MaxTxPacketSize` (8168; units of 128 bytes).
    pub const MAX_TX_PACKET_SIZE: u64 = 0xec;
    /// `MISC` (8168e and later).
    pub const MISC: u64 = 0xf0;
    /// `MISC_1`.
    pub const MISC_1: u64 = 0xf2;
    /// `IBCR0` — OOB (CMAC) control 0.
    pub const IBCR0: u64 = 0xf8;
    /// `IBCR2` — OOB (CMAC) control 2.
    pub const IBCR2: u64 = 0xf9;
    /// `IBISR0` — OOB (CMAC) interrupt status 0.
    pub const IBISR0: u64 = 0xfb;

    // ── Register bits ────────────────────────────────────────────
    /// `ChipCmd` `StopReq`.
    pub const CMD_STOP_REQ: u8 = 0x80;
    /// `ChipCmd` `CmdReset`.
    pub const CMD_RESET: u8 = 0x10;
    /// `ChipCmd` `CmdRxEnb`.
    pub const CMD_RX_ENB: u8 = 0x08;
    /// `ChipCmd` `CmdTxEnb`.
    pub const CMD_TX_ENB: u8 = 0x04;
    /// `Cfg9346_Unlock`.
    pub const CFG9346_UNLOCK: u8 = 0xc0;
    /// `Cfg9346_Lock`.
    pub const CFG9346_LOCK: u8 = 0x00;
    /// `TXCFG_AUTO_FIFO` (8111e-vl and later).
    pub const TXCFG_AUTO_FIFO: u32 = 1 << 7;
    /// `TXCFG_EMPTY` (8111e-vl and later).
    pub const TXCFG_EMPTY: u32 = 1 << 11;
    /// `TX_DMA_BURST << TxDMAShift` (unlimited).
    pub const TX_DMA_BURST: u32 = 7 << 8;
    /// `InterFrameGap << TxInterFrameGapShift` (the shortest).
    pub const TX_IFG: u32 = 3 << 24;
    /// `RX128_INT_EN`.
    pub const RX128_INT_EN: u32 = 1 << 15;
    /// `RX_MULTI_EN`.
    pub const RX_MULTI_EN: u32 = 1 << 14;
    /// `RX_FIFO_THRESH` (no threshold before first PCI transfer).
    pub const RX_FIFO_THRESH: u32 = 7 << 13;
    /// `RX_EARLY_OFF`.
    pub const RX_EARLY_OFF: u32 = 1 << 11;
    /// `RX_DMA_BURST` (unlimited).
    pub const RX_DMA_BURST: u32 = 7 << 8;
    /// `AcceptErr`.
    pub const ACCEPT_ERR: u32 = 0x20;
    /// `AcceptRunt`.
    pub const ACCEPT_RUNT: u32 = 0x10;
    /// `AcceptBroadcast`.
    pub const ACCEPT_BROADCAST: u32 = 0x08;
    /// `AcceptMulticast`.
    pub const ACCEPT_MULTICAST: u32 = 0x04;
    /// `AcceptMyPhys`.
    pub const ACCEPT_MY_PHYS: u32 = 0x02;
    /// `AcceptAllPhys`.
    pub const ACCEPT_ALL_PHYS: u32 = 0x01;
    /// `RX_CONFIG_ACCEPT_ERR_MASK`.
    pub const RX_CONFIG_ACCEPT_ERR_MASK: u32 = 0x30;
    /// `RX_CONFIG_ACCEPT_OK_MASK`.
    pub const RX_CONFIG_ACCEPT_OK_MASK: u32 = 0x0f;
    /// `RX_CONFIG_ACCEPT_MASK`.
    pub const RX_CONFIG_ACCEPT_MASK: u32 = 0x3f;
    /// `Config2` `ClkReqEn`.
    pub const CONFIG2_CLKREQ_EN: u8 = 1 << 7;
    /// `Config2` `PME_SIGNAL` (8168c and later).
    pub const CONFIG2_PME_SIGNAL: u8 = 1 << 5;
    /// `Config3` `Rdy_to_L23`.
    pub const CONFIG3_RDY_TO_L23: u8 = 1 << 1;
    /// `Config5` `ASPM_en`.
    pub const CONFIG5_ASPM_EN: u8 = 1 << 0;
    /// `PMCH` `D3COLD_NO_PLL_DOWN`.
    pub const D3COLD_NO_PLL_DOWN: u8 = 1 << 7;
    /// `PMCH` `D3HOT_NO_PLL_DOWN`.
    pub const D3HOT_NO_PLL_DOWN: u8 = 1 << 6;
    /// `DLLPR` `PFM_EN`.
    pub const DLLPR_PFM_EN: u8 = 1 << 6;
    /// `DLLPR` `TX_10M_PS_EN`.
    pub const DLLPR_TX_10M_PS_EN: u8 = 1 << 7;
    /// `MCU` `NOW_IS_OOB`.
    pub const MCU_NOW_IS_OOB: u8 = 1 << 7;
    /// `MCU` `TX_EMPTY | RX_EMPTY`.
    pub const MCU_RXTX_EMPTY: u8 = (1 << 5) | (1 << 4);
    /// `MCU` `LINK_LIST_RDY`.
    pub const MCU_LINK_LIST_RDY: u8 = 1 << 1;
    /// `MISC` `RXDV_GATED_EN`.
    pub const MISC_RXDV_GATED_EN: u32 = 1 << 19;
    /// `MISC_1` `PFM_D3COLD_EN`.
    pub const MISC_1_PFM_D3COLD_EN: u8 = 1 << 6;
    /// `EPHYAR_FLAG` / `EPHYAR_WRITE_CMD`.
    pub const EPHYAR_FLAG: u32 = 0x8000_0000;
    /// `EPHYAR_REG_MASK`.
    pub const EPHYAR_REG_MASK: u32 = 0x1f;
    /// `EPHYAR_REG_SHIFT`.
    pub const EPHYAR_REG_SHIFT: u32 = 16;
    /// `EPHYAR_DATA_MASK`.
    pub const EPHYAR_DATA_MASK: u32 = 0xffff;
    /// `OCPAR_FLAG` on the MAC OCP window.
    pub const OCP_FLAG: u32 = 0x8000_0000;

    /// `rtl_is_8168evl_up` (r8169_main.c:866): VER_34..=52 except 39.
    pub const fn is_8168evl_up(ver: u32) -> bool {
        ver >= 34 && ver != 39 && ver <= 52
    }

    // ── Small helpers ────────────────────────────────────────────

    /// Busy-wait `us` microseconds through the scheduler's responsive
    /// spin (Linux `fsleep` / `msleep` / `udelay` at the call sites
    /// that cite them). The sleep pumps keep running.
    pub fn delay_us(us: u64) {
        let _ = features::wait_us(us, 1, || false);
    }

    /// `rtl_pci_commit` (r8169_main.c:825): read an arbitrary register
    /// to post the preceding writes.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn pci_commit<R: RegFile>(regs: &R) {
        // SAFETY: forwarded contract.
        let _ = unsafe { regs.read8(CHIP_CMD) };
    }

    /// `r8169_mod_reg8_cond` (r8169_main.c:846): set or clear `bits`,
    /// writing only when the value changes.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn mod_reg8_cond<R: RegFile>(regs: &mut R, reg: u64, bits: u8, cond: bool) {
        // SAFETY: forwarded contract.
        let old = unsafe { regs.read8(reg) };
        let val = if cond { old | bits } else { old & !bits };
        if val != old {
            // SAFETY: as above.
            unsafe { regs.write8(reg, val) };
        }
    }

    /// Read-modify-write a byte register: `(cur & !clear) | set`
    /// (Linux `rtl_mod_config2` / `rtl_mod_config5` and the many
    /// open-coded `RTL_W8(tp, r, RTL_R8(tp, r) & ~x)` forms).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn mod8<R: RegFile>(regs: &mut R, reg: u64, clear: u8, set: u8) {
        // SAFETY: forwarded contract.
        let v = unsafe { regs.read8(reg) };
        // SAFETY: as above.
        unsafe { regs.write8(reg, (v & !clear) | set) };
    }

    /// Read-modify-write a dword register.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn mod32<R: RegFile>(regs: &mut R, reg: u64, clear: u32, set: u32) {
        // SAFETY: forwarded contract.
        let v = unsafe { regs.read32(reg) };
        // SAFETY: as above.
        unsafe { regs.write32(reg, (v & !clear) | set) };
    }

    // ── MAC OCP window (r8169_main.c:1137-1182) ──────────────────

    /// `__r8168_mac_ocp_write`. A misaligned or out-of-range address
    /// is dropped, as Linux's `rtl_ocp_reg_failure` does.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn mac_ocp_write<R: RegFile>(regs: &mut R, reg: u32, data: u16) {
        if !crate::phy_access::ocp_addr_ok(reg) {
            return;
        }
        // SAFETY: forwarded contract.
        unsafe { regs.write32(OCPDR, OCP_FLAG | (reg << 15) | data as u32) };
    }

    /// `__r8168_mac_ocp_read`. A bad address reads 0, as in Linux.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn mac_ocp_read<R: RegFile>(regs: &mut R, reg: u32) -> u16 {
        if !crate::phy_access::ocp_addr_ok(reg) {
            return 0;
        }
        // SAFETY: forwarded contract.
        unsafe { regs.write32(OCPDR, reg << 15) };
        // SAFETY: as above.
        unsafe { regs.read32(OCPDR) as u16 }
    }

    /// `r8168_mac_ocp_modify`: `(cur & !mask) | set`. Linux holds
    /// `mac_ocp_lock` across the pair; every caller here owns the
    /// window exclusively (`&mut R`), which is the same guarantee.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn mac_ocp_modify<R: RegFile>(regs: &mut R, reg: u32, mask: u16, set: u16) {
        // SAFETY: forwarded contract.
        let cur = unsafe { mac_ocp_read(regs, reg) };
        // SAFETY: as above.
        unsafe { mac_ocp_write(regs, reg, (cur & !mask) | set) };
    }

    // ── EPHY window (r8169_main.c:1393-1415, 2958-2971) ──────────

    /// `rtl_ephy_write`: command word, wait up to 100 x 10 µs for the
    /// flag to drop, then the mandated 10 µs settle (`udelay(10)`).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn ephy_write<R: RegFile>(regs: &mut R, reg: u32, value: u16) {
        // SAFETY: forwarded contract.
        unsafe {
            regs.write32(
                EPHYAR,
                EPHYAR_FLAG
                    | (value as u32 & EPHYAR_DATA_MASK)
                    | (reg & EPHYAR_REG_MASK) << EPHYAR_REG_SHIFT,
            )
        };
        let r = &*regs;
        // SAFETY: as above.
        let _ = features::wait_us(10, 100, || unsafe { r.read32(EPHYAR) } & EPHYAR_FLAG == 0);
        delay_us(10);
    }

    /// `rtl_ephy_read`: command word, wait up to 100 x 10 µs for the
    /// flag to rise, return the data — or `0xffff` (Linux `~0` as
    /// `u16`) on timeout.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn ephy_read<R: RegFile>(regs: &mut R, reg: u32) -> u16 {
        // SAFETY: forwarded contract.
        unsafe { regs.write32(EPHYAR, (reg & EPHYAR_REG_MASK) << EPHYAR_REG_SHIFT) };
        let r = &*regs;
        // SAFETY: as above.
        let ok = features::wait_us(10, 100, || unsafe { r.read32(EPHYAR) } & EPHYAR_FLAG != 0);
        if !ok {
            return 0xffff;
        }
        // SAFETY: as above.
        (unsafe { regs.read32(EPHYAR) } & EPHYAR_DATA_MASK) as u16
    }

    // ── Reset, OOB hand-over, DASH (r8169_main.c:1459-1593,
    //    2666-2759, 5359-5530) ─────────────────────────────────────

    /// `rtl_hw_reset` (r8169_main.c:2671): `CmdReset`, then up to
    /// 100 x 100 µs for it to self-clear. Returns whether it cleared
    /// (Linux only logs a timeout; callers here decide).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn hw_reset<R: RegFile>(regs: &mut R) -> bool {
        // SAFETY: forwarded contract.
        unsafe { regs.write8(CHIP_CMD, CMD_RESET) };
        let r = &*regs;
        // SAFETY: as above.
        features::wait_us(100, 100, || unsafe { r.read8(CHIP_CMD) } & CMD_RESET == 0)
    }

    /// `rtl8169_irq_mask_and_ack` (r8169_main.c:1664): mask, ack all,
    /// commit. The 8168 port is 16 bits wide.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn irq_mask_and_ack<R: RegFile>(regs: &mut R) {
        // SAFETY: forwarded contract.
        unsafe {
            regs.write16(INTR_MASK, 0);
            regs.write16(INTR_STATUS, 0xffff);
            pci_commit(regs);
        }
    }

    /// `rtl_init_rxcfg` (r8169_main.c:2589), restricted to the 8168
    /// family this driver binds (the 8125 arms live in the 8125
    /// drivers).
    pub const fn init_rxcfg_value(ver: u32) -> u32 {
        match ver {
            2..=6 | 10..=17 => RX_FIFO_THRESH | RX_DMA_BURST,
            18..=24 | 34..=36 | 38 => RX128_INT_EN | RX_MULTI_EN | RX_DMA_BURST,
            40..=52 => RX128_INT_EN | RX_MULTI_EN | RX_DMA_BURST | RX_EARLY_OFF,
            _ => RX128_INT_EN | RX_DMA_BURST,
        }
    }

    /// Program [`init_rxcfg_value`].
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn init_rxcfg<R: RegFile>(regs: &mut R, ver: u32) {
        // SAFETY: forwarded contract.
        unsafe { regs.write32(RX_CONFIG, init_rxcfg_value(ver)) };
    }

    /// `rtl_wait_txrx_fifo_empty` (r8169_main.c:2729), 8168 arm:
    /// VER_40..52 wait for `TXCFG_EMPTY`, then for MCU `RXTX_EMPTY`,
    /// each up to 42 x 100 µs. Returns whether both drained.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn wait_txrx_fifo_empty<R: RegFile>(regs: &mut R, ver: u32) -> bool {
        if !(40..=52).contains(&ver) {
            return true;
        }
        let r = &*regs;
        // SAFETY: forwarded contract.
        let tx = features::wait_us(
            100,
            42,
            || unsafe { r.read32(TX_CONFIG) } & TXCFG_EMPTY != 0,
        );
        let rx = features::wait_us(100, 42, || {
            // SAFETY: as above.
            (unsafe { r.read8(MCU) } & MCU_RXTX_EMPTY) == MCU_RXTX_EMPTY
        });
        tx && rx
    }

    /// `rtl_enable_rxdvgate` (r8169_main.c:2754): gate RXDV, wait 2 ms,
    /// drain the FIFOs.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn enable_rxdvgate<R: RegFile>(regs: &mut R, ver: u32) {
        // SAFETY: forwarded contract.
        unsafe { mod32(regs, MISC, 0, MISC_RXDV_GATED_EN) };
        delay_us(2000);
        // SAFETY: as above.
        let _ = unsafe { wait_txrx_fifo_empty(regs, ver) };
    }

    /// `rtl_disable_rxdvgate` (r8169_main.c:2749).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn disable_rxdvgate<R: RegFile>(regs: &mut R) {
        // SAFETY: forwarded contract.
        unsafe { mod32(regs, MISC, MISC_RXDV_GATED_EN, 0) };
    }

    /// Linux `rtl_loop_wait(tp, c, us, n, high)` (r8169_main.c:893)
    /// as a future: check `cond`, then sleep `us` on the timer wheel,
    /// at most `n` times — the same window, but the CPU is free while
    /// it waits (AGENTS.md sync -> async bridge rules: no busy spin on
    /// a register). Returns whether `cond` held.
    pub async fn poll_async(us: u64, n: u32, mut cond: impl FnMut() -> bool) -> bool {
        for _ in 0..n {
            if cond() {
                return true;
            }
            narf_time::sleep(core::time::Duration::from_micros(us)).await;
        }
        false
    }

    /// `rtl_ocp_tx_cond`'s window in `rtl8168ep_stop_cmac`:
    /// `rtl_loop_wait_high(tp, &rtl_ocp_tx_cond, 50000, 2000)` —
    /// 2000 checks, 50 ms apart (r8169_main.c:1481).
    pub const STOP_CMAC_POLL: (u64, u32) = (50_000, 2000);

    /// `rtl8168ep_stop_cmac` (r8169_main.c:1478): stop the DASH CMAC —
    /// clear IBCR2 bit 0, wait (Linux's window, [`STOP_CMAC_POLL`],
    /// asynchronously) for IBISR0 bit 5, acknowledge it, clear IBCR0
    /// bit 0. `window` is `(interval_us, checks)`; the driver passes
    /// [`STOP_CMAC_POLL`]. Returns whether bit 5 rose (Linux only
    /// logs a timeout and carries on, as this does).
    ///
    /// # Safety
    /// The caller owns the register window for the whole future.
    pub async unsafe fn stop_cmac_8168ep<R: RegFile>(regs: &mut R, window: (u64, u32)) -> bool {
        // SAFETY: forwarded contract.
        unsafe { mod8(regs, IBCR2, 0x01, 0) };
        let done = {
            let r = &*regs;
            poll_async(window.0, window.1, || {
                // SAFETY: as above.
                (unsafe { r.read8(IBISR0) } & 0x20) != 0
            })
            .await
        };
        // SAFETY: as above.
        unsafe {
            mod8(regs, IBISR0, 0, 0x20);
            mod8(regs, IBCR0, 0x01, 0);
        }
        done
    }

    /// `r8168g_wait_ll_share_fifo_ready` (r8169_main.c:5364): MCU
    /// `LINK_LIST_RDY`, up to 42 x 100 µs.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn wait_ll_share_fifo_ready<R: RegFile>(regs: &mut R) -> bool {
        let r = &*regs;
        // SAFETY: forwarded contract.
        features::wait_us(100, 42, || unsafe { r.read8(MCU) } & MCU_LINK_LIST_RDY != 0)
    }

    /// `rtl_hw_init_8168g` (r8169_main.c:5486): the 8168g+ hand-over
    /// from the OOB firmware to the host driver — RXDV gate + FIFO
    /// drain, TE/RE off, `msleep(1)`, clear MCU `NOW_IS_OOB`, MAC-OCP
    /// 0xe8de bit 14 clear (wait link list), bit 15 set (wait again).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn hw_init_8168g<R: RegFile>(regs: &mut R, ver: u32) {
        // SAFETY: forwarded contract.
        unsafe {
            enable_rxdvgate(regs, ver);
            mod8(regs, CHIP_CMD, CMD_TX_ENB | CMD_RX_ENB, 0);
        }
        delay_us(1000);
        // SAFETY: as above.
        unsafe {
            mod8(regs, MCU, MCU_NOW_IS_OOB, 0);
            mac_ocp_modify(regs, 0xe8de, 1 << 14, 0);
            let _ = wait_ll_share_fifo_ready(regs);
            mac_ocp_modify(regs, 0xe8de, 0, 1 << 15);
            let _ = wait_ll_share_fifo_ready(regs);
        }
    }

    /// `rtl_hw_initialize` (r8169_main.c:5518), 8168 arms: VER_51..52
    /// stop the CMAC first (`cmac_window`, see [`stop_cmac_8168ep`]),
    /// then VER_40..52 run `rtl_hw_init_8168g`.
    ///
    /// # Safety
    /// The caller owns the register window for the whole future.
    pub async unsafe fn hw_initialize<R: RegFile>(regs: &mut R, ver: u32, cmac_window: (u64, u32)) {
        match ver {
            51..=52 => {
                // SAFETY: forwarded contract.
                let _ = unsafe { stop_cmac_8168ep(regs, cmac_window) }.await;
                // SAFETY: as above.
                unsafe { hw_init_8168g(regs, ver) };
            }
            // SAFETY: forwarded contract.
            40..=48 => unsafe { hw_init_8168g(regs, ver) },
            _ => {}
        }
    }

    /// `enum rtl_dash_type`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum DashType {
        /// No DASH controller.
        None,
        /// 8168dp-style DASH (VER_28, VER_31).
        Dp,
        /// 8168ep-style DASH (VER_51, VER_52).
        Ep,
    }

    /// `rtl_get_dash_type` (r8169_main.c:1576), 8168 arms.
    pub const fn dash_type(ver: u32) -> DashType {
        match ver {
            28 | 31 => DashType::Dp,
            51..=52 => DashType::Ep,
            _ => DashType::None,
        }
    }

    /// ERIAR command bits for the 8168ep OOB window: the OOB type,
    /// plus `r8168fp_adjust_ocp_cmd`'s `0xf70 << 18` on VER_52
    /// (r8169_main.c:1035).
    pub const fn oob_cmd(ver: u32) -> u32 {
        if ver == 52 {
            features::ERI_TYPE_OOB | (0xf70 << 18)
        } else {
            features::ERI_TYPE_OOB
        }
    }

    /// `r8168ep_ocp_read` (r8169_main.c:1423).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn ep_ocp_read<R: RegFile>(regs: &mut R, ver: u32, reg: u32) -> u32 {
        // SAFETY: forwarded contract.
        unsafe { features::eri_read_type(regs, reg, oob_cmd(ver)) }
    }

    /// `r8168ep_ocp_write` (r8169_main.c:1436).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn ep_ocp_write<R: RegFile>(regs: &mut R, ver: u32, mask: u8, reg: u32, data: u32) {
        let mask = ((mask as u32) & 0x0f) << features::ERI_MASK_SHIFT;
        // SAFETY: forwarded contract.
        unsafe { features::eri_write_type(regs, reg, mask, data, oob_cmd(ver)) }
    }

    /// `OOB_CMD_DRIVER_START`.
    pub const OOB_CMD_DRIVER_START: u32 = 0x05;
    /// `OOB_CMD_DRIVER_STOP`.
    pub const OOB_CMD_DRIVER_STOP: u32 = 0x06;

    /// `rtl_dash_is_enabled` (r8169_main.c:1563): on EP, OOB 0x128
    /// bit 0 (`r8168ep_check_dash`).
    ///
    /// LINUX-GAP: the DP flavour (`r8168dp_check_dash` over OCPAR,
    /// VER_28/31) is not ported and reads as disabled.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn dash_enabled<R: RegFile>(regs: &mut R, ver: u32, ty: DashType) -> bool {
        match ty {
            // SAFETY: forwarded contract.
            DashType::Ep => (unsafe { ep_ocp_read(regs, ver, 0x128) } & 1) != 0,
            DashType::Dp | DashType::None => false,
        }
    }

    /// `rtl8168ep_driver_start` (r8169_main.c:1493): tell the OOB
    /// firmware the host driver runs — OOB 0x180 = DRIVER_START, OOB
    /// 0x30 |= 1, and only with DASH enabled wait (30 x 10 ms) for
    /// OOB 0x124 bit 0. `rtl8168_driver_start` dispatches here for EP;
    /// LINUX-GAP: the DP flavour is not ported (no-op).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn driver_start<R: RegFile>(regs: &mut R, ver: u32, ty: DashType, enabled: bool) {
        if ty != DashType::Ep {
            return;
        }
        // SAFETY: forwarded contract.
        unsafe {
            ep_ocp_write(regs, ver, 0x01, 0x180, OOB_CMD_DRIVER_START);
            let v = ep_ocp_read(regs, ver, 0x30);
            ep_ocp_write(regs, ver, 0x01, 0x30, v | 0x01);
        }
        if enabled {
            // SAFETY: as above.
            let _ = features::wait_us(
                10_000,
                30,
                || unsafe { ep_ocp_read(regs, ver, 0x124) } & 1 != 0,
            );
        }
    }

    /// `rtl8168ep_driver_stop` (r8169_main.c:1525): stop the CMAC,
    /// OOB 0x180 = DRIVER_STOP, OOB 0x30 |= 1, and with DASH enabled
    /// wait (10 x 10 ms) for OOB 0x124 bit 0 to drop. LINUX-GAP: DP
    /// not ported (no-op).
    ///
    /// # Safety
    /// The caller owns the register window for the whole future.
    pub async unsafe fn driver_stop<R: RegFile>(
        regs: &mut R,
        ver: u32,
        ty: DashType,
        enabled: bool,
        cmac_window: (u64, u32),
    ) {
        if ty != DashType::Ep {
            return;
        }
        // SAFETY: forwarded contract.
        let _ = unsafe { stop_cmac_8168ep(regs, cmac_window) }.await;
        // SAFETY: as above.
        unsafe {
            ep_ocp_write(regs, ver, 0x01, 0x180, OOB_CMD_DRIVER_STOP);
            let v = ep_ocp_read(regs, ver, 0x30);
            ep_ocp_write(regs, ver, 0x01, 0x30, v | 0x01);
        }
        if enabled {
            // SAFETY: as above.
            let _ = features::wait_us(
                10_000,
                10,
                || unsafe { ep_ocp_read(regs, ver, 0x124) } & 1 == 0,
            );
        }
    }

    /// `rtl_set_d3_pll_down` (r8169_main.c).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn set_d3_pll_down<R: RegFile>(regs: &mut R, ver: u32, enable: bool) {
        match ver {
            2..=24 | 28 | 31 | 38 => {}
            80 => {
                // SAFETY: forwarded contract.
                unsafe { mod_reg8_cond(regs, PMCH, D3HOT_NO_PLL_DOWN | D3COLD_NO_PLL_DOWN, true) }
            }
            // SAFETY: forwarded contract.
            _ => unsafe {
                mod_reg8_cond(regs, PMCH, D3HOT_NO_PLL_DOWN, true);
                mod_reg8_cond(regs, PMCH, D3COLD_NO_PLL_DOWN, !enable);
            },
        }
    }

    /// `rtl_wol_enable_rx` (r8169_main.c): keep the receiver open for the
    /// frames that wake the system.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn wol_enable_rx<R: RegFile>(regs: &mut R, ver: u32) {
        // SAFETY: forwarded contract.
        unsafe {
            if ver >= 25 {
                mod32(
                    regs,
                    RX_CONFIG,
                    0,
                    ACCEPT_BROADCAST | ACCEPT_MULTICAST | ACCEPT_MY_PHYS,
                );
            }
            if ver >= 40 {
                disable_rxdvgate(regs);
            }
        }
    }

    // ── MAC address (r8169_main.c:2559-2573, 5343-5584) ──────────

    /// `is_valid_ether_addr`: not multicast, not all-zero.
    pub const fn is_valid_ether_addr(mac: [u8; 6]) -> bool {
        mac[0] & 1 == 0
            && !(mac[0] == 0
                && mac[1] == 0
                && mac[2] == 0
                && mac[3] == 0
                && mac[4] == 0
                && mac[5] == 0)
    }

    /// `rtl_read_mac_address` (r8169_main.c:5343), 8168 arm: evl-up
    /// chips other than VER_34 keep the permanent address in ERI
    /// 0xe0 / 0xe4. `None` for chips without that copy.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn read_mac_address<R: RegFile>(regs: &mut R, ver: u32) -> Option<[u8; 6]> {
        if !is_8168evl_up(ver) || ver == 34 {
            return None;
        }
        // SAFETY: forwarded contract.
        let lo = unsafe { features::eri_read(regs, 0xe0) }.to_le_bytes();
        // SAFETY: as above.
        let hi = unsafe { features::eri_read(regs, 0xe4) }.to_le_bytes();
        Some([lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]])
    }

    /// `rtl_read_mac_from_reg(tp, mac, MAC0)`.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn read_mac0<R: RegFile>(regs: &R) -> [u8; 6] {
        let mut mac = [0u8; 6];
        for (i, b) in mac.iter_mut().enumerate() {
            // SAFETY: forwarded contract.
            *b = unsafe { regs.read8(MAC0 + i as u64) };
        }
        mac
    }

    /// `rtl_init_mac_address` (r8169_main.c:5559) without the
    /// platform (device-tree) source NARF does not have: the ERI copy
    /// if valid, else MAC0 if valid, else `random()` (`eth_random_addr`).
    /// Returns the address and whether it is random; the caller
    /// programs it with [`rar_set`].
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn init_mac_address<R: RegFile>(
        regs: &mut R,
        ver: u32,
        random: impl FnOnce() -> [u8; 6],
    ) -> ([u8; 6], bool) {
        // SAFETY: forwarded contract.
        if let Some(mac) = unsafe { read_mac_address(regs, ver) } {
            if is_valid_ether_addr(mac) {
                return (mac, false);
            }
        }
        // SAFETY: as above.
        let mac = unsafe { read_mac0(regs) };
        if is_valid_ether_addr(mac) {
            return (mac, false);
        }
        (random(), true)
    }

    /// `eth_random_addr`'s shape (locally administered, unicast) over
    /// caller-supplied entropy. LINUX-GAP: Linux draws the bytes from
    /// `get_random_bytes`; this crate has no CSPRNG dependency, so the
    /// driver feeds it the cycle counter — enough for a fallback that
    /// exists only to avoid publishing an all-zero/multicast address.
    pub const fn random_ether_addr(entropy: u64) -> [u8; 6] {
        let b = entropy.to_le_bytes();
        [(b[0] & 0xfe) | 0x02, b[1], b[2], b[3], b[4], b[5]]
    }

    /// `rtl_rar_set` (r8169_main.c:2559): under the config unlock,
    /// MAC4 = le16(addr[4..6]), commit, MAC0 = le32(addr[0..4]),
    /// commit, plus the VER_34 ERI copy (`rtl_rar_exgmac_set`).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn rar_set<R: RegFile>(regs: &mut R, ver: u32, addr: [u8; 6]) {
        let lo = u32::from_le_bytes([addr[0], addr[1], addr[2], addr[3]]);
        let hi = u16::from_le_bytes([addr[4], addr[5]]) as u32;
        // SAFETY: forwarded contract.
        unsafe {
            regs.write8(CFG9346, CFG9346_UNLOCK);
            regs.write32(MAC4, hi);
            pci_commit(regs);
            regs.write32(MAC0, lo);
            pci_commit(regs);
            if ver == 34 {
                let lo16 = u16::from_le_bytes([addr[0], addr[1]]) as u32;
                let mid = u32::from_le_bytes([addr[2], addr[3], addr[4], addr[5]]);
                features::eri_write(regs, 0xe0, features::ERI_MASK_1111, lo);
                features::eri_write(regs, 0xe4, features::ERI_MASK_1111, hi);
                features::eri_write(regs, 0xf0, features::ERI_MASK_1111, lo16 << 16);
                features::eri_write(regs, 0xf4, features::ERI_MASK_1111, mid);
            }
            regs.write8(CFG9346, CFG9346_LOCK);
        }
    }

    // ── PCIe ASPM / LTR / L1-exit (r8169_main.c:2875-3180) ───────

    /// `CSIDR` — CSI data.
    pub const CSIDR: u64 = 0x64;
    /// `CSIAR` — CSI address/command.
    pub const CSIAR: u64 = 0x68;
    /// `CSIAR_FLAG` / `CSIAR_WRITE_CMD`.
    pub const CSIAR_FLAG: u32 = 0x8000_0000;
    /// `CSIAR_BYTE_ENABLE`.
    pub const CSIAR_BYTE_ENABLE: u32 = 0x0000_f000;
    /// `CSIAR_ADDR_MASK`.
    pub const CSIAR_ADDR_MASK: u32 = 0x0000_0fff;

    /// `rtl_csi_write` (r8169_main.c:2875) for PCI function `func`.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn csi_write<R: RegFile>(regs: &mut R, func: u32, addr: u32, value: u32) {
        // SAFETY: forwarded contract.
        unsafe {
            regs.write32(CSIDR, value);
            regs.write32(
                CSIAR,
                CSIAR_FLAG | (addr & CSIAR_ADDR_MASK) | CSIAR_BYTE_ENABLE | func << 16,
            );
        }
        let r = &*regs;
        // SAFETY: as above.
        let _ = features::wait_us(10, 100, || unsafe { r.read32(CSIAR) } & CSIAR_FLAG == 0);
    }

    /// `rtl_csi_read` (r8169_main.c:2887): `!0` on timeout.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn csi_read<R: RegFile>(regs: &mut R, func: u32, addr: u32) -> u32 {
        // SAFETY: forwarded contract.
        unsafe {
            regs.write32(
                CSIAR,
                (addr & CSIAR_ADDR_MASK) | func << 16 | CSIAR_BYTE_ENABLE,
            )
        };
        let r = &*regs;
        // SAFETY: as above.
        if features::wait_us(10, 100, || unsafe { r.read32(CSIAR) } & CSIAR_FLAG != 0) {
            // SAFETY: as above.
            unsafe { regs.read32(CSIDR) }
        } else {
            !0
        }
    }

    /// `rtl_set_def_aspm_entry_latency` (r8169_main.c:2950): config
    /// byte 0x070f = 0x27 (L0s 7 us, L1 16 us). Linux tries a native
    /// extended-config write first and falls back to CSI
    /// (`rtl_csi_mod(tp, 0x070c, 0xff000000, 0x27 << 24)`); NARF's bus
    /// layer exposes no driver write to extended config space, so this
    /// always takes Linux's CSI fallback — the same byte lands either
    /// way.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn set_def_aspm_entry_latency<R: RegFile>(regs: &mut R, func: u32) {
        // SAFETY: forwarded contract.
        let v = unsafe { csi_read(regs, func, 0x070c) };
        // SAFETY: as above.
        unsafe { csi_write(regs, func, 0x070c, (v & !0xff00_0000) | (0x27 << 24)) };
    }

    /// `rtl_enable_exit_l1` (r8169_main.c:2994), 8168 arms: which
    /// events (rxdv, ltr_msg, txdma_poll, xadm, pktavi, txpla) trigger
    /// an ASPM L1 exit.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn enable_exit_l1<R: RegFile>(regs: &mut R, ver: u32) {
        // SAFETY: forwarded contract.
        unsafe {
            match ver {
                34..=36 => features::eri_set_bits(regs, 0xd4, 0x1f00),
                37..=38 => features::eri_set_bits(regs, 0xd4, 0x0c00),
                40..=52 => mac_ocp_modify(regs, 0xc0ac, 0, 0x1f80),
                _ => {}
            }
        }
    }

    /// `rtl_disable_exit_l1` (r8169_main.c:3019), 8168 arms.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn disable_exit_l1<R: RegFile>(regs: &mut R, ver: u32) {
        // SAFETY: forwarded contract.
        unsafe {
            match ver {
                34..=38 => features::eri_clear_bits(regs, 0xd4, 0x1f00),
                40..=52 => mac_ocp_modify(regs, 0xc0ac, 0x1f80, 0),
                _ => {}
            }
        }
    }

    /// `rtl_enable_ltr` (r8169_main.c:3033), 8168 arms (VER_46..48 and
    /// VER_52 fall through into the VER_51 arm), then the shared
    /// "chip can trigger LTR" lock. Other versions program nothing.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn enable_ltr<R: RegFile>(regs: &mut R, ver: u32) {
        if !matches!(ver, 46..=48 | 51 | 52) {
            return;
        }
        // SAFETY: forwarded contract (every access below).
        unsafe {
            if ver != 51 {
                // ALDPS_LTR (0xe0a2) |= ALDPS_LTR_EN; COMBO_LTR_EXTEND
                // (0xb6) |= COMBO_LTR_EXTEND_EN.
                mac_ocp_modify(regs, 0xe0a2, 0x0000, 0x0001);
                mod8(regs, 0xb6, 0, 0x01);
            }
            // LTR_SNOOP (0xe034) |= LTR_SNOOP_EN (bits 15:14).
            mac_ocp_modify(regs, 0xe034, 0x0000, 0xc000);
            mac_ocp_write(regs, 0xe02c, 0x1880);
            mac_ocp_write(regs, 0xe02e, 0x4880);
            mac_ocp_write(regs, 0xcdd8, 0x9003);
            mac_ocp_write(regs, 0xcdda, 0x9003);
            mac_ocp_write(regs, 0xcddc, 0x9003);
            mac_ocp_write(regs, 0xcdd2, 0x883c);
            mac_ocp_write(regs, 0xcdd4, 0x8c12);
            mac_ocp_write(regs, 0xcdd6, 0x9003);
            // LTR_OBFF_LOCK (0xe032): bits 1:0 = LTR_OBFF_LOCK_EN.
            mac_ocp_modify(regs, 0xe032, 0x0003, 0x0001);
        }
    }

    /// `rtl_hw_aspm_clkreq_enable` (r8169_main.c:3119), 8168 arms.
    /// `enable` turns chip-side ASPM (`Config5.ASPM_en`), CLKREQ
    /// (`Config2.ClkReqEn`) and LTR on only when the OS can manage the
    /// link's ASPM (`aspm_manageable`); otherwise — and for
    /// `enable == false` — it turns them off. VER_42/43 never enable.
    /// Versions below VER_32 are untouched.
    ///
    /// # Safety
    /// The caller owns the register window and has unlocked Cfg9346.
    pub unsafe fn aspm_clkreq_enable<R: RegFile>(
        regs: &mut R,
        ver: u32,
        enable: bool,
        aspm_manageable: bool,
    ) {
        if ver < 32 {
            return;
        }
        // SAFETY: forwarded contract (every access below).
        unsafe {
            if enable && aspm_manageable {
                if ver == 42 || ver == 43 {
                    return;
                }
                mod8(regs, CONFIG5, 0, CONFIG5_ASPM_EN);
                mod8(regs, CONFIG2, 0, CONFIG2_CLKREQ_EN);
                enable_ltr(regs, ver);
                if (46..=48).contains(&ver) {
                    // Reset the ephy tx/rx disable timer; chip can
                    // trigger L1.2.
                    mac_ocp_modify(regs, 0xe094, 0xff00, 0);
                    mac_ocp_modify(regs, 0xe092, 0x00ff, 1 << 2);
                }
            } else {
                if (46..=48).contains(&ver) {
                    mac_ocp_modify(regs, 0xe092, 0x00ff, 0);
                }
                mod8(regs, CONFIG2, CONFIG2_CLKREQ_EN, 0);
                mod8(regs, CONFIG5, CONFIG5_ASPM_EN, 0);
            }
        }
    }

    /// `rtl_aspm_is_safe` (r8169_main.c:5586): the system vendor tested
    /// ASPM L1.2 when MAC-OCP 0xc0b2 bits 3:0 are non-zero (VER_46+).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn aspm_is_safe<R: RegFile>(regs: &mut R, ver: u32) -> bool {
        // SAFETY: forwarded contract.
        ver >= 46 && (unsafe { mac_ocp_read(regs, 0xc0b2) } & 0xf) != 0
    }

    // ── hw_start (r8169_main.c:3609-3652, 4066-4122) ─────────────

    /// `e_info_8168ep_3` (r8169_main.c:3636-3641).
    pub const E_INFO_8168EP_3: [EphyInfo; 4] = [
        (0x00, 0x0000, 0x0080),
        (0x0d, 0x0100, 0x0200),
        (0x19, 0x8021, 0x0000),
        (0x1e, 0x0000, 0x2000),
    ];

    /// `EarlySize` — MaxTxPacketSize on evl-up parts.
    pub const MTPS_EARLY_SIZE: u8 = 0x27;
    /// `TxPacketMax` (`8064 >> 7`) — MaxTxPacketSize on older 8168s.
    pub const MTPS_TX_PACKET_MAX: u8 = (8064 >> 7) as u8;
    /// `R8169_RX_BUF_SIZE + 1` — `rtl_set_rx_max_size` ("Low hurts.
    /// Let's disable the filtering.", r8169_main.c:2794).
    pub const RX_MAX_SIZE_VALUE: u16 = 16384;

    /// `rtl_reset_packet_filter` (r8169_main.c:1613).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn reset_packet_filter<R: RegFile>(regs: &mut R) {
        // SAFETY: forwarded contract.
        unsafe {
            features::eri_clear_bits(regs, 0xdc, 1 << 0);
            features::eri_set_bits(regs, 0xdc, 1 << 0);
        }
    }

    /// `rtl_hw_start_8168ep` (r8169_main.c:3609).
    ///
    /// # Safety
    /// The caller owns the register window for the whole future.
    pub async unsafe fn hw_start_8168ep<R: RegFile>(
        regs: &mut R,
        func: u32,
        cmac_window: (u64, u32),
    ) {
        use features::{
            eri_write, ERI_MASK_0001 as M0001, ERI_MASK_0011 as M0011, ERI_MASK_1111 as M1111,
        };
        // SAFETY: forwarded contract.
        let _ = unsafe { stop_cmac_8168ep(regs, cmac_window) }.await;
        // SAFETY: as above (every access below).
        unsafe {
            // rtl_set_fifo_size(tp, 0x08, 0x10, 0x02, 0x06).
            eri_write(regs, 0xc8, M1111, (0x08 << 16) | 0x02);
            eri_write(regs, 0xe8, M1111, (0x10 << 16) | 0x06);
            // rtl8168g_set_pause_thresholds(tp, 0x2f, 0x5f).
            eri_write(regs, 0xcc, M0001, 0x2f);
            eri_write(regs, 0xd0, M0001, 0x5f);
            set_def_aspm_entry_latency(regs, func);
            reset_packet_filter(regs);
            eri_write(regs, 0x5f0, M0011, 0x4f87);
            disable_rxdvgate(regs);
            eri_write(regs, 0xc0, M0011, 0x0000);
            eri_write(regs, 0xb8, M0011, 0x0000);
            features::eri_w0w1(regs, 0x2fc, 0x01, 0x06);
            mod8(regs, DLLPR, DLLPR_TX_10M_PS_EN, 0);
            // rtl_pcie_state_l2l3_disable.
            mod8(regs, CONFIG3, CONFIG3_RDY_TO_L23, 0);
        }
    }

    /// `rtl_hw_start_8168ep_3` (r8169_main.c:3634): the VER_51 entry of
    /// Linux's `rtl_hw_config` table.
    ///
    /// # Safety
    /// The caller owns the register window for the whole future.
    pub async unsafe fn hw_start_8168ep_3<R: RegFile>(
        regs: &mut R,
        func: u32,
        cmac_window: (u64, u32),
    ) {
        // SAFETY: forwarded contract.
        unsafe { ephy_init(regs, &E_INFO_8168EP_3) };
        // SAFETY: as above.
        unsafe { hw_start_8168ep(regs, func, cmac_window) }.await;
        // SAFETY: as above.
        unsafe {
            mod8(regs, DLLPR, DLLPR_PFM_EN, 0);
            mod8(regs, MISC_1, MISC_1_PFM_D3COLD_EN, 0);
            mac_ocp_modify(regs, 0xd3e2, 0x0fff, 0x0271);
            mac_ocp_modify(regs, 0xd3e4, 0x00ff, 0x0000);
            mac_ocp_modify(regs, 0xe860, 0x0000, 0x0080);
        }
    }

    /// Software state `rtl_hw_start` reads off `tp`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct HwStart {
        /// MAC version.
        pub ver: u32,
        /// PCI function number (CSI accesses carry it).
        pub func: u32,
        /// `tp->cp_cmd`.
        pub cp_cmd: u16,
        /// `tp->aspm_manageable`.
        pub aspm_manageable: bool,
        /// `dev->mtu`.
        pub mtu: u32,
        /// TX descriptor ring bus address.
        pub tx_ring: u64,
        /// RX descriptor ring bus address.
        pub rx_ring: u64,
        /// Receive filter (`rtl_set_rx_mode`).
        pub rx_mode: RxMode,
        /// `tp->irq_mask` (0 keeps every source masked).
        pub irq_mask: u16,
        /// `rtl8168ep_stop_cmac` poll window ([`STOP_CMAC_POLL`]).
        pub cmac_window: (u64, u32),
    }

    /// Whether Linux's gigabit RTL8168-lineage revision program is implemented.
    /// RTL8411B additionally requires its separately staged MAC patch payload.
    pub const fn hw_config_ported(ver: u32) -> bool {
        super::mac_revisions::supported(ver)
    }

    /// `rtl_hw_start` (r8169_main.c:4097) with `rtl_hw_start_8168`
    /// (:4066) for the 8168 family: ASPM/CLKREQ off around the EPHY
    /// work, C+ command, EEE TX-idle timer, MaxTxPacketSize, the
    /// per-revision table, interrupt coalescing off, L1-exit events,
    /// ASPM/CLKREQ/LTR back on when manageable, RxMaxSize, descriptor
    /// bases (high dword first), jumbo Config bits, TX/RX enable, then
    /// RxConfig, TxConfig, the accept-error bits, the receive filter and
    /// the interrupt mask — Linux's order.
    ///
    /// # Safety
    /// The caller owns the register window for the whole future; TX/RX and
    /// interrupts are disabled and the descriptor rings are allocated and primed. `platform`
    /// accesses only this device; `patch` comes from the firmware registry
    /// (or synthetic bytes in register-model tests).
    pub async unsafe fn hw_start<R: RegFile>(
        regs: &mut R,
        cfg: &HwStart,
        patch: Option<&[u8]>,
        mut platform: impl FnMut(&mut R, PlatformOp) -> Result<(), HwConfigError>,
    ) -> Result<(), HwConfigError> {
        let ver = cfg.ver;
        if !hw_config_ported(ver) {
            return Err(HwConfigError::UnsupportedRevision);
        }
        if ver == 44 {
            let patch = patch.ok_or(HwConfigError::MissingMacPatch)?;
            if patch.len() != MAC_PATCH_LEN {
                return Err(HwConfigError::InvalidMacPatch);
            }
        }
        // SAFETY: forwarded contract (every access below).
        unsafe {
            regs.write8(CFG9346, CFG9346_UNLOCK);
            aspm_clkreq_enable(regs, ver, false, cfg.aspm_manageable);
            regs.write16(CPLUS_CMD, cfg.cp_cmd);
            // rtl_set_eee_txidle_timer: VER_46/48 only on the 8168.
            if ver == 46 || ver == 48 {
                mac_ocp_write(regs, 0xe048, (cfg.mtu + 14 + 0x20) as u16);
            }
            // rtl_hw_start_8168.
            regs.write8(
                MAX_TX_PACKET_SIZE,
                if is_8168evl_up(ver) {
                    MTPS_EARLY_SIZE
                } else {
                    MTPS_TX_PACKET_MAX
                },
            );
        }
        // SAFETY: same ownership, primed rings and device-scoped platform operations.
        let result =
            unsafe { super::mac_revisions::configure(regs, cfg, patch, &mut platform) }.await;
        if let Err(error) = result {
            // No TX/RX enable or interrupt re-arm after a failed revision program.
            // SAFETY: same exclusive register ownership.
            unsafe { regs.write8(CFG9346, CFG9346_LOCK) };
            return Err(error);
        }
        // SAFETY: as above.
        unsafe {
            regs.write16(INTR_MITIGATE, 0x0000);
            enable_exit_l1(regs, ver);
            aspm_clkreq_enable(regs, ver, true, cfg.aspm_manageable);
            regs.write16(RX_MAX_SIZE, RX_MAX_SIZE_VALUE);
            // rtl_set_rx_tx_desc_registers: high dword first.
            regs.write32(TX_DESC_HI, (cfg.tx_ring >> 32) as u32);
            regs.write32(TX_DESC_LO, cfg.tx_ring as u32);
            regs.write32(RX_DESC_HI, (cfg.rx_ring >> 32) as u32);
            regs.write32(RX_DESC_LO, cfg.rx_ring as u32);
            regs.write8(CFG9346, CFG9346_LOCK);
            // rtl_jumbo_config: Config bits under the unlock, plus the
            // VER_31..33 MaxTxPacketSize override.
            let jumbo = cfg.mtu > 1500;
            regs.write8(CFG9346, CFG9346_UNLOCK);
            features::apply_jumbo_config(regs, ver, jumbo);
            if let Some(mtps) = features::jumbo_config(ver, jumbo).mtps_override {
                regs.write8(MAX_TX_PACKET_SIZE, mtps);
            }
            regs.write8(CFG9346, CFG9346_LOCK);
            pci_commit(regs);
            regs.write8(CHIP_CMD, CMD_TX_ENB | CMD_RX_ENB);
            init_rxcfg(regs, ver);
            // rtl_set_tx_config_registers.
            regs.write32(TX_CONFIG, tx_config_value(ver));
            // rtl_set_rx_config_features without NETIF_F_RXALL.
            mod32(regs, RX_CONFIG, RX_CONFIG_ACCEPT_ERR_MASK, 0);
            set_rx_mode(regs, ver, &cfg.rx_mode);
            regs.write16(INTR_MASK, cfg.irq_mask);
        }
        Ok(())
    }

    /// `rtl_set_tx_config_registers` (r8169_main.c:2783).
    pub const fn tx_config_value(ver: u32) -> u32 {
        TX_DMA_BURST
            | TX_IFG
            | if is_8168evl_up(ver) {
                TXCFG_AUTO_FIFO
            } else {
                0
            }
    }

    // ── Receive filter (r8169_main.c:2830-2868) ──────────────────

    /// The receive filter `rtl_set_rx_mode` programs: the accept bits
    /// for `RxConfig` and the 64-bit multicast hash (`MAR0+4`, `MAR0`).
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct RxMode {
        /// `RxConfig` accept bits (`RX_CONFIG_ACCEPT_OK_MASK` field).
        pub accept: u32,
        /// `MAR0 + 0` dword.
        pub mar0: u32,
        /// `MAR0 + 4` dword.
        pub mar4: u32,
    }

    /// `ether_crc` (`bitrev32(crc32_le(~0, addr, 6))`) — the CRC
    /// Linux's `eth_hw_addr_crc` feeds the multicast hash.
    pub const fn ether_crc(addr: &[u8; 6]) -> u32 {
        let mut crc: u32 = !0;
        let mut i = 0;
        while i < 6 {
            crc ^= addr[i] as u32;
            let mut b = 0;
            while b < 8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
                b += 1;
            }
            i += 1;
        }
        crc.reverse_bits()
    }

    /// `rtl_set_rx_mode`'s filter computation for `ver`: promiscuous
    /// adds `AcceptAllPhys`; all-multicast (or VER_35) keeps the
    /// all-ones hash; an empty list drops `AcceptMulticast`; otherwise
    /// each address sets hash bit `ether_crc >> 26`, and on VER > 06
    /// the two dwords are swapped and byte-swapped.
    pub fn rx_mode(ver: u32, promisc: bool, allmulti: bool, multicast: &[[u8; 6]]) -> RxMode {
        let mut accept = ACCEPT_BROADCAST | ACCEPT_MY_PHYS | ACCEPT_MULTICAST;
        let mut mc = [0xffff_ffffu32, 0xffff_ffff];
        if promisc {
            accept |= ACCEPT_ALL_PHYS;
        } else if allmulti || ver == 35 {
            // Accept all multicasts.
        } else if multicast.is_empty() {
            accept &= !ACCEPT_MULTICAST;
        } else {
            mc = [0, 0];
            for addr in multicast {
                let bit = ether_crc(addr) >> 26;
                mc[(bit >> 5) as usize] |= 1 << (bit & 31);
            }
            if ver > 6 {
                mc = [mc[1].swap_bytes(), mc[0].swap_bytes()];
            }
        }
        RxMode {
            accept,
            mar0: mc[0],
            mar4: mc[1],
        }
    }

    /// Program an [`RxMode`]: `MAR0+4`, `MAR0`, then the accept bits
    /// into `RxConfig` (Linux's write order).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn set_rx_mode<R: RegFile>(regs: &mut R, _ver: u32, mode: &RxMode) {
        // SAFETY: forwarded contract.
        unsafe {
            regs.write32(MAR0 + 4, mode.mar4);
            regs.write32(MAR0, mode.mar0);
            mod32(regs, RX_CONFIG, RX_CONFIG_ACCEPT_OK_MASK, mode.accept);
        }
    }

    // ── Cleanup (r8169_main.c:2703, 4262-4297) ───────────────────

    /// `rtl_rx_close` (r8169_main.c:2703): clear every accept bit.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn rx_close<R: RegFile>(regs: &mut R) {
        // SAFETY: forwarded contract.
        unsafe { mod32(regs, RX_CONFIG, RX_CONFIG_ACCEPT_MASK, 0) };
    }

    /// The hardware half of `rtl8169_cleanup` (r8169_main.c:4262): mask
    /// and ack interrupts, close RX, quiesce the DMA engines the way
    /// this version needs, then `rtl_hw_reset`. Returns whether the
    /// reset self-cleared. (The ring/queue half is the driver's.)
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn cleanup<R: RegFile>(regs: &mut R, ver: u32) -> bool {
        // SAFETY: forwarded contract (every access below).
        unsafe {
            irq_mask_and_ack(regs);
            rx_close(regs);
            match ver {
                28 | 31 => {
                    let r = &*regs;
                    // rtl_npq_cond low, 2000 x 20 us.
                    let _ = features::wait_us(20, 2000, || r.read8(TX_POLL) & 0x40 == 0);
                }
                34..=38 => {
                    mod8(regs, CHIP_CMD, 0, CMD_STOP_REQ);
                    let r = &*regs;
                    let _ = features::wait_us(100, 666, || r.read32(TX_CONFIG) & TXCFG_EMPTY != 0);
                }
                40..=52 => {
                    enable_rxdvgate(regs, ver);
                    delay_us(2000);
                }
                _ => {
                    mod8(regs, CHIP_CMD, 0, CMD_STOP_REQ);
                    delay_us(100);
                }
            }
            hw_reset(regs)
        }
    }

    /// `rtl_enable_tx_lpi` (r8169_main.c:4924), 8168 arm (VER_34..52,
    /// EEE-capable): adjust the EEE LED frequency (EEE_LED &= ~0x07,
    /// not on VER_38) and set / clear ERI 0x1b0 bits 1:0 (MAC TX LPI).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn enable_tx_lpi<R: RegFile>(regs: &mut R, ver: u32, enable: bool) {
        if !features::eee_supported(ver) || !(34..=52).contains(&ver) {
            return;
        }
        // SAFETY: forwarded contract.
        unsafe {
            if ver != 38 {
                mod8(regs, EEE_LED, 0x07, 0);
            }
            if enable {
                features::eri_set_bits(regs, 0x1b0, 0x0003);
            } else {
                features::eri_clear_bits(regs, 0x1b0, 0x0003);
            }
        }
    }

    /// `CounterReset` (ResetCounterCommand).
    pub const COUNTER_RESET: u32 = 0x1;
    /// `CounterDump` (DumpCounterCommand).
    pub const COUNTER_DUMP: u32 = 0x8;

    /// `rtl8169_do_counters` (r8169_main.c:1915): point the chip at the
    /// 64-byte tally buffer at bus address `phys` and issue `cmd`, then
    /// wait up to 1000 x 10 µs for the command bits to clear. Returns
    /// whether the command completed.
    ///
    /// # Safety
    /// The caller owns the register window and `phys` names a 64-byte
    /// aligned coherent buffer of at least 64 bytes.
    pub unsafe fn do_counters<R: RegFile>(regs: &mut R, phys: u64, cmd: u32) -> bool {
        let lo = phys as u32;
        // SAFETY: forwarded contract.
        unsafe {
            regs.write32(COUNTER_ADDR_HIGH, (phys >> 32) as u32);
            pci_commit(regs);
            regs.write32(COUNTER_ADDR_LOW, lo);
            regs.write32(COUNTER_ADDR_LOW, lo | cmd);
        }
        let r = &*regs;
        features::wait_us(10, 1000, || {
            // SAFETY: as above.
            (unsafe { r.read32(COUNTER_ADDR_LOW) } & (COUNTER_RESET | COUNTER_DUMP)) == 0
        })
    }

    /// `struct rtl8169_counters` (r8169_main.c), little-endian.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct Tally {
        pub tx_packets: u64,
        pub rx_packets: u64,
        pub tx_errors: u64,
        pub rx_errors: u32,
        pub rx_missed: u16,
        pub align_errors: u16,
        pub tx_one_collision: u32,
        pub tx_multi_collision: u32,
        pub rx_unicast: u64,
        pub rx_broadcast: u64,
        pub rx_multicast: u32,
        pub tx_aborted: u16,
        pub tx_underrun: u16,
    }

    impl Tally {
        /// Decode the 64-byte dump.
        pub fn from_bytes(b: &[u8; 64]) -> Self {
            let u64_at = |o: usize| {
                let mut a = [0u8; 8];
                a.copy_from_slice(&b[o..o + 8]);
                u64::from_le_bytes(a)
            };
            let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
            let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
            Self {
                tx_packets: u64_at(0),
                rx_packets: u64_at(8),
                tx_errors: u64_at(16),
                rx_errors: u32_at(24),
                rx_missed: u16_at(28),
                align_errors: u16_at(30),
                tx_one_collision: u32_at(32),
                tx_multi_collision: u32_at(36),
                rx_unicast: u64_at(40),
                rx_broadcast: u64_at(48),
                rx_multicast: u32_at(56),
                tx_aborted: u16_at(60),
                tx_underrun: u16_at(62),
            }
        }
    }

    /// One `struct ephy_info` row: `(offset, mask, bits)`.
    pub type EphyInfo = (u32, u16, u16);

    /// `__rtl_ephy_init`: for each row, `w = (read & !mask) | bits`,
    /// then write it.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn ephy_init<R: RegFile>(regs: &mut R, table: &[EphyInfo]) {
        for &(offset, mask, bits) in table {
            // SAFETY: forwarded contract.
            let w = (unsafe { ephy_read(regs, offset) } & !mask) | bits;
            // SAFETY: as above.
            unsafe { ephy_write(regs, offset, w) };
        }
    }
}

/// The internal GPHY of the 8168 family, over [`crate::features::RegFile`].
///
/// Linux reaches it through `rtl_writephy` / `rtl_readphy`
/// (r8169_main.c:1364-1388): the GPHY_OCP window (0xb8) on VER_40 and
/// later, where page 0 register `r` is OCP `0xa400 + 2r`, and the PHYAR
/// Clause-22 window (0x60) before that. phylib then drives the PHY
/// through the "Generic FE-GE Realtek PHY" driver
/// (drivers/net/phy/realtek/realtek_main.c:2246: genphy suspend, and
/// `rtlgen_resume`). The bring-up sequences below are what
/// `rtl8169_up` + phylib perform on this PHY, register by register.
pub mod gphy {
    use crate::features::{self, RegFile};
    use crate::phy_access::{ocp_addr_ok, PhyError, OCP_STD_PHY_BASE};

    /// `GPHY_OCP`.
    const GPHY_OCP: u64 = 0xb8;
    /// `PHYAR`.
    const PHYAR: u64 = 0x60;
    /// Flag bit of both windows.
    const FLAG: u32 = 0x8000_0000;

    /// `r8168_phy_ocp_write` (r8169_main.c:1111): command, then up to
    /// 10 x 25 µs for the flag to drop.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn ocp_write<R: RegFile>(
        regs: &mut R,
        addr: u32,
        data: u16,
    ) -> Result<(), PhyError> {
        if !ocp_addr_ok(addr) {
            return Err(PhyError::BadOcpAddress(addr));
        }
        // SAFETY: forwarded contract.
        unsafe { regs.write32(GPHY_OCP, FLAG | (addr << 15) | data as u32) };
        let r = &*regs;
        // SAFETY: as above.
        if features::wait_us(25, 10, || unsafe { r.read32(GPHY_OCP) } & FLAG == 0) {
            Ok(())
        } else {
            Err(PhyError::OcpTimeout)
        }
    }

    /// `r8168_phy_ocp_read` (r8169_main.c:1121): command, then up to
    /// 10 x 25 µs for the flag to rise.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn ocp_read<R: RegFile>(regs: &mut R, addr: u32) -> Result<u16, PhyError> {
        if !ocp_addr_ok(addr) {
            return Err(PhyError::BadOcpAddress(addr));
        }
        // SAFETY: forwarded contract.
        unsafe { regs.write32(GPHY_OCP, addr << 15) };
        let r = &*regs;
        // SAFETY: as above.
        if !features::wait_us(25, 10, || unsafe { r.read32(GPHY_OCP) } & FLAG != 0) {
            return Err(PhyError::OcpTimeout);
        }
        // SAFETY: as above.
        Ok(unsafe { regs.read32(GPHY_OCP) } as u16)
    }

    /// OCP read-modify-write: `(cur & !mask) | set`.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn ocp_modify<R: RegFile>(
        regs: &mut R,
        addr: u32,
        mask: u16,
        set: u16,
    ) -> Result<(), PhyError> {
        // SAFETY: forwarded contract.
        let cur = unsafe { ocp_read(regs, addr) }?;
        // SAFETY: as above.
        unsafe { ocp_write(regs, addr, (cur & !mask) | set) }
    }

    /// `r8169_mdio_write` (r8169_main.c:1291): command, up to 20 x 25 µs
    /// for the flag to drop, then the mandated 20 µs ("a 20us delay is
    /// required after write complete indication").
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn phyar_write<R: RegFile>(
        regs: &mut R,
        reg: u16,
        val: u16,
    ) -> Result<(), PhyError> {
        // SAFETY: forwarded contract.
        unsafe { regs.write32(PHYAR, FLAG | ((reg as u32 & 0x1f) << 16) | val as u32) };
        let r = &*regs;
        // SAFETY: as above.
        let _ = features::wait_us(25, 20, || unsafe { r.read32(PHYAR) } & FLAG == 0);
        super::mac::delay_us(20);
        Ok(())
    }

    /// `r8169_mdio_read` (r8169_main.c:1303): command, up to 20 x 25 µs
    /// for the flag to rise, data, then 20 µs.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn phyar_read<R: RegFile>(regs: &mut R, reg: u16) -> Result<u16, PhyError> {
        // SAFETY: forwarded contract.
        unsafe { regs.write32(PHYAR, (reg as u32 & 0x1f) << 16) };
        let r = &*regs;
        // SAFETY: as above.
        let ok = features::wait_us(25, 20, || unsafe { r.read32(PHYAR) } & FLAG != 0);
        // SAFETY: as above.
        let data = unsafe { regs.read32(PHYAR) } as u16;
        super::mac::delay_us(20);
        if ok {
            Ok(data)
        } else {
            Err(PhyError::PhyarTimeout)
        }
    }

    /// Page-0 Clause-22 register `reg` through OCP (`r8168g_mdio_read`
    /// with `ocp_base == OCP_STD_PHY_BASE`).
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn read<R: RegFile>(regs: &mut R, reg: u16) -> Result<u16, PhyError> {
        // SAFETY: forwarded contract.
        unsafe { ocp_read(regs, OCP_STD_PHY_BASE as u32 + reg as u32 * 2) }
    }

    /// Page-0 Clause-22 write through OCP.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn write<R: RegFile>(regs: &mut R, reg: u16, val: u16) -> Result<(), PhyError> {
        // SAFETY: forwarded contract.
        unsafe { ocp_write(regs, OCP_STD_PHY_BASE as u32 + reg as u32 * 2, val) }
    }

    /// `phy_modify_changed`: `(cur & !mask) | set`, written only when
    /// it changes; returns whether it changed.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn modify_changed<R: RegFile>(
        regs: &mut R,
        reg: u16,
        mask: u16,
        set: u16,
    ) -> Result<bool, PhyError> {
        // SAFETY: forwarded contract.
        let cur = unsafe { read(regs, reg) }?;
        let new = (cur & !mask) | set;
        if new == cur {
            return Ok(false);
        }
        // SAFETY: as above.
        unsafe { write(regs, reg, new) }?;
        Ok(true)
    }

    // IEEE 802.3 Clause 22 registers and bits (include/uapi/linux/mii.h).
    /// `MII_BMCR`.
    pub const MII_BMCR: u16 = 0x00;
    /// `MII_BMSR`.
    pub const MII_BMSR: u16 = 0x01;
    /// `MII_ADVERTISE`.
    pub const MII_ADVERTISE: u16 = 0x04;
    /// `MII_LPA`.
    pub const MII_LPA: u16 = 0x05;
    /// `MII_STAT1000`.
    pub const MII_STAT1000: u16 = 0x0a;
    /// `MII_CTRL1000`.
    pub const MII_CTRL1000: u16 = 0x09;
    /// `MII_ESTATUS`.
    pub const MII_ESTATUS: u16 = 0x0f;
    /// `BMCR_RESET`.
    pub const BMCR_RESET: u16 = 0x8000;
    /// `BMCR_ANENABLE`.
    pub const BMCR_ANENABLE: u16 = 0x1000;
    /// `BMCR_PDOWN`.
    pub const BMCR_PDOWN: u16 = 0x0800;
    /// `BMCR_ISOLATE`.
    pub const BMCR_ISOLATE: u16 = 0x0400;
    /// `BMCR_ANRESTART`.
    pub const BMCR_ANRESTART: u16 = 0x0200;
    /// `BMSR_ESTATEN`.
    pub const BMSR_ESTATEN: u16 = 0x0100;

    /// The OCP address of the emulated AN MMD EEE advertisement
    /// (`RTL_MDIO_AN_EEE_ADV`, realtek_main.c:188): page 0xa5d reg 0x10.
    pub const OCP_EEE_ADV: u32 = 0xa5d0;
    /// The OCP address of the emulated PCS EEE abilities
    /// (`RTL_MDIO_PCS_EEE_ABLE`, realtek_main.c): page 0xa5c reg 0x12.
    pub const OCP_EEE_ABLE: u32 = 0xa5c4;
    /// The OCP address of the emulated AN MMD EEE link-partner ability
    /// (`RTL_MDIO_AN_EEE_LPABLE`, realtek_main.c:189).
    pub const OCP_EEE_LPABLE: u32 = 0xa5d2;

    /// phylib's `eee_active` for a resolved link: both ends advertise
    /// EEE for the link's speed (`genphy_c45_eee_is_active` +
    /// `phy_check_valid`: 100TX -> bit 1, 1000T -> bit 2, full duplex
    /// only). `enable_tx_lpi` follows it (`tx_lpi_enabled` defaults on).
    pub const fn eee_active(adv: u16, lp: u16, speed_mbps: u32, full_duplex: bool) -> bool {
        let bit = match speed_mbps {
            100 => 0x0002,
            1000 => 0x0004,
            _ => 0,
        };
        full_duplex && adv & lp & bit != 0
    }

    /// The emulated 10GBASE-T AN control register (`rtl822x_config_aneg`):
    /// the 2.5, 5 and 10 Gbit/s modes.
    pub const OCP_MULTIGIG_ADV: u32 = 0xa5d4;
    /// `MDIO_AN_10GBT_CTRL_ADV2_5G | ADV5G | ADV10G`.
    pub const MULTIGIG_ADV: u16 = 0x0080 | 0x0100 | 0x1000;

    /// What a PHY advertised before [`speed_down`].
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct FullSpeed {
        advertise: u16,
        ctrl1000: u16,
        multigig: Option<u16>,
    }

    /// `phy_speed_down`: while the system sleeps, the link needs no more than
    /// the slowest full-duplex mode that both ends have. Drops the faster ones
    /// and negotiates again. `multigig` for a PHY with the modes above
    /// 1 Gbit/s. `None` when the link stays as it is: autoneg is off, there is
    /// no link, or nothing faster is advertised.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn speed_down<R: RegFile>(
        regs: &mut R,
        multigig: bool,
    ) -> Result<Option<FullSpeed>, PhyError> {
        const LINK_AND_ANEG_COMPLETE: u16 = 0x0004 | 0x0020;
        // SAFETY: forwarded contract (every access below).
        unsafe {
            let bmcr = read(regs, MII_BMCR)?;
            if bmcr & BMCR_ANENABLE == 0
                || read(regs, MII_BMSR)? & LINK_AND_ANEG_COMPLETE != LINK_AND_ANEG_COMPLETE
            {
                return Ok(None);
            }
            let advertise = read(regs, MII_ADVERTISE)?;
            let ctrl1000 = read(regs, MII_CTRL1000)?;
            let multigig = if multigig {
                Some(ocp_read(regs, OCP_MULTIGIG_ADV)?)
            } else {
                None
            };
            let common = advertise & read(regs, MII_LPA)?;
            // The modes to give up of ADVERTISE and CTRL1000. The full-duplex
            // bit of the partner in STAT1000 is two above the one of CTRL1000.
            let (slow, slow1000) = if common & 0x0040 != 0 {
                (0x0180, 0x0300)
            } else if common & 0x0100 != 0 {
                (0, 0x0300)
            } else if ctrl1000 & (read(regs, MII_STAT1000)? >> 2) & 0x0200 != 0 {
                (0, 0)
            } else {
                return Ok(None);
            };
            let full = FullSpeed {
                advertise,
                ctrl1000,
                multigig,
            };
            let slowed = FullSpeed {
                advertise: advertise & !slow,
                ctrl1000: ctrl1000 & !slow1000,
                multigig: multigig.map(|m| m & !MULTIGIG_ADV),
            };
            if slowed == full {
                return Ok(None);
            }
            advertise_modes(regs, slowed)?;
            write(
                regs,
                MII_BMCR,
                (bmcr & !BMCR_ISOLATE) | BMCR_ANENABLE | BMCR_ANRESTART,
            )?;
            Ok(Some(full))
        }
    }

    /// `phy_speed_up`: advertise again what [`speed_down`] took back. The
    /// caller restarts autoneg.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn speed_up<R: RegFile>(regs: &mut R, full: FullSpeed) -> Result<(), PhyError> {
        // SAFETY: forwarded contract.
        unsafe { advertise_modes(regs, full) }
    }

    /// # Safety
    /// The caller owns the register window.
    unsafe fn advertise_modes<R: RegFile>(regs: &mut R, to: FullSpeed) -> Result<(), PhyError> {
        // SAFETY: forwarded contract.
        unsafe {
            write(regs, MII_ADVERTISE, to.advertise)?;
            write(regs, MII_CTRL1000, to.ctrl1000)?;
            if let Some(multigig) = to.multigig {
                ocp_write(regs, OCP_MULTIGIG_ADV, multigig)?;
            }
        }
        Ok(())
    }

    /// `MDIO_EEE_100TX | MDIO_EEE_1000T`.
    pub const EEE_100TX_1000T: u16 = 0x0002 | 0x0004;
    /// The field `genphy_c45_an_config_eee_aneg` modifies:
    /// `MDIO_EEE_100TX | 1000T | 10GT | 1000KX | 10GKX4 | 10GKR`.
    pub const EEE_ADV_FIELD: u16 = 0x007e;

    /// `genphy_resume` (clear `BMCR_PDOWN`) followed by
    /// `rtlgen_resume`'s 20 ms settle ("Internal PHY's from RTL8168h up
    /// may not be instantly ready", realtek_main.c:1921-1929).
    ///
    /// # Safety
    /// The caller owns the register window for the whole future.
    pub async unsafe fn resume<R: RegFile>(regs: &mut R) -> Result<(), PhyError> {
        // SAFETY: forwarded contract.
        let _ = unsafe { modify_changed(regs, MII_BMCR, BMCR_PDOWN, 0) }?;
        narf_time::sleep_ms(20).await;
        Ok(())
    }

    /// `genphy_soft_reset` with autoneg enabled (phy_device.c): BMCR =
    /// (BMCR & !ISOLATE) | RESET | ANRESTART, then `phy_poll_reset`
    /// (BMCR.RESET clear within 600 ms, checked every 50 ms, then 1 ms).
    /// Run after the PHY table, as `rtl8169_init_phy` does
    /// (r8169_main.c:2556), so the new parameters take effect.
    ///
    /// # Safety
    /// The caller owns the register window for the whole future.
    pub async unsafe fn soft_reset<R: RegFile>(regs: &mut R) -> Result<(), PhyError> {
        // SAFETY: forwarded contract.
        let cur = unsafe { read(regs, MII_BMCR) }?;
        // SAFETY: as above.
        unsafe {
            write(
                regs,
                MII_BMCR,
                (cur & !BMCR_ISOLATE) | BMCR_RESET | BMCR_ANRESTART,
            )
        }?;
        let mut cleared = false;
        for _ in 0..13 {
            // SAFETY: as above.
            if unsafe { read(regs, MII_BMCR) }? & BMCR_RESET == 0 {
                cleared = true;
                break;
            }
            narf_time::sleep_ms(50).await;
        }
        if !cleared {
            return Err(PhyError::OcpTimeout);
        }
        narf_time::sleep_ms(1).await;
        Ok(())
    }

    /// The advertisement phylib programs for this PHY: what BMSR /
    /// ESTATUS report supported (`genphy_read_abilities`), plus
    /// the configured pause (`phy_support_asym_pause`,
    /// r8169_main.c:5473, by default): the driver drops pause once
    /// the MTU goes jumbo
    /// ("Chip doesn't support pause in jumbo mode", `rtl_jumbo_config`,
    /// :2652) and, like Linux, never re-adds it. Returns `(ADVERTISE,
    /// CTRL1000)` field values.
    pub const fn advertisement(
        bmsr: u16,
        estatus: u16,
        pause: narf_net::nic::Pause,
    ) -> (u16, Option<u16>) {
        let mut adv = 0u16;
        if bmsr & 0x0800 != 0 {
            adv |= 0x0020; // 10baseT half
        }
        if bmsr & 0x1000 != 0 {
            adv |= 0x0040; // 10baseT full
        }
        if bmsr & 0x2000 != 0 {
            adv |= 0x0080; // 100baseTX half
        }
        if bmsr & 0x4000 != 0 {
            adv |= 0x0100; // 100baseTX full
        }
        // r8169's mapping (phy_set_asym_pause): rx is PAUSE_CAP,
        // tx is ASYM — the default both-on advertisement is
        // Pause | Asym_Pause, as before this slice.
        if pause.autoneg {
            if pause.rx {
                adv |= 0x0400; // ADVERTISE_PAUSE_CAP
            }
            if pause.tx {
                adv |= 0x0800; // ADVERTISE_PAUSE_ASYM
            }
        }
        let gbit = if bmsr & BMSR_ESTATEN != 0 {
            let mut g = 0u16;
            if estatus & 0x1000 != 0 {
                g |= 0x0100; // ADVERTISE_1000HALF
            }
            if estatus & 0x2000 != 0 {
                g |= 0x0200; // ADVERTISE_1000FULL
            }
            Some(g)
        } else {
            None
        };
        (adv, gbit)
    }

    /// `phy_start` → `genphy_config_aneg` → `__genphy_config_aneg`
    /// (phy_device.c) for this PHY with autoneg on:
    /// `genphy_c45_an_config_eee_aneg` (EEE advertisement — on the
    /// emulated 7.60 at OCP 0xa5d0, modifying [`EEE_ADV_FIELD`] to the
    /// PHY's EEE abilities ∩ 100TX/1000T when `eee`, to 0 otherwise),
    /// `genphy_config_advert` (ADVERTISE mask 0x0fe0, CTRL1000 mask
    /// 0x0300), then restart autoneg when anything changed or autoneg
    /// was off / the PHY isolated (`genphy_check_and_restart_aneg`).
    /// Returns whether autoneg was restarted.
    ///
    /// Not transcribed: this Linux tree's `rtlgen_write_mmd`
    /// (realtek_main.c:1202) passes `RTL_MDIO_AN_EEE_ADV` as the *value*
    /// and the MMD register number as the address — an argument swap;
    /// the intended write (the value to 0xa5d0) is what lands here. Only
    /// 7.60 is touched: the 1G `rtlgen` PHY maps no EEE ADV2.
    ///
    /// # Safety
    /// The caller owns the register window.
    pub unsafe fn config_aneg<R: RegFile>(
        regs: &mut R,
        eee: bool,
        pause: narf_net::nic::Pause,
    ) -> Result<bool, PhyError> {
        let mut changed = false;
        // SAFETY: forwarded contract (every access below).
        unsafe {
            let target = if eee {
                ocp_read(regs, OCP_EEE_ABLE)? & EEE_100TX_1000T
            } else {
                0
            };
            let cur = ocp_read(regs, OCP_EEE_ADV)?;
            let new = (cur & !EEE_ADV_FIELD) | target;
            if new != cur {
                ocp_write(regs, OCP_EEE_ADV, new)?;
                changed = true;
            }
            let bmsr = read(regs, MII_BMSR)?;
            let estatus = if bmsr & BMSR_ESTATEN != 0 {
                read(regs, MII_ESTATUS)?
            } else {
                0
            };
            let (adv, gbit) = advertisement(bmsr, estatus, pause);
            changed |= modify_changed(regs, MII_ADVERTISE, 0x0fe0, adv)?;
            if let Some(g) = gbit {
                changed |= modify_changed(regs, MII_CTRL1000, 0x0300, g)?;
            }
            let bmcr = read(regs, MII_BMCR)?;
            let restart = changed || bmcr & BMCR_ANENABLE == 0 || bmcr & BMCR_ISOLATE != 0;
            if restart {
                // genphy_restart_aneg.
                write(
                    regs,
                    MII_BMCR,
                    (bmcr & !BMCR_ISOLATE) | BMCR_ANENABLE | BMCR_ANRESTART,
                )?;
            }
            Ok(restart)
        }
    }
}

/// A synchronous RTL8168 register model for the MAC-side fixtures.
///
/// Built from Linux's description of the windows the driver talks
/// through (r8169_main.c accessors), not from [`mac`]'s constants:
/// every command word is decoded by its documented field layout and
/// the device answers immediately, so a sequence runs at full speed
/// and every logical access (BAR write, MAC-OCP write, ERI write,
/// EPHY write, PHY-OCP write) lands in [`fake::Fake8168::log`] in
/// order.
#[cfg(feature = "builtin")]
pub(crate) mod fake {
    use alloc::vec::Vec;

    use crate::features::RegFile;

    /// One logical device access, in program order.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum Access {
        /// A plain BAR register write `(offset, width, value)` — every
        /// write the window registers below do not consume.
        Bar(u64, u8, u32),
        /// A MAC-OCP write `(addr, data)`.
        MacOcp(u32, u16),
        /// An ERI write `(type, addr, byte_mask, data)`.
        Eri(u32, u32, u32, u32),
        /// An EPHY write `(reg, data)`.
        Ephy(u32, u16),
        /// A PHY-OCP write `(addr, data)`.
        PhyOcp(u32, u16),
        /// A CSI write `(addr, data)`.
        Csi(u32, u32),
        /// A `CmdReset` the model performed.
        ChipReset,
        /// PCI Express Link Control CLKREQ_EN (separate from MAC Config2).
        ClockRequest(bool),
        /// RTL8117 MAC firmware application at this point in the program.
        MacFirmware,
    }

    /// The register model. See the module docs.
    #[derive(Debug)]
    pub struct Fake8168 {
        bar: [u8; 256],
        mac_ocp: Vec<(u32, u16)>,
        phy_ocp: Vec<(u32, u16)>,
        eri: Vec<((u32, u32), u32)>,
        ephy: [u16; 32],
        csi: Vec<(u32, u32)>,
        /// TxConfig XID bits (read-only on silicon).
        pub xid_bits: u32,
        /// When false, MCU never reports LINK_LIST_RDY / RXTX_EMPTY
        /// and TxConfig never reports TXCFG_EMPTY (negative tests).
        pub fifo_ready: bool,
        /// When false, IBISR0 bit 5 never rises (negative tests).
        pub cmac_done: bool,
        /// When false, a GPHY OCP read never raises its completion flag.
        pub phy_ready: bool,
        /// Every logical access, in order.
        pub log: Vec<Access>,
    }

    impl Fake8168 {
        /// A chip whose TxConfig reports `xid` (`(TxConfig >> 20) &
        /// 0xfcf`), everything else zero, all handshakes ready.
        pub fn new(xid: u32) -> Self {
            Self {
                bar: [0; 256],
                mac_ocp: Vec::new(),
                phy_ocp: Vec::new(),
                eri: Vec::new(),
                ephy: [0; 32],
                csi: Vec::new(),
                xid_bits: (xid & 0xfcf) << 20,
                fifo_ready: true,
                cmac_done: true,
                phy_ready: true,
                log: Vec::new(),
            }
        }

        fn raw(&self, off: u64, width: u8) -> u32 {
            let mut v = 0u32;
            for i in 0..width as u64 {
                v |= (self.bar[((off + i) & 0xff) as usize] as u32) << (8 * i);
            }
            v
        }

        fn store(&mut self, off: u64, width: u8, value: u32) {
            for i in 0..width as u64 {
                self.bar[((off + i) & 0xff) as usize] = (value >> (8 * i)) as u8;
            }
        }

        /// Preset a BAR register without logging (power-on state).
        pub fn preset(&mut self, off: u64, width: u8, value: u32) {
            self.store(off, width, value);
        }

        /// Current BAR register value (no side effects).
        pub fn peek(&self, off: u64, width: u8) -> u32 {
            self.raw(off, width)
        }

        /// MAC-OCP word at `addr` (0 if never written).
        pub fn mac_ocp(&self, addr: u32) -> u16 {
            self.mac_ocp
                .iter()
                .rev()
                .find(|(a, _)| *a == addr)
                .map(|(_, v)| *v)
                .unwrap_or(0)
        }

        /// Preset a MAC-OCP word without logging.
        pub fn set_mac_ocp(&mut self, addr: u32, val: u16) {
            self.mac_ocp.push((addr, val));
        }

        /// PHY-OCP word at `addr` (0 if never written).
        pub fn phy_ocp(&self, addr: u32) -> u16 {
            self.phy_ocp
                .iter()
                .rev()
                .find(|(a, _)| *a == addr)
                .map(|(_, v)| *v)
                .unwrap_or(0)
        }

        /// Preset a PHY-OCP word without logging.
        pub fn set_phy_ocp(&mut self, addr: u32, val: u16) {
            self.phy_ocp.push((addr, val));
        }

        /// ERI dword at `(type, addr)` (0 if never written).
        pub fn eri(&self, ty: u32, addr: u32) -> u32 {
            self.eri
                .iter()
                .rev()
                .find(|(k, _)| *k == (ty, addr))
                .map(|(_, v)| *v)
                .unwrap_or(0)
        }

        /// Preset an ERI dword without logging.
        pub fn set_eri(&mut self, ty: u32, addr: u32, val: u32) {
            self.eri.push(((ty, addr), val));
        }

        /// CSI (PCI config via the chip) dword at `addr`.
        pub fn csi(&self, addr: u32) -> u32 {
            self.csi
                .iter()
                .rev()
                .find(|(a, _)| *a == addr)
                .map(|(_, v)| *v)
                .unwrap_or(0)
        }

        /// Preset a CSI dword without logging.
        pub fn set_csi(&mut self, addr: u32, val: u32) {
            self.csi.push((addr, val));
        }

        /// EPHY word `reg`.
        pub fn ephy(&self, reg: u32) -> u16 {
            self.ephy[(reg & 0x1f) as usize]
        }

        /// Preset an EPHY word without logging.
        pub fn set_ephy(&mut self, reg: u32, val: u16) {
            self.ephy[(reg & 0x1f) as usize] = val;
        }

        /// The logged accesses that match `f`, in order.
        pub fn matching(&self, f: impl Fn(&Access) -> bool) -> Vec<Access> {
            self.log.iter().copied().filter(|a| f(a)).collect()
        }

        /// Index of the first logged access equal to `a`.
        pub fn position(&self, a: Access) -> Option<usize> {
            self.log.iter().position(|x| *x == a)
        }

        fn read_side(&self, off: u64, width: u8) -> u32 {
            let v = self.raw(off, width);
            match (off, width) {
                // MCU (0xd3): LINK_LIST_RDY bit 1, TX_EMPTY|RX_EMPTY
                // bits 5:4 (r8169_main.c:388-395).
                (0xd3, 1) if self.fifo_ready => v | 0x32,
                // TxConfig: XID bits are the chip's; TXCFG_EMPTY is
                // bit 11 (r8169_main.c:249).
                (0x40, 4) => {
                    let base = (v & !(0xfcf << 20)) | self.xid_bits;
                    if self.fifo_ready {
                        base | (1 << 11)
                    } else {
                        base & !(1 << 11)
                    }
                }
                // IBISR0 (0xfb) bit 5: CMAC TX done (`rtl_ocp_tx_cond`).
                (0xfb, 1) if self.cmac_done => v | 0x20,
                _ => v,
            }
        }

        fn write_side(&mut self, off: u64, width: u8, value: u32) {
            match (off, width) {
                // ChipCmd: CmdReset (bit 4) self-clears and resets TE/RE.
                (0x37, 1) => {
                    if value & 0x10 != 0 {
                        self.log.push(Access::ChipReset);
                        self.store(off, 1, value & !(0x10 | 0x0c));
                    } else {
                        self.log.push(Access::Bar(off, width, value));
                        self.store(off, 1, value);
                    }
                }
                // ERIAR: bit 31 write flag, bits 17:16 type, 15:12
                // byte mask, 11:0 address (r8169_main.c:362-381).
                (0x74, 4) => {
                    let ty = (value >> 16) & 0x3;
                    let addr = value & 0xfff;
                    if value & 0x8000_0000 != 0 {
                        let mask = (value >> 12) & 0xf;
                        let data = self.raw(0x70, 4);
                        let mut cur = self.eri(ty, addr);
                        for lane in 0..4 {
                            if mask & (1 << lane) != 0 {
                                cur &= !(0xff << (lane * 8));
                                cur |= data & (0xff << (lane * 8));
                            }
                        }
                        self.eri.push(((ty, addr), cur));
                        self.log.push(Access::Eri(ty, addr, mask, data));
                        self.store(off, 4, value & !0x8000_0000);
                    } else {
                        let cur = self.eri(ty, addr);
                        self.store(0x70, 4, cur);
                        self.store(off, 4, value | 0x8000_0000);
                    }
                }
                // EPHYAR: bit 31 write flag, 20:16 register, 15:0 data
                // (r8169_main.c:314-319).
                (0x80, 4) => {
                    let reg = (value >> 16) & 0x1f;
                    if value & 0x8000_0000 != 0 {
                        self.ephy[reg as usize] = value as u16;
                        self.log.push(Access::Ephy(reg, value as u16));
                        self.store(off, 4, value & !0x8000_0000);
                    } else {
                        let data = self.ephy[reg as usize] as u32;
                        self.store(off, 4, 0x8000_0000 | (reg << 16) | data);
                    }
                }
                // CSIAR: bit 31 write flag, 11:0 address, function at
                // bit 16 (r8169_main.c:299-303, 2875-2895).
                (0x68, 4) => {
                    let addr = value & 0xfff;
                    if value & 0x8000_0000 != 0 {
                        let data = self.raw(0x64, 4);
                        self.csi.push((addr, data));
                        self.log.push(Access::Csi(addr, data));
                        self.store(off, 4, value & !0x8000_0000);
                    } else {
                        let data = self.csi(addr);
                        self.store(0x64, 4, data);
                        self.store(off, 4, value | 0x8000_0000);
                    }
                }
                // OCPDR (MAC OCP): bit 31 write, the (even) register
                // address shifted left by 15 (`reg << 15`,
                // r8169_main.c:1141), data in bits 15:0. Address bit 0
                // is always zero, so bit 15 belongs to the data: decode
                // the address from bits 30:16.
                (0xb0, 4) => {
                    let addr = ocp_cmd_addr(value);
                    if value & 0x8000_0000 != 0 {
                        self.mac_ocp.push((addr, value as u16));
                        self.log.push(Access::MacOcp(addr, value as u16));
                        self.store(off, 4, value);
                    } else {
                        let data = self.mac_ocp(addr) as u32;
                        self.store(off, 4, (value & !0xffff) | data);
                    }
                }
                // GPHY_OCP: bit 31 write (cleared on retire) / read
                // ready (set with data); address encoded as for OCPDR
                // (`reg << 15`, r8169_main.c:1117), so data bit 15 is
                // never part of the address.
                (0xb8, 4) => {
                    let addr = ocp_cmd_addr(value);
                    if value & 0x8000_0000 != 0 {
                        // BMCR (OCP 0xa400) bit 15 self-clears (IEEE
                        // 802.3 22.2.4.1.1).
                        let stored = if addr == 0xa400 {
                            value as u16 & !0x8000
                        } else {
                            value as u16
                        };
                        self.phy_ocp.push((addr, stored));
                        self.log.push(Access::PhyOcp(addr, value as u16));
                        self.store(off, 4, value & !0x8000_0000);
                    } else {
                        let data = self.phy_ocp(addr) as u32;
                        self.store(
                            off,
                            4,
                            (if self.phy_ready { 0x8000_0000 } else { 0 })
                                | (value & !0xffff)
                                | data,
                        );
                    }
                }
                // CounterAddrLow: CounterDump (bit 3) / CounterReset
                // (bit 0) complete immediately.
                (0x10, 4) => {
                    self.log.push(Access::Bar(off, width, value));
                    self.store(off, 4, value & !0x9);
                }
                _ => {
                    self.log.push(Access::Bar(off, width, value));
                    self.store(off, width, value);
                }
            }
        }
    }

    /// The register address of an OCP command word (`OCPAR_FLAG |
    /// reg << 15 | data`): `reg` is even (`rtl_ocp_reg_failure` rejects
    /// odd addresses), so its bits 15:1 sit in word bits 30:16 and word
    /// bit 15 is data bit 15.
    fn ocp_cmd_addr(value: u32) -> u32 {
        ((value >> 16) & 0x7fff) << 1
    }

    // SAFETY: the model performs no hardware access.
    unsafe impl RegFile for Fake8168 {
        unsafe fn read8(&self, offset: u64) -> u8 {
            self.read_side(offset, 1) as u8
        }
        unsafe fn read16(&self, offset: u64) -> u16 {
            self.read_side(offset, 2) as u16
        }
        unsafe fn read32(&self, offset: u64) -> u32 {
            self.read_side(offset, 4)
        }
        unsafe fn write8(&mut self, offset: u64, value: u8) {
            self.write_side(offset, 1, value as u32);
        }
        unsafe fn write16(&mut self, offset: u64, value: u16) {
            self.write_side(offset, 2, value as u32);
        }
        unsafe fn write32(&mut self, offset: u64, value: u32) {
            self.write_side(offset, 4, value);
        }
    }
}

#[cfg(feature = "builtin")]
mod mac_tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::fake::{Access, Fake8168};
    use super::mac;

    fn smoke_r8169_mac_ocp_ephy_windows() -> TestResult {
        let mut f = Fake8168::new(0x502);
        // SAFETY: register model, no hardware.
        unsafe {
            // MAC OCP: command word `FLAG | reg << 15 | data`
            // (`__r8168_mac_ocp_write`, r8169_main.c:1137).
            mac::mac_ocp_write(&mut f, 0xe8de, 0x1234);
            if f.peek(0xb0, 4) != 0x8000_0000 | (0xe8de << 15) | 0x1234 {
                return TestResult::Fail("MAC-OCP write command word is not Linux's");
            }
            if mac::mac_ocp_read(&mut f, 0xe8de) != 0x1234 {
                return TestResult::Fail("MAC-OCP read did not round-trip");
            }
            // Data bit 15 shares command-word bit 15 with `reg << 15`
            // (whose bit 15 is the always-zero address bit 0): a word
            // with data bit 15 set still addresses the even register.
            mac::mac_ocp_write(&mut f, 0xc0b2, 0xffff);
            if f.peek(0xb0, 4) != 0x8000_0000 | (0xc0b2 << 15) | 0xffff
                || mac::mac_ocp_read(&mut f, 0xc0b2) != 0xffff
                || f.mac_ocp(0xc0b3) != 0
            {
                return TestResult::Fail("MAC-OCP data bit 15 leaked into the address");
            }
            // modify: (cur & ~mask) | set — 0xe8de clear bit 14
            // then set bit 15 is the rtl_hw_init_8168g pair.
            f.set_mac_ocp(0xe8de, 0x4001);
            mac::mac_ocp_modify(&mut f, 0xe8de, 1 << 14, 0);
            mac::mac_ocp_modify(&mut f, 0xe8de, 0, 1 << 15);
            if f.mac_ocp(0xe8de) != 0x8001 {
                return TestResult::Fail("MAC-OCP modify did not clear bit 14 / set bit 15");
            }
            // An odd address is refused, as rtl_ocp_reg_failure does.
            let before = f.log.len();
            mac::mac_ocp_write(&mut f, 0xe8df, 0xffff);
            if f.log.len() != before || mac::mac_ocp_read(&mut f, 0xe8df) != 0 {
                return TestResult::Fail("MAC-OCP accepted an odd address");
            }
            // EPHY: rtl_ephy_init row {0x0d, 0x0100, 0x0200} on a
            // register holding 0x0101 gives 0x0201
            // (e_info_8168ep_3, r8169_main.c:3638).
            f.set_ephy(0x0d, 0x0101);
            mac::ephy_init(&mut f, &[(0x0d, 0x0100, 0x0200)]);
            if f.ephy(0x0d) != 0x0201 {
                return TestResult::Fail("EPHY init row did not read-modify-write");
            }
            // Write command word: FLAG | data | reg << 16.
            if f.peek(0x80, 4) != 0x000d_0201 {
                return TestResult::Fail("EPHY write left the flag set / wrong word");
            }
            if !f.log.contains(&Access::Ephy(0x0d, 0x0201)) {
                return TestResult::Fail("EPHY write not logged");
            }
        }
        // A dead EPHY window times out to 0xffff (Linux `~0`): a
        // plain RegLog never raises the flag.
        let mut plain = crate::features::RegLog::new();
        // SAFETY: RegLog, no hardware.
        if unsafe { mac::ephy_read(&mut plain, 0x00) } != 0xffff {
            return TestResult::Fail("EPHY read timeout did not return 0xffff");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_mac_ocp_ephy_windows);

    fn smoke_r8169_eri_oob_type() -> TestResult {
        let mut f = Fake8168::new(0x502);
        // SAFETY: register model, no hardware.
        unsafe {
            // r8168ep_ocp_write(tp, 0x01, 0x180, 0x05): ERIAR_OOB type
            // (0x02 << 16), mask 0x1 << 12 (r8169_main.c:1436-1441).
            crate::features::eri_write_type(
                &mut f,
                0x180,
                0x1 << 12,
                0x05,
                crate::features::ERI_TYPE_OOB,
            );
            if f.eri(2, 0x180) != 0x05 || f.eri(0, 0x180) != 0 {
                return TestResult::Fail("ERI OOB write landed in the wrong space");
            }
            if f.peek(0x74, 4) != (0x2 << 16) | (0x1 << 12) | 0x180 {
                return TestResult::Fail("ERI OOB command word is not Linux's");
            }
            f.set_eri(2, 0x128, 0x1);
            if crate::features::eri_read_type(&mut f, 0x128, crate::features::ERI_TYPE_OOB) != 1 {
                return TestResult::Fail("ERI OOB read did not read the OOB space");
            }
            if crate::features::eri_read(&mut f, 0x128) != 0 {
                return TestResult::Fail("EXGMAC read leaked the OOB space");
            }
            // rtl_w0w1_eri(tp, 0x2fc, 0x01, 0x06) on 0x0000_0006
            // gives 0x0000_0001 (r8169_main.c:3627).
            f.set_eri(0, 0x2fc, 0x0000_0006);
            crate::features::eri_w0w1(&mut f, 0x2fc, 0x01, 0x06);
            if f.eri(0, 0x2fc) != 0x0000_0001 {
                return TestResult::Fail("rtl_w0w1_eri did not set bit 0 / clear bits 1-2");
            }
            // Exactly two ERI writes were issued (the OOB write and the
            // w0w1 write), in that order.
            let writes = f.matching(|a| matches!(a, Access::Eri(..)));
            if writes.len() != 2
                || f.position(writes[0]) > f.position(writes[1])
                || writes[1] != Access::Eri(0, 0x2fc, 0xf, 0x0000_0001)
            {
                return TestResult::Fail("ERI write log is not the two Linux writes");
            }
            // A preset (power-on) value is not logged as a write.
            let n = f.log.len();
            f.preset(0xfb, 1, 0);
            if f.log.len() != n {
                return TestResult::Fail("preset logged a write");
            }
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_eri_oob_type);

    /// A window that fails fast in negative tests (Linux's is 100 s).
    const QUICK: (u64, u32) = (10, 3);

    fn smoke_r8169_ver51_oob_handover() -> TestResult {
        // Power-on state a firmware owner can leave: TX/RX enabled,
        // MCU.NOW_IS_OOB set, MAC-OCP 0xe8de bit 14 set.
        let mut f = Fake8168::new(0x502);
        f.preset(0x37, 1, 0x0c);
        f.preset(0xd3, 1, 0x80);
        f.set_mac_ocp(0xe8de, 0x4000);
        // SAFETY: register model, no hardware.
        narf_scheduler::block_on_spin(unsafe {
            mac::hw_initialize(&mut f, 51, mac::STOP_CMAC_POLL)
        });
        // rtl8168ep_stop_cmac (r8169_main.c:1478): IBCR2 bit 0 cleared,
        // IBISR0 |= 0x20, IBCR0 bit 0 cleared, in that order, all before
        // rtl_hw_init_8168g's MISC write.
        let ibcr2 = f.position(Access::Bar(0xf9, 1, 0x00));
        let ibisr0 = f.position(Access::Bar(0xfb, 1, 0x20));
        let ibcr0 = f.position(Access::Bar(0xf8, 1, 0x00));
        let misc = f.position(Access::Bar(0xf0, 4, 1 << 19));
        if misc.is_none() || !(ibcr2 < ibisr0 && ibisr0 < ibcr0 && ibcr0 < misc) {
            return TestResult::Fail(
                "VER_51 hw_initialize did not stop the CMAC before the 8168g init",
            );
        }
        // rtl_hw_init_8168g (r8169_main.c:5486): RXDV gate on (MISC bit
        // 19), ChipCmd &= ~(TxEnb|RxEnb), MCU &= ~NOW_IS_OOB (bit 7),
        // 0xe8de bit 14 cleared then bit 15 set.
        let cmd = f.position(Access::Bar(0x37, 1, 0x00));
        if cmd.is_none() || cmd < misc {
            return TestResult::Fail("VER_51 hw_init_8168g did not stop TX/RX after the RXDV gate");
        }
        let mcu = f.matching(|a| matches!(a, Access::Bar(0xd3, 1, _)));
        if mcu.len() != 1 || matches!(mcu[0], Access::Bar(_, _, v) if v & 0x80 != 0) {
            return TestResult::Fail("VER_51 hw_init_8168g did not clear MCU.NOW_IS_OOB");
        }
        let e8de = f.matching(|a| matches!(a, Access::MacOcp(0xe8de, _)));
        if e8de
            != [
                Access::MacOcp(0xe8de, 0x0000),
                Access::MacOcp(0xe8de, 0x8000),
            ]
        {
            return TestResult::Fail("VER_51 0xe8de handshake is not bit14-clear then bit15-set");
        }
        if f.position(e8de[0]) < f.position(mcu[0]) {
            return TestResult::Fail("VER_51 0xe8de handshake ran before the OOB exit");
        }
        // The RXDV gate stays on: Linux opens it only in
        // rtl_hw_start_8168ep.
        if f.peek(0xf0, 4) & (1 << 19) == 0 {
            return TestResult::Fail("VER_51 hw_initialize left the RXDV gate open");
        }
        // A CMAC that never acknowledges times out (bounded) and the
        // hand-over still completes, as in Linux.
        let mut slow = Fake8168::new(0x502);
        slow.cmac_done = false;
        // SAFETY: register model.
        let acked =
            narf_scheduler::block_on_spin(unsafe { mac::stop_cmac_8168ep(&mut slow, QUICK) });
        if acked || slow.position(Access::Bar(0xf8, 1, 0x00)).is_none() {
            return TestResult::Fail("stop_cmac timeout did not finish the IBCR0 write");
        }
        // Negative: VER_46 runs the 8168g init but no CMAC stop; VER_34
        // runs neither.
        let mut h = Fake8168::new(0x541);
        // SAFETY: register model.
        narf_scheduler::block_on_spin(unsafe { mac::hw_initialize(&mut h, 46, QUICK) });
        if h.position(Access::Bar(0xf9, 1, 0x00)).is_some()
            || h.matching(|a| matches!(a, Access::MacOcp(0xe8de, _))).len() != 2
        {
            return TestResult::Fail("VER_46 hw_initialize is not the 8168g init alone");
        }
        let mut e = Fake8168::new(0x2c8);
        // SAFETY: register model.
        narf_scheduler::block_on_spin(unsafe { mac::hw_initialize(&mut e, 34, QUICK) });
        if !e.log.is_empty() {
            return TestResult::Fail("VER_34 hw_initialize touched the chip");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_ver51_oob_handover);

    fn smoke_r8169_ver51_dash_and_driver_start() -> TestResult {
        use mac::DashType;
        // rtl_get_dash_type: VER_51/52 EP, VER_28/31 DP, else none.
        if mac::dash_type(51) != DashType::Ep
            || mac::dash_type(52) != DashType::Ep
            || mac::dash_type(28) != DashType::Dp
            || mac::dash_type(46) != DashType::None
        {
            return TestResult::Fail("rtl_get_dash_type table mismatch");
        }
        let mut f = Fake8168::new(0x502);
        // DASH disabled (the 21ME): OOB 0x128 bit 0 clear.
        // SAFETY: register model, no hardware.
        if unsafe { mac::dash_enabled(&mut f, 51, DashType::Ep) } {
            return TestResult::Fail("DASH reported enabled with OOB 0x128 bit 0 clear");
        }
        f.set_eri(2, 0x128, 0x1);
        // SAFETY: as above.
        if !unsafe { mac::dash_enabled(&mut f, 51, DashType::Ep) } {
            return TestResult::Fail("DASH reported disabled with OOB 0x128 bit 0 set");
        }
        // rtl8168ep_driver_start (r8169_main.c:1493): OOB 0x180 =
        // DRIVER_START (0x05) through byte mask 0x1, then OOB 0x30 |= 1.
        let mut f = Fake8168::new(0x502);
        f.set_eri(2, 0x30, 0x0000_0040);
        // SAFETY: as above.
        unsafe { mac::driver_start(&mut f, 51, DashType::Ep, false) };
        let w = f.matching(|a| matches!(a, Access::Eri(..)));
        if w != [
            Access::Eri(2, 0x180, 0x1, 0x05),
            Access::Eri(2, 0x30, 0x1, 0x41),
        ] {
            return TestResult::Fail("VER_51 driver_start is not Linux's two OOB writes");
        }
        // rtl8168ep_driver_stop: CMAC stop first, then DRIVER_STOP (0x06).
        let mut f = Fake8168::new(0x502);
        // SAFETY: as above.
        narf_scheduler::block_on_spin(unsafe {
            mac::driver_stop(&mut f, 51, DashType::Ep, false, mac::STOP_CMAC_POLL)
        });
        let stop = f.position(Access::Eri(2, 0x180, 0x1, 0x06));
        if stop.is_none() || f.position(Access::Bar(0xf8, 1, 0x00)) > stop {
            return TestResult::Fail(
                "VER_51 driver_stop did not stop the CMAC then send DRIVER_STOP",
            );
        }
        // VER_52 OOB commands carry r8168fp_adjust_ocp_cmd's 0xf70 << 18.
        if mac::oob_cmd(52) != (0x2 << 16) | (0xf70 << 18) || mac::oob_cmd(51) != 0x2 << 16 {
            return TestResult::Fail("OOB command type bits mismatch");
        }
        // Negative: a non-DASH chip is never touched.
        let mut n = Fake8168::new(0x541);
        // SAFETY: as above.
        unsafe { mac::driver_start(&mut n, 46, mac::dash_type(46), false) };
        if !n.log.is_empty() {
            return TestResult::Fail("driver_start touched a non-DASH chip");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_ver51_dash_and_driver_start);

    fn smoke_r8169_ver51_mac_address_and_reset() -> TestResult {
        // rtl_read_mac_address: VER_51 prefers ERI 0xe0 / 0xe4.
        let mut f = Fake8168::new(0x502);
        f.set_eri(0, 0xe0, u32::from_le_bytes([0x00, 0x2b, 0x67, 0x11]));
        f.set_eri(0, 0xe4, u32::from_le_bytes([0x22, 0x33, 0, 0]));
        for (i, b) in [0x02u8, 0, 0, 0, 0, 0x01].iter().enumerate() {
            f.preset(i as u64, 1, *b as u32);
        }
        // SAFETY: register model, no hardware.
        let (mac, random) = unsafe { mac::init_mac_address(&mut f, 51, || [0x02; 6]) };
        if mac != [0x00, 0x2b, 0x67, 0x11, 0x22, 0x33] || random {
            return TestResult::Fail("VER_51 MAC did not come from the ERI backup copy");
        }
        // rtl_rar_set: unlock, MAC4 (le16 of bytes 4..6), MAC0 (le32),
        // lock (r8169_main.c:2559-2573).
        // SAFETY: as above.
        unsafe { mac::rar_set(&mut f, 51, mac) };
        let rar = f.matching(|a| {
            matches!(
                a,
                Access::Bar(0x50, 1, _) | Access::Bar(0x00, 4, _) | Access::Bar(0x04, 4, _)
            )
        });
        if rar
            != [
                Access::Bar(0x50, 1, 0xc0),
                Access::Bar(0x04, 4, 0x3322),
                Access::Bar(0x00, 4, 0x1167_2b00),
                Access::Bar(0x50, 1, 0x00),
            ]
        {
            return TestResult::Fail("rtl_rar_set write order/values mismatch");
        }
        // An invalid (zero) ERI copy falls back to MAC0; an invalid
        // (multicast) MAC0 falls back to random.
        let mut g = Fake8168::new(0x502);
        for (i, b) in [0x02u8, 0x11, 0x22, 0x33, 0x44, 0x55].iter().enumerate() {
            g.preset(i as u64, 1, *b as u32);
        }
        // SAFETY: as above.
        let (mac, random) = unsafe { mac::init_mac_address(&mut g, 51, || [0x02; 6]) };
        if mac != [0x02, 0x11, 0x22, 0x33, 0x44, 0x55] || random {
            return TestResult::Fail("zero ERI copy did not fall back to MAC0");
        }
        let mut h = Fake8168::new(0x502);
        h.preset(0, 1, 0x01);
        // SAFETY: as above.
        let (mac, random) = unsafe { mac::init_mac_address(&mut h, 51, || [0x06, 1, 2, 3, 4, 5]) };
        if mac != [0x06, 1, 2, 3, 4, 5] || !random {
            return TestResult::Fail("invalid MAC0 did not fall back to a random address");
        }
        let r = mac::random_ether_addr(u64::MAX);
        if r[0] & 0x01 != 0 || r[0] & 0x02 == 0 {
            return TestResult::Fail("random MAC is not locally administered unicast");
        }
        // rtl_hw_reset: CmdReset, wait for the self-clear.
        // SAFETY: as above.
        if !unsafe { mac::hw_reset(&mut f) } {
            return TestResult::Fail("hw_reset reported a stuck reset on a clearing chip");
        }
        let mut stuck = crate::features::RegLog::new();
        // SAFETY: RegLog, no hardware.
        if unsafe { mac::hw_reset(&mut stuck) } {
            return TestResult::Fail("hw_reset reported success with CmdReset stuck");
        }
        // rtl_init_rxcfg: VER_51 = RX128_INT_EN | RX_MULTI_EN |
        // RX_DMA_BURST | RX_EARLY_OFF = 0x8000|0x4000|0x0700|0x0800, no
        // bit 13 (r8169_main.c:2601-2603); VER_34 has no RX_EARLY_OFF.
        if mac::init_rxcfg_value(51) != 0x0000_cf00 || mac::init_rxcfg_value(34) != 0x0000_c700 {
            return TestResult::Fail("rtl_init_rxcfg value mismatch");
        }
        // rtl_set_d3_pll_down on VER_51: PMCH bit 6 always set, bit 7
        // set only when !enable.
        let mut p = Fake8168::new(0x502);
        p.preset(0x6f, 1, 0x80);
        // SAFETY: as above.
        unsafe { mac::set_d3_pll_down(&mut p, 51, true) };
        if p.peek(0x6f, 1) != 0x40 {
            return TestResult::Fail("D3 PLL down(true) is not D3HOT_NO_PLL_DOWN only");
        }
        // SAFETY: as above.
        unsafe { mac::set_d3_pll_down(&mut p, 51, false) };
        if p.peek(0x6f, 1) != 0xc0 {
            return TestResult::Fail("D3 PLL down(false) did not set D3COLD_NO_PLL_DOWN");
        }
        // VER_80 keeps the PLL up in any case.
        p.preset(0x6f, 1, 0);
        // SAFETY: as above.
        unsafe { mac::set_d3_pll_down(&mut p, 80, true) };
        if p.peek(0x6f, 1) != 0xc0 {
            return TestResult::Fail("VER_80 may stop its PLL in D3");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_ver51_mac_address_and_reset);

    /// Run `rtl_hw_start` for VER_51 on a fresh model, with the EPHY /
    /// config words a 21ME could hold before the table runs.
    fn run_ver51_hw_start(aspm_manageable: bool) -> Fake8168 {
        let mut f = Fake8168::new(0x502);
        f.set_ephy(0x00, 0x0001);
        f.set_ephy(0x0d, 0x0100);
        f.set_ephy(0x19, 0x8021);
        f.set_ephy(0x1e, 0x0000);
        f.set_csi(0x070c, 0x1100_0000);
        f.set_eri(0, 0x2fc, 0x0000_0006);
        f.preset(0x53, 1, 0x80); // Config2.ClkReqEn on from firmware
        f.preset(0x56, 1, 0x01); // Config5.ASPM_en on from firmware
        f.preset(0x54, 1, 0x02); // Config3.Rdy_to_L23
        f.preset(0xd0, 1, 0xc0); // DLLPR PFM_EN | TX_10M_PS_EN
        f.preset(0xf2, 1, 0x40); // MISC_1 PFM_D3COLD_EN
        f.preset(0xf0, 4, 1 << 19); // MISC RXDV gate left on
        f.set_mac_ocp(0xd3e2, 0xf000);
        let cfg = mac::HwStart {
            ver: 51,
            func: 0,
            cp_cmd: 0x2020,
            aspm_manageable,
            mtu: 1500,
            tx_ring: 0x0000_0001_2345_6000,
            rx_ring: 0x0000_0002_3456_7000,
            rx_mode: mac::rx_mode(51, false, true, &[]),
            irq_mask: 0x003f,
            cmac_window: mac::STOP_CMAC_POLL,
        };
        // SAFETY: register model, no hardware.
        narf_scheduler::block_on_spin(unsafe { mac::hw_start(&mut f, &cfg, None, |_, _| Ok(())) })
            .expect("VER_51 register program");
        f
    }

    fn smoke_r8169_ver51_hw_start_sequence() -> TestResult {
        let f = run_ver51_hw_start(true);
        let at = |a: Access| f.position(a);
        // rtl_hw_start: Cfg9346 unlock, ASPM/CLKREQ off before any EPHY
        // access, C+ command = cp_cmd, MaxTxPacketSize = EarlySize 0x27
        // (rtl_hw_start_8168, r8169_main.c:4068).
        let unlock = at(Access::Bar(0x50, 1, 0xc0));
        let clk_off = at(Access::Bar(0x53, 1, 0x00));
        let aspm_off = at(Access::Bar(0x56, 1, 0x00));
        let first_ephy = f.log.iter().position(|a| matches!(a, Access::Ephy(..)));
        if unlock != Some(0) || clk_off.is_none() || aspm_off.is_none() || first_ephy < aspm_off {
            return TestResult::Fail(
                "VER_51 hw_start did not unlock and drop ASPM/CLKREQ before the EPHY table",
            );
        }
        if at(Access::Bar(0xe0, 2, 0x2020)).is_none() || at(Access::Bar(0xec, 1, 0x27)).is_none() {
            return TestResult::Fail("VER_51 hw_start C+CR / MaxTxPacketSize mismatch");
        }
        // e_info_8168ep_3 (r8169_main.c:3636): 0x00 |= 0x0080,
        // 0x0d: clear 0x0100 set 0x0200, 0x19: clear 0x8021,
        // 0x1e |= 0x2000.
        let ephy = f.matching(|a| matches!(a, Access::Ephy(..)));
        if ephy
            != [
                Access::Ephy(0x00, 0x0081),
                Access::Ephy(0x0d, 0x0200),
                Access::Ephy(0x19, 0x0000),
                Access::Ephy(0x1e, 0x2000),
            ]
        {
            return TestResult::Fail("VER_51 ePHY table writes mismatch");
        }
        // rtl_hw_start_8168ep (r8169_main.c:3609), ERI writes in order:
        // FIFO sizes, pause thresholds, packet-filter reset (0xdc bit 0
        // clear then set), 0x5f0, 0xc0, 0xb8, 0x2fc w0w1.
        let eri = f.matching(|a| matches!(a, Access::Eri(0, ..)));
        let want = [
            Access::Eri(0, 0xc8, 0xf, 0x0008_0002),
            Access::Eri(0, 0xe8, 0xf, 0x0010_0006),
            Access::Eri(0, 0xcc, 0x1, 0x0000_002f),
            Access::Eri(0, 0xd0, 0x1, 0x0000_005f),
            Access::Eri(0, 0xdc, 0xf, 0x0000_0000),
            Access::Eri(0, 0xdc, 0xf, 0x0000_0001),
            Access::Eri(0, 0x5f0, 0x3, 0x0000_4f87),
            Access::Eri(0, 0xc0, 0x3, 0x0000_0000),
            Access::Eri(0, 0xb8, 0x3, 0x0000_0000),
            Access::Eri(0, 0x2fc, 0xf, 0x0000_0001),
        ];
        if eri != want {
            return TestResult::Fail("VER_51 rtl_hw_start_8168ep ERI writes mismatch");
        }
        // ASPM entry latency: config 0x070f = 0x27 via CSI 0x070c.
        if f.csi(0x070c) != 0x2700_0000 {
            return TestResult::Fail("VER_51 ASPM entry latency is not 0x27");
        }
        // RXDV gate opened (rtl_disable_rxdvgate), after the 0x5f0 write.
        let rxdv = at(Access::Bar(0xf0, 4, 0));
        if rxdv.is_none() || rxdv < at(want[6]) || rxdv > at(want[7]) {
            return TestResult::Fail(
                "VER_51 hw_start did not open the RXDV gate between 0x5f0 and 0xc0",
            );
        }
        // DLLPR: TX_10M_PS_EN then PFM_EN cleared; Config3.Rdy_to_L23
        // cleared; MISC_1.PFM_D3COLD_EN cleared.
        if f.peek(0xd0, 1) != 0x00 || f.peek(0x54, 1) & 0x02 != 0 || f.peek(0xf2, 1) != 0 {
            return TestResult::Fail("VER_51 DLLPR / Config3 / MISC_1 power bits not cleared");
        }
        // MAC-OCP: 0xd3e2 (mask 0x0fff) = 0x0271, 0xd3e4 low byte 0,
        // 0xe860 |= 0x0080, 0xc0ac |= 0x1f80 (rtl_enable_exit_l1).
        if f.mac_ocp(0xd3e2) != 0xf271 || f.mac_ocp(0xe860) != 0x0080 || f.mac_ocp(0xc0ac) != 0x1f80
        {
            return TestResult::Fail("VER_51 MAC-OCP d3e2/e860/c0ac mismatch");
        }
        // Manageable ASPM: ASPM_en, ClkReqEn back on, VER_51 LTR arm:
        // e034 |= 0xc000, e02c/e02e, cdd8/cdda/cddc = 0x9003, cdd2 =
        // 0x883c, cdd4 = 0x8c12, cdd6 = 0x9003, e032 bits 1:0 = 01.
        if f.peek(0x56, 1) & 0x01 == 0 || f.peek(0x53, 1) & 0x80 == 0 {
            return TestResult::Fail("VER_51 manageable ASPM did not re-enable ASPM_en/ClkReqEn");
        }
        for (addr, val) in [
            (0xe034u32, 0xc000u16),
            (0xe02c, 0x1880),
            (0xe02e, 0x4880),
            (0xcdd8, 0x9003),
            (0xcdda, 0x9003),
            (0xcddc, 0x9003),
            (0xcdd2, 0x883c),
            (0xcdd4, 0x8c12),
            (0xcdd6, 0x9003),
            (0xe032, 0x0001),
        ] {
            if f.mac_ocp(addr) != val {
                return TestResult::Fail("VER_51 LTR programming mismatch");
            }
        }
        if f.mac_ocp(0xe0a2) != 0 {
            return TestResult::Fail("VER_51 set ALDPS_LTR (that is the VER_46/48/52 arm)");
        }
        // IntrMitigate 0, RxMaxSize 16384, descriptor bases high first.
        let d = [
            at(Access::Bar(0x24, 4, 0x0000_0001)),
            at(Access::Bar(0x20, 4, 0x2345_6000)),
            at(Access::Bar(0xe8, 4, 0x0000_0002)),
            at(Access::Bar(0xe4, 4, 0x3456_7000)),
        ];
        if at(Access::Bar(0xe2, 2, 0)).is_none() || at(Access::Bar(0xda, 2, 16384)).is_none() {
            return TestResult::Fail("VER_51 IntrMitigate / RxMaxSize mismatch");
        }
        if d.iter().any(|p| p.is_none()) || !(d[0] < d[1] && d[1] < d[2] && d[2] < d[3]) {
            return TestResult::Fail(
                "VER_51 descriptor bases not written high-then-low, TX then RX",
            );
        }
        // ChipCmd TE|RE after the bases, then RxConfig = rtl_init_rxcfg
        // (0xcf00) | accept, TxConfig = DMA burst | IFG | AUTO_FIFO
        // (0x0300_0780), then MAR and IntrMask.
        let te_re = at(Access::Bar(0x37, 1, 0x0c));
        if te_re.is_none() || te_re < d[3] {
            return TestResult::Fail("VER_51 TX/RX enabled before the descriptor bases");
        }
        if f.peek(0x44, 4) != 0x0000_cf00 | 0x0e || at(Access::Bar(0x40, 4, 0x0300_0780)).is_none()
        {
            return TestResult::Fail("VER_51 RxConfig / TxConfig values mismatch");
        }
        if at(Access::Bar(0x44, 4, 0x0000_cf00)) < te_re {
            return TestResult::Fail("VER_51 RxConfig written before TX/RX enable");
        }
        if f.peek(0x08, 4) != 0xffff_ffff
            || f.peek(0x0c, 4) != 0xffff_ffff
            || f.peek(0x3c, 2) != 0x003f
        {
            return TestResult::Fail("VER_51 MAR / IntrMask mismatch");
        }
        // The RXDV gate ends open.
        if f.peek(0xf0, 4) & (1 << 19) != 0 {
            return TestResult::Fail("VER_51 hw_start left the RXDV gate closed");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_ver51_hw_start_sequence);

    fn smoke_r8169_hw_start_aspm_unmanageable_and_other_versions() -> TestResult {
        // Not manageable: rtl_hw_aspm_clkreq_enable(true) falls to its
        // disable arm — ASPM_en / ClkReqEn stay off, no LTR writes.
        let f = run_ver51_hw_start(false);
        if f.peek(0x56, 1) & 0x01 != 0 || f.peek(0x53, 1) & 0x80 != 0 {
            return TestResult::Fail("unmanageable ASPM re-enabled ASPM_en/ClkReqEn");
        }
        if !f
            .matching(|a| matches!(a, Access::MacOcp(0xcdd2, _)))
            .is_empty()
        {
            return TestResult::Fail("unmanageable ASPM programmed LTR");
        }
        // The L1-exit events are set either way.
        if f.mac_ocp(0xc0ac) != 0x1f80 {
            return TestResult::Fail("L1-exit events not set without ASPM management");
        }
        // VER_46 (8168h): its own EPHY/FIFO program, EarlySize and AUTO_FIFO.
        let mut h = Fake8168::new(0x541);
        let cfg = mac::HwStart {
            ver: 46,
            func: 0,
            cp_cmd: 0x2020,
            aspm_manageable: false,
            mtu: 1500,
            tx_ring: 0x1000,
            rx_ring: 0x2000,
            rx_mode: mac::rx_mode(46, false, true, &[]),
            irq_mask: 0,
            cmac_window: (10, 3),
        };
        // SAFETY: register model.
        if narf_scheduler::block_on_spin(unsafe {
            mac::hw_start(&mut h, &cfg, None, |_, _| Ok(()))
        })
        .is_err()
        {
            return TestResult::Fail("VER_46 register program failed");
        }
        if h.ephy(0x05) != 0x2089 || h.eri(0, 0x5f0) != 0x4f87 {
            return TestResult::Fail("VER_46 did not run its own EPHY/FIFO table");
        }
        if h.position(Access::Bar(0xec, 1, 0x27)).is_none() || h.peek(0x40, 4) & 0x80 == 0 {
            return TestResult::Fail("VER_46 MaxTxPacketSize / AUTO_FIFO mismatch");
        }
        // rtl_set_eee_txidle_timer on VER_46: MAC-OCP 0xe048 = mtu + 14 + 0x20.
        if h.mac_ocp(0xe048) != 1500 + 14 + 0x20 {
            return TestResult::Fail("VER_46 EEE TX idle timer mismatch");
        }
        if !mac::hw_config_ported(46) || !mac::hw_config_ported(51) {
            return TestResult::Fail("hw_config port marker mismatch");
        }
        // Pre-evl 8168 (VER_25): TxPacketMax 0x3f, no AUTO_FIFO.
        if mac::tx_config_value(25) != 0x0300_0700 || mac::tx_config_value(51) != 0x0300_0780 {
            return TestResult::Fail("rtl_set_tx_config_registers value mismatch");
        }
        if mac::MTPS_TX_PACKET_MAX != 0x3f {
            return TestResult::Fail("TxPacketMax is not 8064 >> 7");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/net/r8169",
        smoke_r8169_hw_start_aspm_unmanageable_and_other_versions
    );

    fn smoke_r8169_rx_mode_hash() -> TestResult {
        // Default: broadcast | my-phys | multicast, all-ones hash.
        let all = mac::rx_mode(51, false, true, &[]);
        if all.accept != 0x0e || all.mar0 != !0 || all.mar4 != !0 {
            return TestResult::Fail("allmulti rx_mode mismatch");
        }
        // Promiscuous adds AcceptAllPhys (0x01).
        if mac::rx_mode(51, true, false, &[]).accept != 0x0f {
            return TestResult::Fail("promisc rx_mode did not add AcceptAllPhys");
        }
        // Empty list, no allmulti: AcceptMulticast dropped, hash left
        // all-ones (Linux leaves mc_filter at its initial value).
        let none = mac::rx_mode(51, false, false, &[]);
        if none.accept != 0x0a || none.mar0 != !0 {
            return TestResult::Fail("empty multicast list rx_mode mismatch");
        }
        // Hash: ether_crc(33:33:00:00:00:01) = 0xf99baaba (bit 62),
        // ether_crc(01:00:5e:00:00:fb) = 0x3f7b3b21 (bit 15). Raw filter
        // [0x0000_8000, 0x4000_0000]; VER > 06 swaps + byte-swaps:
        // MAR0 = swab32(0x4000_0000) = 0x40, MAR4 = swab32(0x8000) =
        // 0x0080_0000 (values from Linux's ether_crc definition).
        if mac::ether_crc(&[0x33, 0x33, 0, 0, 0, 1]) != 0xf99b_aaba {
            return TestResult::Fail("ether_crc mismatch");
        }
        let list = [[0x33, 0x33, 0, 0, 0, 1], [0x01, 0x00, 0x5e, 0, 0, 0xfb]];
        let h = mac::rx_mode(51, false, false, &list);
        if h.accept != 0x0e || h.mar0 != 0x0000_0040 || h.mar4 != 0x0080_0000 {
            return TestResult::Fail("VER_51 multicast hash mismatch");
        }
        // VER_06 (8169): no swap.
        let old = mac::rx_mode(6, false, false, &list);
        if old.mar0 != 0x0000_8000 || old.mar4 != 0x4000_0000 {
            return TestResult::Fail("VER_06 multicast hash must not be swapped");
        }
        // VER_35 always accepts all multicast.
        if mac::rx_mode(35, false, false, &list).mar0 != !0 {
            return TestResult::Fail("VER_35 must accept all multicast");
        }
        // Programming order: MAR0+4, MAR0, RxConfig accept field only.
        let mut f = Fake8168::new(0x502);
        f.preset(0x44, 4, 0x0000_cf3f);
        // SAFETY: register model.
        unsafe { mac::set_rx_mode(&mut f, 51, &h) };
        if f.log
            != [
                Access::Bar(0x0c, 4, 0x0080_0000),
                Access::Bar(0x08, 4, 0x0000_0040),
                Access::Bar(0x44, 4, 0x0000_cf3e),
            ]
        {
            return TestResult::Fail("rtl_set_rx_mode write order mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_rx_mode_hash);

    fn smoke_r8169_ver51_cleanup() -> TestResult {
        // rtl8169_cleanup VER_40..LAST arm: mask+ack, RX close, RXDV gate
        // (+ FIFO drain), then CmdReset.
        let mut f = Fake8168::new(0x502);
        f.preset(0x44, 4, 0x0000_cf0e);
        f.preset(0x37, 1, 0x0c);
        // SAFETY: register model.
        if !unsafe { mac::cleanup(&mut f, 51) } {
            return TestResult::Fail("VER_51 cleanup reset did not clear");
        }
        let seq = [
            f.position(Access::Bar(0x3c, 2, 0)),
            f.position(Access::Bar(0x3e, 2, 0xffff)),
            f.position(Access::Bar(0x44, 4, 0x0000_cf00)),
            f.position(Access::Bar(0xf0, 4, 1 << 19)),
            f.position(Access::ChipReset),
        ];
        if seq.iter().any(|p| p.is_none()) || seq.windows(2).any(|w| w[0] > w[1]) {
            return TestResult::Fail(
                "VER_51 cleanup order is not mask, ack, rx_close, rxdv gate, reset",
            );
        }
        if f.position(Access::Bar(0x37, 1, 0x00)).is_some() {
            return TestResult::Fail("VER_51 cleanup wrote ChipCmd = 0 (Linux never does)");
        }
        // VER_34..38 arm uses StopReq instead of the RXDV gate.
        let mut e = Fake8168::new(0x2c8);
        // SAFETY: register model.
        let _ = unsafe { mac::cleanup(&mut e, 34) };
        if e.position(Access::Bar(0xf0, 4, 1 << 19)).is_some()
            || e.position(Access::Bar(0x37, 1, 0x80)).is_none()
        {
            return TestResult::Fail("VER_34 cleanup is not the StopReq arm");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_ver51_cleanup);

    fn smoke_r8169_ver51_phy_table_is_ocp_only() -> TestResult {
        let mut f = Fake8168::new(0x502);
        let txcfg = 0x502 << 20;
        if super::run_phy_program(&mut f, None, 51, super::Revision::Ep2, txcfg).is_err() {
            return TestResult::Fail("VER_51 PHY table failed on the register model");
        }
        // Linux never touches PHYAR on VER_40+ (rtl_writephy,
        // r8169_main.c:1364-1374): register 0x1f is a software page.
        if f.log.iter().any(|a| matches!(a, Access::Bar(0x60, ..))) {
            return TestResult::Fail("VER_51 PHY table issued a PHYAR transaction");
        }
        // Force-PWM block (rtl8168ep_2_hw_phy_config): page 0x0bcd reg
        // 0x14 -> OCP 0xbcd8, page 0x0bc8 reg 0x12 -> OCP 0xbc84
        // (r8168g_mdio_write: (page << 4) + (reg - 0x10) * 2).
        let pwm =
            f.matching(|a| matches!(a, Access::PhyOcp(0xbcd8, _) | Access::PhyOcp(0xbc84, _)));
        if pwm
            != [
                Access::PhyOcp(0xbcd8, 0x5065),
                Access::PhyOcp(0xbcd8, 0xd065),
                Access::PhyOcp(0xbc84, 0x00ed),
                Access::PhyOcp(0xbcd8, 0x1065),
                Access::PhyOcp(0xbcd8, 0x9065),
                Access::PhyOcp(0xbcd8, 0x1065),
            ]
        {
            return TestResult::Fail("VER_51 force-PWM block mismatch");
        }
        // rtl8168g_disable_aldps then rtl8168g_config_eee_phy end the
        // table: OCP 0xa430 bit 2 cleared, 0xa432 bit 4 set.
        if f.phy_ocp(0xa430) & 0x0004 != 0 || f.phy_ocp(0xa432) & 0x0010 == 0 {
            return TestResult::Fail("VER_51 ALDPS/EEE tail mismatch");
        }
        // Negative: a PHYAR-only step on an OCP-only chip is refused
        // rather than sent.
        let mut g = Fake8168::new(0x502);
        {
            let mut seq = super::Seq::new(&mut g, None, 51);
            if seq.run(&[super::wr(0x05, 0x1234)], txcfg).is_ok() {
                return TestResult::Fail("OCP-only executor accepted a PHYAR step");
            }
        }
        if g.log.iter().any(|a| matches!(a, Access::Bar(0x60, ..))) {
            return TestResult::Fail("OCP-only executor wrote PHYAR");
        }
        // Pre-VER_40 chips still select pages through PHYAR (with
        // Linux's write handshake: the model never clears the flag, so
        // the write is bounded, not hung).
        let mut h = Fake8168::new(0x3c0);
        {
            let mut seq = super::Seq::new(&mut h, None, 19);
            if seq.select(2).is_err() {
                return TestResult::Fail("pre-VER_40 page select failed");
            }
        }
        if h.position(Access::Bar(0x60, 4, 0x801f_0002)).is_none() {
            return TestResult::Fail("pre-VER_40 page select did not use PHYAR");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_ver51_phy_table_is_ocp_only);

    fn smoke_r8169_gphy_resume_reset_aneg() -> TestResult {
        use super::gphy;
        let mut f = Fake8168::new(0x502);
        // A PHY left powered down (BMCR.PDOWN | ANENABLE), BMSR with
        // 10/100 HD/FD + ESTATEN, ESTATUS 1000T FD only, ADVERTISE /
        // CTRL1000 zero, EEE abilities 100TX | 1000T, EEE ADV zero.
        f.set_phy_ocp(0xa400, 0x1800);
        f.set_phy_ocp(0xa402, 0x7909);
        f.set_phy_ocp(0xa41e, 0x2000);
        f.set_phy_ocp(0xa5c4, 0x0006);
        // SAFETY: register model, no hardware.
        unsafe {
            if narf_scheduler::block_on_spin(gphy::resume(&mut f)).is_err() {
                return TestResult::Fail("gphy resume failed");
            }
            // genphy_resume: BMCR &= ~BMCR_PDOWN (0x0800).
            if f.phy_ocp(0xa400) != 0x1000 {
                return TestResult::Fail("PHY resume did not clear BMCR.PDOWN");
            }
            if narf_scheduler::block_on_spin(gphy::soft_reset(&mut f)).is_err() {
                return TestResult::Fail("gphy soft reset failed");
            }
            // genphy_soft_reset: BMCR_RESET | BMCR_ANRESTART on top.
            if f.position(Access::PhyOcp(0xa400, 0x1000 | 0x8000 | 0x0200))
                .is_none()
            {
                return TestResult::Fail("PHY soft reset is not BMCR |= RESET | ANRESTART");
            }
            if gphy::config_aneg(
                &mut f,
                true,
                narf_net::nic::Pause {
                    autoneg: true,
                    rx: true,
                    tx: true,
                },
            ) != Ok(true)
            {
                return TestResult::Fail("config_aneg did not restart autoneg after changes");
            }
        }
        // ADVERTISE = 10H|10F|100H|100F|PAUSE|ASYM = 0x0de0; CTRL1000 =
        // 1000FULL (0x0200); EEE ADV = 100TX|1000T (0x0006).
        if f.phy_ocp(0xa408) != 0x0de0 || f.phy_ocp(0xa412) != 0x0200 || f.phy_ocp(0xa5d0) != 0x0006
        {
            return TestResult::Fail("autoneg advertisement mismatch");
        }
        // Nothing changed on a second pass with autoneg on: no restart.
        f.set_phy_ocp(0xa400, 0x1000);
        // SAFETY: as above.
        if unsafe {
            gphy::config_aneg(
                &mut f,
                true,
                narf_net::nic::Pause {
                    autoneg: true,
                    rx: true,
                    tx: true,
                },
            )
        } != Ok(false)
        {
            return TestResult::Fail("config_aneg restarted autoneg with nothing changed");
        }
        // Jumbo (pause withdrawn, rtl_jumbo_config): pause bits cleared,
        // restart.
        // SAFETY: as above.
        if unsafe {
            gphy::config_aneg(
                &mut f,
                true,
                narf_net::nic::Pause {
                    autoneg: true,
                    rx: false,
                    tx: false,
                },
            )
        } != Ok(true)
            || f.phy_ocp(0xa408) != 0x01e0
        {
            return TestResult::Fail("jumbo advertisement did not drop pause");
        }
        // No EEE support: EEE ADV cleared to 0.
        // SAFETY: as above.
        let _ = unsafe {
            gphy::config_aneg(
                &mut f,
                false,
                narf_net::nic::Pause {
                    autoneg: true,
                    rx: false,
                    tx: false,
                },
            )
        };
        if f.phy_ocp(0xa5d0) != 0 {
            return TestResult::Fail("EEE advertisement not cleared without EEE");
        }
        // EEE ADV2 (0xa6d4) is never written on this 1G PHY.
        if f.log.iter().any(|a| matches!(a, Access::PhyOcp(0xa6d4, _))) {
            return TestResult::Fail("1G PHY wrote EEE ADV2");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_gphy_resume_reset_aneg);

    /// `phy_speed_down` and `phy_speed_up`: only the slowest common mode stays
    /// advertised over a sleep, and all of them after it.
    fn smoke_r8169_sleep_slows_the_link() -> TestResult {
        use super::gphy;
        let phy = |lpa: u16, stat1000: u16| {
            let mut f = Fake8168::new(0x502);
            f.set_phy_ocp(0xa400, 0x1000);
            f.set_phy_ocp(0xa402, 0x796d); // link and autoneg complete
            f.set_phy_ocp(0xa408, 0x0de0);
            f.set_phy_ocp(0xa40a, lpa);
            f.set_phy_ocp(0xa412, 0x0200);
            f.set_phy_ocp(0xa414, stat1000);
            f.set_phy_ocp(0xa5d4, 0x0180);
            f
        };
        let modes = |f: &Fake8168| (f.phy_ocp(0xa408), f.phy_ocp(0xa412), f.phy_ocp(0xa5d4));
        for (lpa, stat1000, slowed) in [
            // 10 Mbit/s full duplex at both ends.
            (0x01e0, 0x0800, (0x0c60, 0, 0)),
            // 100 Mbit/s is the slowest one.
            (0x0100, 0x0800, (0x0de0, 0, 0)),
            // Only 1 Gbit/s in common.
            (0x0000, 0x0800, (0x0de0, 0x0200, 0)),
        ] {
            let mut f = phy(lpa, stat1000);
            // SAFETY: register model.
            let full = match unsafe { gphy::speed_down(&mut f, true) } {
                Ok(Some(full)) => full,
                _ => return TestResult::Fail("the link was not slowed down"),
            };
            if modes(&f) != slowed || f.phy_ocp(0xa400) & 0x0200 == 0 {
                return TestResult::Fail("the link does not run at the slowest common mode");
            }
            // SAFETY: as above.
            if unsafe { gphy::speed_up(&mut f, full) }.is_err()
                || modes(&f) != (0x0de0, 0x0200, 0x0180)
            {
                return TestResult::Fail("the fast modes did not come back");
            }
        }
        // No link: nothing to change.
        let mut f = phy(0x01e0, 0);
        f.set_phy_ocp(0xa402, 0x7949);
        // SAFETY: as above.
        if unsafe { gphy::speed_down(&mut f, true) } != Ok(None) || modes(&f).0 != 0x0de0 {
            return TestResult::Fail("a PHY without a link was changed");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_sleep_slows_the_link);

    fn smoke_r8169_ver51_tx_lpi() -> TestResult {
        // rtl_enable_tx_lpi (r8169_main.c:4924-4938): EEE_LED low 3 bits
        // cleared, ERI 0x1b0 |= 0x0003 (enable) / &= ~0x0003 (disable).
        let mut f = Fake8168::new(0x502);
        f.preset(0x1b, 1, 0x07 | 0x40);
        // SAFETY: register model.
        unsafe { mac::enable_tx_lpi(&mut f, 51, true) };
        if f.peek(0x1b, 1) != 0x40 || f.eri(0, 0x1b0) & 0x3 != 0x3 {
            return TestResult::Fail("VER_51 TX LPI enable mismatch");
        }
        // SAFETY: register model.
        unsafe { mac::enable_tx_lpi(&mut f, 51, false) };
        if f.eri(0, 0x1b0) & 0x3 != 0 {
            return TestResult::Fail("VER_51 TX LPI disable mismatch");
        }
        // No EEE on VER_37: nothing touched.
        let mut n = Fake8168::new(0x440);
        // SAFETY: register model.
        unsafe { mac::enable_tx_lpi(&mut n, 37, true) };
        if !n.log.is_empty() {
            return TestResult::Fail("TX LPI touched a non-EEE chip");
        }
        // eee_active: both ends advertise 1000T at 1000/full.
        use super::gphy::eee_active;
        if !eee_active(0x6, 0x4, 1000, true)
            || eee_active(0x6, 0x2, 1000, true)
            || eee_active(0x6, 0x6, 1000, false)
            || eee_active(0x6, 0x6, 10, true)
        {
            return TestResult::Fail("eee_active rule mismatch");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_ver51_tx_lpi);

    fn smoke_r8169_tally_counters() -> TestResult {
        // rtl8169_do_counters: CounterAddrHigh, commit, CounterAddrLow =
        // addr, then addr | cmd; the command bits self-clear.
        let mut f = Fake8168::new(0x502);
        // SAFETY: register model.
        if !unsafe { mac::do_counters(&mut f, 0x0000_0001_2345_6000, mac::COUNTER_DUMP) } {
            return TestResult::Fail("tally dump did not complete on a clearing chip");
        }
        let w = f.matching(|a| matches!(a, Access::Bar(0x10, 4, _) | Access::Bar(0x14, 4, _)));
        if w != [
            Access::Bar(0x14, 4, 0x0000_0001),
            Access::Bar(0x10, 4, 0x2345_6000),
            Access::Bar(0x10, 4, 0x2345_6008),
        ] {
            return TestResult::Fail("tally command sequence mismatch");
        }
        // struct rtl8169_counters layout: tx_packets @0, rx_packets @8,
        // tx_errors @16, rx_errors @24 (u32), rx_missed @28 (u16),
        // rx_multicast @56 (u32), tx_underrun @62 (u16).
        let mut b = [0u8; 64];
        b[0] = 5;
        b[8] = 7;
        b[24] = 2;
        b[28] = 3;
        b[56] = 9;
        b[62] = 1;
        let t = mac::Tally::from_bytes(&b);
        if t.tx_packets != 5
            || t.rx_packets != 7
            || t.rx_errors != 2
            || t.rx_missed != 3
            || t.rx_multicast != 9
            || t.tx_underrun != 1
        {
            return TestResult::Fail("tally layout mismatch");
        }
        // A command that never completes is reported, not hung.
        let mut stuck = crate::features::RegLog::new();
        // SAFETY: RegLog.
        if unsafe { mac::do_counters(&mut stuck, 0x1000, mac::COUNTER_RESET) } {
            return TestResult::Fail("tally reported completion with the command stuck");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/net/r8169", smoke_r8169_tally_counters);
}

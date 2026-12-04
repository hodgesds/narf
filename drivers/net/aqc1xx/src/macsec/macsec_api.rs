// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! The MSS (MACsec security) block access layer — a port of Linux
//! 7.4-rc5 `atlantic/macsec/macsec_api.c` + `macsec_api.h`.
//!
//! The AQC107-family MACsec engine sits in the PHY; its egress and
//! ingress lookup tables are reached indirectly over MDIO (MMD 0x1E,
//! `MDIO_MMD_VEND1`) through the MAC's MDIO interface, under the
//! firmware MDIO semaphore (`AQ_API_CALL_SAFE`). A table row is written
//! by loading the 16-bit LUT data registers in adjacent pairs, clearing
//! the unused ones, then writing the LUT address/select register and the
//! LUT write strobe; a read strobes first and then reads the pairs back.
//!
//! The `pack_*` / `unpack_*` functions are the packing halves of Linux's
//! `set_*_record` / `get_*_record`, translated one C statement to one
//! Rust statement by `gen_macsec.py` (C's truncation of the `u32`
//! expression into the `u16` word is the `as u16`). The `set_*` / `get_*`
//! functions keep Linux's bounds checks, row offsets, the odd-row
//! pre-read, the split egress SA-key write and the key wipes.
//!
//! Errors are Linux's positive errnos ([`MssResult`]).

#![allow(dead_code, non_snake_case, non_upper_case_globals)]

use core::sync::atomic::{AtomicBool, Ordering};

use crate::os::{narf_console, narf_scheduler, narf_time};

use crate::aq_phy::{aq_mdio_read_word, aq_mdio_write_word};
use crate::hw::{AqHw, EINVAL, ETIME, ETIMEDOUT};
use crate::hw_atl::llh;
use crate::hw_atl::llh_internal::FW_SM_MDIO;
use crate::macsec::macsec_struct::*;
use crate::macsec::mss_egress_registers::*;
use crate::macsec::mss_ingress_registers::*;

/// The `int` the Linux functions return: `Ok` or a positive errno.
pub(crate) type MssResult<T = ()> = Result<T, i32>;

/// `MDIO_MMD_VEND1` (`uapi/linux/mdio.h`).
pub(crate) const MDIO_MMD_VEND1: u16 = 30;

/// `memzero_explicit` on 16-bit words: zero, then keep the stores
/// (`barrier_data` is `black_box`).
pub(crate) fn memzero_explicit_u16(buf: &mut [u16]) {
    for w in buf.iter_mut() {
        *w = 0;
    }
    core::hint::black_box(buf);
}

/// `memzero_explicit` on 32-bit words.
pub(crate) fn memzero_explicit_u32(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        *w = 0;
    }
    core::hint::black_box(buf);
}

/// `WARN_ONCE(err, "%s failed with %d\n", __func__, err)`.
fn warn_once(flag: &AtomicBool, func: &str, err: i32) {
    if !flag.swap(true, Ordering::Relaxed) {
        narf_console::klog!("atlantic: {} failed with {}", func, -err);
    }
}

// ---- MDIO wrappers ---------------------------------------------------------

/// `aq_mss_mdio_sem_get`: poll the firmware MDIO semaphore (reading it
/// takes it) every 10 us for up to 100 ms; `-ETIMEDOUT` otherwise.
fn aq_mss_mdio_sem_get(hw: &mut AqHw) -> MssResult {
    let hw: &AqHw = hw;
    let got = narf_scheduler::responsive_spin_until(
        || llh::sem_mdio_get(hw) == 1,
        narf_time::Deadline::after_ms(100),
    );
    if got {
        Ok(())
    } else {
        Err(ETIMEDOUT)
    }
}

/// `aq_mss_mdio_sem_put`.
fn aq_mss_mdio_sem_put(hw: &mut AqHw) {
    llh::reg_glb_cpu_sem_set(&*hw, 1, FW_SM_MDIO);
}

/// `AQ_API_CALL_SAFE(func, ...)`: `func` between semaphore get and put;
/// a semaphore timeout skips `func` (and the put).
fn aq_api_call_safe<T>(
    hw: &mut AqHw,
    func: impl FnOnce(&mut AqHw) -> MssResult<T>,
) -> MssResult<T> {
    aq_mss_mdio_sem_get(hw)?;
    let ret = func(hw);
    aq_mss_mdio_sem_put(hw);
    ret
}

/// `aq_mss_mdio_read`: the word is stored even when it reads `0xffff`,
/// which is `-ETIME`.
fn aq_mss_mdio_read(hw: &mut AqHw, mmd: u16, addr: u16, data: &mut u16) -> MssResult {
    *data = aq_mdio_read_word(hw, mmd, addr);
    if *data != 0xffff {
        Ok(())
    } else {
        Err(ETIME)
    }
}

/// `aq_mss_mdio_write`.
fn aq_mss_mdio_write(hw: &mut AqHw, mmd: u16, addr: u16, data: u16) -> MssResult {
    aq_mdio_write_word(hw, mmd, addr, data);
    Ok(())
}

// ---- macsec_api.h: table geometry ----------------------------------------

/// `NUMROWS_INGRESSPRECTLFRECORD`.
pub(crate) const NUMROWS_INGRESSPRECTLFRECORD: u16 = 24;
/// `ROWOFFSET_INGRESSPRECTLFRECORD`.
pub(crate) const ROWOFFSET_INGRESSPRECTLFRECORD: u16 = 0;
/// `NUMROWS_INGRESSPRECLASSRECORD`.
pub(crate) const NUMROWS_INGRESSPRECLASSRECORD: u16 = 48;
/// `ROWOFFSET_INGRESSPRECLASSRECORD`.
pub(crate) const ROWOFFSET_INGRESSPRECLASSRECORD: u16 = 0;
/// `NUMROWS_INGRESSPOSTCLASSRECORD`.
pub(crate) const NUMROWS_INGRESSPOSTCLASSRECORD: u16 = 48;
/// `ROWOFFSET_INGRESSPOSTCLASSRECORD`.
pub(crate) const ROWOFFSET_INGRESSPOSTCLASSRECORD: u16 = 0;
/// `NUMROWS_INGRESSSCRECORD`.
pub(crate) const NUMROWS_INGRESSSCRECORD: u16 = 32;
/// `ROWOFFSET_INGRESSSCRECORD`.
pub(crate) const ROWOFFSET_INGRESSSCRECORD: u16 = 0;
/// `NUMROWS_INGRESSSARECORD`.
pub(crate) const NUMROWS_INGRESSSARECORD: u16 = 32;
/// `ROWOFFSET_INGRESSSARECORD`.
pub(crate) const ROWOFFSET_INGRESSSARECORD: u16 = 32;
/// `NUMROWS_INGRESSSAKEYRECORD`.
pub(crate) const NUMROWS_INGRESSSAKEYRECORD: u16 = 32;
/// `ROWOFFSET_INGRESSSAKEYRECORD`.
pub(crate) const ROWOFFSET_INGRESSSAKEYRECORD: u16 = 0;
/// `NUMROWS_INGRESSPOSTCTLFRECORD`.
pub(crate) const NUMROWS_INGRESSPOSTCTLFRECORD: u16 = 24;
/// `ROWOFFSET_INGRESSPOSTCTLFRECORD`.
pub(crate) const ROWOFFSET_INGRESSPOSTCTLFRECORD: u16 = 0;
/// `NUMROWS_EGRESSCTLFRECORD`.
pub(crate) const NUMROWS_EGRESSCTLFRECORD: u16 = 24;
/// `ROWOFFSET_EGRESSCTLFRECORD`.
pub(crate) const ROWOFFSET_EGRESSCTLFRECORD: u16 = 0;
/// `NUMROWS_EGRESSCLASSRECORD`.
pub(crate) const NUMROWS_EGRESSCLASSRECORD: u16 = 48;
/// `ROWOFFSET_EGRESSCLASSRECORD`.
pub(crate) const ROWOFFSET_EGRESSCLASSRECORD: u16 = 0;
/// `NUMROWS_EGRESSSCRECORD`.
pub(crate) const NUMROWS_EGRESSSCRECORD: u16 = 32;
/// `ROWOFFSET_EGRESSSCRECORD`.
pub(crate) const ROWOFFSET_EGRESSSCRECORD: u16 = 0;
/// `NUMROWS_EGRESSSARECORD`.
pub(crate) const NUMROWS_EGRESSSARECORD: u16 = 32;
/// `ROWOFFSET_EGRESSSARECORD`.
pub(crate) const ROWOFFSET_EGRESSSARECORD: u16 = 32;
/// `NUMROWS_EGRESSSAKEYRECORD`.
pub(crate) const NUMROWS_EGRESSSAKEYRECORD: u16 = 32;
/// `ROWOFFSET_EGRESSSAKEYRECORD`.
pub(crate) const ROWOFFSET_EGRESSSAKEYRECORD: u16 = 96;

// ---- MACSEC config and status: raw LUT rows --------------------------------

/// `set_raw_ingress_record`: write `packed_record` (`num_words` words) to
/// row `table_index` of ingress table `table_id`.
///
/// MSS registers are always written as adjacent pairs (`1E.80A0` then
/// `1E.80A1`): the record words first, then zeros up to the 24-word data
/// buffer, then the LUT select/address and the write strobe.
fn set_raw_ingress_record(
    hw: &mut AqHw,
    packed_record: &[u16],
    num_words: u8,
    table_id: u8,
    table_index: u16,
) -> MssResult {
    let num_words = u16::from(num_words);
    let mut i = 0u16;
    // Write the packed record words to the data buffer registers.
    while i < num_words {
        let _ = aq_mss_mdio_write(
            hw,
            MDIO_MMD_VEND1,
            MSS_INGRESS_LUT_DATA_CTL_REGISTER_ADDR + i,
            packed_record[usize::from(i)],
        );
        let _ = aq_mss_mdio_write(
            hw,
            MDIO_MMD_VEND1,
            MSS_INGRESS_LUT_DATA_CTL_REGISTER_ADDR + i + 1,
            packed_record[usize::from(i) + 1],
        );
        i += 2;
    }
    // Clear out the unused data buffer registers.
    i = num_words;
    while i < 24 {
        let _ = aq_mss_mdio_write(
            hw,
            MDIO_MMD_VEND1,
            MSS_INGRESS_LUT_DATA_CTL_REGISTER_ADDR + i,
            0,
        );
        let _ = aq_mss_mdio_write(
            hw,
            MDIO_MMD_VEND1,
            MSS_INGRESS_LUT_DATA_CTL_REGISTER_ADDR + i + 1,
            0,
        );
        i += 2;
    }
    // Select the table and row index to write to.
    let lut_sel_reg = mss_ingress_lut_addr_ctl_register::new(table_id, table_index);
    let lut_op_reg = mss_ingress_lut_ctl_register::new(false, true);
    let _ = aq_mss_mdio_write(
        hw,
        MDIO_MMD_VEND1,
        MSS_INGRESS_LUT_ADDR_CTL_REGISTER_ADDR,
        lut_sel_reg.word_0,
    );
    let _ = aq_mss_mdio_write(
        hw,
        MDIO_MMD_VEND1,
        MSS_INGRESS_LUT_CTL_REGISTER_ADDR,
        lut_op_reg.word_0,
    );
    Ok(())
}

/// `get_raw_ingress_record`: strobe a read of row `table_index` of
/// ingress table `table_id`, then read `num_words` words back in pairs.
fn get_raw_ingress_record(
    hw: &mut AqHw,
    packed_record: &mut [u16],
    num_words: u8,
    table_id: u8,
    table_index: u16,
) -> MssResult {
    let num_words = u16::from(num_words);
    // Select the table and row index to read.
    let lut_sel_reg = mss_ingress_lut_addr_ctl_register::new(table_id, table_index);
    let lut_op_reg = mss_ingress_lut_ctl_register::new(true, false);
    aq_mss_mdio_write(
        hw,
        MDIO_MMD_VEND1,
        MSS_INGRESS_LUT_ADDR_CTL_REGISTER_ADDR,
        lut_sel_reg.word_0,
    )?;
    aq_mss_mdio_write(
        hw,
        MDIO_MMD_VEND1,
        MSS_INGRESS_LUT_CTL_REGISTER_ADDR,
        lut_op_reg.word_0,
    )?;
    for w in packed_record[..usize::from(num_words)].iter_mut() {
        *w = 0;
    }
    let mut i = 0u16;
    while i < num_words {
        aq_mss_mdio_read(
            hw,
            MDIO_MMD_VEND1,
            MSS_INGRESS_LUT_DATA_CTL_REGISTER_ADDR + i,
            &mut packed_record[usize::from(i)],
        )?;
        aq_mss_mdio_read(
            hw,
            MDIO_MMD_VEND1,
            MSS_INGRESS_LUT_DATA_CTL_REGISTER_ADDR + i + 1,
            &mut packed_record[usize::from(i) + 1],
        )?;
        i += 2;
    }
    Ok(())
}

/// `set_raw_egress_record`: as [`set_raw_ingress_record`] on the egress
/// LUT (28-word data buffer).
fn set_raw_egress_record(
    hw: &mut AqHw,
    packed_record: &[u16],
    num_words: u8,
    table_id: u8,
    table_index: u16,
) -> MssResult {
    let num_words = u16::from(num_words);
    let mut i = 0u16;
    // Write the packed record words to the data buffer registers.
    while i < num_words {
        let _ = aq_mss_mdio_write(
            hw,
            MDIO_MMD_VEND1,
            MSS_EGRESS_LUT_DATA_CTL_REGISTER_ADDR + i,
            packed_record[usize::from(i)],
        );
        let _ = aq_mss_mdio_write(
            hw,
            MDIO_MMD_VEND1,
            MSS_EGRESS_LUT_DATA_CTL_REGISTER_ADDR + i + 1,
            packed_record[usize::from(i) + 1],
        );
        i += 2;
    }
    // Clear out the unused data buffer registers.
    i = num_words;
    while i < 28 {
        let _ = aq_mss_mdio_write(
            hw,
            MDIO_MMD_VEND1,
            MSS_EGRESS_LUT_DATA_CTL_REGISTER_ADDR + i,
            0,
        );
        let _ = aq_mss_mdio_write(
            hw,
            MDIO_MMD_VEND1,
            MSS_EGRESS_LUT_DATA_CTL_REGISTER_ADDR + i + 1,
            0,
        );
        i += 2;
    }
    // Select the table and row index to write to.
    let lut_sel_reg = mss_egress_lut_addr_ctl_register::new(table_id, table_index);
    let lut_op_reg = mss_egress_lut_ctl_register::new(false, true);
    let _ = aq_mss_mdio_write(
        hw,
        MDIO_MMD_VEND1,
        MSS_EGRESS_LUT_ADDR_CTL_REGISTER_ADDR,
        lut_sel_reg.word_0,
    );
    let _ = aq_mss_mdio_write(
        hw,
        MDIO_MMD_VEND1,
        MSS_EGRESS_LUT_CTL_REGISTER_ADDR,
        lut_op_reg.word_0,
    );
    Ok(())
}

/// `get_raw_egress_record`: as [`get_raw_ingress_record`] on the egress
/// LUT.
fn get_raw_egress_record(
    hw: &mut AqHw,
    packed_record: &mut [u16],
    num_words: u8,
    table_id: u8,
    table_index: u16,
) -> MssResult {
    let num_words = u16::from(num_words);
    // Select the table and row index to read.
    let lut_sel_reg = mss_egress_lut_addr_ctl_register::new(table_id, table_index);
    let lut_op_reg = mss_egress_lut_ctl_register::new(true, false);
    aq_mss_mdio_write(
        hw,
        MDIO_MMD_VEND1,
        MSS_EGRESS_LUT_ADDR_CTL_REGISTER_ADDR,
        lut_sel_reg.word_0,
    )?;
    aq_mss_mdio_write(
        hw,
        MDIO_MMD_VEND1,
        MSS_EGRESS_LUT_CTL_REGISTER_ADDR,
        lut_op_reg.word_0,
    )?;
    for w in packed_record[..usize::from(num_words)].iter_mut() {
        *w = 0;
    }
    let mut i = 0u16;
    while i < num_words {
        aq_mss_mdio_read(
            hw,
            MDIO_MMD_VEND1,
            MSS_EGRESS_LUT_DATA_CTL_REGISTER_ADDR + i,
            &mut packed_record[usize::from(i)],
        )?;
        aq_mss_mdio_read(
            hw,
            MDIO_MMD_VEND1,
            MSS_EGRESS_LUT_DATA_CTL_REGISTER_ADDR + i + 1,
            &mut packed_record[usize::from(i) + 1],
        )?;
        i += 2;
    }
    Ok(())
}

/// The packing half of `set_ingress_prectlf_record`: Linux's statements,
/// one for one, into the `u16 packed_record[6]` it writes.
pub(crate) fn pack_ingress_prectlf_record(rec: &aq_mss_ingress_prectlf_record) -> [u16; 6] {
    let mut packed_record = [0u16; 6];
    packed_record[0] = (rec.sa_da[0] & 0xFFFF) as u16;
    packed_record[1] = ((rec.sa_da[0] >> 16) & 0xFFFF) as u16;
    packed_record[2] = (rec.sa_da[1] & 0xFFFF) as u16;
    packed_record[3] = (rec.eth_type & 0xFFFF) as u16;
    packed_record[4] = (rec.match_mask & 0xFFFF) as u16;
    packed_record[5] = (rec.match_type & 0xF) as u16;
    packed_record[5] |= ((rec.action & 0x1) << 4) as u16;
    packed_record
}

/// `set_ingress_prectlf_record`.
fn set_ingress_prectlf_record(
    hw: &mut AqHw,
    rec: &aq_mss_ingress_prectlf_record,
    table_index: u16,
) -> MssResult {
    if table_index >= NUMROWS_INGRESSPRECTLFRECORD {
        return Err(EINVAL);
    }
    let packed_record = pack_ingress_prectlf_record(rec);
    set_raw_ingress_record(
        hw,
        &packed_record,
        6,
        0,
        ROWOFFSET_INGRESSPRECTLFRECORD + table_index,
    )
}

/// `aq_mss_set_ingress_prectlf_record`: `set_ingress_prectlf_record` under the MDIO
/// semaphore.
pub(crate) fn aq_mss_set_ingress_prectlf_record(
    hw: &mut AqHw,
    rec: &aq_mss_ingress_prectlf_record,
    table_index: u16,
) -> MssResult {
    aq_api_call_safe(hw, |hw| set_ingress_prectlf_record(hw, rec, table_index))
}

/// The unpacking half of `get_ingress_prectlf_record`: Linux's statements,
/// one for one, from the `u16 packed_record[6]` it reads.
pub(crate) fn unpack_ingress_prectlf_record(
    rec: &mut aq_mss_ingress_prectlf_record,
    packed_record: &[u16; 6],
) {
    rec.sa_da[0] = u32::from(packed_record[0]);
    rec.sa_da[0] |= u32::from(packed_record[1]) << 16;
    rec.sa_da[1] = u32::from(packed_record[2]);
    rec.eth_type = u32::from(packed_record[3]);
    rec.match_mask = u32::from(packed_record[4]);
    rec.match_type = u32::from(packed_record[5]) & 0xF;
    rec.action = (u32::from(packed_record[5]) >> 4) & 0x1;
}

/// `get_ingress_prectlf_record`: an odd row is read after its even
/// neighbour (the EUR read-odd-rows workaround).
fn get_ingress_prectlf_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_ingress_prectlf_record,
    table_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 6];
    if table_index >= NUMROWS_INGRESSPRECTLFRECORD {
        return Err(EINVAL);
    }
    if (table_index % 2) > 0 {
        get_raw_ingress_record(
            hw,
            &mut packed_record,
            6,
            0,
            ROWOFFSET_INGRESSPRECTLFRECORD + table_index - 1,
        )?;
    }
    get_raw_ingress_record(
        hw,
        &mut packed_record,
        6,
        0,
        ROWOFFSET_INGRESSPRECTLFRECORD + table_index,
    )?;
    unpack_ingress_prectlf_record(rec, &packed_record);
    Ok(())
}

/// `aq_mss_get_ingress_prectlf_record`: `rec` zeroed, then
/// `get_ingress_prectlf_record` under the MDIO semaphore.
pub(crate) fn aq_mss_get_ingress_prectlf_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_ingress_prectlf_record,
    table_index: u16,
) -> MssResult {
    *rec = aq_mss_ingress_prectlf_record::default();
    aq_api_call_safe(hw, |hw| get_ingress_prectlf_record(hw, rec, table_index))
}

/// The packing half of `set_ingress_preclass_record`: Linux's statements,
/// one for one, into the `u16 packed_record[20]` it writes.
pub(crate) fn pack_ingress_preclass_record(rec: &aq_mss_ingress_preclass_record) -> [u16; 20] {
    let mut packed_record = [0u16; 20];
    packed_record[0] = (rec.sci[0] & 0xFFFF) as u16;
    packed_record[1] = ((rec.sci[0] >> 16) & 0xFFFF) as u16;
    packed_record[2] = (rec.sci[1] & 0xFFFF) as u16;
    packed_record[3] = ((rec.sci[1] >> 16) & 0xFFFF) as u16;
    packed_record[4] = (rec.tci & 0xFF) as u16;
    packed_record[4] |= ((rec.encr_offset & 0xFF) << 8) as u16;
    packed_record[5] = (rec.eth_type & 0xFFFF) as u16;
    packed_record[6] = (rec.snap[0] & 0xFFFF) as u16;
    packed_record[7] = ((rec.snap[0] >> 16) & 0xFFFF) as u16;
    packed_record[8] = (rec.snap[1] & 0xFF) as u16;
    packed_record[8] |= ((rec.llc & 0xFF) << 8) as u16;
    packed_record[9] = ((rec.llc >> 8) & 0xFFFF) as u16;
    packed_record[10] = (rec.mac_sa[0] & 0xFFFF) as u16;
    packed_record[11] = ((rec.mac_sa[0] >> 16) & 0xFFFF) as u16;
    packed_record[12] = (rec.mac_sa[1] & 0xFFFF) as u16;
    packed_record[13] = (rec.mac_da[0] & 0xFFFF) as u16;
    packed_record[14] = ((rec.mac_da[0] >> 16) & 0xFFFF) as u16;
    packed_record[15] = (rec.mac_da[1] & 0xFFFF) as u16;
    packed_record[16] = (rec.lpbk_packet & 0x1) as u16;
    packed_record[16] |= ((rec.an_mask & 0x3) << 1) as u16;
    packed_record[16] |= ((rec.tci_mask & 0x3F) << 3) as u16;
    packed_record[16] |= ((rec.sci_mask & 0x7F) << 9) as u16;
    packed_record[17] = ((rec.sci_mask >> 7) & 0x1) as u16;
    packed_record[17] |= ((rec.eth_type_mask & 0x3) << 1) as u16;
    packed_record[17] |= ((rec.snap_mask & 0x1F) << 3) as u16;
    packed_record[17] |= ((rec.llc_mask & 0x7) << 8) as u16;
    packed_record[17] |= ((rec._802_2_encapsulate & 0x1) << 11) as u16;
    packed_record[17] |= ((rec.sa_mask & 0xF) << 12) as u16;
    packed_record[18] = ((rec.sa_mask >> 4) & 0x3) as u16;
    packed_record[18] |= ((rec.da_mask & 0x3F) << 2) as u16;
    packed_record[18] |= ((rec.lpbk_mask & 0x1) << 8) as u16;
    packed_record[18] |= ((rec.sc_idx & 0x1F) << 9) as u16;
    packed_record[18] |= ((rec.proc_dest & 0x1) << 14) as u16;
    packed_record[18] |= ((rec.action & 0x1) << 15) as u16;
    packed_record[19] = ((rec.action >> 1) & 0x1) as u16;
    packed_record[19] |= ((rec.ctrl_unctrl & 0x1) << 1) as u16;
    packed_record[19] |= ((rec.sci_from_table & 0x1) << 2) as u16;
    packed_record[19] |= ((rec.reserved & 0xF) << 3) as u16;
    packed_record[19] |= ((rec.valid & 0x1) << 7) as u16;
    packed_record
}

/// `set_ingress_preclass_record`.
fn set_ingress_preclass_record(
    hw: &mut AqHw,
    rec: &aq_mss_ingress_preclass_record,
    table_index: u16,
) -> MssResult {
    if table_index >= NUMROWS_INGRESSPRECLASSRECORD {
        return Err(EINVAL);
    }
    let packed_record = pack_ingress_preclass_record(rec);
    set_raw_ingress_record(
        hw,
        &packed_record,
        20,
        1,
        ROWOFFSET_INGRESSPRECLASSRECORD + table_index,
    )
}

/// `aq_mss_set_ingress_preclass_record`: `set_ingress_preclass_record` under the MDIO
/// semaphore (`WARN_ONCE` on failure).
pub(crate) fn aq_mss_set_ingress_preclass_record(
    hw: &mut AqHw,
    rec: &aq_mss_ingress_preclass_record,
    table_index: u16,
) -> MssResult {
    let err = aq_api_call_safe(hw, |hw| set_ingress_preclass_record(hw, rec, table_index));
    if let Err(e) = err {
        static WARNED: AtomicBool = AtomicBool::new(false);
        warn_once(&WARNED, "aq_mss_set_ingress_preclass_record", e);
    }
    err
}

/// The unpacking half of `get_ingress_preclass_record`: Linux's statements,
/// one for one, from the `u16 packed_record[20]` it reads.
pub(crate) fn unpack_ingress_preclass_record(
    rec: &mut aq_mss_ingress_preclass_record,
    packed_record: &[u16; 20],
) {
    rec.sci[0] = u32::from(packed_record[0]);
    rec.sci[0] |= u32::from(packed_record[1]) << 16;
    rec.sci[1] = u32::from(packed_record[2]);
    rec.sci[1] |= u32::from(packed_record[3]) << 16;
    rec.tci = u32::from(packed_record[4]) & 0xFF;
    rec.encr_offset = (u32::from(packed_record[4]) >> 8) & 0xFF;
    rec.eth_type = u32::from(packed_record[5]);
    rec.snap[0] = u32::from(packed_record[6]);
    rec.snap[0] |= u32::from(packed_record[7]) << 16;
    rec.snap[1] = u32::from(packed_record[8]) & 0xFF;
    rec.llc = (u32::from(packed_record[8]) >> 8) & 0xFF;
    rec.llc |= u32::from(packed_record[9]) << 8;
    rec.mac_sa[0] = u32::from(packed_record[10]);
    rec.mac_sa[0] |= u32::from(packed_record[11]) << 16;
    rec.mac_sa[1] = u32::from(packed_record[12]);
    rec.mac_da[0] = u32::from(packed_record[13]);
    rec.mac_da[0] |= u32::from(packed_record[14]) << 16;
    rec.mac_da[1] = u32::from(packed_record[15]);
    rec.lpbk_packet = u32::from(packed_record[16]) & 0x1;
    rec.an_mask = (u32::from(packed_record[16]) >> 1) & 0x3;
    rec.tci_mask = (u32::from(packed_record[16]) >> 3) & 0x3F;
    rec.sci_mask = (u32::from(packed_record[16]) >> 9) & 0x7F;
    rec.sci_mask |= (u32::from(packed_record[17]) & 0x1) << 7;
    rec.eth_type_mask = (u32::from(packed_record[17]) >> 1) & 0x3;
    rec.snap_mask = (u32::from(packed_record[17]) >> 3) & 0x1F;
    rec.llc_mask = (u32::from(packed_record[17]) >> 8) & 0x7;
    rec._802_2_encapsulate = (u32::from(packed_record[17]) >> 11) & 0x1;
    rec.sa_mask = (u32::from(packed_record[17]) >> 12) & 0xF;
    rec.sa_mask |= (u32::from(packed_record[18]) & 0x3) << 4;
    rec.da_mask = (u32::from(packed_record[18]) >> 2) & 0x3F;
    rec.lpbk_mask = (u32::from(packed_record[18]) >> 8) & 0x1;
    rec.sc_idx = (u32::from(packed_record[18]) >> 9) & 0x1F;
    rec.proc_dest = (u32::from(packed_record[18]) >> 14) & 0x1;
    rec.action = (u32::from(packed_record[18]) >> 15) & 0x1;
    rec.action |= (u32::from(packed_record[19]) & 0x1) << 1;
    rec.ctrl_unctrl = (u32::from(packed_record[19]) >> 1) & 0x1;
    rec.sci_from_table = (u32::from(packed_record[19]) >> 2) & 0x1;
    rec.reserved = (u32::from(packed_record[19]) >> 3) & 0xF;
    rec.valid = (u32::from(packed_record[19]) >> 7) & 0x1;
}

/// `get_ingress_preclass_record`: an odd row is read after its even
/// neighbour (the EUR read-odd-rows workaround).
fn get_ingress_preclass_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_ingress_preclass_record,
    table_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 20];
    if table_index >= NUMROWS_INGRESSPRECLASSRECORD {
        return Err(EINVAL);
    }
    if (table_index % 2) > 0 {
        get_raw_ingress_record(
            hw,
            &mut packed_record,
            20,
            1,
            ROWOFFSET_INGRESSPRECLASSRECORD + table_index - 1,
        )?;
    }
    get_raw_ingress_record(
        hw,
        &mut packed_record,
        20,
        1,
        ROWOFFSET_INGRESSPRECLASSRECORD + table_index,
    )?;
    unpack_ingress_preclass_record(rec, &packed_record);
    Ok(())
}

/// `aq_mss_get_ingress_preclass_record`: `rec` zeroed, then
/// `get_ingress_preclass_record` under the MDIO semaphore.
pub(crate) fn aq_mss_get_ingress_preclass_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_ingress_preclass_record,
    table_index: u16,
) -> MssResult {
    *rec = aq_mss_ingress_preclass_record::default();
    aq_api_call_safe(hw, |hw| get_ingress_preclass_record(hw, rec, table_index))
}

/// The packing half of `set_ingress_sc_record`: Linux's statements,
/// one for one, into the `u16 packed_record[8]` it writes.
pub(crate) fn pack_ingress_sc_record(rec: &aq_mss_ingress_sc_record) -> [u16; 8] {
    let mut packed_record = [0u16; 8];
    packed_record[0] = (rec.stop_time & 0xFFFF) as u16;
    packed_record[1] = ((rec.stop_time >> 16) & 0xFFFF) as u16;
    packed_record[2] = (rec.start_time & 0xFFFF) as u16;
    packed_record[3] = ((rec.start_time >> 16) & 0xFFFF) as u16;
    packed_record[4] = (rec.validate_frames & 0x3) as u16;
    packed_record[4] |= ((rec.replay_protect & 0x1) << 2) as u16;
    packed_record[4] |= ((rec.anti_replay_window & 0x1FFF) << 3) as u16;
    packed_record[5] = ((rec.anti_replay_window >> 13) & 0xFFFF) as u16;
    packed_record[6] = ((rec.anti_replay_window >> 29) & 0x7) as u16;
    packed_record[6] |= ((rec.receiving & 0x1) << 3) as u16;
    packed_record[6] |= ((rec.fresh & 0x1) << 4) as u16;
    packed_record[6] |= ((rec.an_rol & 0x1) << 5) as u16;
    packed_record[6] |= ((rec.reserved & 0x3FF) << 6) as u16;
    packed_record[7] = ((rec.reserved >> 10) & 0x7FFF) as u16;
    packed_record[7] |= ((rec.valid & 0x1) << 15) as u16;
    packed_record
}

/// `set_ingress_sc_record`.
fn set_ingress_sc_record(
    hw: &mut AqHw,
    rec: &aq_mss_ingress_sc_record,
    table_index: u16,
) -> MssResult {
    if table_index >= NUMROWS_INGRESSSCRECORD {
        return Err(EINVAL);
    }
    let packed_record = pack_ingress_sc_record(rec);
    set_raw_ingress_record(
        hw,
        &packed_record,
        8,
        3,
        ROWOFFSET_INGRESSSCRECORD + table_index,
    )
}

/// `aq_mss_set_ingress_sc_record`: `set_ingress_sc_record` under the MDIO
/// semaphore (`WARN_ONCE` on failure).
pub(crate) fn aq_mss_set_ingress_sc_record(
    hw: &mut AqHw,
    rec: &aq_mss_ingress_sc_record,
    table_index: u16,
) -> MssResult {
    let err = aq_api_call_safe(hw, |hw| set_ingress_sc_record(hw, rec, table_index));
    if let Err(e) = err {
        static WARNED: AtomicBool = AtomicBool::new(false);
        warn_once(&WARNED, "aq_mss_set_ingress_sc_record", e);
    }
    err
}

/// The unpacking half of `get_ingress_sc_record`: Linux's statements,
/// one for one, from the `u16 packed_record[8]` it reads.
pub(crate) fn unpack_ingress_sc_record(
    rec: &mut aq_mss_ingress_sc_record,
    packed_record: &[u16; 8],
) {
    rec.stop_time = u32::from(packed_record[0]);
    rec.stop_time |= u32::from(packed_record[1]) << 16;
    rec.start_time = u32::from(packed_record[2]);
    rec.start_time |= u32::from(packed_record[3]) << 16;
    rec.validate_frames = u32::from(packed_record[4]) & 0x3;
    rec.replay_protect = (u32::from(packed_record[4]) >> 2) & 0x1;
    rec.anti_replay_window = (u32::from(packed_record[4]) >> 3) & 0x1FFF;
    rec.anti_replay_window |= u32::from(packed_record[5]) << 13;
    rec.anti_replay_window |= (u32::from(packed_record[6]) & 0x7) << 29;
    rec.receiving = (u32::from(packed_record[6]) >> 3) & 0x1;
    rec.fresh = (u32::from(packed_record[6]) >> 4) & 0x1;
    rec.an_rol = (u32::from(packed_record[6]) >> 5) & 0x1;
    rec.reserved = (u32::from(packed_record[6]) >> 6) & 0x3FF;
    rec.reserved |= (u32::from(packed_record[7]) & 0x7FFF) << 10;
    rec.valid = (u32::from(packed_record[7]) >> 15) & 0x1;
}

/// `get_ingress_sc_record`.
fn get_ingress_sc_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_ingress_sc_record,
    table_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 8];
    if table_index >= NUMROWS_INGRESSSCRECORD {
        return Err(EINVAL);
    }
    get_raw_ingress_record(
        hw,
        &mut packed_record,
        8,
        3,
        ROWOFFSET_INGRESSSCRECORD + table_index,
    )?;
    unpack_ingress_sc_record(rec, &packed_record);
    Ok(())
}

/// `aq_mss_get_ingress_sc_record`: `rec` zeroed, then
/// `get_ingress_sc_record` under the MDIO semaphore.
pub(crate) fn aq_mss_get_ingress_sc_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_ingress_sc_record,
    table_index: u16,
) -> MssResult {
    *rec = aq_mss_ingress_sc_record::default();
    aq_api_call_safe(hw, |hw| get_ingress_sc_record(hw, rec, table_index))
}

/// The packing half of `set_ingress_sa_record`: Linux's statements,
/// one for one, into the `u16 packed_record[8]` it writes.
pub(crate) fn pack_ingress_sa_record(rec: &aq_mss_ingress_sa_record) -> [u16; 8] {
    let mut packed_record = [0u16; 8];
    packed_record[0] = (rec.stop_time & 0xFFFF) as u16;
    packed_record[1] = ((rec.stop_time >> 16) & 0xFFFF) as u16;
    packed_record[2] = (rec.start_time & 0xFFFF) as u16;
    packed_record[3] = ((rec.start_time >> 16) & 0xFFFF) as u16;
    packed_record[4] = (rec.next_pn & 0xFFFF) as u16;
    packed_record[5] = ((rec.next_pn >> 16) & 0xFFFF) as u16;
    packed_record[6] = (rec.sat_nextpn & 0x1) as u16;
    packed_record[6] |= ((rec.in_use & 0x1) << 1) as u16;
    packed_record[6] |= ((rec.fresh & 0x1) << 2) as u16;
    packed_record[6] |= ((rec.reserved & 0x1FFF) << 3) as u16;
    packed_record[7] = ((rec.reserved >> 13) & 0x7FFF) as u16;
    packed_record[7] |= ((rec.valid & 0x1) << 15) as u16;
    packed_record
}

/// `set_ingress_sa_record`.
fn set_ingress_sa_record(
    hw: &mut AqHw,
    rec: &aq_mss_ingress_sa_record,
    table_index: u16,
) -> MssResult {
    if table_index >= NUMROWS_INGRESSSARECORD {
        return Err(EINVAL);
    }
    let packed_record = pack_ingress_sa_record(rec);
    set_raw_ingress_record(
        hw,
        &packed_record,
        8,
        3,
        ROWOFFSET_INGRESSSARECORD + table_index,
    )
}

/// `aq_mss_set_ingress_sa_record`: `set_ingress_sa_record` under the MDIO
/// semaphore (`WARN_ONCE` on failure).
pub(crate) fn aq_mss_set_ingress_sa_record(
    hw: &mut AqHw,
    rec: &aq_mss_ingress_sa_record,
    table_index: u16,
) -> MssResult {
    let err = aq_api_call_safe(hw, |hw| set_ingress_sa_record(hw, rec, table_index));
    if let Err(e) = err {
        static WARNED: AtomicBool = AtomicBool::new(false);
        warn_once(&WARNED, "aq_mss_set_ingress_sa_record", e);
    }
    err
}

/// The unpacking half of `get_ingress_sa_record`: Linux's statements,
/// one for one, from the `u16 packed_record[8]` it reads.
pub(crate) fn unpack_ingress_sa_record(
    rec: &mut aq_mss_ingress_sa_record,
    packed_record: &[u16; 8],
) {
    rec.stop_time = u32::from(packed_record[0]);
    rec.stop_time |= u32::from(packed_record[1]) << 16;
    rec.start_time = u32::from(packed_record[2]);
    rec.start_time |= u32::from(packed_record[3]) << 16;
    rec.next_pn = u32::from(packed_record[4]);
    rec.next_pn |= u32::from(packed_record[5]) << 16;
    rec.sat_nextpn = u32::from(packed_record[6]) & 0x1;
    rec.in_use = (u32::from(packed_record[6]) >> 1) & 0x1;
    rec.fresh = (u32::from(packed_record[6]) >> 2) & 0x1;
    rec.reserved = (u32::from(packed_record[6]) >> 3) & 0x1FFF;
    rec.reserved |= (u32::from(packed_record[7]) & 0x7FFF) << 13;
    rec.valid = (u32::from(packed_record[7]) >> 15) & 0x1;
}

/// `get_ingress_sa_record`.
fn get_ingress_sa_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_ingress_sa_record,
    table_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 8];
    if table_index >= NUMROWS_INGRESSSARECORD {
        return Err(EINVAL);
    }
    get_raw_ingress_record(
        hw,
        &mut packed_record,
        8,
        3,
        ROWOFFSET_INGRESSSARECORD + table_index,
    )?;
    unpack_ingress_sa_record(rec, &packed_record);
    Ok(())
}

/// `aq_mss_get_ingress_sa_record`: `rec` zeroed, then
/// `get_ingress_sa_record` under the MDIO semaphore.
pub(crate) fn aq_mss_get_ingress_sa_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_ingress_sa_record,
    table_index: u16,
) -> MssResult {
    *rec = aq_mss_ingress_sa_record::default();
    aq_api_call_safe(hw, |hw| get_ingress_sa_record(hw, rec, table_index))
}

/// The packing half of `set_ingress_sakey_record`: Linux's statements,
/// one for one, into the `u16 packed_record[18]` it writes.
pub(crate) fn pack_ingress_sakey_record(rec: &aq_mss_ingress_sakey_record) -> [u16; 18] {
    let mut packed_record = [0u16; 18];
    packed_record[0] = (rec.key[0] & 0xFFFF) as u16;
    packed_record[1] = ((rec.key[0] >> 16) & 0xFFFF) as u16;
    packed_record[2] = (rec.key[1] & 0xFFFF) as u16;
    packed_record[3] = ((rec.key[1] >> 16) & 0xFFFF) as u16;
    packed_record[4] = (rec.key[2] & 0xFFFF) as u16;
    packed_record[5] = ((rec.key[2] >> 16) & 0xFFFF) as u16;
    packed_record[6] = (rec.key[3] & 0xFFFF) as u16;
    packed_record[7] = ((rec.key[3] >> 16) & 0xFFFF) as u16;
    packed_record[8] = (rec.key[4] & 0xFFFF) as u16;
    packed_record[9] = ((rec.key[4] >> 16) & 0xFFFF) as u16;
    packed_record[10] = (rec.key[5] & 0xFFFF) as u16;
    packed_record[11] = ((rec.key[5] >> 16) & 0xFFFF) as u16;
    packed_record[12] = (rec.key[6] & 0xFFFF) as u16;
    packed_record[13] = ((rec.key[6] >> 16) & 0xFFFF) as u16;
    packed_record[14] = (rec.key[7] & 0xFFFF) as u16;
    packed_record[15] = ((rec.key[7] >> 16) & 0xFFFF) as u16;
    packed_record[16] = (rec.key_len & 0x3) as u16;
    packed_record
}

/// `set_ingress_sakey_record`.
fn set_ingress_sakey_record(
    hw: &mut AqHw,
    rec: &aq_mss_ingress_sakey_record,
    table_index: u16,
) -> MssResult {
    if table_index >= NUMROWS_INGRESSSAKEYRECORD {
        return Err(EINVAL);
    }
    let mut packed_record = pack_ingress_sakey_record(rec);
    let ret = set_raw_ingress_record(
        hw,
        &packed_record,
        18,
        2,
        ROWOFFSET_INGRESSSAKEYRECORD + table_index,
    );
    memzero_explicit_u16(&mut packed_record);
    ret
}

/// `aq_mss_set_ingress_sakey_record`: `set_ingress_sakey_record` under the MDIO
/// semaphore (`WARN_ONCE` on failure).
pub(crate) fn aq_mss_set_ingress_sakey_record(
    hw: &mut AqHw,
    rec: &aq_mss_ingress_sakey_record,
    table_index: u16,
) -> MssResult {
    let err = aq_api_call_safe(hw, |hw| set_ingress_sakey_record(hw, rec, table_index));
    if let Err(e) = err {
        static WARNED: AtomicBool = AtomicBool::new(false);
        warn_once(&WARNED, "aq_mss_set_ingress_sakey_record", e);
    }
    err
}

/// The unpacking half of `get_ingress_sakey_record`: Linux's statements,
/// one for one, from the `u16 packed_record[18]` it reads.
pub(crate) fn unpack_ingress_sakey_record(
    rec: &mut aq_mss_ingress_sakey_record,
    packed_record: &[u16; 18],
) {
    rec.key[0] = u32::from(packed_record[0]);
    rec.key[0] |= u32::from(packed_record[1]) << 16;
    rec.key[1] = u32::from(packed_record[2]);
    rec.key[1] |= u32::from(packed_record[3]) << 16;
    rec.key[2] = u32::from(packed_record[4]);
    rec.key[2] |= u32::from(packed_record[5]) << 16;
    rec.key[3] = u32::from(packed_record[6]);
    rec.key[3] |= u32::from(packed_record[7]) << 16;
    rec.key[4] = u32::from(packed_record[8]);
    rec.key[4] |= u32::from(packed_record[9]) << 16;
    rec.key[5] = u32::from(packed_record[10]);
    rec.key[5] |= u32::from(packed_record[11]) << 16;
    rec.key[6] = u32::from(packed_record[12]);
    rec.key[6] |= u32::from(packed_record[13]) << 16;
    rec.key[7] = u32::from(packed_record[14]);
    rec.key[7] |= u32::from(packed_record[15]) << 16;
    rec.key_len = u32::from(packed_record[16]) & 0x3;
}

/// `get_ingress_sakey_record`.
fn get_ingress_sakey_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_ingress_sakey_record,
    table_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 18];
    if table_index >= NUMROWS_INGRESSSAKEYRECORD {
        return Err(EINVAL);
    }
    get_raw_ingress_record(
        hw,
        &mut packed_record,
        18,
        2,
        ROWOFFSET_INGRESSSAKEYRECORD + table_index,
    )?;
    unpack_ingress_sakey_record(rec, &packed_record);
    memzero_explicit_u16(&mut packed_record);
    Ok(())
}

/// `aq_mss_get_ingress_sakey_record`: `rec` zeroed, then
/// `get_ingress_sakey_record` under the MDIO semaphore.
pub(crate) fn aq_mss_get_ingress_sakey_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_ingress_sakey_record,
    table_index: u16,
) -> MssResult {
    *rec = aq_mss_ingress_sakey_record::default();
    aq_api_call_safe(hw, |hw| get_ingress_sakey_record(hw, rec, table_index))
}

/// The packing half of `set_ingress_postclass_record`: Linux's statements,
/// one for one, into the `u16 packed_record[8]` it writes.
pub(crate) fn pack_ingress_postclass_record(rec: &aq_mss_ingress_postclass_record) -> [u16; 8] {
    let mut packed_record = [0u16; 8];
    packed_record[0] = (rec.byte0 & 0xFF) as u16;
    packed_record[0] |= ((rec.byte1 & 0xFF) << 8) as u16;
    packed_record[1] = (rec.byte2 & 0xFF) as u16;
    packed_record[1] |= ((rec.byte3 & 0xFF) << 8) as u16;
    packed_record[2] = (rec.eth_type & 0xFFFF) as u16;
    packed_record[3] = (rec.eth_type_valid & 0x1) as u16;
    packed_record[3] |= ((rec.vlan_id & 0xFFF) << 1) as u16;
    packed_record[3] |= ((rec.vlan_up & 0x7) << 13) as u16;
    packed_record[4] = (rec.vlan_valid & 0x1) as u16;
    packed_record[4] |= ((rec.sai & 0x1F) << 1) as u16;
    packed_record[4] |= ((rec.sai_hit & 0x1) << 6) as u16;
    packed_record[4] |= ((rec.eth_type_mask & 0xF) << 7) as u16;
    packed_record[4] |= ((rec.byte3_location & 0x1F) << 11) as u16;
    packed_record[5] = ((rec.byte3_location >> 5) & 0x1) as u16;
    packed_record[5] |= ((rec.byte3_mask & 0x3) << 1) as u16;
    packed_record[5] |= ((rec.byte2_location & 0x3F) << 3) as u16;
    packed_record[5] |= ((rec.byte2_mask & 0x3) << 9) as u16;
    packed_record[5] |= ((rec.byte1_location & 0x1F) << 11) as u16;
    packed_record[6] = ((rec.byte1_location >> 5) & 0x1) as u16;
    packed_record[6] |= ((rec.byte1_mask & 0x3) << 1) as u16;
    packed_record[6] |= ((rec.byte0_location & 0x3F) << 3) as u16;
    packed_record[6] |= ((rec.byte0_mask & 0x3) << 9) as u16;
    packed_record[6] |= ((rec.eth_type_valid_mask & 0x3) << 11) as u16;
    packed_record[6] |= ((rec.vlan_id_mask & 0x7) << 13) as u16;
    packed_record[7] = ((rec.vlan_id_mask >> 3) & 0x1) as u16;
    packed_record[7] |= ((rec.vlan_up_mask & 0x3) << 1) as u16;
    packed_record[7] |= ((rec.vlan_valid_mask & 0x3) << 3) as u16;
    packed_record[7] |= ((rec.sai_mask & 0x3) << 5) as u16;
    packed_record[7] |= ((rec.sai_hit_mask & 0x3) << 7) as u16;
    packed_record[7] |= ((rec.firstlevel_actions & 0x1) << 9) as u16;
    packed_record[7] |= ((rec.secondlevel_actions & 0x1) << 10) as u16;
    packed_record[7] |= ((rec.reserved & 0xF) << 11) as u16;
    packed_record[7] |= ((rec.valid & 0x1) << 15) as u16;
    packed_record
}

/// `set_ingress_postclass_record`.
fn set_ingress_postclass_record(
    hw: &mut AqHw,
    rec: &aq_mss_ingress_postclass_record,
    table_index: u16,
) -> MssResult {
    if table_index >= NUMROWS_INGRESSPOSTCLASSRECORD {
        return Err(EINVAL);
    }
    let packed_record = pack_ingress_postclass_record(rec);
    set_raw_ingress_record(
        hw,
        &packed_record,
        8,
        4,
        ROWOFFSET_INGRESSPOSTCLASSRECORD + table_index,
    )
}

/// `aq_mss_set_ingress_postclass_record`: `set_ingress_postclass_record` under the MDIO
/// semaphore.
pub(crate) fn aq_mss_set_ingress_postclass_record(
    hw: &mut AqHw,
    rec: &aq_mss_ingress_postclass_record,
    table_index: u16,
) -> MssResult {
    aq_api_call_safe(hw, |hw| set_ingress_postclass_record(hw, rec, table_index))
}

/// The unpacking half of `get_ingress_postclass_record`: Linux's statements,
/// one for one, from the `u16 packed_record[8]` it reads.
pub(crate) fn unpack_ingress_postclass_record(
    rec: &mut aq_mss_ingress_postclass_record,
    packed_record: &[u16; 8],
) {
    rec.byte0 = u32::from(packed_record[0]) & 0xFF;
    rec.byte1 = (u32::from(packed_record[0]) >> 8) & 0xFF;
    rec.byte2 = u32::from(packed_record[1]) & 0xFF;
    rec.byte3 = (u32::from(packed_record[1]) >> 8) & 0xFF;
    rec.eth_type = u32::from(packed_record[2]);
    rec.eth_type_valid = u32::from(packed_record[3]) & 0x1;
    rec.vlan_id = (u32::from(packed_record[3]) >> 1) & 0xFFF;
    rec.vlan_up = (u32::from(packed_record[3]) >> 13) & 0x7;
    rec.vlan_valid = u32::from(packed_record[4]) & 0x1;
    rec.sai = (u32::from(packed_record[4]) >> 1) & 0x1F;
    rec.sai_hit = (u32::from(packed_record[4]) >> 6) & 0x1;
    rec.eth_type_mask = (u32::from(packed_record[4]) >> 7) & 0xF;
    rec.byte3_location = (u32::from(packed_record[4]) >> 11) & 0x1F;
    rec.byte3_location |= (u32::from(packed_record[5]) & 0x1) << 5;
    rec.byte3_mask = (u32::from(packed_record[5]) >> 1) & 0x3;
    rec.byte2_location = (u32::from(packed_record[5]) >> 3) & 0x3F;
    rec.byte2_mask = (u32::from(packed_record[5]) >> 9) & 0x3;
    rec.byte1_location = (u32::from(packed_record[5]) >> 11) & 0x1F;
    rec.byte1_location |= (u32::from(packed_record[6]) & 0x1) << 5;
    rec.byte1_mask = (u32::from(packed_record[6]) >> 1) & 0x3;
    rec.byte0_location = (u32::from(packed_record[6]) >> 3) & 0x3F;
    rec.byte0_mask = (u32::from(packed_record[6]) >> 9) & 0x3;
    rec.eth_type_valid_mask = (u32::from(packed_record[6]) >> 11) & 0x3;
    rec.vlan_id_mask = (u32::from(packed_record[6]) >> 13) & 0x7;
    rec.vlan_id_mask |= (u32::from(packed_record[7]) & 0x1) << 3;
    rec.vlan_up_mask = (u32::from(packed_record[7]) >> 1) & 0x3;
    rec.vlan_valid_mask = (u32::from(packed_record[7]) >> 3) & 0x3;
    rec.sai_mask = (u32::from(packed_record[7]) >> 5) & 0x3;
    rec.sai_hit_mask = (u32::from(packed_record[7]) >> 7) & 0x3;
    rec.firstlevel_actions = (u32::from(packed_record[7]) >> 9) & 0x1;
    rec.secondlevel_actions = (u32::from(packed_record[7]) >> 10) & 0x1;
    rec.reserved = (u32::from(packed_record[7]) >> 11) & 0xF;
    rec.valid = (u32::from(packed_record[7]) >> 15) & 0x1;
}

/// `get_ingress_postclass_record`: an odd row is read after its even
/// neighbour (the EUR read-odd-rows workaround).
fn get_ingress_postclass_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_ingress_postclass_record,
    table_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 8];
    if table_index >= NUMROWS_INGRESSPOSTCLASSRECORD {
        return Err(EINVAL);
    }
    if (table_index % 2) > 0 {
        get_raw_ingress_record(
            hw,
            &mut packed_record,
            8,
            4,
            ROWOFFSET_INGRESSPOSTCLASSRECORD + table_index - 1,
        )?;
    }
    get_raw_ingress_record(
        hw,
        &mut packed_record,
        8,
        4,
        ROWOFFSET_INGRESSPOSTCLASSRECORD + table_index,
    )?;
    unpack_ingress_postclass_record(rec, &packed_record);
    Ok(())
}

/// `aq_mss_get_ingress_postclass_record`: `rec` zeroed, then
/// `get_ingress_postclass_record` under the MDIO semaphore.
pub(crate) fn aq_mss_get_ingress_postclass_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_ingress_postclass_record,
    table_index: u16,
) -> MssResult {
    *rec = aq_mss_ingress_postclass_record::default();
    aq_api_call_safe(hw, |hw| get_ingress_postclass_record(hw, rec, table_index))
}

/// The packing half of `set_ingress_postctlf_record`: Linux's statements,
/// one for one, into the `u16 packed_record[6]` it writes.
pub(crate) fn pack_ingress_postctlf_record(rec: &aq_mss_ingress_postctlf_record) -> [u16; 6] {
    let mut packed_record = [0u16; 6];
    packed_record[0] = (rec.sa_da[0] & 0xFFFF) as u16;
    packed_record[1] = ((rec.sa_da[0] >> 16) & 0xFFFF) as u16;
    packed_record[2] = (rec.sa_da[1] & 0xFFFF) as u16;
    packed_record[3] = (rec.eth_type & 0xFFFF) as u16;
    packed_record[4] = (rec.match_mask & 0xFFFF) as u16;
    packed_record[5] = (rec.match_type & 0xF) as u16;
    packed_record[5] |= ((rec.action & 0x1) << 4) as u16;
    packed_record
}

/// `set_ingress_postctlf_record`.
fn set_ingress_postctlf_record(
    hw: &mut AqHw,
    rec: &aq_mss_ingress_postctlf_record,
    table_index: u16,
) -> MssResult {
    if table_index >= NUMROWS_INGRESSPOSTCTLFRECORD {
        return Err(EINVAL);
    }
    let packed_record = pack_ingress_postctlf_record(rec);
    set_raw_ingress_record(
        hw,
        &packed_record,
        6,
        5,
        ROWOFFSET_INGRESSPOSTCTLFRECORD + table_index,
    )
}

/// `aq_mss_set_ingress_postctlf_record`: `set_ingress_postctlf_record` under the MDIO
/// semaphore.
pub(crate) fn aq_mss_set_ingress_postctlf_record(
    hw: &mut AqHw,
    rec: &aq_mss_ingress_postctlf_record,
    table_index: u16,
) -> MssResult {
    aq_api_call_safe(hw, |hw| set_ingress_postctlf_record(hw, rec, table_index))
}

/// The unpacking half of `get_ingress_postctlf_record`: Linux's statements,
/// one for one, from the `u16 packed_record[6]` it reads.
pub(crate) fn unpack_ingress_postctlf_record(
    rec: &mut aq_mss_ingress_postctlf_record,
    packed_record: &[u16; 6],
) {
    rec.sa_da[0] = u32::from(packed_record[0]);
    rec.sa_da[0] |= u32::from(packed_record[1]) << 16;
    rec.sa_da[1] = u32::from(packed_record[2]);
    rec.eth_type = u32::from(packed_record[3]);
    rec.match_mask = u32::from(packed_record[4]);
    rec.match_type = u32::from(packed_record[5]) & 0xF;
    rec.action = (u32::from(packed_record[5]) >> 4) & 0x1;
}

/// `get_ingress_postctlf_record`: an odd row is read after its even
/// neighbour (the EUR read-odd-rows workaround).
fn get_ingress_postctlf_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_ingress_postctlf_record,
    table_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 6];
    if table_index >= NUMROWS_INGRESSPOSTCTLFRECORD {
        return Err(EINVAL);
    }
    if (table_index % 2) > 0 {
        get_raw_ingress_record(
            hw,
            &mut packed_record,
            6,
            5,
            ROWOFFSET_INGRESSPOSTCTLFRECORD + table_index - 1,
        )?;
    }
    get_raw_ingress_record(
        hw,
        &mut packed_record,
        6,
        5,
        ROWOFFSET_INGRESSPOSTCTLFRECORD + table_index,
    )?;
    unpack_ingress_postctlf_record(rec, &packed_record);
    Ok(())
}

/// `aq_mss_get_ingress_postctlf_record`: `rec` zeroed, then
/// `get_ingress_postctlf_record` under the MDIO semaphore.
pub(crate) fn aq_mss_get_ingress_postctlf_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_ingress_postctlf_record,
    table_index: u16,
) -> MssResult {
    *rec = aq_mss_ingress_postctlf_record::default();
    aq_api_call_safe(hw, |hw| get_ingress_postctlf_record(hw, rec, table_index))
}

/// The packing half of `set_egress_ctlf_record`: Linux's statements,
/// one for one, into the `u16 packed_record[6]` it writes.
pub(crate) fn pack_egress_ctlf_record(rec: &aq_mss_egress_ctlf_record) -> [u16; 6] {
    let mut packed_record = [0u16; 6];
    packed_record[0] = (rec.sa_da[0] & 0xFFFF) as u16;
    packed_record[1] = ((rec.sa_da[0] >> 16) & 0xFFFF) as u16;
    packed_record[2] = (rec.sa_da[1] & 0xFFFF) as u16;
    packed_record[3] = (rec.eth_type & 0xFFFF) as u16;
    packed_record[4] = (rec.match_mask & 0xFFFF) as u16;
    packed_record[5] = (rec.match_type & 0xF) as u16;
    packed_record[5] |= ((rec.action & 0x1) << 4) as u16;
    packed_record
}

/// `set_egress_ctlf_record`.
fn set_egress_ctlf_record(
    hw: &mut AqHw,
    rec: &aq_mss_egress_ctlf_record,
    table_index: u16,
) -> MssResult {
    if table_index >= NUMROWS_EGRESSCTLFRECORD {
        return Err(EINVAL);
    }
    let packed_record = pack_egress_ctlf_record(rec);
    set_raw_egress_record(
        hw,
        &packed_record,
        6,
        0,
        ROWOFFSET_EGRESSCTLFRECORD + table_index,
    )
}

/// `aq_mss_set_egress_ctlf_record`: `set_egress_ctlf_record` under the MDIO
/// semaphore.
pub(crate) fn aq_mss_set_egress_ctlf_record(
    hw: &mut AqHw,
    rec: &aq_mss_egress_ctlf_record,
    table_index: u16,
) -> MssResult {
    aq_api_call_safe(hw, |hw| set_egress_ctlf_record(hw, rec, table_index))
}

/// The unpacking half of `get_egress_ctlf_record`: Linux's statements,
/// one for one, from the `u16 packed_record[6]` it reads.
pub(crate) fn unpack_egress_ctlf_record(
    rec: &mut aq_mss_egress_ctlf_record,
    packed_record: &[u16; 6],
) {
    rec.sa_da[0] = u32::from(packed_record[0]);
    rec.sa_da[0] |= u32::from(packed_record[1]) << 16;
    rec.sa_da[1] = u32::from(packed_record[2]);
    rec.eth_type = u32::from(packed_record[3]);
    rec.match_mask = u32::from(packed_record[4]);
    rec.match_type = u32::from(packed_record[5]) & 0xF;
    rec.action = (u32::from(packed_record[5]) >> 4) & 0x1;
}

/// `get_egress_ctlf_record`: an odd row is read after its even
/// neighbour (the EUR read-odd-rows workaround).
fn get_egress_ctlf_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_egress_ctlf_record,
    table_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 6];
    if table_index >= NUMROWS_EGRESSCTLFRECORD {
        return Err(EINVAL);
    }
    if (table_index % 2) > 0 {
        get_raw_egress_record(
            hw,
            &mut packed_record,
            6,
            0,
            ROWOFFSET_EGRESSCTLFRECORD + table_index - 1,
        )?;
    }
    get_raw_egress_record(
        hw,
        &mut packed_record,
        6,
        0,
        ROWOFFSET_EGRESSCTLFRECORD + table_index,
    )?;
    unpack_egress_ctlf_record(rec, &packed_record);
    Ok(())
}

/// `aq_mss_get_egress_ctlf_record`: `rec` zeroed, then
/// `get_egress_ctlf_record` under the MDIO semaphore.
pub(crate) fn aq_mss_get_egress_ctlf_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_egress_ctlf_record,
    table_index: u16,
) -> MssResult {
    *rec = aq_mss_egress_ctlf_record::default();
    aq_api_call_safe(hw, |hw| get_egress_ctlf_record(hw, rec, table_index))
}

/// The packing half of `set_egress_class_record`: Linux's statements,
/// one for one, into the `u16 packed_record[28]` it writes.
pub(crate) fn pack_egress_class_record(rec: &aq_mss_egress_class_record) -> [u16; 28] {
    let mut packed_record = [0u16; 28];
    packed_record[0] = (rec.vlan_id & 0xFFF) as u16;
    packed_record[0] |= ((rec.vlan_up & 0x7) << 12) as u16;
    packed_record[0] |= ((rec.vlan_valid & 0x1) << 15) as u16;
    packed_record[1] = (rec.byte3 & 0xFF) as u16;
    packed_record[1] |= ((rec.byte2 & 0xFF) << 8) as u16;
    packed_record[2] = (rec.byte1 & 0xFF) as u16;
    packed_record[2] |= ((rec.byte0 & 0xFF) << 8) as u16;
    packed_record[3] = (rec.tci & 0xFF) as u16;
    packed_record[3] |= ((rec.sci[0] & 0xFF) << 8) as u16;
    packed_record[4] = ((rec.sci[0] >> 8) & 0xFFFF) as u16;
    packed_record[5] = ((rec.sci[0] >> 24) & 0xFF) as u16;
    packed_record[5] |= ((rec.sci[1] & 0xFF) << 8) as u16;
    packed_record[6] = ((rec.sci[1] >> 8) & 0xFFFF) as u16;
    packed_record[7] = ((rec.sci[1] >> 24) & 0xFF) as u16;
    packed_record[7] |= ((rec.eth_type & 0xFF) << 8) as u16;
    packed_record[8] = ((rec.eth_type >> 8) & 0xFF) as u16;
    packed_record[8] |= ((rec.snap[0] & 0xFF) << 8) as u16;
    packed_record[9] = ((rec.snap[0] >> 8) & 0xFFFF) as u16;
    packed_record[10] = ((rec.snap[0] >> 24) & 0xFF) as u16;
    packed_record[10] |= ((rec.snap[1] & 0xFF) << 8) as u16;
    packed_record[11] = (rec.llc & 0xFFFF) as u16;
    packed_record[12] = ((rec.llc >> 16) & 0xFF) as u16;
    packed_record[12] |= ((rec.mac_sa[0] & 0xFF) << 8) as u16;
    packed_record[13] = ((rec.mac_sa[0] >> 8) & 0xFFFF) as u16;
    packed_record[14] = ((rec.mac_sa[0] >> 24) & 0xFF) as u16;
    packed_record[14] |= ((rec.mac_sa[1] & 0xFF) << 8) as u16;
    packed_record[15] = ((rec.mac_sa[1] >> 8) & 0xFF) as u16;
    packed_record[15] |= ((rec.mac_da[0] & 0xFF) << 8) as u16;
    packed_record[16] = ((rec.mac_da[0] >> 8) & 0xFFFF) as u16;
    packed_record[17] = ((rec.mac_da[0] >> 24) & 0xFF) as u16;
    packed_record[17] |= ((rec.mac_da[1] & 0xFF) << 8) as u16;
    packed_record[18] = ((rec.mac_da[1] >> 8) & 0xFF) as u16;
    packed_record[18] |= ((rec.pn & 0xFF) << 8) as u16;
    packed_record[19] = ((rec.pn >> 8) & 0xFFFF) as u16;
    packed_record[20] = ((rec.pn >> 24) & 0xFF) as u16;
    packed_record[20] |= ((rec.byte3_location & 0x3F) << 8) as u16;
    packed_record[20] |= ((rec.byte3_mask & 0x1) << 14) as u16;
    packed_record[20] |= ((rec.byte2_location & 0x1) << 15) as u16;
    packed_record[21] = ((rec.byte2_location >> 1) & 0x1F) as u16;
    packed_record[21] |= ((rec.byte2_mask & 0x1) << 5) as u16;
    packed_record[21] |= ((rec.byte1_location & 0x3F) << 6) as u16;
    packed_record[21] |= ((rec.byte1_mask & 0x1) << 12) as u16;
    packed_record[21] |= ((rec.byte0_location & 0x7) << 13) as u16;
    packed_record[22] = ((rec.byte0_location >> 3) & 0x7) as u16;
    packed_record[22] |= ((rec.byte0_mask & 0x1) << 3) as u16;
    packed_record[22] |= ((rec.vlan_id_mask & 0x3) << 4) as u16;
    packed_record[22] |= ((rec.vlan_up_mask & 0x1) << 6) as u16;
    packed_record[22] |= ((rec.vlan_valid_mask & 0x1) << 7) as u16;
    packed_record[22] |= ((rec.tci_mask & 0xFF) << 8) as u16;
    packed_record[23] = (rec.sci_mask & 0xFF) as u16;
    packed_record[23] |= ((rec.eth_type_mask & 0x3) << 8) as u16;
    packed_record[23] |= ((rec.snap_mask & 0x1F) << 10) as u16;
    packed_record[23] |= ((rec.llc_mask & 0x1) << 15) as u16;
    packed_record[24] = ((rec.llc_mask >> 1) & 0x3) as u16;
    packed_record[24] |= ((rec.sa_mask & 0x3F) << 2) as u16;
    packed_record[24] |= ((rec.da_mask & 0x3F) << 8) as u16;
    packed_record[24] |= ((rec.pn_mask & 0x3) << 14) as u16;
    packed_record[25] = ((rec.pn_mask >> 2) & 0x3) as u16;
    packed_record[25] |= ((rec.eight02dot2 & 0x1) << 2) as u16;
    packed_record[25] |= ((rec.tci_sc & 0x1) << 3) as u16;
    packed_record[25] |= ((rec.tci_87543 & 0x1) << 4) as u16;
    packed_record[25] |= ((rec.exp_sectag_en & 0x1) << 5) as u16;
    packed_record[25] |= ((rec.sc_idx & 0x1F) << 6) as u16;
    packed_record[25] |= ((rec.sc_sa & 0x3) << 11) as u16;
    packed_record[25] |= ((rec.debug & 0x1) << 13) as u16;
    packed_record[25] |= ((rec.action & 0x3) << 14) as u16;
    packed_record[26] = ((rec.valid & 0x1) << 3) as u16;
    packed_record
}

/// `set_egress_class_record`.
fn set_egress_class_record(
    hw: &mut AqHw,
    rec: &aq_mss_egress_class_record,
    table_index: u16,
) -> MssResult {
    if table_index >= NUMROWS_EGRESSCLASSRECORD {
        return Err(EINVAL);
    }
    let packed_record = pack_egress_class_record(rec);
    set_raw_egress_record(
        hw,
        &packed_record,
        28,
        1,
        ROWOFFSET_EGRESSCLASSRECORD + table_index,
    )
}

/// `aq_mss_set_egress_class_record`: `set_egress_class_record` under the MDIO
/// semaphore.
pub(crate) fn aq_mss_set_egress_class_record(
    hw: &mut AqHw,
    rec: &aq_mss_egress_class_record,
    table_index: u16,
) -> MssResult {
    aq_api_call_safe(hw, |hw| set_egress_class_record(hw, rec, table_index))
}

/// The unpacking half of `get_egress_class_record`: Linux's statements,
/// one for one, from the `u16 packed_record[28]` it reads.
pub(crate) fn unpack_egress_class_record(
    rec: &mut aq_mss_egress_class_record,
    packed_record: &[u16; 28],
) {
    rec.vlan_id = u32::from(packed_record[0]) & 0xFFF;
    rec.vlan_up = (u32::from(packed_record[0]) >> 12) & 0x7;
    rec.vlan_valid = (u32::from(packed_record[0]) >> 15) & 0x1;
    rec.byte3 = u32::from(packed_record[1]) & 0xFF;
    rec.byte2 = (u32::from(packed_record[1]) >> 8) & 0xFF;
    rec.byte1 = u32::from(packed_record[2]) & 0xFF;
    rec.byte0 = (u32::from(packed_record[2]) >> 8) & 0xFF;
    rec.tci = u32::from(packed_record[3]) & 0xFF;
    rec.sci[0] = (u32::from(packed_record[3]) >> 8) & 0xFF;
    rec.sci[0] |= u32::from(packed_record[4]) << 8;
    rec.sci[0] |= (u32::from(packed_record[5]) & 0xFF) << 24;
    rec.sci[1] = (u32::from(packed_record[5]) >> 8) & 0xFF;
    rec.sci[1] |= u32::from(packed_record[6]) << 8;
    rec.sci[1] |= (u32::from(packed_record[7]) & 0xFF) << 24;
    rec.eth_type = (u32::from(packed_record[7]) >> 8) & 0xFF;
    rec.eth_type |= (u32::from(packed_record[8]) & 0xFF) << 8;
    rec.snap[0] = (u32::from(packed_record[8]) >> 8) & 0xFF;
    rec.snap[0] |= u32::from(packed_record[9]) << 8;
    rec.snap[0] |= (u32::from(packed_record[10]) & 0xFF) << 24;
    rec.snap[1] = (u32::from(packed_record[10]) >> 8) & 0xFF;
    rec.llc = u32::from(packed_record[11]);
    rec.llc |= (u32::from(packed_record[12]) & 0xFF) << 16;
    rec.mac_sa[0] = (u32::from(packed_record[12]) >> 8) & 0xFF;
    rec.mac_sa[0] |= u32::from(packed_record[13]) << 8;
    rec.mac_sa[0] |= (u32::from(packed_record[14]) & 0xFF) << 24;
    rec.mac_sa[1] = (u32::from(packed_record[14]) >> 8) & 0xFF;
    rec.mac_sa[1] |= (u32::from(packed_record[15]) & 0xFF) << 8;
    rec.mac_da[0] = (u32::from(packed_record[15]) >> 8) & 0xFF;
    rec.mac_da[0] |= u32::from(packed_record[16]) << 8;
    rec.mac_da[0] |= (u32::from(packed_record[17]) & 0xFF) << 24;
    rec.mac_da[1] = (u32::from(packed_record[17]) >> 8) & 0xFF;
    rec.mac_da[1] |= (u32::from(packed_record[18]) & 0xFF) << 8;
    rec.pn = (u32::from(packed_record[18]) >> 8) & 0xFF;
    rec.pn |= u32::from(packed_record[19]) << 8;
    rec.pn |= (u32::from(packed_record[20]) & 0xFF) << 24;
    rec.byte3_location = (u32::from(packed_record[20]) >> 8) & 0x3F;
    rec.byte3_mask = (u32::from(packed_record[20]) >> 14) & 0x1;
    rec.byte2_location = (u32::from(packed_record[20]) >> 15) & 0x1;
    rec.byte2_location |= (u32::from(packed_record[21]) & 0x1F) << 1;
    rec.byte2_mask = (u32::from(packed_record[21]) >> 5) & 0x1;
    rec.byte1_location = (u32::from(packed_record[21]) >> 6) & 0x3F;
    rec.byte1_mask = (u32::from(packed_record[21]) >> 12) & 0x1;
    rec.byte0_location = (u32::from(packed_record[21]) >> 13) & 0x7;
    rec.byte0_location |= (u32::from(packed_record[22]) & 0x7) << 3;
    rec.byte0_mask = (u32::from(packed_record[22]) >> 3) & 0x1;
    rec.vlan_id_mask = (u32::from(packed_record[22]) >> 4) & 0x3;
    rec.vlan_up_mask = (u32::from(packed_record[22]) >> 6) & 0x1;
    rec.vlan_valid_mask = (u32::from(packed_record[22]) >> 7) & 0x1;
    rec.tci_mask = (u32::from(packed_record[22]) >> 8) & 0xFF;
    rec.sci_mask = u32::from(packed_record[23]) & 0xFF;
    rec.eth_type_mask = (u32::from(packed_record[23]) >> 8) & 0x3;
    rec.snap_mask = (u32::from(packed_record[23]) >> 10) & 0x1F;
    rec.llc_mask = (u32::from(packed_record[23]) >> 15) & 0x1;
    rec.llc_mask |= (u32::from(packed_record[24]) & 0x3) << 1;
    rec.sa_mask = (u32::from(packed_record[24]) >> 2) & 0x3F;
    rec.da_mask = (u32::from(packed_record[24]) >> 8) & 0x3F;
    rec.pn_mask = (u32::from(packed_record[24]) >> 14) & 0x3;
    rec.pn_mask |= (u32::from(packed_record[25]) & 0x3) << 2;
    rec.eight02dot2 = (u32::from(packed_record[25]) >> 2) & 0x1;
    rec.tci_sc = (u32::from(packed_record[25]) >> 3) & 0x1;
    rec.tci_87543 = (u32::from(packed_record[25]) >> 4) & 0x1;
    rec.exp_sectag_en = (u32::from(packed_record[25]) >> 5) & 0x1;
    rec.sc_idx = (u32::from(packed_record[25]) >> 6) & 0x1F;
    rec.sc_sa = (u32::from(packed_record[25]) >> 11) & 0x3;
    rec.debug = (u32::from(packed_record[25]) >> 13) & 0x1;
    rec.action = (u32::from(packed_record[25]) >> 14) & 0x3;
    rec.valid = (u32::from(packed_record[26]) >> 3) & 0x1;
}

/// `get_egress_class_record`: an odd row is read after its even
/// neighbour (the EUR read-odd-rows workaround).
fn get_egress_class_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_egress_class_record,
    table_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 28];
    if table_index >= NUMROWS_EGRESSCLASSRECORD {
        return Err(EINVAL);
    }
    if (table_index % 2) > 0 {
        get_raw_egress_record(
            hw,
            &mut packed_record,
            28,
            1,
            ROWOFFSET_EGRESSCLASSRECORD + table_index - 1,
        )?;
    }
    get_raw_egress_record(
        hw,
        &mut packed_record,
        28,
        1,
        ROWOFFSET_EGRESSCLASSRECORD + table_index,
    )?;
    unpack_egress_class_record(rec, &packed_record);
    Ok(())
}

/// `aq_mss_get_egress_class_record`: `rec` zeroed, then
/// `get_egress_class_record` under the MDIO semaphore.
pub(crate) fn aq_mss_get_egress_class_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_egress_class_record,
    table_index: u16,
) -> MssResult {
    *rec = aq_mss_egress_class_record::default();
    aq_api_call_safe(hw, |hw| get_egress_class_record(hw, rec, table_index))
}

/// The packing half of `set_egress_sc_record`: Linux's statements,
/// one for one, into the `u16 packed_record[8]` it writes.
pub(crate) fn pack_egress_sc_record(rec: &aq_mss_egress_sc_record) -> [u16; 8] {
    let mut packed_record = [0u16; 8];
    packed_record[0] = (rec.start_time & 0xFFFF) as u16;
    packed_record[1] = ((rec.start_time >> 16) & 0xFFFF) as u16;
    packed_record[2] = (rec.stop_time & 0xFFFF) as u16;
    packed_record[3] = ((rec.stop_time >> 16) & 0xFFFF) as u16;
    packed_record[4] = (rec.curr_an & 0x3) as u16;
    packed_record[4] |= ((rec.an_roll & 0x1) << 2) as u16;
    packed_record[4] |= ((rec.tci & 0x3F) << 3) as u16;
    packed_record[4] |= ((rec.enc_off & 0x7F) << 9) as u16;
    packed_record[5] = ((rec.enc_off >> 7) & 0x1) as u16;
    packed_record[5] |= ((rec.protect & 0x1) << 1) as u16;
    packed_record[5] |= ((rec.recv & 0x1) << 2) as u16;
    packed_record[5] |= ((rec.fresh & 0x1) << 3) as u16;
    packed_record[5] |= ((rec.sak_len & 0x3) << 4) as u16;
    packed_record[7] = ((rec.valid & 0x1) << 15) as u16;
    packed_record
}

/// `set_egress_sc_record`.
fn set_egress_sc_record(
    hw: &mut AqHw,
    rec: &aq_mss_egress_sc_record,
    table_index: u16,
) -> MssResult {
    if table_index >= NUMROWS_EGRESSSCRECORD {
        return Err(EINVAL);
    }
    let packed_record = pack_egress_sc_record(rec);
    set_raw_egress_record(
        hw,
        &packed_record,
        8,
        2,
        ROWOFFSET_EGRESSSCRECORD + table_index,
    )
}

/// `aq_mss_set_egress_sc_record`: `set_egress_sc_record` under the MDIO
/// semaphore.
pub(crate) fn aq_mss_set_egress_sc_record(
    hw: &mut AqHw,
    rec: &aq_mss_egress_sc_record,
    table_index: u16,
) -> MssResult {
    aq_api_call_safe(hw, |hw| set_egress_sc_record(hw, rec, table_index))
}

/// The unpacking half of `get_egress_sc_record`: Linux's statements,
/// one for one, from the `u16 packed_record[8]` it reads.
pub(crate) fn unpack_egress_sc_record(rec: &mut aq_mss_egress_sc_record, packed_record: &[u16; 8]) {
    rec.start_time = u32::from(packed_record[0]);
    rec.start_time |= u32::from(packed_record[1]) << 16;
    rec.stop_time = u32::from(packed_record[2]);
    rec.stop_time |= u32::from(packed_record[3]) << 16;
    rec.curr_an = u32::from(packed_record[4]) & 0x3;
    rec.an_roll = (u32::from(packed_record[4]) >> 2) & 0x1;
    rec.tci = (u32::from(packed_record[4]) >> 3) & 0x3F;
    rec.enc_off = (u32::from(packed_record[4]) >> 9) & 0x7F;
    rec.enc_off |= (u32::from(packed_record[5]) & 0x1) << 7;
    rec.protect = (u32::from(packed_record[5]) >> 1) & 0x1;
    rec.recv = (u32::from(packed_record[5]) >> 2) & 0x1;
    rec.fresh = (u32::from(packed_record[5]) >> 3) & 0x1;
    rec.sak_len = (u32::from(packed_record[5]) >> 4) & 0x3;
    rec.valid = (u32::from(packed_record[7]) >> 15) & 0x1;
}

/// `get_egress_sc_record`.
fn get_egress_sc_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_egress_sc_record,
    table_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 8];
    if table_index >= NUMROWS_EGRESSSCRECORD {
        return Err(EINVAL);
    }
    get_raw_egress_record(
        hw,
        &mut packed_record,
        8,
        2,
        ROWOFFSET_EGRESSSCRECORD + table_index,
    )?;
    unpack_egress_sc_record(rec, &packed_record);
    Ok(())
}

/// `aq_mss_get_egress_sc_record`: `rec` zeroed, then
/// `get_egress_sc_record` under the MDIO semaphore.
pub(crate) fn aq_mss_get_egress_sc_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_egress_sc_record,
    table_index: u16,
) -> MssResult {
    *rec = aq_mss_egress_sc_record::default();
    aq_api_call_safe(hw, |hw| get_egress_sc_record(hw, rec, table_index))
}

/// The packing half of `set_egress_sa_record`: Linux's statements,
/// one for one, into the `u16 packed_record[8]` it writes.
pub(crate) fn pack_egress_sa_record(rec: &aq_mss_egress_sa_record) -> [u16; 8] {
    let mut packed_record = [0u16; 8];
    packed_record[0] = (rec.start_time & 0xFFFF) as u16;
    packed_record[1] = ((rec.start_time >> 16) & 0xFFFF) as u16;
    packed_record[2] = (rec.stop_time & 0xFFFF) as u16;
    packed_record[3] = ((rec.stop_time >> 16) & 0xFFFF) as u16;
    packed_record[4] = (rec.next_pn & 0xFFFF) as u16;
    packed_record[5] = ((rec.next_pn >> 16) & 0xFFFF) as u16;
    packed_record[6] = (rec.sat_pn & 0x1) as u16;
    packed_record[6] |= ((rec.fresh & 0x1) << 1) as u16;
    packed_record[7] = ((rec.valid & 0x1) << 15) as u16;
    packed_record
}

/// `set_egress_sa_record`.
fn set_egress_sa_record(
    hw: &mut AqHw,
    rec: &aq_mss_egress_sa_record,
    table_index: u16,
) -> MssResult {
    if table_index >= NUMROWS_EGRESSSARECORD {
        return Err(EINVAL);
    }
    let packed_record = pack_egress_sa_record(rec);
    set_raw_egress_record(
        hw,
        &packed_record,
        8,
        2,
        ROWOFFSET_EGRESSSARECORD + table_index,
    )
}

/// `aq_mss_set_egress_sa_record`: `set_egress_sa_record` under the MDIO
/// semaphore (`WARN_ONCE` on failure).
pub(crate) fn aq_mss_set_egress_sa_record(
    hw: &mut AqHw,
    rec: &aq_mss_egress_sa_record,
    table_index: u16,
) -> MssResult {
    let err = aq_api_call_safe(hw, |hw| set_egress_sa_record(hw, rec, table_index));
    if let Err(e) = err {
        static WARNED: AtomicBool = AtomicBool::new(false);
        warn_once(&WARNED, "aq_mss_set_egress_sa_record", e);
    }
    err
}

/// The unpacking half of `get_egress_sa_record`: Linux's statements,
/// one for one, from the `u16 packed_record[8]` it reads.
pub(crate) fn unpack_egress_sa_record(rec: &mut aq_mss_egress_sa_record, packed_record: &[u16; 8]) {
    rec.start_time = u32::from(packed_record[0]);
    rec.start_time |= u32::from(packed_record[1]) << 16;
    rec.stop_time = u32::from(packed_record[2]);
    rec.stop_time |= u32::from(packed_record[3]) << 16;
    rec.next_pn = u32::from(packed_record[4]);
    rec.next_pn |= u32::from(packed_record[5]) << 16;
    rec.sat_pn = u32::from(packed_record[6]) & 0x1;
    rec.fresh = (u32::from(packed_record[6]) >> 1) & 0x1;
    rec.valid = (u32::from(packed_record[7]) >> 15) & 0x1;
}

/// `get_egress_sa_record`.
fn get_egress_sa_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_egress_sa_record,
    table_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 8];
    if table_index >= NUMROWS_EGRESSSARECORD {
        return Err(EINVAL);
    }
    get_raw_egress_record(
        hw,
        &mut packed_record,
        8,
        2,
        ROWOFFSET_EGRESSSARECORD + table_index,
    )?;
    unpack_egress_sa_record(rec, &packed_record);
    Ok(())
}

/// `aq_mss_get_egress_sa_record`: `rec` zeroed, then
/// `get_egress_sa_record` under the MDIO semaphore.
pub(crate) fn aq_mss_get_egress_sa_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_egress_sa_record,
    table_index: u16,
) -> MssResult {
    *rec = aq_mss_egress_sa_record::default();
    aq_api_call_safe(hw, |hw| get_egress_sa_record(hw, rec, table_index))
}

/// The packing half of `set_egress_sakey_record`: Linux's statements,
/// one for one, into the `u16 packed_record[16]` it writes.
pub(crate) fn pack_egress_sakey_record(rec: &aq_mss_egress_sakey_record) -> [u16; 16] {
    let mut packed_record = [0u16; 16];
    packed_record[0] = (rec.key[0] & 0xFFFF) as u16;
    packed_record[1] = ((rec.key[0] >> 16) & 0xFFFF) as u16;
    packed_record[2] = (rec.key[1] & 0xFFFF) as u16;
    packed_record[3] = ((rec.key[1] >> 16) & 0xFFFF) as u16;
    packed_record[4] = (rec.key[2] & 0xFFFF) as u16;
    packed_record[5] = ((rec.key[2] >> 16) & 0xFFFF) as u16;
    packed_record[6] = (rec.key[3] & 0xFFFF) as u16;
    packed_record[7] = ((rec.key[3] >> 16) & 0xFFFF) as u16;
    packed_record[8] = (rec.key[4] & 0xFFFF) as u16;
    packed_record[9] = ((rec.key[4] >> 16) & 0xFFFF) as u16;
    packed_record[10] = (rec.key[5] & 0xFFFF) as u16;
    packed_record[11] = ((rec.key[5] >> 16) & 0xFFFF) as u16;
    packed_record[12] = (rec.key[6] & 0xFFFF) as u16;
    packed_record[13] = ((rec.key[6] >> 16) & 0xFFFF) as u16;
    packed_record[14] = (rec.key[7] & 0xFFFF) as u16;
    packed_record[15] = ((rec.key[7] >> 16) & 0xFFFF) as u16;
    packed_record
}

/// `set_egress_sakey_record`.
fn set_egress_sakey_record(
    hw: &mut AqHw,
    rec: &aq_mss_egress_sakey_record,
    table_index: u16,
) -> MssResult {
    if table_index >= NUMROWS_EGRESSSAKEYRECORD {
        return Err(EINVAL);
    }
    let mut packed_record = pack_egress_sakey_record(rec);
    let mut ret = set_raw_egress_record(
        hw,
        &packed_record[..8],
        8,
        2,
        ROWOFFSET_EGRESSSAKEYRECORD + table_index,
    );
    if ret.is_ok() {
        ret = set_raw_egress_record(
            hw,
            &packed_record[8..],
            8,
            2,
            ROWOFFSET_EGRESSSAKEYRECORD + table_index - 32,
        );
    }
    // clear_key:
    memzero_explicit_u16(&mut packed_record);
    ret
}

/// `aq_mss_set_egress_sakey_record`: `set_egress_sakey_record` under the MDIO
/// semaphore (`WARN_ONCE` on failure).
pub(crate) fn aq_mss_set_egress_sakey_record(
    hw: &mut AqHw,
    rec: &aq_mss_egress_sakey_record,
    table_index: u16,
) -> MssResult {
    let err = aq_api_call_safe(hw, |hw| set_egress_sakey_record(hw, rec, table_index));
    if let Err(e) = err {
        static WARNED: AtomicBool = AtomicBool::new(false);
        warn_once(&WARNED, "aq_mss_set_egress_sakey_record", e);
    }
    err
}

/// The unpacking half of `get_egress_sakey_record`: Linux's statements,
/// one for one, from the `u16 packed_record[16]` it reads.
pub(crate) fn unpack_egress_sakey_record(
    rec: &mut aq_mss_egress_sakey_record,
    packed_record: &[u16; 16],
) {
    rec.key[0] = u32::from(packed_record[0]);
    rec.key[0] |= u32::from(packed_record[1]) << 16;
    rec.key[1] = u32::from(packed_record[2]);
    rec.key[1] |= u32::from(packed_record[3]) << 16;
    rec.key[2] = u32::from(packed_record[4]);
    rec.key[2] |= u32::from(packed_record[5]) << 16;
    rec.key[3] = u32::from(packed_record[6]);
    rec.key[3] |= u32::from(packed_record[7]) << 16;
    rec.key[4] = u32::from(packed_record[8]);
    rec.key[4] |= u32::from(packed_record[9]) << 16;
    rec.key[5] = u32::from(packed_record[10]);
    rec.key[5] |= u32::from(packed_record[11]) << 16;
    rec.key[6] = u32::from(packed_record[12]);
    rec.key[6] |= u32::from(packed_record[13]) << 16;
    rec.key[7] = u32::from(packed_record[14]);
    rec.key[7] |= u32::from(packed_record[15]) << 16;
}

/// `get_egress_sakey_record`.
fn get_egress_sakey_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_egress_sakey_record,
    table_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 16];
    if table_index >= NUMROWS_EGRESSSAKEYRECORD {
        return Err(EINVAL);
    }
    get_raw_egress_record(
        hw,
        &mut packed_record[..8],
        8,
        2,
        ROWOFFSET_EGRESSSAKEYRECORD + table_index,
    )?;
    get_raw_egress_record(
        hw,
        &mut packed_record[8..],
        8,
        2,
        ROWOFFSET_EGRESSSAKEYRECORD + table_index - 32,
    )?;
    unpack_egress_sakey_record(rec, &packed_record);
    memzero_explicit_u16(&mut packed_record);
    Ok(())
}

/// `aq_mss_get_egress_sakey_record`: `rec` zeroed, then
/// `get_egress_sakey_record` under the MDIO semaphore.
pub(crate) fn aq_mss_get_egress_sakey_record(
    hw: &mut AqHw,
    rec: &mut aq_mss_egress_sakey_record,
    table_index: u16,
) -> MssResult {
    *rec = aq_mss_egress_sakey_record::default();
    aq_api_call_safe(hw, |hw| get_egress_sakey_record(hw, rec, table_index))
}

/// `get_egress_sc_counters`.
fn get_egress_sc_counters(
    hw: &mut AqHw,
    counters: &mut aq_mss_egress_sc_counters,
    sc_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 4];
    if sc_index >= NUMROWS_EGRESSSCRECORD {
        return Err(EINVAL);
    }
    get_raw_egress_record(hw, &mut packed_record, 4, 3, sc_index * 8 + 4)?;
    counters.sc_protected_pkts[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.sc_protected_pkts[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_egress_record(hw, &mut packed_record, 4, 3, sc_index * 8 + 5)?;
    counters.sc_encrypted_pkts[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.sc_encrypted_pkts[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_egress_record(hw, &mut packed_record, 4, 3, sc_index * 8 + 6)?;
    counters.sc_protected_octets[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.sc_protected_octets[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_egress_record(hw, &mut packed_record, 4, 3, sc_index * 8 + 7)?;
    counters.sc_encrypted_octets[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.sc_encrypted_octets[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    Ok(())
}

/// `aq_mss_get_egress_sc_counters`: `counters` zeroed, then `get_egress_sc_counters`
/// under the MDIO semaphore.
pub(crate) fn aq_mss_get_egress_sc_counters(
    hw: &mut AqHw,
    counters: &mut aq_mss_egress_sc_counters,
    sc_index: u16,
) -> MssResult {
    *counters = aq_mss_egress_sc_counters::default();
    aq_api_call_safe(hw, |hw| get_egress_sc_counters(hw, counters, sc_index))
}

/// `get_egress_sa_counters`.
fn get_egress_sa_counters(
    hw: &mut AqHw,
    counters: &mut aq_mss_egress_sa_counters,
    sa_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 4];
    if sa_index >= NUMROWS_EGRESSSARECORD {
        return Err(EINVAL);
    }
    get_raw_egress_record(hw, &mut packed_record, 4, 3, sa_index * 8)?;
    counters.sa_hit_drop_redirect[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.sa_hit_drop_redirect[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_egress_record(hw, &mut packed_record, 4, 3, sa_index * 8 + 1)?;
    counters.sa_protected2_pkts[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.sa_protected2_pkts[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_egress_record(hw, &mut packed_record, 4, 3, sa_index * 8 + 2)?;
    counters.sa_protected_pkts[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.sa_protected_pkts[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_egress_record(hw, &mut packed_record, 4, 3, sa_index * 8 + 3)?;
    counters.sa_encrypted_pkts[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.sa_encrypted_pkts[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    Ok(())
}

/// `aq_mss_get_egress_sa_counters`: `counters` zeroed, then `get_egress_sa_counters`
/// under the MDIO semaphore.
pub(crate) fn aq_mss_get_egress_sa_counters(
    hw: &mut AqHw,
    counters: &mut aq_mss_egress_sa_counters,
    sa_index: u16,
) -> MssResult {
    *counters = aq_mss_egress_sa_counters::default();
    aq_api_call_safe(hw, |hw| get_egress_sa_counters(hw, counters, sa_index))
}

/// `get_egress_common_counters`.
fn get_egress_common_counters(
    hw: &mut AqHw,
    counters: &mut aq_mss_egress_common_counters,
) -> MssResult {
    let mut packed_record = [0u16; 4];
    get_raw_egress_record(hw, &mut packed_record, 4, 3, 256)?;
    counters.ctl_pkt[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.ctl_pkt[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_egress_record(hw, &mut packed_record, 4, 3, 256 + 1)?;
    counters.unknown_sa_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.unknown_sa_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_egress_record(hw, &mut packed_record, 4, 3, 256 + 2)?;
    counters.untagged_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.untagged_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_egress_record(hw, &mut packed_record, 4, 3, 256 + 3)?;
    counters.too_long[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.too_long[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_egress_record(hw, &mut packed_record, 4, 3, 256 + 4)?;
    counters.ecc_error_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.ecc_error_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_egress_record(hw, &mut packed_record, 4, 3, 256 + 5)?;
    counters.unctrl_hit_drop_redir[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.unctrl_hit_drop_redir[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    Ok(())
}

/// `aq_mss_get_egress_common_counters`: `counters` zeroed, then `get_egress_common_counters`
/// under the MDIO semaphore.
pub(crate) fn aq_mss_get_egress_common_counters(
    hw: &mut AqHw,
    counters: &mut aq_mss_egress_common_counters,
) -> MssResult {
    *counters = aq_mss_egress_common_counters::default();
    aq_api_call_safe(hw, |hw| get_egress_common_counters(hw, counters))
}

/// `get_ingress_sa_counters`.
fn get_ingress_sa_counters(
    hw: &mut AqHw,
    counters: &mut aq_mss_ingress_sa_counters,
    sa_index: u16,
) -> MssResult {
    let mut packed_record = [0u16; 4];
    if sa_index >= NUMROWS_INGRESSSARECORD {
        return Err(EINVAL);
    }
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, sa_index * 12)?;
    counters.untagged_hit_pkts[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.untagged_hit_pkts[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, sa_index * 12 + 1)?;
    counters.ctrl_hit_drop_redir_pkts[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.ctrl_hit_drop_redir_pkts[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, sa_index * 12 + 2)?;
    counters.not_using_sa[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.not_using_sa[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, sa_index * 12 + 3)?;
    counters.unused_sa[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.unused_sa[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, sa_index * 12 + 4)?;
    counters.not_valid_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.not_valid_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, sa_index * 12 + 5)?;
    counters.invalid_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.invalid_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, sa_index * 12 + 6)?;
    counters.ok_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.ok_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, sa_index * 12 + 7)?;
    counters.late_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.late_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, sa_index * 12 + 8)?;
    counters.delayed_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.delayed_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, sa_index * 12 + 9)?;
    counters.unchecked_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.unchecked_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, sa_index * 12 + 10)?;
    counters.validated_octets[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.validated_octets[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, sa_index * 12 + 11)?;
    counters.decrypted_octets[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.decrypted_octets[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    Ok(())
}

/// `aq_mss_get_ingress_sa_counters`: `counters` zeroed, then `get_ingress_sa_counters`
/// under the MDIO semaphore.
pub(crate) fn aq_mss_get_ingress_sa_counters(
    hw: &mut AqHw,
    counters: &mut aq_mss_ingress_sa_counters,
    sa_index: u16,
) -> MssResult {
    *counters = aq_mss_ingress_sa_counters::default();
    aq_api_call_safe(hw, |hw| get_ingress_sa_counters(hw, counters, sa_index))
}

/// `get_ingress_common_counters`.
fn get_ingress_common_counters(
    hw: &mut AqHw,
    counters: &mut aq_mss_ingress_common_counters,
) -> MssResult {
    let mut packed_record = [0u16; 4];
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385)?;
    counters.ctl_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.ctl_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 1)?;
    counters.tagged_miss_pkts[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.tagged_miss_pkts[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 2)?;
    counters.untagged_miss_pkts[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.untagged_miss_pkts[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 3)?;
    counters.notag_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.notag_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 4)?;
    counters.untagged_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.untagged_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 5)?;
    counters.bad_tag_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.bad_tag_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 6)?;
    counters.no_sci_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.no_sci_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 7)?;
    counters.unknown_sci_pkts[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.unknown_sci_pkts[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 8)?;
    counters.ctrl_prt_pass_pkts[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.ctrl_prt_pass_pkts[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 9)?;
    counters.unctrl_prt_pass_pkts[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.unctrl_prt_pass_pkts[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 10)?;
    counters.ctrl_prt_fail_pkts[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.ctrl_prt_fail_pkts[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 11)?;
    counters.unctrl_prt_fail_pkts[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.unctrl_prt_fail_pkts[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 12)?;
    counters.too_long_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.too_long_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 13)?;
    counters.igpoc_ctl_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.igpoc_ctl_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 14)?;
    counters.ecc_error_pkts[0] = u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.ecc_error_pkts[1] = u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    get_raw_ingress_record(hw, &mut packed_record, 4, 6, 385 + 15)?;
    counters.unctrl_hit_drop_redir[0] =
        u32::from(packed_record[0]) | (u32::from(packed_record[1]) << 16);
    counters.unctrl_hit_drop_redir[1] =
        u32::from(packed_record[2]) | (u32::from(packed_record[3]) << 16);
    Ok(())
}

/// `aq_mss_get_ingress_common_counters`: `counters` zeroed, then `get_ingress_common_counters`
/// under the MDIO semaphore.
pub(crate) fn aq_mss_get_ingress_common_counters(
    hw: &mut AqHw,
    counters: &mut aq_mss_ingress_common_counters,
) -> MssResult {
    *counters = aq_mss_ingress_common_counters::default();
    aq_api_call_safe(hw, |hw| get_ingress_common_counters(hw, counters))
}

// ---- counters clear, SA expiry -----------------------------------------------

/// `clear_egress_counters`: read the control register pair (Linux
/// reads `CTL` and `CTL + 4`), then write it back with the MIB clear bit
/// toggled 0 → 1 → 0.
fn clear_egress_counters(hw: &mut AqHw) -> MssResult {
    let mut ctl_reg = mss_egress_ctl_register::default();
    aq_mss_mdio_read(
        hw,
        MDIO_MMD_VEND1,
        MSS_EGRESS_CTL_REGISTER_ADDR,
        &mut ctl_reg.word_0,
    )?;
    aq_mss_mdio_read(
        hw,
        MDIO_MMD_VEND1,
        MSS_EGRESS_CTL_REGISTER_ADDR + 4,
        &mut ctl_reg.word_1,
    )?;
    // Toggle the Egress MIB clear bit 0->1->0.
    for clear in [false, true, false] {
        ctl_reg.set_clear_counter(clear);
        aq_mss_mdio_write(
            hw,
            MDIO_MMD_VEND1,
            MSS_EGRESS_CTL_REGISTER_ADDR,
            ctl_reg.word_0,
        )?;
        aq_mss_mdio_write(
            hw,
            MDIO_MMD_VEND1,
            MSS_EGRESS_CTL_REGISTER_ADDR + 4,
            ctl_reg.word_1,
        )?;
    }
    Ok(())
}

/// `aq_mss_clear_egress_counters`: clear all egress counters to 0.
pub(crate) fn aq_mss_clear_egress_counters(hw: &mut AqHw) -> MssResult {
    aq_api_call_safe(hw, clear_egress_counters)
}

/// `clear_ingress_counters`: as [`clear_egress_counters`] with the
/// ingress `clear_count` bit.
fn clear_ingress_counters(hw: &mut AqHw) -> MssResult {
    let mut ctl_reg = mss_ingress_ctl_register::default();
    aq_mss_mdio_read(
        hw,
        MDIO_MMD_VEND1,
        MSS_INGRESS_CTL_REGISTER_ADDR,
        &mut ctl_reg.word_0,
    )?;
    aq_mss_mdio_read(
        hw,
        MDIO_MMD_VEND1,
        MSS_INGRESS_CTL_REGISTER_ADDR + 4,
        &mut ctl_reg.word_1,
    )?;
    // Toggle the Ingress MIB clear bit 0->1->0.
    for clear in [false, true, false] {
        ctl_reg.set_clear_count(clear);
        aq_mss_mdio_write(
            hw,
            MDIO_MMD_VEND1,
            MSS_INGRESS_CTL_REGISTER_ADDR,
            ctl_reg.word_0,
        )?;
        aq_mss_mdio_write(
            hw,
            MDIO_MMD_VEND1,
            MSS_INGRESS_CTL_REGISTER_ADDR + 4,
            ctl_reg.word_1,
        )?;
    }
    Ok(())
}

/// `aq_mss_clear_ingress_counters`: clear all ingress counters to 0.
pub(crate) fn aq_mss_clear_ingress_counters(hw: &mut AqHw) -> MssResult {
    aq_api_call_safe(hw, clear_ingress_counters)
}

/// `get_egress_sa_expired` / `get_egress_sa_threshold_expired`: the low
/// then the high status word.
fn get_egress_sa_status(hw: &mut AqHw, addr: u16, expired: &mut u32) -> MssResult {
    let mut val = 0u16;
    aq_mss_mdio_read(hw, MDIO_MMD_VEND1, addr, &mut val)?;
    *expired = u32::from(val);
    aq_mss_mdio_read(hw, MDIO_MMD_VEND1, addr + 1, &mut val)?;
    *expired |= u32::from(val) << 16;
    Ok(())
}

/// `aq_mss_get_egress_sa_expired`.
pub(crate) fn aq_mss_get_egress_sa_expired(hw: &mut AqHw, expired: &mut u32) -> MssResult {
    *expired = 0;
    aq_api_call_safe(hw, |hw| {
        get_egress_sa_status(hw, MSS_EGRESS_SA_EXPIRED_STATUS_REGISTER_ADDR, expired)
    })
}

/// `aq_mss_get_egress_sa_threshold_expired`.
pub(crate) fn aq_mss_get_egress_sa_threshold_expired(
    hw: &mut AqHw,
    expired: &mut u32,
) -> MssResult {
    *expired = 0;
    aq_api_call_safe(hw, |hw| {
        get_egress_sa_status(
            hw,
            MSS_EGRESS_SA_THRESHOLD_EXPIRED_STATUS_REGISTER_ADDR,
            expired,
        )
    })
}

/// `set_egress_sa_expired` / `set_egress_sa_threshold_expired`: the low
/// then the high status word (write-1-to-clear).
fn set_egress_sa_status(hw: &mut AqHw, addr: u16, expired: u32) -> MssResult {
    aq_mss_mdio_write(hw, MDIO_MMD_VEND1, addr, (expired & 0xFFFF) as u16)?;
    aq_mss_mdio_write(hw, MDIO_MMD_VEND1, addr + 1, (expired >> 16) as u16)?;
    Ok(())
}

/// `aq_mss_set_egress_sa_expired`.
pub(crate) fn aq_mss_set_egress_sa_expired(hw: &mut AqHw, expired: u32) -> MssResult {
    aq_api_call_safe(hw, |hw| {
        set_egress_sa_status(hw, MSS_EGRESS_SA_EXPIRED_STATUS_REGISTER_ADDR, expired)
    })
}

/// `aq_mss_set_egress_sa_threshold_expired`.
pub(crate) fn aq_mss_set_egress_sa_threshold_expired(hw: &mut AqHw, expired: u32) -> MssResult {
    aq_api_call_safe(hw, |hw| {
        set_egress_sa_status(
            hw,
            MSS_EGRESS_SA_THRESHOLD_EXPIRED_STATUS_REGISTER_ADDR,
            expired,
        )
    })
}

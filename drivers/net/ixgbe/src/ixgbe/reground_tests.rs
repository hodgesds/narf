// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/ixgbe/. See LICENSES.md.

//! Datasheet re-grounding pins (#4303): the register addresses
//! and checked bit fields of the SR-IOV/VMDq, DCB, FCoE and WoL
//! surfaces, asserted against the Intel 82599 datasheet rev. 3.4
//! (331520-005) Table 8-2 / §8.2.3 and the X550 datasheet
//! rev. 2.7 (333369-009) §8.2.2. These are transcription pins,
//! not silicon tests: they fail if a future edit drifts an
//! address or bit away from the datasheet value recorded here.
//! No register value in this file is invented; each literal is
//! the datasheet offset/field for the named register.

#![cfg(target_arch = "x86_64")]

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{dcb, fcoe, vmdq, wol};

fn smoke_ixgbe_dcb_registers_datasheet_grounded() -> TestResult {
    // 82599 rev. 3.4 Table 8-2 (DCB + flow-control blocks).
    let addrs = [
        (dcb::REG_MTQC, 0x08120),
        (dcb::REG_RTTDCS, 0x04900),
        (dcb::REG_SECTXMINIFG, 0x08810),
        (dcb::REG_RXPBSIZE_BASE, 0x03C00),
        (dcb::REG_TXPBSIZE_BASE, 0x0CC00),
        (dcb::REG_TXPBTHRESH_BASE, 0x04950),
        (dcb::REG_RTRPCS, 0x02430),
        (dcb::REG_RTRUP2TC, 0x03020),
        (dcb::REG_RTRPT4C_BASE, 0x02140),
        (dcb::REG_RTTDQSEL, 0x04904),
        (dcb::REG_RTTDT1C, 0x04908),
        (dcb::REG_RTTDT2C_BASE, 0x04910),
        (dcb::REG_RTTPCS, 0x0CD00),
        (dcb::REG_RTTUP2TC, 0x0C800),
        (dcb::REG_RTTPT2C_BASE, 0x0CD20),
        (dcb::REG_FCCFG, 0x03D00),
        (dcb::REG_MFLCN, 0x04294),
        (dcb::REG_FCRTL_BASE, 0x03220),
        (dcb::REG_RQSMR_BASE, 0x02300),
    ];
    if addrs.iter().any(|(got, want)| got != want) {
        return TestResult::Fail("DCB register address drifted from 82599 datasheet");
    }
    // Arbiter bits: datasheet field tables, agreeing with Linux
    // ixgbe_dcb_82599.h.
    if dcb::RTTDCS_TDPAC != 0x1
        || dcb::RTTDCS_TDRM != 0x10
        || dcb::RTTDCS_ARBDIS != 0x40
        || dcb::RTRPCS_RRM != 0x2
        || dcb::RTRPCS_RAC != 0x4
        || dcb::RTRPCS_ARBDIS != 0x40
        || dcb::RTTPCS_TPPAC != 0x20
        || dcb::RTTPCS_ARBDIS != 0x40
        || dcb::RTTPCS_TPRM != 0x100
        || dcb::SECTX_DCB != 0x1F00
    {
        return TestResult::Fail("DCB arbiter bit drifted from datasheet/Linux");
    }
    TestResult::Pass
}
kernel_test_in!("ixgbe", smoke_ixgbe_dcb_registers_datasheet_grounded);

fn smoke_ixgbe_fcoe_registers_datasheet_grounded() -> TestResult {
    // 82599 rev. 3.4 Table 8-2 FCoE block; X550 rev. 2.7
    // §8.2.2.14 for the direct-DDP path and FCRETA depth.
    let addrs = [
        (fcoe::REG_ETQF_BASE, 0x05128),
        (fcoe::REG_ETQS_BASE, 0x0EC00),
        (fcoe::REG_FCRXCTRL, 0x05100),
        (fcoe::REG_FCRECTL, 0x0ED00),
        (fcoe::REG_FCRETA_BASE, 0x0ED10),
        (fcoe::REG_FCPTRL, 0x02410),
        (fcoe::REG_FCPTRH, 0x02414),
        (fcoe::REG_FCBUFF, 0x02418),
        (fcoe::REG_FCDMARW, 0x02420),
        (fcoe::REG_FCFLT, 0x05108),
        (fcoe::REG_FCPARAM, 0x051D8),
        (fcoe::REG_FCFLTRW, 0x05110),
        (fcoe::REG_FCDDC_BASE, 0x20000),
    ];
    if addrs.iter().any(|(got, want)| got != want) {
        return TestResult::Fail("FCoE register address drifted from datasheet");
    }
    if fcoe::FCRETA_SIZE != 8 || fcoe::FCRETA_SIZE_X550 != 32 || fcoe::DDP_MAX_X550 != 2048 {
        return TestResult::Fail("FCoE table depth drifted from datasheet");
    }
    TestResult::Pass
}
kernel_test_in!("ixgbe", smoke_ixgbe_fcoe_registers_datasheet_grounded);

fn smoke_ixgbe_vmdq_registers_datasheet_grounded() -> TestResult {
    // 82599 rev. 3.4 §8.2.3.27 Virtualization PF Registers.
    let addrs = [
        (vmdq::REG_MTQC, 0x08120),
        (vmdq::REG_RTTDCS, 0x04900),
        (vmdq::REG_VT_CTL, 0x051B0),
        (vmdq::REG_PFDTXGSWC, 0x08220),
        (vmdq::REG_QDE, 0x02F04),
        (vmdq::REG_MAXFRS, 0x04268),
        (vmdq::REG_MTA_BASE, 0x05200),
    ];
    if addrs.iter().any(|(got, want)| got != want) {
        return TestResult::Fail("VMDq register address drifted from 82599 datasheet");
    }
    // PFVTCTL fields: VT_Ena 0, DEF_PL 12:7, Dis_Def_Pool 29,
    // Rpl_En 30. PFMailbox: Sts 0, Ack 1, PFU 3. PFQDE: QDE 0,
    // WE 16. PFVMVIR VLANA 31:30 (01 default, 10 never).
    if vmdq::VT_CTL_VT_ENABLE != 1 << 0
        || vmdq::VT_CTL_POOL_SHIFT != 7
        || vmdq::VT_CTL_POOL_MASK != 0x3F << 7
        || vmdq::VT_CTL_DIS_DEFPL != 1 << 29
        || vmdq::VT_CTL_REPLEN != 1 << 30
        || vmdq::PFMAILBOX_STS != 1 << 0
        || vmdq::PFMAILBOX_ACK != 1 << 1
        || vmdq::PFMAILBOX_PFU != 1 << 3
        || vmdq::QDE_ENABLE != 1 << 0
        || vmdq::QDE_WRITE != 1 << 16
        || vmdq::PFDTXGSWC_VT_LBEN != 1 << 0
        || vmdq::VMVIR_VLANA_DEFAULT != 1 << 30
        || vmdq::VMVIR_VLANA_NEVER != 2 << 30
        || vmdq::VLVF_VIEN != 1 << 31
    {
        return TestResult::Fail("VMDq bit field drifted from 82599 datasheet");
    }
    TestResult::Pass
}
kernel_test_in!("ixgbe", smoke_ixgbe_vmdq_registers_datasheet_grounded);

fn smoke_ixgbe_wol_registers_datasheet_grounded() -> TestResult {
    // 82599 rev. 3.4 §8.2.3.24; X550 rev. 2.7 §8.2.2.18.1/.2
    // (WUC 0x00005800, WUFC 0x00005808 — same offsets).
    let addrs = [
        (wol::REG_WUC, 0x05800),
        (wol::REG_WUFC, 0x05808),
        (wol::REG_WUS, 0x05810),
        (wol::REG_IPAV, 0x05838),
        (wol::REG_IP4AT_BASE, 0x05840),
        (wol::REG_IP6AT_BASE, 0x05880),
    ];
    if addrs.iter().any(|(got, want)| got != want) {
        return TestResult::Fail("WoL register address drifted from datasheet");
    }
    if wol::WUC_PME_EN != 1 << 1
        || wol::WUC_PME_STATUS != 1 << 2
        || wol::WUFC_LNKC != 1 << 0
        || wol::WUFC_MAG != 1 << 1
        || wol::WUFC_EX != 1 << 2
        || wol::WUFC_MC != 1 << 3
        || wol::WUFC_BC != 1 << 4
        || wol::WUFC_ARP != 1 << 5
        || wol::WUFC_IPV4 != 1 << 6
        || wol::WUFC_IPV6 != 1 << 7
        || wol::IPAV_V60 != 1 << 16
    {
        return TestResult::Fail("WoL bit field drifted from datasheet");
    }
    TestResult::Pass
}
kernel_test_in!("ixgbe", smoke_ixgbe_wol_registers_datasheet_grounded);

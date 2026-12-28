// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/realtek/. See LICENSES.md.

//! RTL8127 driver smokes.
//!
//! Covers the pieces that are pure data or pure decode and therefore
//! checkable without hardware: the PCI match table, the VER_80 XID
//! decode, descriptor layout, PHYStatus decode, and the structural
//! shape of the transcribed PHY-config table.

#![cfg(target_arch = "x86_64")]

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{
    build_rx_desc, build_tx_desc, cr_reset_value, decode_mac, decode_xid, firmware_name_for_xid,
    mac_is_invalid, mac_version_from_xid, name_for, phy_config_table_is_well_formed,
    rss_fill_opts1, rss_rearm_opts1, rss_rx_csum, rx_queue_base_reg, select_msix_count,
    select_rss_queues, MacVersion, PhyConfigKind, PhyStatus, RxCsumResult, TxDesc,
    COALESCE_BLOCK_END_8127, COALESCE_BLOCK_START, CR_RST, FIRMWARE_8127A_1, INT32_LINKCHG,
    INT32_ROK, INT32_TOK, PHYSTAT_1000BPSF, PHYSTAT_FULLDUP, PHYSTAT_LINKSTS, PHY_CONFIG_TABLE,
    PHY_CONFIG_TABLE_LEN, REG_IMR_8125, REG_INT_CFG0_8125, REG_INT_CFG1_8125, REG_ISR_8125,
    REG_RDSAR, REG_RDSAR_Q1_LOW, REG_TPPOLL_8125, RING_LEN, RSS_RX_TCPFAIL, RSS_RX_TCPT,
    RSS_RX_UDPFAIL, RSS_RX_UDPT, RTL_DEV_8127, RTL_VENDOR, RXD_EOR, RXD_LEN_MASK, RXD_LS, RXD_OWN,
    RX_BUF_LEN, RX_FETCH_DFLT_8125, RX_PAUSE_SLOT_ON, TPPOLL_8125_NPQ, TXD_EOR, TXD_FS, TXD_LS,
    TXD_OWN,
};

// ── PCI match table ──────────────────────────────────────────────────

fn smoke_rtl8127_pci_match_table() -> TestResult {
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    super::register_pci_driver();
    let registered = registered_pci_drivers();
    let matched = registered.iter().any(|m| {
        matches!(m.kind, MatchKind::VendorDevice {
            vendor: RTL_VENDOR, device,
        } if device == RTL_DEV_8127)
    });
    if !matched {
        return TestResult::Fail("rtl8127 PCI match table missing 10ec:8127");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_pci_match_table);

fn smoke_rtl8127_name_for_known_ids() -> TestResult {
    if name_for(RTL_DEV_8127) != "rtl8127" {
        return TestResult::Fail("rtl8127 name wrong");
    }
    if name_for(0xFFFF) != "rtl8127" {
        return TestResult::Fail("default name wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_name_for_known_ids);

// ── MAC version (VER_80) ─────────────────────────────────────────────

fn smoke_rtl8127_mac_version_ver80() -> TestResult {
    // Linux rtl_chip_infos[]:
    //   { 0x7cf, 0x6c9, RTL_GIGA_MAC_VER_80, "RTL8127A", FIRMWARE_8127A_1 }
    let xid = decode_xid(0x6c9u32 << 20);
    if xid != 0x6c9 {
        return TestResult::Fail("decode_xid mangled 0x6c9");
    }
    if mac_version_from_xid(xid) != MacVersion::Ver80 {
        return TestResult::Fail("XID 0x6c9 did not decode to Ver80");
    }
    // An XID outside the table stays Unknown rather than silently
    // claiming VER_80.
    match mac_version_from_xid(0x649) {
        MacVersion::Unknown(0x649) => {}
        _ => return TestResult::Fail("RTL8126A XID misclassified as RTL8127A"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_mac_version_ver80);

fn smoke_rtl8127_firmware_name() -> TestResult {
    if firmware_name_for_xid(0x6c9) != FIRMWARE_8127A_1 {
        return TestResult::Fail("firmware name for 0x6c9 wrong");
    }
    if FIRMWARE_8127A_1 != "rtl_nic/rtl8127a-1.fw" {
        return TestResult::Fail("FIRMWARE_8127A_1 does not match Linux");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_firmware_name);

// ── Register-offset floor shared with the 8125 family ────────────────

fn smoke_rtl8127_register_floor_matches_8125() -> TestResult {
    // The RTL8127 inherits the 8125 register map unchanged; these are
    // the offsets `rtl_hw_start_8125_common` touches.
    if REG_INT_CFG0_8125 != 0x34 {
        return TestResult::Fail("INT_CFG0_8125 offset wrong");
    }
    if REG_IMR_8125 != 0x38 || REG_ISR_8125 != 0x3C {
        return TestResult::Fail("IntrMask/IntrStatus offsets wrong");
    }
    if REG_INT_CFG1_8125 != 0x7A {
        return TestResult::Fail("INT_CFG1_8125 offset wrong");
    }
    if REG_TPPOLL_8125 != 0x90 || TPPOLL_8125_NPQ != 1 {
        return TestResult::Fail("TxPoll doorbell wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8127",
    smoke_rtl8127_register_floor_matches_8125
);

fn smoke_rtl8127_coalesce_block_is_ver80_width() -> TestResult {
    // VER_63 / VER_70 clear 0xa00..0xa80; VER_80 clears the full
    // 0xa00..0xb00. Getting this wrong leaves half the coalescing
    // block live on the RTL8127.
    if COALESCE_BLOCK_START != 0xa00 {
        return TestResult::Fail("coalesce block start wrong");
    }
    if COALESCE_BLOCK_END_8127 != 0xb00 {
        return TestResult::Fail("coalesce block end is not the VER_80 width");
    }
    if (COALESCE_BLOCK_END_8127 - COALESCE_BLOCK_START) % 4 != 0 {
        return TestResult::Fail("coalesce block is not a whole number of dwords");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8127",
    smoke_rtl8127_coalesce_block_is_ver80_width
);

fn smoke_rtl8127_rxcfg_has_pause_slot_on() -> TestResult {
    // `rtl_init_rxcfg` VER_63..VER_LAST arm.
    if RX_FETCH_DFLT_8125 != 8 << 27 {
        return TestResult::Fail("RX_FETCH_DFLT_8125 wrong");
    }
    if RX_PAUSE_SLOT_ON != 1 << 11 {
        return TestResult::Fail("RX_PAUSE_SLOT_ON wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_rxcfg_has_pause_slot_on);

// ── Descriptor layout ────────────────────────────────────────────────

fn smoke_rtl8127_descriptor_layout() -> TestResult {
    if core::mem::size_of::<TxDesc>() != 16 {
        return TestResult::Fail("TxDesc is not 16 bytes");
    }
    let tx = build_tx_desc(0, 0x1234_5678_9ABC_D000, 64);
    if tx.flags_len & (TXD_OWN | TXD_FS | TXD_LS) != (TXD_OWN | TXD_FS | TXD_LS) {
        return TestResult::Fail("TX descriptor missing OWN/FS/LS");
    }
    if tx.flags_len & TXD_EOR != 0 {
        return TestResult::Fail("non-wrap TX slot must not set EOR");
    }
    if tx.addr_lo != 0x9ABC_D000 || tx.addr_hi != 0x1234_5678 {
        return TestResult::Fail("TX descriptor address split wrong");
    }
    let tx_last = build_tx_desc(RING_LEN - 1, 0, 64);
    if tx_last.flags_len & TXD_EOR == 0 {
        return TestResult::Fail("wrap TX slot must set EOR");
    }

    let rx = build_rx_desc(0, 0xDEAD_0000, RX_BUF_LEN as u32);
    if rx.flags_len & RXD_OWN == 0 {
        return TestResult::Fail("fresh RX descriptor must be NIC-owned");
    }
    if rx.flags_len & RXD_LEN_MASK != RX_BUF_LEN as u32 {
        return TestResult::Fail("RX descriptor buffer size wrong");
    }
    let rx_last = build_rx_desc(RING_LEN - 1, 0, RX_BUF_LEN as u32);
    if rx_last.flags_len & RXD_EOR == 0 {
        return TestResult::Fail("wrap RX slot must set EOR");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_descriptor_layout);

// ── PHYStatus decode ─────────────────────────────────────────────────

fn smoke_rtl8127_phy_status_decode() -> TestResult {
    let down = PhyStatus::parse(0);
    if down.link_up || down.speed_label() != "down" {
        return TestResult::Fail("zero PHYStatus should read as down");
    }
    let up_1g = PhyStatus::parse(PHYSTAT_LINKSTS | PHYSTAT_FULLDUP | PHYSTAT_1000BPSF);
    if !up_1g.link_up || !up_1g.full_duplex || !up_1g.speed_1000m_or_above {
        return TestResult::Fail("1G full-duplex PHYStatus decoded wrong");
    }
    // The register carries no 10G bit — the label must not claim one.
    if up_1g.speed_label() != ">=1G" {
        return TestResult::Fail("speed_label invented a rate the register cannot report");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_phy_status_decode);

// ── MAC helpers ──────────────────────────────────────────────────────

fn smoke_rtl8127_mac_helpers() -> TestResult {
    if cr_reset_value() != CR_RST {
        return TestResult::Fail("cr_reset_value wrong");
    }
    if decode_mac(&[1, 2, 3, 4, 5]).is_some() {
        return TestResult::Fail("decode_mac accepted a short slice");
    }
    match decode_mac(&[0x2C, 0xEA, 0xFC, 0xC7, 0xAC, 0x9A]) {
        Some(m) => {
            if m != [0x2C, 0xEA, 0xFC, 0xC7, 0xAC, 0x9A] {
                return TestResult::Fail("decode_mac mangled the address");
            }
        }
        None => return TestResult::Fail("decode_mac rejected a 6-byte slice"),
    }
    if !mac_is_invalid([0; 6]) || !mac_is_invalid([0xFF; 6]) {
        return TestResult::Fail("all-zero / all-FF must be invalid");
    }
    if mac_is_invalid([0x2C, 0xEA, 0xFC, 0xC7, 0xAC, 0x9A]) {
        return TestResult::Fail("a real MAC was rejected");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_mac_helpers);

// ── PHY-config table shape ───────────────────────────────────────────

fn smoke_rtl8127_phy_config_table_shape() -> TestResult {
    // The transcription of `rtl8127a_1_hw_phy_config` is long; assert
    // it is non-trivial and structurally consistent rather than
    // re-listing 130+ register writes here.
    if PHY_CONFIG_TABLE_LEN != PHY_CONFIG_TABLE.len() {
        return TestResult::Fail("PHY_CONFIG_TABLE_LEN out of sync");
    }
    if PHY_CONFIG_TABLE_LEN < 100 {
        return TestResult::Fail("PHY config table looks truncated");
    }
    if !phy_config_table_is_well_formed() {
        return TestResult::Fail("a PHY config entry uses the wrong register for its kind");
    }
    // The first entry must be rtl8168g_enable_gphy_10m, which is the
    // first thing the Linux function does after applying firmware.
    let first = PHY_CONFIG_TABLE[0];
    if first.kind != PhyConfigKind::ModifyPaged
        || first.page != 0x0a44
        || first.reg != 0x11
        || first.val != 1 << 11
    {
        return TestResult::Fail("first PHY entry is not enable_gphy_10m");
    }
    // The last three entries are rtl8125_common_config_eee_phy.
    let tail = &PHY_CONFIG_TABLE[PHY_CONFIG_TABLE_LEN - 3..];
    let expect = [(0x0a6du16, 0x14u16), (0x0a42, 0x14), (0x0a4a, 0x11)];
    for (e, (page, reg)) in tail.iter().zip(expect.iter()) {
        if e.page != *page || e.reg != *reg || e.kind != PhyConfigKind::ModifyPaged {
            return TestResult::Fail("PHY config table does not end with the EEE clears");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_phy_config_table_shape);

// ── IRQ mask ─────────────────────────────────────────────────────────

fn smoke_rtl8127_irq_mask_bits() -> TestResult {
    if INT32_ROK != 1 << 0 || INT32_TOK != 1 << 2 || INT32_LINKCHG != 1 << 5 {
        return TestResult::Fail("32-bit IMR/ISR bit positions wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_irq_mask_bits);

// ── PHY: OCP addressing ──────────────────────────────────────────────

fn smoke_rtl8127_ocp_address_validation() -> TestResult {
    use super::phy::ocp_addr_ok;
    // GPHY_OCP packs the address at bit 15, so an odd address or one
    // above 16 bits would corrupt the transaction. Linux's
    // rtl_ocp_reg_failure rejects exactly `reg & 0xffff0001`.
    if !ocp_addr_ok(0xB87C) || !ocp_addr_ok(0) || !ocp_addr_ok(0xFFFE) {
        return TestResult::Fail("a valid even address was rejected");
    }
    if ocp_addr_ok(0xB87D) {
        return TestResult::Fail("an odd address was accepted");
    }
    if ocp_addr_ok(0x1_0000) {
        return TestResult::Fail("an address above 16 bits was accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_ocp_address_validation);

fn smoke_rtl8127_paged_address_translation() -> TestResult {
    use super::phy::{PhyAccess, OCP_STD_PHY_BASE};
    // phy_modify_paged(0x0bf3, 0x14, ...) -> ocp_base 0xbf30,
    // register rebased by 0x10 and doubled: 0xbf30 + 4*2 = 0xbf38.
    match PhyAccess::paged_addr(0x0BF3, 0x14) {
        Ok(0xBF38) => {}
        other => {
            let _ = other;
            return TestResult::Fail("paged address translation wrong");
        }
    }
    // r8168g_phy_param's selector: page 0x0a43 reg 0x13 -> 0xa436.
    match PhyAccess::paged_addr(0x0A43, 0x13) {
        Ok(0xA436) => {}
        _ => return TestResult::Fail("r8168g param selector address wrong"),
    }
    // ...and its data register 0x14 -> 0xa438.
    match PhyAccess::paged_addr(0x0A43, 0x14) {
        Ok(0xA438) => {}
        _ => return TestResult::Fail("r8168g param data address wrong"),
    }
    // Page 0 is the asymmetric case: OCP_STD_PHY_BASE with the
    // register *not* rebased. Applying the -0x10 here would shift
    // every page-0 access by 0x20 bytes.
    match PhyAccess::paged_addr(0, 0x04) {
        Ok(a) if a == OCP_STD_PHY_BASE as u32 + 8 => {}
        _ => return TestResult::Fail("page 0 must not rebase the register"),
    }
    // A paged access below the vendor window has no valid address.
    if PhyAccess::paged_addr(0x0A43, 0x04).is_ok() {
        return TestResult::Fail("a paged register below 0x10 was accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8127",
    smoke_rtl8127_paged_address_translation
);

fn smoke_rtl8127_every_table_entry_has_an_address() -> TestResult {
    use super::phy::{
        ocp_addr_ok, PhyAccess, R8168G_PARAM_PAGE, RTL8125_PARAM_DATA_ADDR, RTL8125_PARAM_SEL_ADDR,
    };
    use super::{PhyConfigKind, PHY_CONFIG_TABLE};
    // Every one of the 134 transcribed entries must translate to a
    // legal OCP address. An entry that does not would abort the whole
    // table part-way, leaving the PHY half-configured.
    for e in PHY_CONFIG_TABLE.iter().copied() {
        let addr = match e.kind {
            PhyConfigKind::ModifyPaged | PhyConfigKind::WritePaged => {
                match PhyAccess::paged_addr(e.page, e.reg) {
                    Ok(a) => a,
                    Err(_) => return TestResult::Fail("a paged entry has no valid address"),
                }
            }
            PhyConfigKind::R8168gParam => match PhyAccess::paged_addr(R8168G_PARAM_PAGE, e.reg) {
                Ok(a) => a,
                Err(_) => return TestResult::Fail("an r8168g param entry has no valid address"),
            },
            PhyConfigKind::Rtl8125Param => {
                if e.reg as u32 != RTL8125_PARAM_DATA_ADDR {
                    return TestResult::Fail("an rtl8125 param entry names the wrong MMD register");
                }
                e.reg as u32
            }
        };
        if !ocp_addr_ok(addr) {
            return TestResult::Fail("a table entry translates to an illegal OCP address");
        }
    }
    if !ocp_addr_ok(RTL8125_PARAM_SEL_ADDR) || !ocp_addr_ok(RTL8125_PARAM_DATA_ADDR) {
        return TestResult::Fail("the MMD VEND2 selector/data addresses are illegal");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8127",
    smoke_rtl8127_every_table_entry_has_an_address
);

// ── PHY: firmware container ──────────────────────────────────────────

/// Build a magic==0 container around `code`, with the trailing
/// checksum byte chosen so the whole file sums to zero.
fn build_fw_container(code: &[u32]) -> alloc::vec::Vec<u8> {
    use super::phy::{FW_INFO_BYTES, FW_INFO_LEN_OFF, FW_INFO_START_OFF};
    let mut v = alloc::vec![0u8; FW_INFO_BYTES];
    v[FW_INFO_START_OFF..FW_INFO_START_OFF + 4]
        .copy_from_slice(&(FW_INFO_BYTES as u32).to_le_bytes());
    v[FW_INFO_LEN_OFF..FW_INFO_LEN_OFF + 4].copy_from_slice(&(code.len() as u32).to_le_bytes());
    for w in code {
        v.extend_from_slice(&w.to_le_bytes());
    }
    // The last header byte is the checksum; pick it so the file sums
    // to zero mod 256.
    let sum = v.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    v[FW_INFO_BYTES - 1] = v[FW_INFO_BYTES - 1].wrapping_sub(sum);
    v
}

fn smoke_rtl8127_firmware_container_parse() -> TestResult {
    use super::phy::parse_firmware;
    let code = [0x8000_1234u32, 0xE000_000A, 0x0000_0000];

    // Header form: magic 0, checksum must balance.
    let blob = build_fw_container(&code);
    match parse_firmware(&blob) {
        Ok(c) if c == code => {}
        _ => return TestResult::Fail("header-form container did not parse"),
    }
    // Corrupt one payload byte: the checksum must catch it.
    let mut bad = build_fw_container(&code);
    let n = bad.len();
    bad[n - 1] ^= 0xFF;
    if parse_firmware(&bad).is_ok() {
        return TestResult::Fail("a corrupt container passed the checksum");
    }

    // Bare form: non-zero magic means the file is just opcodes.
    let mut bare = alloc::vec::Vec::new();
    for w in &code {
        bare.extend_from_slice(&w.to_le_bytes());
    }
    match parse_firmware(&bare) {
        Ok(c) if c == code => {}
        _ => return TestResult::Fail("bare opcode array did not parse"),
    }
    // ...and it must be a whole number of opcodes.
    if parse_firmware(&bare[..bare.len() - 1]).is_ok() {
        return TestResult::Fail("a misaligned bare array was accepted");
    }
    // Too short to hold even one opcode.
    if parse_firmware(&[0u8; 3]).is_ok() {
        return TestResult::Fail("a 3-byte file was accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8127",
    smoke_rtl8127_firmware_container_parse
);

fn smoke_rtl8127_firmware_opcode_decode() -> TestResult {
    use super::phy::{decode_action, PHY_DELAY_MS, PHY_WRITE};
    // opcode in 31:28, regno in 27:16, data in 15:0.
    let (op, regno, data) = decode_action(0x8123_4567);
    if op != PHY_WRITE {
        return TestResult::Fail("opcode nibble decoded wrong");
    }
    if regno != 0x123 {
        return TestResult::Fail("regno is bits 27:16");
    }
    if data != 0x4567 {
        return TestResult::Fail("data is bits 15:0");
    }
    let (op, _, ms) = decode_action(0xE000_0064);
    if op != PHY_DELAY_MS || ms != 100 {
        return TestResult::Fail("delay opcode decoded wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_firmware_opcode_decode);

fn smoke_rtl8127_firmware_validation_rejects_bad_jumps() -> TestResult {
    use super::phy::validate_firmware;
    // A straight-line program is fine.
    if validate_firmware(&[0x8000_0001, 0x8000_0002]).is_err() {
        return TestResult::Fail("a straight-line program was rejected");
    }
    // PHY_SKIPN past the end would run off the slice.
    if validate_firmware(&[0xD004_0000, 0x8000_0001]).is_ok() {
        return TestResult::Fail("a forward jump past the end was accepted");
    }
    // PHY_BJMPN further back than the current index.
    if validate_firmware(&[0x3004_0000]).is_ok() {
        return TestResult::Fail("a backward jump before the start was accepted");
    }
    // PHY_READCOUNT_EQ_SKIP needs two more opcodes after it.
    if validate_firmware(&[0x9000_0000, 0x8000_0001]).is_ok() {
        return TestResult::Fail("readcount-skip without room was accepted");
    }
    // PHY_MDIO_CHG only takes 0 or 1.
    if validate_firmware(&[0x4000_0002]).is_ok() {
        return TestResult::Fail("an out-of-range MDIO_CHG operand was accepted");
    }
    if validate_firmware(&[0x4000_0001]).is_err() {
        return TestResult::Fail("a valid MDIO_CHG was rejected");
    }
    // An opcode outside the known set.
    if validate_firmware(&[0x5000_0000]).is_ok() {
        return TestResult::Fail("an unknown opcode was accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8127",
    smoke_rtl8127_firmware_validation_rejects_bad_jumps
);

fn smoke_rtl8127_firmware_delay_is_capped() -> TestResult {
    use super::phy::MAX_FIRMWARE_DELAY_MS;
    // PHY_DELAY_MS takes a 16-bit operand, so a corrupt blob could
    // ask for 65 seconds and hang boot inside a spin loop.
    if MAX_FIRMWARE_DELAY_MS == 0 || MAX_FIRMWARE_DELAY_MS > 1000 {
        return TestResult::Fail("firmware delay cap is not a sane bound");
    }
    if MAX_FIRMWARE_DELAY_MS >= u16::MAX as u64 {
        return TestResult::Fail("the cap does not actually bound the operand");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8127",
    smoke_rtl8127_firmware_delay_is_capped
);

// ── RSS multi-ring datapath ──────────────────────────────────────────
// Fixture coverage for the pieces the multi-ring bring-up programs
// without hardware: queue-count selection, per-queue descriptor
// bases, MSI-X vector-count selection, RSS-format checksum decode,
// RSS descriptor fill/rearm words, and the indirection routing
// model (hash key/table programming itself is covered by the
// shared `smoke_features_rss_ver80` fixture).

fn smoke_rtl8127_rss_queue_count_selection() -> TestResult {
    // Linux's rule: rounddown_pow2(min(cpus, 8)), minimum 1.
    let cases: [(u32, usize); 11] = [
        (0, 1),
        (1, 1),
        (2, 2),
        (3, 2),
        (4, 4),
        (5, 4),
        (7, 4),
        (8, 8),
        (9, 8),
        (16, 8),
        (64, 8),
    ];
    for (cpus, want) in cases {
        let got = select_rss_queues(cpus);
        if got != want {
            return TestResult::Fail("rss queue count wrong for cpu count");
        }
        if !(1..=8).contains(&got) || got & (got - 1) != 0 {
            return TestResult::Fail("rss queue count not a power of two in [1, 8]");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8127",
    smoke_rtl8127_rss_queue_count_selection
);

fn smoke_rtl8127_rss_queue_base_regs() -> TestResult {
    if rx_queue_base_reg(0) != REG_RDSAR {
        return TestResult::Fail("queue 0 base is not REG_RDSAR");
    }
    if REG_RDSAR != 0xE4 {
        return TestResult::Fail("REG_RDSAR is not 0xE4");
    }
    if rx_queue_base_reg(1) != REG_RDSAR_Q1_LOW {
        return TestResult::Fail("queue 1 base is not RDSAR_Q1_LOW");
    }
    if REG_RDSAR_Q1_LOW != 0x4000 {
        return TestResult::Fail("RDSAR_Q1_LOW is not 0x4000");
    }
    // Stride 8 (one 64-bit lo+hi pair per queue), strictly
    // increasing, all distinct.
    let mut prev = rx_queue_base_reg(0);
    for q in 1..8 {
        let base = rx_queue_base_reg(q);
        if base != REG_RDSAR_Q1_LOW + ((q - 1) as u64) * 8 {
            return TestResult::Fail("queue base stride is not 8");
        }
        if base <= prev {
            return TestResult::Fail("queue bases are not strictly increasing");
        }
        prev = base;
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_rss_queue_base_regs);

fn smoke_rtl8127_rss_msix_count() -> TestResult {
    // (table size, want) -> request; 0 means "no MSI-X".
    let cases: [(u16, u16, u16); 6] = [
        (0, 30, 0),
        (32, 30, 30),
        (4, 30, 4),
        (1, 1, 1),
        (32, 1, 1),
        (2, 30, 2),
    ];
    for (size, want, expect) in cases {
        if select_msix_count(size, want) != expect {
            return TestResult::Fail("msix vector count selection wrong");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_rss_msix_count);

fn smoke_rtl8127_rss_csum_decode() -> TestResult {
    let cases: [(u32, RxCsumResult); 9] = [
        (RSS_RX_TCPT, RxCsumResult::Ok),
        (RSS_RX_UDPT, RxCsumResult::Ok),
        (RSS_RX_TCPFAIL, RxCsumResult::Fail),
        (RSS_RX_UDPFAIL, RxCsumResult::Fail),
        (0, RxCsumResult::None),
        (RSS_RX_TCPT | RSS_RX_TCPFAIL, RxCsumResult::Fail),
        (RSS_RX_UDPT | RSS_RX_UDPFAIL, RxCsumResult::Fail),
        // OK takes precedence over an unrelated Fail bit.
        (RSS_RX_TCPT | RSS_RX_UDPFAIL, RxCsumResult::Ok),
        (RSS_RX_UDPT | RSS_RX_TCPFAIL, RxCsumResult::Ok),
    ];
    for (opts1, want) in cases {
        if rss_rx_csum(opts1) != want {
            return TestResult::Fail("rss csum decode wrong");
        }
    }
    // Length/status bits do not disturb the decode.
    if rss_rx_csum(RSS_RX_TCPT | RXD_LS | 0x40) != RxCsumResult::Ok {
        return TestResult::Fail("rss csum decode disturbed by LS/len bits");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_rss_csum_decode);

fn smoke_rtl8127_rss_rearm_words() -> TestResult {
    let bufsize = (RX_BUF_LEN as u32) & RXD_LEN_MASK;
    if rss_fill_opts1(0) != RXD_OWN | bufsize {
        return TestResult::Fail("rss fill word for slot 0 wrong");
    }
    if rss_fill_opts1(RING_LEN - 1) != RXD_OWN | RXD_EOR | bufsize {
        return TestResult::Fail("rss fill word for wrap slot missing EOR");
    }
    // Rearm preserves EOR from the descriptor being rearmed
    // (Linux's `mark_to_asic` RSS branch) and drops it when the
    // rearmed descriptor had none.
    if rss_rearm_opts1(RXD_EOR | bufsize) != RXD_OWN | RXD_EOR | bufsize {
        return TestResult::Fail("rss rearm did not preserve EOR");
    }
    if rss_rearm_opts1(bufsize) != RXD_OWN | bufsize {
        return TestResult::Fail("rss rearm invented EOR");
    }
    // A stale OWN bit in the rearmed word is idempotent (OR).
    if rss_rearm_opts1(RXD_OWN | RXD_EOR | bufsize) != RXD_OWN | RXD_EOR | bufsize {
        return TestResult::Fail("rss rearm not idempotent over OWN");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_rss_rearm_words);

/// Minimal Ethernet + IPv4 + TCP frame for the routing model:
/// 14-byte Ethernet header (ethertype 0x0800), 20-byte IPv4
/// header (proto TCP, unfragmented), 4-byte TCP ports.
fn rss_test_frame(src_port: u16, dst_port: u16) -> alloc::vec::Vec<u8> {
    let mut f = alloc::vec![0u8; 38];
    // Ethertype IPv4.
    f[12] = 0x08;
    f[13] = 0x00;
    // IPv4: version/IHL, proto TCP at +9, src/dst at +12/+16.
    f[14] = 0x45;
    f[14 + 9] = 6;
    f[14 + 12] = 10;
    f[14 + 13] = 0;
    f[14 + 14] = 0;
    f[14 + 15] = 1;
    f[14 + 16] = 10;
    f[14 + 17] = 0;
    f[14 + 18] = 0;
    f[14 + 19] = 2;
    // TCP ports at l4 = 14 + 20.
    f[34] = (src_port >> 8) as u8;
    f[35] = (src_port & 0xff) as u8;
    f[36] = (dst_port >> 8) as u8;
    f[37] = (dst_port & 0xff) as u8;
    f
}

fn smoke_rtl8127_rss_routing_properties() -> TestResult {
    use narf_net::rss::RssConfig;
    let config = RssConfig::standard(4, crate::features::RSS_INDIR_ENTRIES);
    // Balanced indirection: 128 entries, every queue exactly 32.
    if config.indirection.len() != 128 {
        return TestResult::Fail("rss indirection table is not 128 entries");
    }
    let mut counts = [0usize; 4];
    for q in &config.indirection {
        if (*q as usize) >= 4 {
            return TestResult::Fail("rss indirection entry out of queue range");
        }
        counts[*q as usize] += 1;
    }
    if counts != [32, 32, 32, 32] {
        return TestResult::Fail("rss indirection is not balanced over 4 queues");
    }
    // Deterministic: the same flow always lands on the same queue.
    let frame = rss_test_frame(12345, 80);
    let q0 = config.rx_queue(&frame);
    if config.rx_queue(&frame) != q0 {
        return TestResult::Fail("rss routing is not deterministic");
    }
    // Non-IP frames land on queue 0.
    if config.rx_queue(&[]) != 0 {
        return TestResult::Fail("empty frame did not land on queue 0");
    }
    let mut arp = alloc::vec![0u8; 14];
    arp[12] = 0x08;
    arp[13] = 0x06;
    if config.rx_queue(&arp) != 0 {
        return TestResult::Fail("non-IP frame did not land on queue 0");
    }
    // Distribution: sweeping destination ports must spread
    // across queues (not all queue 0) and stay in range.
    let mut seen = [false; 4];
    for port in 0..128u16 {
        let q = config.rx_queue(&rss_test_frame(12345, port));
        if q >= 4 {
            return TestResult::Fail("rss routing out of queue range");
        }
        seen[q] = true;
    }
    if seen.iter().filter(|s| **s).count() < 2 {
        return TestResult::Fail("rss routing did not spread across queues");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_rss_routing_properties);

// ── Runtime MTU switch (#1276) ───────────────────────────────────────

fn smoke_rtl8127_mtu_switch() -> TestResult {
    use crate::features::{
        apply_eee_txidle, apply_jumbo_config, eee_txidle_timer, mtu_transition, RegLog,
        REG_CONFIG3, REG_CONFIG4, REG_EEE_TXIDLE_TIMER_8125,
    };

    // Version map: XID 0x6c9 is VER_80 (16K class); anything else
    // is unknown (fail-closed 9K ceiling).
    if mac_version_from_xid(0x6c9) != MacVersion::Ver80 {
        return TestResult::Fail("RTL8127A XID must decode to VER_80");
    }
    if MacVersion::Ver80.version_number() != Some(80)
        || MacVersion::Unknown(0x999).version_number().is_some()
    {
        return TestResult::Fail("MacVersion::version_number drifted");
    }
    // Range: floor 68, ceiling = 16K max.
    if mtu_transition(Some(80), 67).is_ok() {
        return TestResult::Fail("MTU 67 accepted below the 68 floor");
    }
    if mtu_transition(Some(80), 68).is_err() {
        return TestResult::Fail("MTU 68 rejected");
    }
    if mtu_transition(Some(80), 16 * 1024 - 22).is_err() {
        return TestResult::Fail("16K max MTU rejected");
    }
    if mtu_transition(Some(80), 16 * 1024 - 21).is_ok() {
        return TestResult::Fail("MTU above the 16K max accepted");
    }
    if mtu_transition(None, 9 * 1024 - 22).is_err() {
        return TestResult::Fail("unknown-version max MTU rejected");
    }
    if mtu_transition(None, 9 * 1024 - 21).is_ok() {
        return TestResult::Fail("unknown-version MTU above max accepted");
    }
    // Jumbo boundary + fix_features matrix on VER_80.
    let plain = match mtu_transition(Some(80), 1500) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("1500 rejected"),
    };
    if plain.jumbo || !plain.tx_checksum || !plain.tso {
        return TestResult::Fail("1500 must be non-jumbo with full TX offload");
    }
    let jumbo = match mtu_transition(Some(80), 1501) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("1501 rejected"),
    };
    if !jumbo.jumbo || jumbo.tx_checksum || jumbo.tso {
        return TestResult::Fail("jumbo on VER_80 must drop CSUM + TSO");
    }
    let big = match mtu_transition(Some(80), 2048) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("2048 rejected"),
    };
    if big.tso || big.tx_checksum {
        return TestResult::Fail("2048 on VER_80 must drop CSUM + TSO");
    }
    // Fixture register conversation: the VER_80 jumbo program
    // writes no Config bits (Linux `rtl_jumbo_config` default
    // arm) and re-times the EEE idle timer to mtu + 14 + 0x20.
    let mut regs = RegLog::new();
    // SAFETY: RegLog fixture — no hardware is touched.
    unsafe {
        apply_jumbo_config(&mut regs, 80, true);
        apply_eee_txidle(&mut regs, 9000);
    }
    if !regs.writes_to(REG_CONFIG3).is_empty() || !regs.writes_to(REG_CONFIG4).is_empty() {
        return TestResult::Fail("VER_80 jumbo program must not touch Config3/4");
    }
    match regs.last_write_to(REG_EEE_TXIDLE_TIMER_8125) {
        Some(w) if w.width == 2 && w.value == eee_txidle_timer(9000) as u32 => {}
        _ => return TestResult::Fail("EEE TXIDLE timer write missing or wrong"),
    }
    // A non-jumbo MTU re-times the same register.
    let mut regs = RegLog::new();
    // SAFETY: RegLog fixture — no hardware is touched.
    unsafe { apply_eee_txidle(&mut regs, 1500) };
    match regs.last_write_to(REG_EEE_TXIDLE_TIMER_8125) {
        Some(w) if w.value == eee_txidle_timer(1500) as u32 => {}
        _ => return TestResult::Fail("EEE TXIDLE timer write missing at MTU 1500"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_mtu_switch);

// ── NicModel mapping (#2447) ───────────────────────────────────────

fn smoke_rtl8127_model() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicU64};

    use super::{
        alloc_coherent, DomainId, IrqSafeSpinLock, MacVersion, MmioRegion, Rtl8127Nic,
        Rtl8127NicIface, RING_BYTES, RING_LEN, RTL_DEV_8127, RTL_VENDOR,
    };
    use crate::{HwNic, NicModel};

    // The enum → PCI id pair for this device id.
    if NicModel::RealtekRtl8127.primary_pci_id() != (RTL_VENDOR, RTL_DEV_8127) {
        return TestResult::Fail("RealtekRtl8127 primary_pci_id != (0x10EC, 0x8127)");
    }
    // Fixture NIC: a 4 KiB fake MMIO backing + descriptor rings, no
    // register programming — `model()` never touches the hardware,
    // so the fixture only has to be structurally valid. Allocation
    // shape mirrors the r8169 TX-timeout fixture.
    let mut mem = match alloc_coherent(4096, DomainId::DRIVER_0) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("fixture MMIO alloc failed"),
    };
    mem.as_mut_slice().fill(0);
    let csr = MmioRegion {
        phys: mem.phys_addr(),
        virt: mem.as_mut_ptr() as u64,
        len: mem.len() as u64,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    let tx_ring = match alloc_coherent(RING_BYTES, DomainId::DRIVER_0) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("fixture TX ring alloc failed"),
    };
    let nic = Rtl8127Nic {
        mmio: csr,
        tx_ring,
        tx_pool: alloc::vec::Vec::new(),
        tx_head: IrqSafeSpinLock::new(0),
        tx_posted_at: IrqSafeSpinLock::new([0; RING_LEN]),
        tx_timeouts: AtomicU64::new(0),
        tx_resets: AtomicU64::new(0),
        recovering: AtomicBool::new(false),
        poll_gate: narf_net::napi::PollGate::new(),
        tx_epoch: AtomicU64::new(0),
        rx_queues: alloc::vec::Vec::new(),
        rss_config: None,
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        mac_version: MacVersion::Ver80,
        mtu: IrqSafeSpinLock::new(1500),
        rx_mode: IrqSafeSpinLock::new(crate::r8169::default_rx_mode(super::VER)),
        wol_opts: IrqSafeSpinLock::new(crate::features::WolOpts::NONE),
        slowed_from: IrqSafeSpinLock::new(None),
        link_up: false,
        suspended: AtomicBool::new(false),
        irq_vector: None,
        irq_vectors: alloc::vec::Vec::new(),
        msix: None,
        addr: narf_bus::BusAddr::Mmio(mem.phys_addr()),
        ifname: crate::publish::IfName::new(),
        rx_ipc_ring: IrqSafeSpinLock::new(None),
        tx_ipc_ring: IrqSafeSpinLock::new(None),
        rx_mirror: IrqSafeSpinLock::new(None),
    };
    let iface = Rtl8127NicIface {
        nic: Arc::new(nic),
        name: "rtl8127",
    };
    if iface.model() != NicModel::RealtekRtl8127 {
        return TestResult::Fail("rtl8127 model() != RealtekRtl8127");
    }
    // Keep the fake MMIO backing alive until the iface is dropped.
    drop(iface);
    drop(mem);
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_model);

// ── TX doorbell ────────────────────────────────────────────────────

fn smoke_rtl8127_tx_rings_txpoll_8125_doorbell() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicU64};

    use super::{
        alloc_coherent, DomainId, IrqSafeSpinLock, MacVersion, MmioRegion, NicError, Rtl8127Nic,
        TxMeta, RING_BYTES, TX_BUF_LEN,
    };

    // Fixture NIC over a zeroed 4 KiB fake BAR and one TX slot: the
    // fake device never clears OWN, so `transmit` times out, but the
    // doorbell it rang stays in the backing for the check below.
    let mut mem = match alloc_coherent(4096, DomainId::DRIVER_0) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("fixture MMIO alloc failed"),
    };
    mem.as_mut_slice().fill(0);
    let csr = MmioRegion {
        phys: mem.phys_addr(),
        virt: mem.as_mut_ptr() as u64,
        len: mem.len() as u64,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    };
    let mut tx_ring = match alloc_coherent(RING_BYTES, DomainId::DRIVER_0) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("fixture TX ring alloc failed"),
    };
    tx_ring.as_mut_slice().fill(0);
    let tx_buf = match alloc_coherent(TX_BUF_LEN, DomainId::DRIVER_0) {
        Ok(b) => b,
        Err(_) => return TestResult::Fail("fixture TX buffer alloc failed"),
    };
    let nic = Arc::new(Rtl8127Nic {
        mmio: csr,
        tx_ring,
        tx_pool: alloc::vec![tx_buf],
        tx_head: IrqSafeSpinLock::new(0),
        tx_posted_at: IrqSafeSpinLock::new([0; RING_LEN]),
        tx_timeouts: AtomicU64::new(0),
        tx_resets: AtomicU64::new(0),
        recovering: AtomicBool::new(false),
        poll_gate: narf_net::napi::PollGate::new(),
        tx_epoch: AtomicU64::new(0),
        rx_queues: alloc::vec::Vec::new(),
        rss_config: None,
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        mac_version: MacVersion::Ver80,
        mtu: IrqSafeSpinLock::new(1500),
        rx_mode: IrqSafeSpinLock::new(crate::r8169::default_rx_mode(super::VER)),
        wol_opts: IrqSafeSpinLock::new(crate::features::WolOpts::NONE),
        slowed_from: IrqSafeSpinLock::new(None),
        link_up: true,
        suspended: AtomicBool::new(false),
        irq_vector: None,
        irq_vectors: alloc::vec::Vec::new(),
        msix: None,
        addr: narf_bus::BusAddr::Mmio(mem.phys_addr()),
        ifname: crate::publish::IfName::new(),
        rx_ipc_ring: IrqSafeSpinLock::new(None),
        tx_ipc_ring: IrqSafeSpinLock::new(None),
        rx_mirror: IrqSafeSpinLock::new(None),
    });
    let frame = [0xAAu8; 64];
    if nic.transmit(&frame, &TxMeta::plain()) != Err(NicError::TxTimeout) {
        return TestResult::Fail("rtl8127 TX did not time out on a fake device");
    }
    // Linux `rtl8169_doorbell`: the 8125 family is kicked with a
    // 16-bit BIT(0) write at TxPoll_8125, never the legacy NPQ bit.
    // SAFETY: fixture-owned fake MMIO.
    let doorbell = unsafe { nic.mmio.read16(REG_TPPOLL_8125) };
    drop(nic);
    drop(mem);
    if doorbell != TPPOLL_8125_NPQ {
        return TestResult::Fail("rtl8127 TX did not ring the TxPoll_8125 BIT(0) doorbell");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8127",
    smoke_rtl8127_tx_rings_txpoll_8125_doorbell
);

// ── TX watchdog (issue #796) ─────────────────────────────────────────

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

fn smoke_rtl8127_tx_stall_detection() -> TestResult {
    use super::{tx_note_completed, tx_stalled, RING_LEN, TX_TIMEOUT_NS};
    let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
    let mut posted = [0u64; RING_LEN];
    if tx_stalled(&posted, 1_000_000, timeout) {
        return TestResult::Fail("rtl8127 idle TX ring reported stalled");
    }
    let now = 10_000_000u64;
    posted[5] = now;
    if tx_stalled(&posted, now + timeout, timeout) {
        return TestResult::Fail("rtl8127 TX stall fired at exactly the timeout");
    }
    if !tx_stalled(&posted, now + timeout + 1, timeout) {
        return TestResult::Fail("rtl8127 TX stall did not fire past the timeout");
    }
    // A second, later post does not mask the older stuck one...
    posted[6] = now + 100;
    if !tx_stalled(&posted, now + timeout + 1, timeout) {
        return TestResult::Fail("rtl8127 later TX post masked the stuck descriptor");
    }
    // ...and completing the oldest clears the stall once nothing
    // aged remains.
    tx_note_completed(&mut posted, 5, now);
    if tx_stalled(&posted, now + timeout + 1, timeout) {
        return TestResult::Fail("rtl8127 TX stall survived completing the stuck slot");
    }
    // A completion stamped for a different post leaves the
    // current post's stamp alone.
    tx_note_completed(&mut posted, 6, now);
    if posted[6] == 0 {
        return TestResult::Fail("rtl8127 completion cleared a different post's stamp");
    }
    tx_note_completed(&mut posted, 6, now + 100);
    if tx_stalled(&posted, now + timeout + 1, timeout) {
        return TestResult::Fail("rtl8127 empty TX ring reported stalled");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_tx_stall_detection);

/// Fake RTL8127 for the TX-timeout fixture: a 32 KiB MMIO backing
/// (queue 1's base register sits at 0x4000, RSS_CTRL at 0x4500 and
/// the EEE idle timer at 0x6048) plus a sleep-pump
/// that emulates the two hardware behaviours recovery depends
/// on — CR.RST self-clear (datasheet §2.4) and TX descriptor
/// completion (OWN clear) once the test arms it. Built from the
/// spec (register offsets, reset semantics), never from the
/// implementation's constants.
static FIXTURE_MMIO: AtomicU64 = AtomicU64::new(0);
static FIXTURE_COMPLETE_TX: AtomicBool = AtomicBool::new(false);
static FIXTURE_PUMP_REGISTERED: AtomicBool = AtomicBool::new(false);
/// Whether the fake saw the RXDV gate (MISC 0xF0 bit 19) on when it
/// completed a CR.RST: Linux `rtl8169_cleanup` gates RXDV and drains
/// the FIFOs before every chip reset.
static FIXTURE_RESET_RXDV_GATED: AtomicBool = AtomicBool::new(false);

fn fixture_pump() {
    let base = FIXTURE_MMIO.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    // SAFETY: fixture-owned fake MMIO; base is published by the
    // fixture and cleared on drop. The backing is 32 KiB, so every
    // register offset below is in bounds.
    unsafe {
        let cr = core::ptr::read_volatile((base + super::REG_CR) as *const u8);
        if cr & super::CR_RST != 0 {
            let misc = core::ptr::read_volatile((base + 0xF0) as *const u32);
            FIXTURE_RESET_RXDV_GATED.store(misc & (1 << 19) != 0, Ordering::Release);
            core::ptr::write_volatile((base + super::REG_CR) as *mut u8, cr & !super::CR_RST);
        }
        if FIXTURE_COMPLETE_TX.load(Ordering::Acquire) {
            let tnpds_lo = core::ptr::read_volatile((base + super::REG_TNPDS) as *const u32) as u64;
            let tnpds_hi =
                core::ptr::read_volatile((base + super::REG_TNPDS + 4) as *const u32) as u64;
            let ring = (tnpds_hi << 32) | tnpds_lo;
            if ring != 0 {
                for slot in 0..super::RING_LEN {
                    let desc = narf_memory::PhysAddr::new(
                        ring + (slot * core::mem::size_of::<super::TxDesc>()) as u64,
                    );
                    // SAFETY: fixture-owned DMA ring; slot bounded.
                    let word0 = desc.kernel_ptr::<u32>();
                    if core::ptr::read_volatile(word0) & super::TXD_OWN != 0 {
                        let word0_mut = desc.kernel_mut_ptr::<u32>();
                        let flags = core::ptr::read_volatile(word0_mut);
                        core::ptr::write_volatile(word0_mut, flags & !super::TXD_OWN);
                    }
                }
            }
        }
    }
}

struct TxTimeoutFixture {
    device: super::Rtl8127Nic,
    _mmio_mem: super::DmaBuffer,
}

impl TxTimeoutFixture {
    fn new() -> Self {
        // Two RX queues, so recovery must re-apply the RSS
        // steering (not just the single-queue path).
        Self::with_rx_queues(2)
    }

    /// Fixture with `queues` RX queues: RSS descriptor format when
    /// `queues > 1`, the legacy format otherwise (bring-up's rule).
    fn with_rx_queues(queues: usize) -> Self {
        use super::{
            alloc_coherent, channel, DomainId, Frame, IrqSafeSpinLock, MacVersion, MmioRegion,
            Rtl8127Nic, RxQueue, CR_RE, CR_TE, PHYSTAT_LINKSTS, REG_CR, REG_PHYSTAT, REG_RMS,
            REG_TNPDS, RING_BYTES, RING_LEN, RX_BUF_LEN, RX_RING_N, TX_BUF_LEN, TX_RING_N,
        };
        // 32 KiB fake BAR2 (see the fixture doc comment).
        let mut mem = alloc_coherent(0x8000, DomainId::DRIVER_0).unwrap();
        mem.as_mut_slice().fill(0);
        let csr = MmioRegion {
            phys: mem.phys_addr(),
            virt: mem.as_mut_ptr() as u64,
            len: mem.len() as u64,
            kind: narf_bus::BarKind::Mmio32 {
                prefetchable: false,
            },
        };
        // Link up: the watchdog only fires with carrier.
        // SAFETY: fixture-owned MMIO backing.
        unsafe {
            csr.write8(REG_PHYSTAT, PHYSTAT_LINKSTS);
        }
        FIXTURE_RESET_RXDV_GATED.store(false, Ordering::Release);
        FIXTURE_MMIO.store(csr.virt, Ordering::Release);
        if !FIXTURE_PUMP_REGISTERED.swap(true, Ordering::AcqRel) {
            narf_scheduler::sleep_pumps::register_nested_only(fixture_pump);
        }
        let tx_ring = alloc_coherent(RING_BYTES, DomainId::DRIVER_0).unwrap();
        let mut rx_queues = alloc::vec::Vec::with_capacity(queues);
        for _ in 0..queues {
            let ring = alloc_coherent(RING_BYTES, DomainId::DRIVER_0).unwrap();
            let mut pool = alloc::vec::Vec::with_capacity(RING_LEN);
            for _ in 0..RING_LEN {
                pool.push(alloc_coherent(RX_BUF_LEN, DomainId::DRIVER_0).unwrap());
            }
            rx_queues.push(RxQueue {
                ring,
                pool,
                head: IrqSafeSpinLock::new(0),
            });
        }
        let mut tx_pool = alloc::vec::Vec::with_capacity(RING_LEN);
        for _ in 0..RING_LEN {
            tx_pool.push(alloc_coherent(TX_BUF_LEN, DomainId::DRIVER_0).unwrap());
        }
        let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();
        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let device = Rtl8127Nic {
            mmio: csr,
            tx_ring,
            tx_pool,
            tx_head: IrqSafeSpinLock::new(0),
            tx_posted_at: IrqSafeSpinLock::new([0; RING_LEN]),
            tx_timeouts: AtomicU64::new(0),
            tx_resets: AtomicU64::new(0),
            recovering: AtomicBool::new(false),
            poll_gate: narf_net::napi::PollGate::new(),
            tx_epoch: AtomicU64::new(0),
            rx_queues,
            rss_config: (queues > 1).then(|| {
                narf_net::rss::RssConfig::standard(queues, crate::features::RSS_INDIR_ENTRIES)
            }),
            mac,
            mac_version: MacVersion::Ver80,
            mtu: IrqSafeSpinLock::new(1500),
            rx_mode: IrqSafeSpinLock::new(crate::r8169::default_rx_mode(super::VER)),
            wol_opts: IrqSafeSpinLock::new(crate::features::WolOpts::NONE),
            slowed_from: IrqSafeSpinLock::new(None),
            link_up: true,
            suspended: AtomicBool::new(false),
            irq_vector: None,
            irq_vectors: alloc::vec::Vec::new(),
            msix: None,
            addr: narf_bus::BusAddr::Mmio(mem.phys_addr()),
            ifname: crate::publish::IfName::new(),
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
            rx_mirror: IrqSafeSpinLock::new(None),
        };
        // Bring-up register program (steps 5–6b), minus the
        // registers `recover` must prove it programs
        // (TCR/MTPS/RCR/RSS_CTRL): C+CR, TX/RX ring bases, CR.
        let tx_phys = device.tx_ring.dma_addr().raw();
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            let mut regs = crate::features::MmioRegs(&device.mmio);
            crate::features::apply_cplus(&mut regs, false, true);
            crate::features::apply_eee_txidle(&mut regs, 1500);
            device.mmio.write8(REG_CR, CR_TE | CR_RE);
            device.mmio.write32(REG_TNPDS, tx_phys as u32);
            device.mmio.write32(REG_TNPDS + 4, (tx_phys >> 32) as u32);
        }
        for (q, rxq) in device.rx_queues.iter().enumerate() {
            Rtl8127Nic::prime_rx_queue(rxq, queues > 1);
            let ring_phys = rxq.ring.dma_addr().raw();
            let base_reg = super::rx_queue_base_reg(q);
            // SAFETY: fixture-owned fake MMIO.
            unsafe {
                device.mmio.write32(base_reg, ring_phys as u32);
                device.mmio.write32(base_reg + 4, (ring_phys >> 32) as u32);
            }
        }
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            device.mmio.write16(REG_RMS, RX_BUF_LEN as u16);
        }
        core::mem::drop(rx_prod);
        core::mem::drop(tx_cons);
        Self {
            device,
            _mmio_mem: mem,
        }
    }
}

impl Drop for TxTimeoutFixture {
    fn drop(&mut self) {
        FIXTURE_COMPLETE_TX.store(false, Ordering::Release);
        FIXTURE_MMIO.store(0, Ordering::Release);
    }
}

fn smoke_rtl8127_tx_timeout_recovery_fixture() -> TestResult {
    use super::{
        tx_stalled, NicError, TxMeta, CR_RE, CR_TE, RCR_MXDMA_UNLIMITED, REG_CR, REG_RCR,
        REG_RDSAR, REG_RMS, REG_TCR, REG_TNPDS, RX_BUF_LEN, RX_PAUSE_SLOT_ON, TCR_MXDMA_UNLIMITED,
        TX_TIMEOUT_NS,
    };
    let fixture = TxTimeoutFixture::new();
    let device = &fixture.device;
    let frame = [0xAAu8; 64];
    // 1. Stall: the fake device never completes the descriptor.
    //    `transmit` polls OWN for 250 ms and reports `TxTimeout`;
    //    the slot stays posted (`tx_head` advanced, stamp left).
    if device.transmit(&frame, &TxMeta::plain()) != Err(NicError::TxTimeout) {
        return TestResult::Fail("rtl8127 TX did not time out on a wedged ring");
    }
    let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
    let posted = device.tx_posted_at.lock()[0];
    if posted == 0 {
        return TestResult::Fail("rtl8127 TX post did not stamp a post time");
    }
    // 2. The watchdog does not fire inside the grace period...
    if device.check_tx_watchdog_at(posted + timeout) {
        return TestResult::Fail("rtl8127 watchdog fired at exactly the timeout");
    }
    if device.tx_resets() != 0 || device.tx_timeouts() != 0 {
        return TestResult::Fail("rtl8127 watchdog counted a recovery it did not fire");
    }
    // ...but fires past it, resets the controller, and the ring
    // comes back.
    if !device.check_tx_watchdog_at(posted + timeout + 1) {
        return TestResult::Fail("rtl8127 watchdog did not fire past the timeout");
    }
    if device.tx_timeouts() != 1 || device.tx_resets() != 1 {
        return TestResult::Fail("rtl8127 watchdog recovery was not counted");
    }
    // The recovery advanced the TX epoch exactly once, so a
    // `transmit` whose OWN poll straddled the reset cannot
    // mistake the zeroed ring for a completion.
    if device.tx_epoch.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("rtl8127 recovery did not advance the TX epoch");
    }
    // SAFETY: fixture-owned fake MMIO.
    unsafe {
        let tnpds_lo = device.mmio.read32(REG_TNPDS) as u64;
        let tnpds_hi = device.mmio.read32(REG_TNPDS + 4) as u64;
        if (tnpds_hi << 32) | tnpds_lo != device.tx_ring.dma_addr().raw() {
            return TestResult::Fail("rtl8127 recovery left a stale TX ring base");
        }
        if device.mmio.read8(REG_CR) & (CR_TE | CR_RE) != (CR_TE | CR_RE) {
            return TestResult::Fail("rtl8127 recovery left TX/RX disabled");
        }
        if device.mmio.read32(REG_TCR) & TCR_MXDMA_UNLIMITED == 0 {
            return TestResult::Fail("rtl8127 recovery left TCR unprogrammed");
        }
        let rdsar_lo = device.mmio.read32(REG_RDSAR) as u64;
        let rdsar_hi = device.mmio.read32(REG_RDSAR + 4) as u64;
        if (rdsar_hi << 32) | rdsar_lo != device.rx_queues[0].ring.dma_addr().raw() {
            return TestResult::Fail("rtl8127 recovery left a stale RX queue 0 base");
        }
        let q1_reg = super::rx_queue_base_reg(1);
        let q1_lo = device.mmio.read32(q1_reg) as u64;
        let q1_hi = device.mmio.read32(q1_reg + 4) as u64;
        if (q1_hi << 32) | q1_lo != device.rx_queues[1].ring.dma_addr().raw() {
            return TestResult::Fail("rtl8127 recovery left a stale RX queue 1 base");
        }
        let Some(ctrl) = crate::features::rss_ctrl_word(2, crate::features::RSS_INDIR_ENTRIES)
        else {
            return TestResult::Fail("rss_ctrl_word rejected 2 queues");
        };
        if device.mmio.read32(crate::features::REG_RSS_CTRL_8125) != ctrl {
            return TestResult::Fail("rtl8127 recovery left RSS_CTRL unprogrammed");
        }
        if device.mmio.read16(REG_RMS) != RX_BUF_LEN as u16 {
            return TestResult::Fail("rtl8127 recovery left RMS unprogrammed");
        }
        let rcr = device.mmio.read32(REG_RCR);
        if rcr & RCR_MXDMA_UNLIMITED == 0 {
            return TestResult::Fail("rtl8127 recovery left RCR unprogrammed");
        }
        if rcr & RX_PAUSE_SLOT_ON == 0 {
            return TestResult::Fail("rtl8127 recovery dropped RX_PAUSE_SLOT_ON from RCR");
        }
        // The RXDV gate the pre-reset quiesce set is open again.
        if device.mmio.read32(0xF0) & (1 << 19) != 0 {
            return TestResult::Fail("rtl8127 recovery left the RXDV gate closed");
        }
    }
    // The chip reset ran only after RX DMA was gated (Linux
    // `rtl8169_cleanup` before `rtl_hw_reset`).
    if !FIXTURE_RESET_RXDV_GATED.load(Ordering::Acquire) {
        return TestResult::Fail("rtl8127 recovery reset the chip with RX DMA ungated");
    }
    if tx_stalled(&device.tx_posted_at.lock(), posted + timeout + 1, timeout) {
        return TestResult::Fail("rtl8127 TX stall survived the recovery");
    }
    // 3. Traffic resumes: with the fake device completing
    // descriptors again, a fresh post completes.
    FIXTURE_COMPLETE_TX.store(true, Ordering::Release);
    if device.transmit(&frame, &TxMeta::plain()).is_err() {
        return TestResult::Fail("rtl8127 TX did not resume after recovery");
    }
    // The completed frame cleared its post time, so nothing aged
    // remains for the watchdog to fire on.
    if device.tx_posted_at.lock()[0] != 0 {
        return TestResult::Fail("rtl8127 completed TX left a stale post time");
    }
    if device.check_tx_watchdog_at(narf_time::now_cycles()) {
        return TestResult::Fail("rtl8127 watchdog fired on an empty ring");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8127",
    smoke_rtl8127_tx_timeout_recovery_fixture
);

// ── RX descriptor validation (Linux `rtl_rx`) ───────────────────────

/// Hand RX `slot` of `rxq` back to the CPU with status `status` (word
/// 0 in the legacy format, rss_opts1 in word 3 in the RSS format),
/// its buffer filled with `slot`-tagged bytes, as the NIC would.
fn fixture_complete_rx(rxq: &super::RxQueue, slot: usize, status: u32, rss: bool) {
    let word = if rss { 12 } else { 0 };
    // SAFETY: fixture-owned RX buffer (RX_BUF_LEN bytes) and ring;
    // slot < RING_LEN and every offset is in bounds.
    unsafe {
        for i in 0..128u64 {
            rxq.pool[slot]
                .cpu_mut_ptr_at::<u8>(i)
                .write_volatile((slot as u8) ^ (i as u8));
        }
        rxq.ring
            .cpu_mut_ptr_at::<u32>((slot * 16 + word) as u64)
            .write_volatile(status);
    }
}

/// Feed queue `q` the same descriptor sequence in its format and
/// check `receive_on_queue` delivers only the valid, FCS-stripped
/// frames. `res` is the format's RxRES bit.
fn check_rx_validation(
    device: &super::Rtl8127Nic,
    q: usize,
    rss: bool,
    res: u32,
) -> Result<(), &'static str> {
    use super::RXD_FS;
    let rxq = &device.rx_queues[q];
    // Slot 0: LastFrag only (a fragment's tail).
    fixture_complete_rx(rxq, 0, RXD_LS | 64, rss);
    // Slot 1: a whole 64-byte frame.
    fixture_complete_rx(rxq, 1, RXD_FS | RXD_LS | 64, rss);
    // Slot 2: the format's RxRES (error summary).
    fixture_complete_rx(rxq, 2, RXD_FS | RXD_LS | res | 64, rss);
    // Slot 3: shorter than ETH_HLEN + ETH_FCS_LEN.
    fixture_complete_rx(rxq, 3, RXD_FS | RXD_LS | 17, rss);
    // Slot 4: zero length with no frag bits.
    fixture_complete_rx(rxq, 4, 0, rss);
    // Slot 5: the minimum accepted length.
    fixture_complete_rx(rxq, 5, RXD_FS | RXD_LS | 18, rss);

    match device.receive_on_queue(q) {
        Some((pkt, _, _)) if pkt.is_empty() => {}
        _ => return Err("rtl8127 RX delivered a LastFrag-only descriptor"),
    }
    match device.receive_on_queue(q) {
        Some((pkt, _, _)) => {
            if pkt.len() != 60 {
                return Err("rtl8127 RX did not strip the FCS from a 64-byte frame");
            }
            if pkt.iter().enumerate().any(|(i, b)| *b != (1 ^ i as u8)) {
                return Err("rtl8127 RX copied the wrong bytes");
            }
        }
        None => return Err("rtl8127 RX missed a completed FS|LS descriptor"),
    }
    for msg in [
        "rtl8127 RX delivered an RxRES descriptor",
        "rtl8127 RX delivered a runt descriptor",
        "rtl8127 RX delivered a zero-length descriptor",
    ] {
        match device.receive_on_queue(q) {
            Some((pkt, _, _)) if pkt.is_empty() => {}
            _ => return Err(msg),
        }
    }
    match device.receive_on_queue(q) {
        Some((pkt, _, _)) if pkt.len() == 14 => {}
        _ => return Err("rtl8127 RX rejected a minimum-length frame"),
    }
    // Slot 6 is still NIC-owned from the prime.
    if device.receive_on_queue(q).is_some() {
        return Err("rtl8127 RX consumed a NIC-owned descriptor");
    }
    // Every consumed descriptor, valid or not, went back to the NIC.
    let word = if rss { 12 } else { 0 };
    for slot in 0..6 {
        // SAFETY: fixture-owned RX ring; slot < RING_LEN.
        let status = unsafe {
            rxq.ring
                .cpu_ptr_at::<u32>((slot * 16 + word) as u64)
                .read_volatile()
        };
        if status & RXD_OWN == 0 || status & RXD_LEN_MASK != RX_BUF_LEN as u32 {
            return Err("rtl8127 RX did not rearm a consumed descriptor");
        }
    }
    Ok(())
}

fn smoke_rtl8127_rx_rejects_invalid_descriptors() -> TestResult {
    use super::{RSS_RX_RES, RXD_RES};
    // Legacy (single-queue) format: RxRES is bit 21 in word 0.
    {
        let fixture = TxTimeoutFixture::with_rx_queues(1);
        if let Err(msg) = check_rx_validation(&fixture.device, 0, false, RXD_RES) {
            return TestResult::Fail(msg);
        }
    }
    // RSS format: rss_opts1 in word 3, RxRES (`RX_RES_RSS`) is bit
    // 22. Both queues validate.
    let fixture = TxTimeoutFixture::with_rx_queues(2);
    for q in 0..2 {
        if let Err(msg) = check_rx_validation(&fixture.device, q, true, RSS_RX_RES) {
            return TestResult::Fail(msg);
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8127",
    smoke_rtl8127_rx_rejects_invalid_descriptors
);

// ── TX: OWN checked before the slot buffer is touched ───────────────

fn smoke_rtl8127_tx_own_slot_untouched() -> TestResult {
    use super::{NicError, TxMeta};
    let fixture = TxTimeoutFixture::new();
    let device = &fixture.device;
    // Slot 0 still device-owned (e.g. a timed-out post the head has
    // wrapped back onto), its buffer holding that post's bytes.
    // SAFETY: fixture-owned TX ring and slot buffer (TX_BUF_LEN
    // bytes); every offset is in bounds.
    unsafe {
        for i in 0..128u64 {
            device.tx_pool[0]
                .cpu_mut_ptr_at::<u8>(i)
                .write_volatile(0x5A);
        }
        device
            .tx_ring
            .cpu_mut_ptr_at::<u32>(0)
            .write_volatile(TXD_OWN | TXD_FS | TXD_LS | 128);
    }
    if device.transmit(&[0xAAu8; 64], &TxMeta::plain()) != Err(NicError::TxRingFull) {
        return TestResult::Fail("rtl8127 TX posted onto a device-owned slot");
    }
    for i in 0..128u64 {
        // SAFETY: same buffer as above; i < TX_BUF_LEN.
        let b = unsafe { device.tx_pool[0].cpu_ptr_at::<u8>(i).read_volatile() };
        if b != 0x5A {
            return TestResult::Fail("rtl8127 TX overwrote a device-owned slot buffer");
        }
    }
    if *device.tx_head.lock() != 0 {
        return TestResult::Fail("rtl8127 TX advanced the head past a device-owned slot");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_tx_own_slot_untouched);

/// `rtl8169_resume`: the chip lost its registers in D3, and has them all again
/// afterwards, with empty rings.
fn smoke_rtl8127_resume_from_d3() -> TestResult {
    use super::{CR_RE, CR_TE, PHYSTAT_LINKSTS, REG_CR, REG_IDR0, REG_PHYSTAT, REG_TNPDS};
    let fixture = TxTimeoutFixture::new();
    let device = &fixture.device;
    if device.suspend().is_err() {
        return TestResult::Fail("rtl8127 suspend failed");
    }
    // SAFETY: fixture-owned fake MMIO of 0x7000 bytes.
    unsafe {
        for offset in (0..0x7000u64).step_by(4) {
            device.mmio.write32(offset, 0);
        }
        device.mmio.write8(REG_PHYSTAT, PHYSTAT_LINKSTS);
    }
    *device.tx_head.lock() = 3;
    if device.resume().is_err() {
        return TestResult::Fail("rtl8127 resume failed");
    }
    // SAFETY: as above.
    let (tx, rx, mac, cr) = unsafe {
        (
            device.mmio.read32(REG_TNPDS),
            device.mmio.read32(super::rx_queue_base_reg(0)),
            device.mmio.read32(REG_IDR0),
            device.mmio.read8(REG_CR),
        )
    };
    if tx != device.tx_ring.dma_addr().raw() as u32
        || rx != device.rx_queues[0].ring.dma_addr().raw() as u32
    {
        return TestResult::Fail("rtl8127 resume left the ring bases unprogrammed");
    }
    if mac.to_le_bytes() != device.mac[..4] {
        return TestResult::Fail("rtl8127 resume left the MAC address unprogrammed");
    }
    if cr & (CR_TE | CR_RE) != CR_TE | CR_RE || *device.tx_head.lock() != 0 {
        return TestResult::Fail("rtl8127 resume did not restart the rings");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_resume_from_d3);

/// `__rtl8169_set_wol` and `rtl_wol_enable_rx`: armed, the chip sleeps with
/// its receiver open; not armed, with it closed.
fn smoke_rtl8127_sleeps_with_wol() -> TestResult {
    use crate::features::{WolOpts, CONFIG5_LANWAKE, REG_CONFIG5};
    use crate::rtl8168::mac::{ACCEPT_BROADCAST, ACCEPT_MULTICAST, ACCEPT_MY_PHYS, RX_CONFIG};
    let accept = ACCEPT_BROADCAST | ACCEPT_MULTICAST | ACCEPT_MY_PHYS;
    for (opts, open) in [(WolOpts::MAGIC, true), (WolOpts::NONE, false)] {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        if device.set_wol_opts(opts).is_err() || device.wol_opts() != opts {
            return TestResult::Fail("rtl8127 did not take the wake options");
        }
        // SAFETY: fixture-owned fake MMIO.
        unsafe { device.mmio.write32(RX_CONFIG, 0) };
        if device.suspend().is_err() {
            return TestResult::Fail("rtl8127 suspend failed");
        }
        // SAFETY: as above.
        let (rx, config5, pmch) = unsafe {
            (
                device.mmio.read32(RX_CONFIG),
                device.mmio.read8(REG_CONFIG5),
                device.mmio.read8(crate::rtl8168::mac::PMCH),
            )
        };
        if (rx & accept == accept) != open || (config5 & CONFIG5_LANWAKE != 0) != open {
            return TestResult::Fail("rtl8127 does not sleep as its wake options say");
        }
        if pmch & 0x40 == 0 || (open && pmch & 0x80 == 0) {
            return TestResult::Fail("rtl8127 may stop the PLL that the wake needs");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_sleeps_with_wol);

/// IPv6 TSO (Linux `rtl8169_tso_csum_v2` -> `tcp_v6_gso_csum_prep`):
/// the stack builds the frame with payload_len = TCP length and the
/// full-length pseudo-header seed; the slot copy the chip reads must
/// carry payload_len 0 and the zero-length seed, while the caller's
/// frame stays untouched.
fn smoke_rtl8127_ipv6_tso_csum_prep() -> TestResult {
    use super::TxMeta;
    let fixture = TxTimeoutFixture::new();
    let device = &fixture.device;
    let src = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let mut v6 = alloc::vec![0u8; 200];
    v6[12] = 0x86;
    v6[13] = 0xdd;
    v6[14] = 0x60;
    v6[18..20].copy_from_slice(&146u16.to_be_bytes());
    v6[20] = 6;
    v6[22..38].copy_from_slice(&src);
    v6[38..54].copy_from_slice(&dst);
    v6[54 + 12] = 0x50;
    let full = narf_net::pkt_ipv6::pseudo_seed(src, dst, 6, 146);
    v6[54 + 16..54 + 18].copy_from_slice(&full.to_be_bytes());
    FIXTURE_COMPLETE_TX.store(true, Ordering::Release);
    let slot = *device.tx_head.lock() as usize % super::RING_LEN;
    if device.transmit(&v6, &TxMeta::with_tso(536)).is_err() {
        return TestResult::Fail("rtl8127 IPv6 TSO frame did not transmit");
    }
    // SAFETY: fixture-owned DMA memory.
    let (plen, csum, opts1) = unsafe {
        let b = device.tx_pool[slot].cpu_ptr_at::<u8>(0);
        let desc = device.tx_ring.dma_addr().raw() + (slot * 16) as u64;
        (
            [
                core::ptr::read_volatile(b.add(18)),
                core::ptr::read_volatile(b.add(19)),
            ],
            [
                core::ptr::read_volatile(b.add(54 + 16)),
                core::ptr::read_volatile(b.add(54 + 17)),
            ],
            core::ptr::read_volatile(narf_memory::PhysAddr::new(desc).kernel_ptr::<u32>()),
        )
    };
    if opts1 & crate::features::TD1_GTSENV6 == 0 {
        return TestResult::Fail("rtl8127 IPv6 TSO descriptor lacks GTSENV6");
    }
    let zero = narf_net::pkt_ipv6::pseudo_seed(src, dst, 6, 0);
    if plen != [0, 0] || csum != zero.to_be_bytes() {
        return TestResult::Fail("rtl8127 IPv6 TSO copy is not tcp_v6_gso_csum_prep'd");
    }
    if v6[18..20] != 146u16.to_be_bytes() || v6[54 + 16..54 + 18] != full.to_be_bytes() {
        return TestResult::Fail("rtl8127 IPv6 TSO modified the caller's frame");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_ipv6_tso_csum_prep);

/// `rtl_set_rx_mode`: promiscuity, all-multicast and the hash reach RxConfig and
/// MAR0, the other bits of RxConfig stay, and a reset loses nothing.
fn smoke_rtl8127_rx_mode_fixture() -> TestResult {
    use super::{RCR_MXDMA_UNLIMITED, REG_MAR0, REG_RCR, RX_PAUSE_SLOT_ON, VER};
    use narf_net::iface::STACK_REGISTERS_MC_GROUPS;
    const GROUP: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0];
    const REST: u32 = RCR_MXDMA_UNLIMITED | RX_PAUSE_SLOT_ON;
    let fixture = TxTimeoutFixture::new();
    let device = &fixture.device;
    // SAFETY: fixture-owned fake MMIO.
    let read = |register: u64| unsafe { device.mmio.read32(register) };
    // SAFETY: as above.
    let write = |register: u64, value: u32| unsafe { device.mmio.write32(register, value) };
    write(REG_RCR, REST);
    for (promisc, allmulti, accept) in [
        (true, false, 0x0f),
        (false, true, 0x0e),
        (true, true, 0x0f),
        (false, false, 0x0e),
    ] {
        device.set_rx_filter(promisc, allmulti, &[GROUP]);
        let all = allmulti || !STACK_REGISTERS_MC_GROUPS;
        let want = crate::rtl8168::mac::rx_mode(VER, promisc, all, &[GROUP]);
        let hash = (want.mar0, want.mar4);
        if want.accept != accept
            || read(REG_RCR) != REST | accept
            || (read(REG_MAR0), read(REG_MAR0 + 4)) != hash
        {
            return TestResult::Fail("rtl8127 does not take the receive mode");
        }
        // The chip reset clears the hash; the fake one does not.
        write(REG_MAR0, 0);
        write(REG_MAR0 + 4, 0);
        if device.recover().is_err()
            || read(REG_RCR) & 0x3f != accept
            || (read(REG_MAR0), read(REG_MAR0 + 4)) != hash
        {
            return TestResult::Fail("rtl8127 recovery lost the receive mode");
        }
        write(REG_RCR, REST);
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8127", smoke_rtl8127_rx_mode_fixture);

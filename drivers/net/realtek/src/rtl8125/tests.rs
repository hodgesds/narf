//! rtl8125 driver smokes — co-located per project convention.
//!
//! Stage 1: PCI match-table entries for RTL8125 + RTL8125B.
//! Stage 2: MAC-address decode + reset-value bit pattern + chip XID
//!          classification + RTL8125-specific register-block layout
//!          (32-bit IMR/ISR at 0x38/0x3C, TxPoll at 0x90).

#![cfg(target_arch = "x86_64")]

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{
    build_rx_desc, build_tx_desc, chip_kind_from_xid, cr_reset_value, decode_mac, decode_xid,
    mac_is_invalid, name_for, ChipKind, PhyStatus, TxDesc, CR_RST, INT32_LINKCHG, INT32_ROK,
    INT32_TOK, PHYSTAT_1000BPSF, PHYSTAT_FULLDUP, PHYSTAT_LINKSTS, REG_IMR_8125, REG_INT_CFG0_8125,
    REG_ISR_8125, REG_TPPOLL_8125, RING_LEN, RTL_DEV_8125, RTL_DEV_8125B, RTL_VENDOR,
    RXD_EOR_LOCAL, RXD_LEN_MASK_LOCAL, RXD_OWN_LOCAL, RX_BUF_LEN, RX_FETCH_DFLT_8125, TPPOLL_NPQ,
    TXD_EOR, TXD_FS, TXD_LS, TXD_OWN,
};

// ── Stage 1: PCI match table ───────────────────────────────────────

fn smoke_rtl8125_pci_match_table() -> TestResult {
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    super::register_pci_driver();
    let registered = registered_pci_drivers();
    for did in [RTL_DEV_8125, RTL_DEV_8125B] {
        let matched = registered.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor: RTL_VENDOR, device,
            } if device == did)
        });
        if !matched {
            return TestResult::Fail("rtl8125 PCI match table missing a device id");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_pci_match_table);

fn smoke_rtl8125_name_for_known_ids() -> TestResult {
    if name_for(RTL_DEV_8125) != "rtl8125" {
        return TestResult::Fail("rtl8125 name");
    }
    if name_for(RTL_DEV_8125B) != "rtl8125b" {
        return TestResult::Fail("rtl8125b name");
    }
    if name_for(0xFFFF) != "rtl8125" {
        return TestResult::Fail("default name");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_name_for_known_ids);

// ── Stage 2: MAC decode + CR.RST ───────────────────────────────────

fn smoke_rtl8125_mac_decode_round_trip() -> TestResult {
    // IDR0..5 → on-wire MAC, byte-by-byte.
    let raw = [0x52u8, 0x54, 0x00, 0xAB, 0xCD, 0xEF, 0xFF, 0xFF];
    let mac = match decode_mac(&raw) {
        Some(m) => m,
        None => return TestResult::Fail("decode_mac returned None on 8-byte input"),
    };
    if mac != [0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF] {
        return TestResult::Fail("MAC bytes did not match IDR0..5 input");
    }
    if mac_is_invalid(mac) {
        return TestResult::Fail("locally-administered MAC flagged as invalid");
    }
    if decode_mac(&[0u8; 5]).is_some() {
        return TestResult::Fail("decode_mac accepted < 6-byte input");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_mac_decode_round_trip);

fn smoke_rtl8125_mac_invalid_sentinels() -> TestResult {
    if !mac_is_invalid([0; 6]) {
        return TestResult::Fail("all-zero MAC not flagged");
    }
    if !mac_is_invalid([0xFF; 6]) {
        return TestResult::Fail("all-FF MAC not flagged");
    }
    if mac_is_invalid([0, 0, 0, 0, 0, 1]) {
        return TestResult::Fail("non-zero MAC false-flagged");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_mac_invalid_sentinels);

fn smoke_rtl8125_cr_reset_bit() -> TestResult {
    // §2.4 places RST at bit 4. cr_reset_value() must produce exactly
    // that bit so the bring-up path's CR write doesn't accidentally
    // flip TE/RE in the same cycle.
    if cr_reset_value() != CR_RST {
        return TestResult::Fail("cr_reset_value != CR_RST");
    }
    if cr_reset_value() != 1 << 4 {
        return TestResult::Fail("CR_RST not at bit 4 per §2.4");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_cr_reset_bit);

// ── Stage 3: TX descriptor layout ──────────────────────────────────

fn smoke_rtl8125_txdesc_layout() -> TestResult {
    if core::mem::size_of::<TxDesc>() != 16 {
        return TestResult::Fail("TxDesc not 16 bytes");
    }
    if core::mem::align_of::<TxDesc>() != 16 {
        return TestResult::Fail("TxDesc not 16-byte aligned");
    }
    // Word ordering: flags_len at offset 0, vlan @ 4, addr_lo @ 8,
    // addr_hi @ 12. The chip DMAs the descriptor in this exact order.
    let d = TxDesc {
        flags_len: 0x11223344,
        vlan: 0x55667788,
        addr_lo: 0x99AABBCC,
        addr_hi: 0xDDEEFF00,
    };
    let p = (&d) as *const _ as *const u32;
    // SAFETY: structurally-sized read in-bounds, repr(C) layout.
    let (w0, w1, w2, w3) = unsafe { (*p, *p.add(1), *p.add(2), *p.add(3)) };
    if w0 != 0x11223344 || w1 != 0x55667788 || w2 != 0x99AABBCC || w3 != 0xDDEEFF00 {
        return TestResult::Fail("TxDesc word order mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_txdesc_layout);

fn smoke_rtl8125_build_tx_desc_round_trip() -> TestResult {
    // Mid-ring slot: must NOT carry EOR.
    let d = build_tx_desc(7, 0xDEAD_BEEF_CAFE_F00Du64, 0x05DC); // 1500
    let want_flags = TXD_OWN | TXD_FS | TXD_LS | 0x05DC;
    if d.flags_len != want_flags {
        return TestResult::Fail("mid-ring flags_len mismatch");
    }
    if d.flags_len & TXD_EOR != 0 {
        return TestResult::Fail("mid-ring slot wrongly carries EOR");
    }
    if d.vlan != 0 {
        return TestResult::Fail("vlan not zero");
    }
    if d.addr_lo != 0xCAFE_F00D {
        return TestResult::Fail("addr_lo wrong");
    }
    if d.addr_hi != 0xDEAD_BEEF {
        return TestResult::Fail("addr_hi wrong");
    }

    // Last slot: EOR must be set so the controller's internal pointer
    // wraps to slot 0.
    let last = build_tx_desc(RING_LEN - 1, 0x1_0000_0000u64, 64);
    if last.flags_len & TXD_EOR == 0 {
        return TestResult::Fail("RING_LEN-1 slot missing EOR");
    }
    if last.flags_len & 0xFFFF != 64 {
        return TestResult::Fail("length field corrupted by EOR set");
    }
    if last.addr_lo != 0 || last.addr_hi != 1 {
        return TestResult::Fail("64-bit phys split wrong");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8125",
    smoke_rtl8125_build_tx_desc_round_trip
);

fn smoke_rtl8125_tx_desc_len_truncates() -> TestResult {
    // §3.1.1 frame-length field is 16 bits; values > 0xFFFF should
    // mask cleanly without bleeding into the flag bits.
    let d = build_tx_desc(0, 0, 0x1_FFFF);
    if d.flags_len & 0xFFFF != 0xFFFF {
        return TestResult::Fail("length not masked to 16 bits");
    }
    // Make sure flags above bit 16 still carry only OWN/FS/LS.
    let want_top = TXD_OWN | TXD_FS | TXD_LS;
    if d.flags_len & 0xFFFF_0000 != want_top {
        return TestResult::Fail("length overflow leaked into flag bits");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_tx_desc_len_truncates);

// ── Stage 2: 8125-specific register block ──────────────────────────

fn smoke_rtl8125_register_offsets() -> TestResult {
    // Per Linux `enum rtl8125_registers` lines 427–443 the new
    // register block lives at:
    //   INT_CFG0_8125  @ 0x34
    //   IMR_8125       @ 0x38
    //   ISR_8125       @ 0x3C
    //   TxPoll_8125    @ 0x90
    // These offsets are load-bearing: writing the 32-bit IMR to the
    // 16-bit alias at 0x3C corrupts the high half of ISR (which is
    // write-1-clear) and produces phantom IRQs on real silicon.
    if REG_INT_CFG0_8125 != 0x34 {
        return TestResult::Fail("INT_CFG0_8125 must be at 0x34");
    }
    if REG_IMR_8125 != 0x38 {
        return TestResult::Fail("IMR_8125 must be at 0x38");
    }
    if REG_ISR_8125 != 0x3C {
        return TestResult::Fail("ISR_8125 must be at 0x3C");
    }
    if REG_TPPOLL_8125 != 0x90 {
        return TestResult::Fail("TxPoll_8125 must be at 0x90");
    }
    // RX_FETCH_DFLT_8125 is `8 << 27` per
    // `rtl_init_rxcfg(RTL_GIGA_MAC_VER_61)`. Off-by-one here would
    // silently kill RX throughput on real silicon.
    if RX_FETCH_DFLT_8125 != 8 << 27 {
        return TestResult::Fail("RX_FETCH_DFLT_8125 != 8 << 27");
    }
    // TxPoll NPQ bit didn't move between RTL8169 (0x38) and RTL8125
    // (0x90) — same bit-6 of the byte.
    if TPPOLL_NPQ != 1 << 6 {
        return TestResult::Fail("TPPOLL_NPQ must be bit 6");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_register_offsets);

fn smoke_rtl8125_int32_bits() -> TestResult {
    // The 32-bit IMR/ISR bits at the low 8 bits match the legacy
    // 16-bit alias bit numbers (ROK=0, TOK=2, LinkChg=5). Higher
    // bits are 8125-only.
    if INT32_ROK != 1 << 0 {
        return TestResult::Fail("INT32_ROK at wrong bit");
    }
    if INT32_TOK != 1 << 2 {
        return TestResult::Fail("INT32_TOK at wrong bit");
    }
    if INT32_LINKCHG != 1 << 5 {
        return TestResult::Fail("INT32_LINKCHG at wrong bit");
    }
    // ROK + TOK + LinkChg = 0x25. This is the mask Stage 2 unmasks
    // at IMR — make sure the bitwise OR doesn't silently collapse.
    if INT32_ROK | INT32_TOK | INT32_LINKCHG != 0x25 {
        return TestResult::Fail("Stage-2 IMR unmask set != 0x25");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_int32_bits);

// ── Stage 2: chip XID classification ──────────────────────────────

fn smoke_rtl8125_decode_xid() -> TestResult {
    // Linux r8169_main.c:5647 — xid = (txconfig >> 20) & 0xfcf.
    // A TxConfig word with the 12 XID bits at positions [31:20]
    // landing 0x641 → RTL8125B.
    let txcfg = 0x641u32 << 20;
    if decode_xid(txcfg) != 0x641 {
        return TestResult::Fail("decode_xid stripped too much");
    }
    // The high 4 bits of the 16-bit XID slot are reserved; the
    // 0xfcf mask drops them so 0xf41 → 0xf41 & 0xfcf = 0xf41
    // *with* the f0 bits cleared = 0xc41. Verify the mask works.
    let txcfg2 = 0xf41u32 << 20;
    if decode_xid(txcfg2) != (0xf41 & 0xfcf) {
        return TestResult::Fail("decode_xid mask wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_decode_xid);

fn smoke_rtl8125_chip_kind_classification() -> TestResult {
    // The four XIDs we definitely see on consumer hardware.
    if chip_kind_from_xid(0x609) != ChipKind::Rtl8125A {
        return TestResult::Fail("0x609 should classify as RTL8125A");
    }
    if chip_kind_from_xid(0x641) != ChipKind::Rtl8125B {
        return TestResult::Fail("0x641 should classify as RTL8125B");
    }
    if chip_kind_from_xid(0x688) != ChipKind::Rtl8125D {
        return TestResult::Fail("0x688 should classify as RTL8125D");
    }
    if chip_kind_from_xid(0x681) != ChipKind::Rtl8125Bp {
        return TestResult::Fail("0x681 should classify as RTL8125BP");
    }
    if chip_kind_from_xid(0x708) != ChipKind::Rtl8125Cp {
        return TestResult::Fail("0x708 should classify as RTL8125CP");
    }
    if chip_kind_from_xid(0x68a) != ChipKind::Rtl8125K {
        return TestResult::Fail("0x68a should classify as RTL8125K");
    }
    if chip_kind_from_xid(0x68b) != ChipKind::Rtl9151A {
        return TestResult::Fail("0x68b should classify as RTL9151A");
    }
    if chip_kind_from_xid(0x689) != ChipKind::Rtl8125D {
        return TestResult::Fail("0x689 should classify as RTL8125D");
    }
    // Firmware blob per XID (Linux `rtl_firmware` table).
    if super::firmware_name_for(0x609) != Some("rtl_nic/rtl8125a-3.fw") {
        return TestResult::Fail("0x609 firmware name is wrong");
    }
    if super::firmware_name_for(0x688) != Some("rtl_nic/rtl8125d-1.fw") {
        return TestResult::Fail("0x688 firmware name is wrong");
    }
    if super::firmware_name_for(0x689) != Some("rtl_nic/rtl8125d-2.fw") {
        return TestResult::Fail("0x689 firmware name is wrong");
    }
    if super::firmware_name_for(0x123).is_some() {
        return TestResult::Fail("unknown XID must have no firmware name");
    }
    // Only 8125A splits its table: firmware runs mid-table in
    // Linux, so the pre part must be non-empty and the post part
    // must start after the firmware point; every other variant
    // runs firmware first (empty pre part).
    let (pre_a, post_a) = super::phy_table_for(ChipKind::Rtl8125A);
    if pre_a.is_empty() || post_a.is_empty() {
        return TestResult::Fail("8125A must split its PHY table");
    }
    let (pre_b, post_b) = super::phy_table_for(ChipKind::Rtl8125B);
    if !pre_b.is_empty() || post_b.is_empty() {
        return TestResult::Fail("8125B must run firmware first");
    }
    let (pre_u, post_u) = super::phy_table_for(ChipKind::Unknown(0x123));
    if !pre_u.is_empty() || !post_u.is_empty() {
        return TestResult::Fail("unknown kind must have no PHY table");
    }
    // 0x123 is reserved / unknown. Driver still attempts bring-up.
    match chip_kind_from_xid(0x123) {
        ChipKind::Unknown(0x123) => {}
        _ => return TestResult::Fail("unknown XID didn't surface raw value"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8125",
    smoke_rtl8125_chip_kind_classification
);

// ── Stage 2: RX descriptor ring round-trip ────────────────────────
//
// FakeMmio isn't useful here — the on-wire RX descriptor IS the data
// the chip DMAs to. These tests use a real `[TxDesc; RING_LEN]` page
// (the RX and TX descriptors share the 16-byte shape per
// `rtl_hw_start_8125_common` line 3877 of Linux r8169_main.c which
// holds the "new descriptor format" *disabled*) and exercise the
// pure-data side of the prepare → consume cycle.

fn smoke_rtl8125_build_rx_desc_round_trip() -> TestResult {
    // Mid-ring slot 13 carrying a 2 KiB buffer (the Stage-2 default
    // RX_BUF_LEN). OWN must be set, length must round-trip.
    let d = build_rx_desc(13, 0xCAFE_BABE_DEAD_BEEFu64, RX_BUF_LEN as u32);
    if d.flags_len & RXD_OWN_LOCAL == 0 {
        return TestResult::Fail("OWN not set on prepared RX desc");
    }
    if d.flags_len & RXD_LEN_MASK_LOCAL != RX_BUF_LEN as u32 {
        return TestResult::Fail("RX buffer length not preserved");
    }
    if d.flags_len & RXD_EOR_LOCAL != 0 {
        return TestResult::Fail("mid-ring slot wrongly carries EOR");
    }
    if d.vlan != 0 {
        return TestResult::Fail("vlan not zero");
    }
    if d.addr_lo != 0xDEAD_BEEF {
        return TestResult::Fail("addr_lo wrong");
    }
    if d.addr_hi != 0xCAFE_BABE {
        return TestResult::Fail("addr_hi wrong");
    }

    // Last slot must set EOR so the chip's ring pointer wraps.
    let last = build_rx_desc(RING_LEN - 1, 0xABCD_0000_1234_0000u64, RX_BUF_LEN as u32);
    if last.flags_len & RXD_EOR_LOCAL == 0 {
        return TestResult::Fail("RING_LEN-1 slot missing EOR");
    }
    // EOR set must not corrupt the length field.
    if last.flags_len & RXD_LEN_MASK_LOCAL != RX_BUF_LEN as u32 {
        return TestResult::Fail("EOR set leaked into length field");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8125",
    smoke_rtl8125_build_rx_desc_round_trip
);

fn smoke_rtl8125_rx_ring_populate() -> TestResult {
    // Mirror what `bring_up` does at step 6b: pre-fill an RX ring
    // with one descriptor per slot, each pointing at a distinct
    // phys-addr cookie. The ring is host-side memory here so we use
    // an `alloc::vec::Vec` instead of `alloc_coherent`; the layout
    // is what matters.
    let mut ring: alloc::vec::Vec<TxDesc> = alloc::vec::Vec::with_capacity(RING_LEN);
    for i in 0..RING_LEN {
        // Make each phys-addr a unique sentinel so a misaligned
        // store to the wrong slot surfaces.
        let cookie = 0x1000_0000u64 | ((i as u64) << 4);
        ring.push(build_rx_desc(i, cookie, RX_BUF_LEN as u32));
    }
    // Every slot must be NIC-owned (OWN=1) after prepare.
    for (i, d) in ring.iter().enumerate() {
        if d.flags_len & RXD_OWN_LOCAL == 0 {
            return TestResult::Fail("OWN missing on a prepared RX slot");
        }
        // Only the last slot may carry EOR.
        let has_eor = d.flags_len & RXD_EOR_LOCAL != 0;
        if i == RING_LEN - 1 {
            if !has_eor {
                return TestResult::Fail("last slot missing EOR");
            }
        } else if has_eor {
            return TestResult::Fail("mid slot carries EOR");
        }
        // Phys cookies must be at their assigned slot — catches a
        // build_rx_desc swap of word2/word3.
        let want_lo = (0x1000_0000u64 | ((i as u64) << 4)) as u32;
        let want_hi = ((0x1000_0000u64 | ((i as u64) << 4)) >> 32) as u32;
        if d.addr_lo != want_lo || d.addr_hi != want_hi {
            return TestResult::Fail("phys address split landed on wrong slot");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_rx_ring_populate);

fn smoke_rtl8125_rx_buf_len_fits_mask() -> TestResult {
    // RX_BUF_LEN must fit inside the 14-bit RXD length field. A
    // larger value would silently corrupt the OWN/EOR/LS bits when
    // OR'd into word0.
    if RX_BUF_LEN as u32 > RXD_LEN_MASK_LOCAL {
        return TestResult::Fail("RX_BUF_LEN overflows 14-bit RXD length");
    }
    // The 14-bit ceiling for the length field is 0x3FFF = 16383
    // bytes; the 8125 supports up to 16 KiB - 1 jumbo frames per
    // Linux's `R8169_RX_BUF_SIZE` = `(SZ_16K - 1)`. Stage 2 picks
    // 2 KiB — plenty of headroom.
    if RXD_LEN_MASK_LOCAL != 0x3FFF {
        return TestResult::Fail("RXD_LEN_MASK should be 14-bit (0x3FFF)");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_rx_buf_len_fits_mask);

// ── Stage 2: PHYStatus decode ─────────────────────────────────────

fn smoke_rtl8125_phystat_decode() -> TestResult {
    // 1000bpsF + LinkStatus + FullDup — what a 1G or 2.5G live link
    // reports (2.5G surfaces as 1000bpsF in PHYStatus; the real speed
    // comes from PHYAR-side registers).
    let ps = PhyStatus::parse(PHYSTAT_LINKSTS | PHYSTAT_FULLDUP | PHYSTAT_1000BPSF);
    if !ps.link_up {
        return TestResult::Fail("LinkSts bit not decoded");
    }
    if !ps.full_duplex {
        return TestResult::Fail("FullDup bit not decoded");
    }
    if !ps.speed_1000m {
        return TestResult::Fail("1000bpsF bit not decoded");
    }
    if ps.speed_100m || ps.speed_10m {
        return TestResult::Fail("Spurious 10/100M flag set");
    }
    if ps.speed_label() != "1000M-or-2.5G" {
        return TestResult::Fail("speed_label wrong for 1G/2.5G");
    }

    // Link down — every speed bit should read false.
    let down = PhyStatus::parse(0);
    if down.link_up {
        return TestResult::Fail("link_up set on zero PHYStatus");
    }
    if down.speed_label() != "down" {
        return TestResult::Fail("speed_label not 'down' on zero status");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_phystat_decode);

// ── Runtime MTU switch (#1276) ───────────────────────────────────────

fn smoke_rtl8125_mtu_switch() -> TestResult {
    use super::RtlNic;
    use crate::features::{
        apply_eee_txidle, apply_jumbo_config, eee_txidle_timer, mtu_transition, RegLog,
        REG_CONFIG3, REG_CONFIG4, REG_EEE_TXIDLE_TIMER_8125,
    };

    // Version map: every known 8125 kind is 16K class (VER_61..66).
    for (kind, ver) in [
        (ChipKind::Rtl8125A, 61u32),
        (ChipKind::Rtl8125B, 63),
        (ChipKind::Rtl8125D, 64),
        (ChipKind::Rtl8125Cp, 65),
        (ChipKind::Rtl8125Bp, 66),
    ] {
        if RtlNic::mac_version_for_kind(kind) != ver {
            return TestResult::Fail("chip-kind → MAC version map drifted");
        }
        // Range: floor 68, ceiling = 16K max.
        if mtu_transition(Some(ver), 67).is_ok() {
            return TestResult::Fail("MTU 67 accepted below the 68 floor");
        }
        if mtu_transition(Some(ver), 68).is_err() {
            return TestResult::Fail("MTU 68 rejected");
        }
        if mtu_transition(Some(ver), 16 * 1024 - 22).is_err() {
            return TestResult::Fail("16K max MTU rejected");
        }
        if mtu_transition(Some(ver), 16 * 1024 - 21).is_ok() {
            return TestResult::Fail("MTU above the 16K max accepted");
        }
    }
    // Unknown XID maps to version 0, which the hook reports as
    // no version: fail-closed 9K ceiling + modern offload rules.
    if RtlNic::mac_version_for_kind(ChipKind::Unknown(0x999)) != 0 {
        return TestResult::Fail("unknown kind must map to version 0");
    }
    if mtu_transition(None, 9 * 1024 - 22).is_err() {
        return TestResult::Fail("unknown-version max MTU rejected");
    }
    if mtu_transition(None, 9 * 1024 - 21).is_ok() {
        return TestResult::Fail("unknown-version MTU above max accepted");
    }
    // Jumbo boundary + fix_features matrix on VER_61.
    let plain = match mtu_transition(Some(61), 1500) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("1500 rejected"),
    };
    if plain.jumbo || !plain.tx_checksum || !plain.tso {
        return TestResult::Fail("1500 must be non-jumbo with full TX offload");
    }
    let jumbo = match mtu_transition(Some(61), 1501) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("1501 rejected"),
    };
    if !jumbo.jumbo || jumbo.tx_checksum || jumbo.tso {
        return TestResult::Fail("jumbo on VER_61 must drop CSUM + TSO");
    }
    let big = match mtu_transition(Some(61), 2048) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("2048 rejected"),
    };
    if big.tso || big.tx_checksum {
        return TestResult::Fail("2048 on VER_61 must drop CSUM + TSO");
    }
    // Fixture register conversation: the VER_61 jumbo program
    // writes no Config bits (Linux `rtl_jumbo_config` default
    // arm) and re-times the EEE idle timer to mtu + 14 + 0x20.
    let mut regs = RegLog::new();
    // SAFETY: RegLog fixture — no hardware is touched.
    unsafe {
        apply_jumbo_config(&mut regs, 61, true);
        apply_eee_txidle(&mut regs, 9000);
    }
    if !regs.writes_to(REG_CONFIG3).is_empty() || !regs.writes_to(REG_CONFIG4).is_empty() {
        return TestResult::Fail("VER_61 jumbo program must not touch Config3/4");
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
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_mtu_switch);

// ── NicModel mapping (#2447) ───────────────────────────────────────

fn smoke_rtl8125_model() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicU64};

    use super::{
        alloc_coherent, ChipKind, DomainId, IrqSafeSpinLock, MmioRegion, Rtl8125Nic, RtlNic,
        RING_BYTES, RING_LEN, RTL_DEV_8125, RTL_VENDOR,
    };
    use crate::{HwNic, NicModel};

    // The enum → PCI id pair for this device id.
    if NicModel::RealtekRtl8125.primary_pci_id() != (RTL_VENDOR, RTL_DEV_8125) {
        return TestResult::Fail("RealtekRtl8125 primary_pci_id != (0x10EC, 0x8125)");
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
    let rx_ring = match alloc_coherent(RING_BYTES, DomainId::DRIVER_0) {
        Ok(r) => r,
        Err(_) => return TestResult::Fail("fixture RX ring alloc failed"),
    };
    let nic = RtlNic {
        mmio: csr,
        tx_ring,
        tx_pool: alloc::vec::Vec::new(),
        tx_head: IrqSafeSpinLock::new(0),
        tx_posted_at: IrqSafeSpinLock::new([0; RING_LEN]),
        tx_timeouts: AtomicU64::new(0),
        tx_resets: AtomicU64::new(0),
        recovering: AtomicBool::new(false),
        tx_epoch: AtomicU64::new(0),
        rx_ring,
        rx_pool: alloc::vec::Vec::new(),
        rx_head: IrqSafeSpinLock::new(0),
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        xid: 0,
        chip_kind: ChipKind::Rtl8125A,
        mtu: IrqSafeSpinLock::new(1500),
        wol_opts: IrqSafeSpinLock::new(crate::features::WolOpts::NONE),
        link_up: false,
        suspended: AtomicBool::new(false),
        phy_ready: AtomicBool::new(true),
        irq_vector: None,
        msix: None,
        addr: narf_bus::BusAddr::Mmio(mem.phys_addr()),
        ifname: crate::publish::IfName::new(),
        rx_ipc_ring: IrqSafeSpinLock::new(None),
        tx_ipc_ring: IrqSafeSpinLock::new(None),
    };
    let iface = Rtl8125Nic {
        nic: Arc::new(nic),
        name: "rtl8125",
    };
    if iface.model() != NicModel::RealtekRtl8125 {
        return TestResult::Fail("rtl8125 model() != RealtekRtl8125");
    }
    // Keep the fake MMIO backing alive until the iface is dropped.
    drop(iface);
    drop(mem);
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_model);

// ── TX watchdog (issue #796) ─────────────────────────────────────────

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

fn smoke_rtl8125_tx_stall_detection() -> TestResult {
    use super::{tx_note_completed, tx_stalled, RING_LEN, TX_TIMEOUT_NS};
    let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
    let mut posted = [0u64; RING_LEN];
    if tx_stalled(&posted, 1_000_000, timeout) {
        return TestResult::Fail("rtl8125 idle TX ring reported stalled");
    }
    let now = 10_000_000u64;
    posted[5] = now;
    if tx_stalled(&posted, now + timeout, timeout) {
        return TestResult::Fail("rtl8125 TX stall fired at exactly the timeout");
    }
    if !tx_stalled(&posted, now + timeout + 1, timeout) {
        return TestResult::Fail("rtl8125 TX stall did not fire past the timeout");
    }
    // A second, later post does not mask the older stuck one...
    posted[6] = now + 100;
    if !tx_stalled(&posted, now + timeout + 1, timeout) {
        return TestResult::Fail("rtl8125 later TX post masked the stuck descriptor");
    }
    // ...and completing the oldest clears the stall once nothing
    // aged remains.
    tx_note_completed(&mut posted, 5, now);
    if tx_stalled(&posted, now + timeout + 1, timeout) {
        return TestResult::Fail("rtl8125 TX stall survived completing the stuck slot");
    }
    // A completion stamped for a different post leaves the
    // current post's stamp alone.
    tx_note_completed(&mut posted, 6, now);
    if posted[6] == 0 {
        return TestResult::Fail("rtl8125 completion cleared a different post's stamp");
    }
    tx_note_completed(&mut posted, 6, now + 100);
    if tx_stalled(&posted, now + timeout + 1, timeout) {
        return TestResult::Fail("rtl8125 empty TX ring reported stalled");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8125", smoke_rtl8125_tx_stall_detection);

/// Fake RTL8125 for the TX-timeout fixture: a 4 KiB MMIO backing
/// page plus a sleep-pump that emulates the two hardware
/// behaviours recovery depends on — CR.RST self-clear
/// (datasheet §2.4) and TX descriptor completion (OWN clear) once
/// the test arms it. Built from the spec (register offsets, reset
/// semantics), never from the implementation's constants.
static FIXTURE_MMIO: AtomicU64 = AtomicU64::new(0);
static FIXTURE_COMPLETE_TX: AtomicBool = AtomicBool::new(false);
static FIXTURE_PUMP_REGISTERED: AtomicBool = AtomicBool::new(false);

fn fixture_pump() {
    let base = FIXTURE_MMIO.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    // SAFETY: fixture-owned fake MMIO; base is published by the
    // fixture and cleared on drop. The backing page is 4 KiB, so
    // every register offset below is in bounds.
    unsafe {
        let cr = core::ptr::read_volatile((base + super::REG_CR) as *const u8);
        if cr & super::CR_RST != 0 {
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
    device: super::RtlNic,
    _mmio_mem: super::DmaBuffer,
}

impl TxTimeoutFixture {
    fn new() -> Self {
        use super::{
            alloc_coherent, channel, ChipKind, DomainId, Frame, IrqSafeSpinLock, MmioRegion,
            RtlNic, CR_RE, CR_TE, PHYSTAT_LINKSTS, REG_CR, REG_PHYSTAT, REG_RDSAR, REG_RMS,
            REG_TNPDS, RING_BYTES, RING_LEN, RX_BUF_LEN, RX_RING_N, TX_BUF_LEN, TX_RING_N,
        };
        // 4 KiB fake BAR2.
        let mut mem = alloc_coherent(4096, DomainId::DRIVER_0).unwrap();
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
        FIXTURE_MMIO.store(csr.virt, Ordering::Release);
        if !FIXTURE_PUMP_REGISTERED.swap(true, Ordering::AcqRel) {
            narf_scheduler::sleep_pumps::register_nested_only(fixture_pump);
        }
        let tx_ring = alloc_coherent(RING_BYTES, DomainId::DRIVER_0).unwrap();
        let rx_ring = alloc_coherent(RING_BYTES, DomainId::DRIVER_0).unwrap();
        let mut tx_pool = alloc::vec::Vec::with_capacity(RING_LEN);
        for _ in 0..RING_LEN {
            tx_pool.push(alloc_coherent(TX_BUF_LEN, DomainId::DRIVER_0).unwrap());
        }
        let mut rx_pool = alloc::vec::Vec::with_capacity(RING_LEN);
        for _ in 0..RING_LEN {
            rx_pool.push(alloc_coherent(RX_BUF_LEN, DomainId::DRIVER_0).unwrap());
        }
        let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
        let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();
        let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let device = RtlNic {
            mmio: csr,
            tx_ring,
            tx_pool,
            tx_head: IrqSafeSpinLock::new(0),
            tx_posted_at: IrqSafeSpinLock::new([0; RING_LEN]),
            tx_timeouts: AtomicU64::new(0),
            tx_resets: AtomicU64::new(0),
            recovering: AtomicBool::new(false),
            tx_epoch: AtomicU64::new(0),
            rx_ring,
            rx_pool,
            rx_head: IrqSafeSpinLock::new(0),
            mac,
            xid: 0,
            chip_kind: ChipKind::Rtl8125B,
            mtu: IrqSafeSpinLock::new(1500),
            wol_opts: IrqSafeSpinLock::new(crate::features::WolOpts::NONE),
            link_up: true,
            suspended: AtomicBool::new(false),
            phy_ready: AtomicBool::new(true),
            irq_vector: None,
            msix: None,
            addr: narf_bus::BusAddr::Mmio(mem.phys_addr()),
            ifname: crate::publish::IfName::new(),
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
        };
        // Bring-up register program (steps 5–6b), minus the PHY
        // tables and the registers `recover` must prove it
        // programs (TCR/MTPS/RCR): C+CR, TX/RX ring bases, CR.
        let tx_phys = device.tx_ring.dma_addr().raw();
        let rx_ring_phys = device.rx_ring.dma_addr().raw();
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            let mut regs = crate::features::MmioRegs(&device.mmio);
            crate::features::apply_cplus(&mut regs, false, true);
            crate::features::apply_eee_txidle(&mut regs, 1500);
            device.mmio.write32(REG_TNPDS, tx_phys as u32);
            device.mmio.write32(REG_TNPDS + 4, (tx_phys >> 32) as u32);
        }
        RtlNic::prime_rx_ring(&device.rx_ring, &device.rx_pool);
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            device.mmio.write32(REG_RDSAR, rx_ring_phys as u32);
            device
                .mmio
                .write32(REG_RDSAR + 4, (rx_ring_phys >> 32) as u32);
            device.mmio.write16(REG_RMS, RX_BUF_LEN as u16);
            device.mmio.write8(REG_CR, CR_TE | CR_RE);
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

fn smoke_rtl8125_tx_timeout_recovery_fixture() -> TestResult {
    use super::{
        tx_stalled, NicError, TxMeta, CR_RE, CR_TE, RCR_MXDMA_UNLIMITED, REG_CR, REG_RCR,
        REG_RDSAR, REG_RMS, REG_TCR, REG_TNPDS, RX_BUF_LEN, TCR_MXDMA_UNLIMITED, TX_TIMEOUT_NS,
    };
    let fixture = TxTimeoutFixture::new();
    let device = &fixture.device;
    let frame = [0xAAu8; 64];
    // 1. Stall: the fake device never completes the descriptor.
    //    `transmit` polls OWN for 250 ms and reports `TxTimeout`;
    //    the slot stays posted (`tx_head` advanced, stamp left).
    if device.transmit(&frame, &TxMeta::plain()) != Err(NicError::TxTimeout) {
        return TestResult::Fail("rtl8125 TX did not time out on a wedged ring");
    }
    let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
    let posted = device.tx_posted_at.lock()[0];
    if posted == 0 {
        return TestResult::Fail("rtl8125 TX post did not stamp a post time");
    }
    // 2. The watchdog does not fire inside the grace period...
    if device.check_tx_watchdog_at(posted + timeout) {
        return TestResult::Fail("rtl8125 watchdog fired at exactly the timeout");
    }
    if device.tx_resets() != 0 || device.tx_timeouts() != 0 {
        return TestResult::Fail("rtl8125 watchdog counted a recovery it did not fire");
    }
    // ...but fires past it, resets the controller, and the ring
    // comes back.
    if !device.check_tx_watchdog_at(posted + timeout + 1) {
        return TestResult::Fail("rtl8125 watchdog did not fire past the timeout");
    }
    if device.tx_timeouts() != 1 || device.tx_resets() != 1 {
        return TestResult::Fail("rtl8125 watchdog recovery was not counted");
    }
    // The recovery advanced the TX epoch exactly once, so a
    // `transmit` whose OWN poll straddled the reset cannot
    // mistake the zeroed ring for a completion.
    if device.tx_epoch.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("rtl8125 recovery did not advance the TX epoch");
    }
    // SAFETY: fixture-owned fake MMIO.
    unsafe {
        let tnpds_lo = device.mmio.read32(REG_TNPDS) as u64;
        let tnpds_hi = device.mmio.read32(REG_TNPDS + 4) as u64;
        if (tnpds_hi << 32) | tnpds_lo != device.tx_ring.dma_addr().raw() {
            return TestResult::Fail("rtl8125 recovery left a stale TX ring base");
        }
        if device.mmio.read8(REG_CR) & (CR_TE | CR_RE) != (CR_TE | CR_RE) {
            return TestResult::Fail("rtl8125 recovery left TX/RX disabled");
        }
        if device.mmio.read32(REG_TCR) & TCR_MXDMA_UNLIMITED == 0 {
            return TestResult::Fail("rtl8125 recovery left TCR unprogrammed");
        }
        let rdsar_lo = device.mmio.read32(REG_RDSAR) as u64;
        let rdsar_hi = device.mmio.read32(REG_RDSAR + 4) as u64;
        if (rdsar_hi << 32) | rdsar_lo != device.rx_ring.dma_addr().raw() {
            return TestResult::Fail("rtl8125 recovery left a stale RX ring base");
        }
        if device.mmio.read16(REG_RMS) != RX_BUF_LEN as u16 {
            return TestResult::Fail("rtl8125 recovery left RMS unprogrammed");
        }
        if device.mmio.read32(REG_RCR) & RCR_MXDMA_UNLIMITED == 0 {
            return TestResult::Fail("rtl8125 recovery left RCR unprogrammed");
        }
    }
    if tx_stalled(&device.tx_posted_at.lock(), posted + timeout + 1, timeout) {
        return TestResult::Fail("rtl8125 TX stall survived the recovery");
    }
    // 3. Traffic resumes: with the fake device completing
    // descriptors again, a fresh post completes.
    FIXTURE_COMPLETE_TX.store(true, Ordering::Release);
    if device.transmit(&frame, &TxMeta::plain()).is_err() {
        return TestResult::Fail("rtl8125 TX did not resume after recovery");
    }
    // The completed frame cleared its post time, so nothing aged
    // remains for the watchdog to fire on.
    if device.tx_posted_at.lock()[0] != 0 {
        return TestResult::Fail("rtl8125 completed TX left a stale post time");
    }
    if device.check_tx_watchdog_at(narf_time::now_cycles()) {
        return TestResult::Fail("rtl8125 watchdog fired on an empty ring");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8125",
    smoke_rtl8125_tx_timeout_recovery_fixture
);

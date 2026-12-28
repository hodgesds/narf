// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/realtek/. See LICENSES.md.

//! RTL8126 driver smokes.
//!
//! Stage 1: PCI match table for RTL8126 + 0x5000 variant.
//! Stage 2: MAC-version decode (VER_70 XIDs 0x649 / 0x64a), descriptor
//!          layout shared with RTL8125, 5G link-status decode via
//!          PHYStatus bit 7 (`TBI_Enable` / 5G flag).

#![cfg(target_arch = "x86_64")]

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{
    build_rx_desc, build_tx_desc, cr_reset_value, decode_mac, decode_xid, mac_is_invalid,
    mac_version_from_xid, name_for, MacVersion, PhyStatus, TxDesc, CR_RST, INT32_LINKCHG,
    INT32_ROK, INT32_TOK, PHYSTAT_1000BPSF, PHYSTAT_FULLDUP, PHYSTAT_LINKSTS, PHYSTAT_TBI_OR_5G,
    REG_IMR_8125, REG_INT_CFG0_8125, REG_ISR_8125, REG_TPPOLL_8125, RING_LEN, RTL_DEV_8126,
    RTL_DEV_8126_VAR, RTL_VENDOR, RXD_EOR, RXD_LEN_MASK, RXD_OWN, RX_BUF_LEN, RX_FETCH_DFLT_8125,
    RX_PAUSE_SLOT_ON, TPPOLL_8125_NPQ, TXD_EOR, TXD_FS, TXD_LS, TXD_OWN,
};

// ── Smoke 1: PCI match table ──────────────────────────────────────────

fn smoke_rtl8126_pci_match_table() -> TestResult {
    use narf_bus::driver_match::__reset_for_test;
    use narf_bus::{registered_pci_drivers, MatchKind};
    __reset_for_test();
    super::register_pci_driver();
    let registered = registered_pci_drivers();
    for did in [RTL_DEV_8126, RTL_DEV_8126_VAR] {
        let matched = registered.iter().any(|m| {
            matches!(m.kind, MatchKind::VendorDevice {
                vendor: RTL_VENDOR, device,
            } if device == did)
        });
        if !matched {
            return TestResult::Fail("rtl8126 PCI match table missing a device id");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_pci_match_table);

fn smoke_rtl8126_name_for_known_ids() -> TestResult {
    if name_for(RTL_DEV_8126) != "rtl8126" {
        return TestResult::Fail("rtl8126 name wrong");
    }
    if name_for(RTL_DEV_8126_VAR) != "rtl8126-var" {
        return TestResult::Fail("rtl8126-var name wrong");
    }
    if name_for(0xFFFF) != "rtl8126" {
        return TestResult::Fail("default name wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_name_for_known_ids);

// ── Smoke 2: MAC version detect (VER_70) ─────────────────────────────

fn smoke_rtl8126_mac_version_ver70() -> TestResult {
    // Linux rtl_chip_infos[] lines 109–110:
    //   { 0x7cf, 0x64a, RTL_GIGA_MAC_VER_70, "RTL8126A", … },
    //   { 0x7cf, 0x649, RTL_GIGA_MAC_VER_70, "RTL8126A", … },
    // Both XIDs must map to MacVersion::Ver70.
    let xid_a = decode_xid(0x649u32 << 20);
    if xid_a != 0x649 {
        return TestResult::Fail("decode_xid mangled 0x649");
    }
    let xid_b = decode_xid(0x64au32 << 20);
    if xid_b != 0x64a {
        return TestResult::Fail("decode_xid mangled 0x64a");
    }
    if mac_version_from_xid(0x649) != MacVersion::Ver70 {
        return TestResult::Fail("XID 0x649 should be Ver70");
    }
    if mac_version_from_xid(0x64a) != MacVersion::Ver70 {
        return TestResult::Fail("XID 0x64a should be Ver70");
    }
    // RTL8125B XID (0x641) must NOT match Ver70.
    match mac_version_from_xid(0x641) {
        MacVersion::Unknown(0x641) => {}
        _ => return TestResult::Fail("RTL8125B XID 0x641 wrongly classified as Ver70"),
    }
    // Unknown XID surfaces the raw value.
    match mac_version_from_xid(0xABC) {
        MacVersion::Unknown(0xABC) => {}
        _ => return TestResult::Fail("unknown XID didn't surface raw value"),
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_mac_version_ver70);

// ── Smoke 3: 5G link-status decode ───────────────────────────────────

fn smoke_rtl8126_5g_link_status_decode() -> TestResult {
    // 5 Gbps link: TBI_Enable (bit 7) + LinkStatus (bit 1) + FullDup.
    let byte_5g = PHYSTAT_TBI_OR_5G | PHYSTAT_LINKSTS | PHYSTAT_FULLDUP;
    let ps = PhyStatus::parse(byte_5g);
    if !ps.link_up {
        return TestResult::Fail("5G: LinkSts not decoded");
    }
    if !ps.full_duplex {
        return TestResult::Fail("5G: FullDup not decoded");
    }
    if !ps.speed_5g {
        return TestResult::Fail("5G: TBI_Enable / 5G flag not decoded");
    }
    if ps.speed_1000m_or_above {
        return TestResult::Fail("5G: speed_1000m_or_above wrongly set when bit4=0");
    }
    if ps.speed_label() != "5G" {
        return TestResult::Fail("5G: speed_label not '5G'");
    }

    // 1G link (no TBI_Enable): surfaces as "1000M-or-2.5G".
    let byte_1g = PHYSTAT_LINKSTS | PHYSTAT_FULLDUP | PHYSTAT_1000BPSF;
    let ps1g = PhyStatus::parse(byte_1g);
    if !ps1g.speed_1000m_or_above {
        return TestResult::Fail("1G: speed_1000m_or_above not set");
    }
    if ps1g.speed_5g {
        return TestResult::Fail("1G: speed_5g wrongly set");
    }
    if ps1g.speed_label() != "1000M-or-2.5G" {
        return TestResult::Fail("1G: speed_label wrong");
    }

    // Link down.
    let down = PhyStatus::parse(0);
    if down.link_up {
        return TestResult::Fail("down: link_up set on zero");
    }
    if down.speed_label() != "down" {
        return TestResult::Fail("down: speed_label not 'down'");
    }

    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_5g_link_status_decode);

// ── Smoke 4: TX/RX descriptor layout shared with RTL8125 ─────────────

fn smoke_rtl8126_txdesc_layout_shared_with_8125() -> TestResult {
    // Same 16-byte `repr(C, align(16))` shape as rtl8125::TxDesc.
    // The RTL8126 `rtl_hw_start_8125_common` keeps new-descriptor-
    // format disabled, so the on-wire layout is identical.
    if core::mem::size_of::<TxDesc>() != 16 {
        return TestResult::Fail("TxDesc not 16 bytes");
    }
    if core::mem::align_of::<TxDesc>() != 16 {
        return TestResult::Fail("TxDesc not 16-byte aligned");
    }
    let d = TxDesc {
        flags_len: 0x11223344,
        vlan: 0x55667788,
        addr_lo: 0x99AABBCC,
        addr_hi: 0xDDEEFF00,
    };
    let p = (&d) as *const _ as *const u32;
    // SAFETY: repr(C) layout, in-bounds read.
    let (w0, w1, w2, w3) = unsafe { (*p, *p.add(1), *p.add(2), *p.add(3)) };
    if w0 != 0x11223344 || w1 != 0x55667788 || w2 != 0x99AABBCC || w3 != 0xDDEEFF00 {
        return TestResult::Fail("TxDesc word order mismatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8126",
    smoke_rtl8126_txdesc_layout_shared_with_8125
);

fn smoke_rtl8126_build_tx_desc_round_trip() -> TestResult {
    // Mid-ring slot must not carry EOR.
    let d = build_tx_desc(7, 0xDEAD_BEEF_CAFE_F00Du64, 0x05DC);
    let want_flags = TXD_OWN | TXD_FS | TXD_LS | 0x05DC;
    if d.flags_len != want_flags {
        return TestResult::Fail("mid-ring flags_len mismatch");
    }
    if d.flags_len & TXD_EOR != 0 {
        return TestResult::Fail("mid-ring slot wrongly carries EOR");
    }
    if d.addr_lo != 0xCAFE_F00D || d.addr_hi != 0xDEAD_BEEF {
        return TestResult::Fail("64-bit phys split wrong");
    }
    // Last slot must carry EOR.
    let last = build_tx_desc(RING_LEN - 1, 0x1_0000_0000u64, 64);
    if last.flags_len & TXD_EOR == 0 {
        return TestResult::Fail("RING_LEN-1 slot missing EOR");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8126",
    smoke_rtl8126_build_tx_desc_round_trip
);

fn smoke_rtl8126_build_rx_desc_round_trip() -> TestResult {
    let d = build_rx_desc(13, 0xCAFE_BABE_DEAD_BEEFu64, RX_BUF_LEN as u32);
    if d.flags_len & RXD_OWN == 0 {
        return TestResult::Fail("OWN not set on prepared RX desc");
    }
    if d.flags_len & RXD_LEN_MASK != RX_BUF_LEN as u32 {
        return TestResult::Fail("RX buffer length not preserved");
    }
    if d.flags_len & RXD_EOR != 0 {
        return TestResult::Fail("mid-ring slot wrongly carries EOR");
    }
    if d.addr_lo != 0xDEAD_BEEF || d.addr_hi != 0xCAFE_BABE {
        return TestResult::Fail("phys split wrong");
    }
    let last = build_rx_desc(RING_LEN - 1, 0, RX_BUF_LEN as u32);
    if last.flags_len & RXD_EOR == 0 {
        return TestResult::Fail("last slot missing EOR");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8126",
    smoke_rtl8126_build_rx_desc_round_trip
);

// ── Smoke 5: RX_PAUSE_SLOT_ON constant ───────────────────────────────

fn smoke_rtl8126_rx_pause_slot_on() -> TestResult {
    // Linux r8169_main.c line 282:
    //   #define RX_PAUSE_SLOT_ON (1 << 11)  /* 8125b and later */
    // RTL8126 (VER_70) falls in the VER_63..LAST range that enables
    // this bit. Off-by-one here would set the wrong RCR bit.
    if RX_PAUSE_SLOT_ON != 1 << 11 {
        return TestResult::Fail("RX_PAUSE_SLOT_ON must be bit 11 (1 << 11)");
    }
    // Also confirm RX_FETCH_DFLT_8125 is still 8 << 27 (shared constant).
    if RX_FETCH_DFLT_8125 != 8 << 27 {
        return TestResult::Fail("RX_FETCH_DFLT_8125 != 8 << 27");
    }
    // RCR value for RTL8126 must include both.
    let rcr = RX_FETCH_DFLT_8125 | RX_PAUSE_SLOT_ON;
    if rcr & RX_PAUSE_SLOT_ON == 0 {
        return TestResult::Fail("RX_PAUSE_SLOT_ON not set in RCR mask");
    }
    if rcr & RX_FETCH_DFLT_8125 == 0 {
        return TestResult::Fail("RX_FETCH_DFLT_8125 not set in RCR mask");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_rx_pause_slot_on);

// ── Smoke 6: register offsets (inherited from RTL8125) ───────────────

fn smoke_rtl8126_register_offsets() -> TestResult {
    // RTL8126 inherits the RTL8125 register floor unchanged.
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
    if TPPOLL_8125_NPQ != 1 {
        return TestResult::Fail("TxPoll_8125 doorbell must be BIT(0)");
    }
    if CR_RST != 1 << 4 {
        return TestResult::Fail("CR_RST not at bit 4");
    }
    if cr_reset_value() != CR_RST {
        return TestResult::Fail("cr_reset_value != CR_RST");
    }
    if INT32_ROK != 1 << 0 {
        return TestResult::Fail("INT32_ROK wrong");
    }
    if INT32_TOK != 1 << 2 {
        return TestResult::Fail("INT32_TOK wrong");
    }
    if INT32_LINKCHG != 1 << 5 {
        return TestResult::Fail("INT32_LINKCHG wrong");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_register_offsets);

// ── Smoke 7: MAC decode helpers ───────────────────────────────────────

fn smoke_rtl8126_mac_decode_helpers() -> TestResult {
    let raw = [0x52u8, 0x54, 0x00, 0xAB, 0xCD, 0xEF, 0xFF, 0xFF];
    let mac = match decode_mac(&raw) {
        Some(m) => m,
        None => return TestResult::Fail("decode_mac returned None"),
    };
    if mac != [0x52, 0x54, 0x00, 0xAB, 0xCD, 0xEF] {
        return TestResult::Fail("MAC bytes wrong");
    }
    if mac_is_invalid(mac) {
        return TestResult::Fail("valid MAC flagged as invalid");
    }
    if !mac_is_invalid([0; 6]) {
        return TestResult::Fail("all-zero not flagged");
    }
    if !mac_is_invalid([0xFF; 6]) {
        return TestResult::Fail("all-FF not flagged");
    }
    if decode_mac(&[0u8; 5]).is_some() {
        return TestResult::Fail("decode_mac accepted < 6 bytes");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_mac_decode_helpers);

// ── Runtime MTU switch (#1276) ───────────────────────────────────────

fn smoke_rtl8126_mtu_switch() -> TestResult {
    use crate::features::{
        apply_eee_txidle, apply_jumbo_config, eee_txidle_timer, mtu_transition, RegLog,
        REG_CONFIG3, REG_CONFIG4, REG_EEE_TXIDLE_TIMER_8125,
    };

    // Version map: both RTL8126A XIDs are VER_70 (16K class);
    // anything else is unknown (fail-closed 9K ceiling).
    if mac_version_from_xid(0x649) != MacVersion::Ver70
        || mac_version_from_xid(0x64a) != MacVersion::Ver70
    {
        return TestResult::Fail("RTL8126A XIDs must decode to VER_70");
    }
    if MacVersion::Ver70.version_number() != Some(70)
        || MacVersion::Unknown(0x999).version_number().is_some()
    {
        return TestResult::Fail("MacVersion::version_number drifted");
    }
    // Range: floor 68, ceiling = 16K max.
    if mtu_transition(Some(70), 67).is_ok() {
        return TestResult::Fail("MTU 67 accepted below the 68 floor");
    }
    if mtu_transition(Some(70), 68).is_err() {
        return TestResult::Fail("MTU 68 rejected");
    }
    if mtu_transition(Some(70), 16 * 1024 - 22).is_err() {
        return TestResult::Fail("16K max MTU rejected");
    }
    if mtu_transition(Some(70), 16 * 1024 - 21).is_ok() {
        return TestResult::Fail("MTU above the 16K max accepted");
    }
    if mtu_transition(None, 9 * 1024 - 22).is_err() {
        return TestResult::Fail("unknown-version max MTU rejected");
    }
    if mtu_transition(None, 9 * 1024 - 21).is_ok() {
        return TestResult::Fail("unknown-version MTU above max accepted");
    }
    // Jumbo boundary + fix_features matrix on VER_70.
    let plain = match mtu_transition(Some(70), 1500) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("1500 rejected"),
    };
    if plain.jumbo || !plain.tx_checksum || !plain.tso {
        return TestResult::Fail("1500 must be non-jumbo with full TX offload");
    }
    let jumbo = match mtu_transition(Some(70), 1501) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("1501 rejected"),
    };
    if !jumbo.jumbo || jumbo.tx_checksum || jumbo.tso {
        return TestResult::Fail("jumbo on VER_70 must drop CSUM + TSO");
    }
    let big = match mtu_transition(Some(70), 2048) {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("2048 rejected"),
    };
    if big.tso || big.tx_checksum {
        return TestResult::Fail("2048 on VER_70 must drop CSUM + TSO");
    }
    // Fixture register conversation: the VER_70 jumbo program
    // writes no Config bits (Linux `rtl_jumbo_config` default
    // arm) and re-times the EEE idle timer to mtu + 14 + 0x20.
    let mut regs = RegLog::new();
    // SAFETY: RegLog fixture — no hardware is touched.
    unsafe {
        apply_jumbo_config(&mut regs, 70, true);
        apply_eee_txidle(&mut regs, 9000);
    }
    if !regs.writes_to(REG_CONFIG3).is_empty() || !regs.writes_to(REG_CONFIG4).is_empty() {
        return TestResult::Fail("VER_70 jumbo program must not touch Config3/4");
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
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_mtu_switch);

// ── NicModel mapping (#2447) ───────────────────────────────────────

fn smoke_rtl8126_model() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicBool, AtomicU64};

    use super::{
        alloc_coherent, DomainId, IrqSafeSpinLock, MacVersion, MmioRegion, Rtl8126Nic,
        Rtl8126NicIface, RING_BYTES, RING_LEN, RTL_DEV_8126, RTL_VENDOR,
    };
    use crate::{HwNic, NicModel};

    // The enum → PCI id pair for this device id.
    if NicModel::RealtekRtl8126.primary_pci_id() != (RTL_VENDOR, RTL_DEV_8126) {
        return TestResult::Fail("RealtekRtl8126 primary_pci_id != (0x10EC, 0x8126)");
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
    let nic = Rtl8126Nic {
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
        rx_ring,
        rx_pool: alloc::vec::Vec::new(),
        rx_head: IrqSafeSpinLock::new(0),
        mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        xid: 0,
        mac_version: MacVersion::Ver70,
        mtu: IrqSafeSpinLock::new(1500),
        rx_mode: IrqSafeSpinLock::new(crate::r8169::default_rx_mode(super::VER)),
        wol_opts: IrqSafeSpinLock::new(crate::features::WolOpts::NONE),
        slowed_from: IrqSafeSpinLock::new(None),
        link_up: false,
        suspended: AtomicBool::new(false),
        irq_vector: None,
        msix: None,
        addr: narf_bus::BusAddr::Mmio(mem.phys_addr()),
        ifname: crate::publish::IfName::new(),
        rx_ipc_ring: IrqSafeSpinLock::new(None),
        tx_ipc_ring: IrqSafeSpinLock::new(None),
    };
    let iface = Rtl8126NicIface {
        nic: Arc::new(nic),
        name: "rtl8126",
    };
    if iface.model() != NicModel::RealtekRtl8126 {
        return TestResult::Fail("rtl8126 model() != RealtekRtl8126");
    }
    // Keep the fake MMIO backing alive until the iface is dropped.
    drop(iface);
    drop(mem);
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_model);

// ── TX watchdog (issue #796) ─────────────────────────────────────────

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

fn smoke_rtl8126_tx_stall_detection() -> TestResult {
    use super::{tx_note_completed, tx_stalled, RING_LEN, TX_TIMEOUT_NS};
    let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
    let mut posted = [0u64; RING_LEN];
    if tx_stalled(&posted, 1_000_000, timeout) {
        return TestResult::Fail("rtl8126 idle TX ring reported stalled");
    }
    let now = 10_000_000u64;
    posted[5] = now;
    if tx_stalled(&posted, now + timeout, timeout) {
        return TestResult::Fail("rtl8126 TX stall fired at exactly the timeout");
    }
    if !tx_stalled(&posted, now + timeout + 1, timeout) {
        return TestResult::Fail("rtl8126 TX stall did not fire past the timeout");
    }
    // A second, later post does not mask the older stuck one...
    posted[6] = now + 100;
    if !tx_stalled(&posted, now + timeout + 1, timeout) {
        return TestResult::Fail("rtl8126 later TX post masked the stuck descriptor");
    }
    // ...and completing the oldest clears the stall once nothing
    // aged remains.
    tx_note_completed(&mut posted, 5, now);
    if tx_stalled(&posted, now + timeout + 1, timeout) {
        return TestResult::Fail("rtl8126 TX stall survived completing the stuck slot");
    }
    // A completion stamped for a different post leaves the
    // current post's stamp alone.
    tx_note_completed(&mut posted, 6, now);
    if posted[6] == 0 {
        return TestResult::Fail("rtl8126 completion cleared a different post's stamp");
    }
    tx_note_completed(&mut posted, 6, now + 100);
    if tx_stalled(&posted, now + timeout + 1, timeout) {
        return TestResult::Fail("rtl8126 empty TX ring reported stalled");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_tx_stall_detection);

/// Fake RTL8126 for the TX-timeout fixture: 0x7000 bytes of MMIO
/// backing (the EEE idle timer sits at 0x6048, above a 4 KiB
/// window) plus a sleep-pump that emulates the two hardware
/// behaviours recovery depends on — CR.RST self-clear
/// (datasheet §2.4) and TX descriptor completion (OWN clear) once
/// the test arms it. Built from the spec (register offsets, reset
/// semantics), never from the implementation's constants.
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
    // fixture and cleared on drop. The backing is 0x7000
    // bytes, so every register offset below is in bounds.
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
    device: super::Rtl8126Nic,
    _mmio_mem: super::DmaBuffer,
}

impl TxTimeoutFixture {
    fn new() -> Self {
        use super::{
            alloc_coherent, channel, DomainId, Frame, IrqSafeSpinLock, MacVersion, MmioRegion,
            Rtl8126Nic, CR_RE, CR_TE, PHYSTAT_LINKSTS, REG_CR, REG_PHYSTAT, REG_RDSAR, REG_RMS,
            REG_TNPDS, RING_BYTES, RING_LEN, RX_BUF_LEN, RX_RING_N, TX_BUF_LEN, TX_RING_N,
        };
        // 0x7000-byte fake BAR2 (see the fixture doc comment).
        let mut mem = alloc_coherent(0x7000, DomainId::DRIVER_0).unwrap();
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
        let device = Rtl8126Nic {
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
            rx_ring,
            rx_pool,
            rx_head: IrqSafeSpinLock::new(0),
            mac,
            xid: 0,
            mac_version: MacVersion::Ver70,
            mtu: IrqSafeSpinLock::new(1500),
            rx_mode: IrqSafeSpinLock::new(crate::r8169::default_rx_mode(super::VER)),
            wol_opts: IrqSafeSpinLock::new(crate::features::WolOpts::NONE),
            slowed_from: IrqSafeSpinLock::new(None),
            link_up: true,
            suspended: AtomicBool::new(false),
            irq_vector: None,
            msix: None,
            addr: narf_bus::BusAddr::Mmio(mem.phys_addr()),
            ifname: crate::publish::IfName::new(),
            rx_ipc_ring: IrqSafeSpinLock::new(Some(rx_cons)),
            tx_ipc_ring: IrqSafeSpinLock::new(Some(tx_prod)),
        };
        // Bring-up register program (steps 5–6b), minus the
        // registers `recover` must prove it programs
        // (TCR/MTPS/RCR): C+CR, TX/RX ring bases, CR.
        let tx_phys = device.tx_ring.dma_addr().raw();
        let rx_ring_phys = device.rx_ring.dma_addr().raw();
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            let mut regs = crate::features::MmioRegs(&device.mmio);
            crate::features::apply_cplus(&mut regs, false, true);
            crate::features::apply_eee_txidle(&mut regs, 1500);
            device.mmio.write8(REG_CR, CR_TE | CR_RE);
            device.mmio.write32(REG_TNPDS, tx_phys as u32);
            device.mmio.write32(REG_TNPDS + 4, (tx_phys >> 32) as u32);
        }
        Rtl8126Nic::prime_rx_ring(&device.rx_ring, &device.rx_pool);
        // SAFETY: fixture-owned fake MMIO.
        unsafe {
            device.mmio.write32(REG_RDSAR, rx_ring_phys as u32);
            device
                .mmio
                .write32(REG_RDSAR + 4, (rx_ring_phys >> 32) as u32);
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

fn smoke_rtl8126_tx_timeout_recovery_fixture() -> TestResult {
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
        return TestResult::Fail("rtl8126 TX did not time out on a wedged ring");
    }
    // The post rang the 8125-family doorbell: a 16-bit BIT(0) write
    // at TxPoll_8125, as Linux `rtl8169_doorbell` does.
    // SAFETY: fixture-owned fake MMIO.
    if unsafe { device.mmio.read16(super::REG_TPPOLL_8125) } != super::TPPOLL_8125_NPQ {
        return TestResult::Fail("rtl8126 TX did not ring the TxPoll_8125 BIT(0) doorbell");
    }
    let timeout = narf_time::ns_to_cycles(TX_TIMEOUT_NS);
    let posted = device.tx_posted_at.lock()[0];
    if posted == 0 {
        return TestResult::Fail("rtl8126 TX post did not stamp a post time");
    }
    // 2. The watchdog does not fire inside the grace period...
    if device.check_tx_watchdog_at(posted + timeout) {
        return TestResult::Fail("rtl8126 watchdog fired at exactly the timeout");
    }
    if device.tx_resets() != 0 || device.tx_timeouts() != 0 {
        return TestResult::Fail("rtl8126 watchdog counted a recovery it did not fire");
    }
    // ...but fires past it, resets the controller, and the ring
    // comes back.
    if !device.check_tx_watchdog_at(posted + timeout + 1) {
        return TestResult::Fail("rtl8126 watchdog did not fire past the timeout");
    }
    if device.tx_timeouts() != 1 || device.tx_resets() != 1 {
        return TestResult::Fail("rtl8126 watchdog recovery was not counted");
    }
    // The recovery advanced the TX epoch exactly once, so a
    // `transmit` whose OWN poll straddled the reset cannot
    // mistake the zeroed ring for a completion.
    if device.tx_epoch.load(Ordering::Relaxed) != 1 {
        return TestResult::Fail("rtl8126 recovery did not advance the TX epoch");
    }
    // SAFETY: fixture-owned fake MMIO.
    unsafe {
        let tnpds_lo = device.mmio.read32(REG_TNPDS) as u64;
        let tnpds_hi = device.mmio.read32(REG_TNPDS + 4) as u64;
        if (tnpds_hi << 32) | tnpds_lo != device.tx_ring.dma_addr().raw() {
            return TestResult::Fail("rtl8126 recovery left a stale TX ring base");
        }
        if device.mmio.read8(REG_CR) & (CR_TE | CR_RE) != (CR_TE | CR_RE) {
            return TestResult::Fail("rtl8126 recovery left TX/RX disabled");
        }
        if device.mmio.read32(REG_TCR) & TCR_MXDMA_UNLIMITED == 0 {
            return TestResult::Fail("rtl8126 recovery left TCR unprogrammed");
        }
        let rdsar_lo = device.mmio.read32(REG_RDSAR) as u64;
        let rdsar_hi = device.mmio.read32(REG_RDSAR + 4) as u64;
        if (rdsar_hi << 32) | rdsar_lo != device.rx_ring.dma_addr().raw() {
            return TestResult::Fail("rtl8126 recovery left a stale RX ring base");
        }
        if device.mmio.read16(REG_RMS) != RX_BUF_LEN as u16 {
            return TestResult::Fail("rtl8126 recovery left RMS unprogrammed");
        }
        let rcr = device.mmio.read32(REG_RCR);
        if rcr & RCR_MXDMA_UNLIMITED == 0 {
            return TestResult::Fail("rtl8126 recovery left RCR unprogrammed");
        }
        if rcr & RX_PAUSE_SLOT_ON == 0 {
            return TestResult::Fail("rtl8126 recovery dropped RX_PAUSE_SLOT_ON from RCR");
        }
        // The RXDV gate the pre-reset quiesce set is open again.
        if device.mmio.read32(0xF0) & (1 << 19) != 0 {
            return TestResult::Fail("rtl8126 recovery left the RXDV gate closed");
        }
    }
    // The chip reset ran only after RX DMA was gated (Linux
    // `rtl8169_cleanup` before `rtl_hw_reset`).
    if !FIXTURE_RESET_RXDV_GATED.load(Ordering::Acquire) {
        return TestResult::Fail("rtl8126 recovery reset the chip with RX DMA ungated");
    }
    if tx_stalled(&device.tx_posted_at.lock(), posted + timeout + 1, timeout) {
        return TestResult::Fail("rtl8126 TX stall survived the recovery");
    }
    // 3. Traffic resumes: with the fake device completing
    // descriptors again, a fresh post completes.
    FIXTURE_COMPLETE_TX.store(true, Ordering::Release);
    if device.transmit(&frame, &TxMeta::plain()).is_err() {
        return TestResult::Fail("rtl8126 TX did not resume after recovery");
    }
    // The completed frame cleared its post time, so nothing aged
    // remains for the watchdog to fire on.
    if device.tx_posted_at.lock()[0] != 0 {
        return TestResult::Fail("rtl8126 completed TX left a stale post time");
    }
    if device.check_tx_watchdog_at(narf_time::now_cycles()) {
        return TestResult::Fail("rtl8126 watchdog fired on an empty ring");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8126",
    smoke_rtl8126_tx_timeout_recovery_fixture
);

// ── RX descriptor validation (Linux `rtl_rx`) ───────────────────────

/// Hand RX slot `slot` back to the CPU with status `flags_len`,
/// its buffer filled with `slot`-tagged bytes, as the NIC would.
fn fixture_complete_rx(device: &super::Rtl8126Nic, slot: usize, flags_len: u32) {
    // SAFETY: fixture-owned RX buffer (RX_BUF_LEN bytes) and ring;
    // slot < RING_LEN and every offset is in bounds.
    unsafe {
        for i in 0..128u64 {
            device.rx_pool[slot]
                .cpu_mut_ptr_at::<u8>(i)
                .write_volatile((slot as u8) ^ (i as u8));
        }
        device
            .rx_ring
            .cpu_mut_ptr_at::<u32>((slot * 16) as u64)
            .write_volatile(flags_len);
    }
}

fn smoke_rtl8126_rx_rejects_invalid_descriptors() -> TestResult {
    use super::{RXD_FS, RXD_LS, RXD_RES};
    let fixture = TxTimeoutFixture::new();
    let device = &fixture.device;
    // Slot 0: LastFrag only (a fragment's tail) — consumed, never
    // delivered.
    fixture_complete_rx(device, 0, RXD_LS | 64);
    // Slot 1: a whole 64-byte frame — delivered as 60 bytes, FCS
    // stripped.
    fixture_complete_rx(device, 1, RXD_FS | RXD_LS | 64);
    // Slot 2: RxRES (error summary) — dropped.
    fixture_complete_rx(device, 2, RXD_FS | RXD_LS | RXD_RES | 64);
    // Slot 3: shorter than ETH_HLEN + ETH_FCS_LEN — dropped.
    fixture_complete_rx(device, 3, RXD_FS | RXD_LS | 17);
    // Slot 4: zero length with no frag bits — dropped.
    fixture_complete_rx(device, 4, 0);
    // Slot 5: the minimum accepted length — 14 bytes delivered.
    fixture_complete_rx(device, 5, RXD_FS | RXD_LS | 18);

    match device.receive_with_meta() {
        Some((pkt, _)) if pkt.is_empty() => {}
        _ => return TestResult::Fail("rtl8126 RX delivered a LastFrag-only descriptor"),
    }
    match device.receive_with_meta() {
        Some((pkt, _)) => {
            if pkt.len() != 60 {
                return TestResult::Fail("rtl8126 RX did not strip the FCS from a 64-byte frame");
            }
            if pkt.iter().enumerate().any(|(i, b)| *b != (1 ^ i as u8)) {
                return TestResult::Fail("rtl8126 RX copied the wrong bytes");
            }
        }
        None => return TestResult::Fail("rtl8126 RX missed a completed FS|LS descriptor"),
    }
    for msg in [
        "rtl8126 RX delivered an RxRES descriptor",
        "rtl8126 RX delivered a runt descriptor",
        "rtl8126 RX delivered a zero-length descriptor",
    ] {
        match device.receive_with_meta() {
            Some((pkt, _)) if pkt.is_empty() => {}
            _ => return TestResult::Fail(msg),
        }
    }
    match device.receive_with_meta() {
        Some((pkt, _)) if pkt.len() == 14 => {}
        _ => return TestResult::Fail("rtl8126 RX rejected a minimum-length frame"),
    }
    // Slot 6 is still NIC-owned from the prime.
    if device.receive_with_meta().is_some() {
        return TestResult::Fail("rtl8126 RX consumed a NIC-owned descriptor");
    }
    // Every consumed descriptor, valid or not, went back to the NIC.
    for slot in 0..6 {
        // SAFETY: fixture-owned RX ring; slot < RING_LEN.
        let flags = unsafe {
            device
                .rx_ring
                .cpu_ptr_at::<u32>((slot * 16) as u64)
                .read_volatile()
        };
        if flags & RXD_OWN == 0 {
            return TestResult::Fail("rtl8126 RX did not rearm a consumed descriptor");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/rtl8126",
    smoke_rtl8126_rx_rejects_invalid_descriptors
);

// ── TX: OWN checked before the slot buffer is touched ───────────────

fn smoke_rtl8126_tx_own_slot_untouched() -> TestResult {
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
        return TestResult::Fail("rtl8126 TX posted onto a device-owned slot");
    }
    for i in 0..128u64 {
        // SAFETY: same buffer as above; i < TX_BUF_LEN.
        let b = unsafe { device.tx_pool[0].cpu_ptr_at::<u8>(i).read_volatile() };
        if b != 0x5A {
            return TestResult::Fail("rtl8126 TX overwrote a device-owned slot buffer");
        }
    }
    if *device.tx_head.lock() != 0 {
        return TestResult::Fail("rtl8126 TX advanced the head past a device-owned slot");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_tx_own_slot_untouched);

/// `rtl8169_resume`: the chip lost its registers in D3, and has them all again
/// afterwards, with empty rings.
fn smoke_rtl8126_resume_from_d3() -> TestResult {
    use super::{CR_RE, CR_TE, PHYSTAT_LINKSTS, REG_CR, REG_IDR0, REG_PHYSTAT, REG_TNPDS};
    let fixture = TxTimeoutFixture::new();
    let device = &fixture.device;
    if device.suspend().is_err() {
        return TestResult::Fail("rtl8126 suspend failed");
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
        return TestResult::Fail("rtl8126 resume failed");
    }
    // SAFETY: as above.
    let (tx, rx, mac, cr) = unsafe {
        (
            device.mmio.read32(REG_TNPDS),
            device.mmio.read32(super::REG_RDSAR),
            device.mmio.read32(REG_IDR0),
            device.mmio.read8(REG_CR),
        )
    };
    if tx != device.tx_ring.dma_addr().raw() as u32 || rx != device.rx_ring.dma_addr().raw() as u32
    {
        return TestResult::Fail("rtl8126 resume left the ring bases unprogrammed");
    }
    if mac.to_le_bytes() != device.mac[..4] {
        return TestResult::Fail("rtl8126 resume left the MAC address unprogrammed");
    }
    if cr & (CR_TE | CR_RE) != CR_TE | CR_RE || *device.tx_head.lock() != 0 {
        return TestResult::Fail("rtl8126 resume did not restart the rings");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_resume_from_d3);

/// `__rtl8169_set_wol` and `rtl_wol_enable_rx`: armed, the chip sleeps with
/// its receiver open; not armed, with it closed.
fn smoke_rtl8126_sleeps_with_wol() -> TestResult {
    use crate::features::{WolOpts, CONFIG5_LANWAKE, REG_CONFIG5};
    use crate::rtl8168::mac::{ACCEPT_BROADCAST, ACCEPT_MULTICAST, ACCEPT_MY_PHYS, RX_CONFIG};
    let accept = ACCEPT_BROADCAST | ACCEPT_MULTICAST | ACCEPT_MY_PHYS;
    for (opts, open) in [(WolOpts::MAGIC, true), (WolOpts::NONE, false)] {
        let fixture = TxTimeoutFixture::new();
        let device = &fixture.device;
        if device.set_wol_opts(opts).is_err() || device.wol_opts() != opts {
            return TestResult::Fail("rtl8126 did not take the wake options");
        }
        // SAFETY: fixture-owned fake MMIO.
        unsafe { device.mmio.write32(RX_CONFIG, 0) };
        if device.suspend().is_err() {
            return TestResult::Fail("rtl8126 suspend failed");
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
            return TestResult::Fail("rtl8126 does not sleep as its wake options say");
        }
        if pmch & 0x40 == 0 || (open && pmch & 0x80 == 0) {
            return TestResult::Fail("rtl8126 may stop the PLL that the wake needs");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_sleeps_with_wol);

/// IPv6 TSO (Linux `rtl8169_tso_csum_v2` -> `tcp_v6_gso_csum_prep`):
/// the stack builds the frame with payload_len = TCP length and the
/// full-length pseudo-header seed; the slot copy the chip reads must
/// carry payload_len 0 and the zero-length seed, while the caller's
/// frame stays untouched.
fn smoke_rtl8126_ipv6_tso_csum_prep() -> TestResult {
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
        return TestResult::Fail("rtl8126 IPv6 TSO frame did not transmit");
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
        return TestResult::Fail("rtl8126 IPv6 TSO descriptor lacks GTSENV6");
    }
    let zero = narf_net::pkt_ipv6::pseudo_seed(src, dst, 6, 0);
    if plen != [0, 0] || csum != zero.to_be_bytes() {
        return TestResult::Fail("rtl8126 IPv6 TSO copy is not tcp_v6_gso_csum_prep'd");
    }
    if v6[18..20] != 146u16.to_be_bytes() || v6[54 + 16..54 + 18] != full.to_be_bytes() {
        return TestResult::Fail("rtl8126 IPv6 TSO modified the caller's frame");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_ipv6_tso_csum_prep);

/// `rtl_set_rx_mode`: promiscuity, all-multicast and the hash reach RxConfig and
/// MAR0, the other bits of RxConfig stay, and a reset loses nothing.
fn smoke_rtl8126_rx_mode_fixture() -> TestResult {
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
            return TestResult::Fail("rtl8126 does not take the receive mode");
        }
        // The chip reset clears the hash; the fake one does not.
        write(REG_MAR0, 0);
        write(REG_MAR0 + 4, 0);
        if device.recover().is_err()
            || read(REG_RCR) & 0x3f != accept
            || (read(REG_MAR0), read(REG_MAR0 + 4)) != hash
        {
            return TestResult::Fail("rtl8126 recovery lost the receive mode");
        }
        write(REG_RCR, REST);
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/rtl8126", smoke_rtl8126_rx_mode_fixture);

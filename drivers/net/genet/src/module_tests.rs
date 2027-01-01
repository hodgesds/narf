// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Host fixtures for the module datapath's pure decoders, and a system
//! sleep of the compiled datapath on a model of a BCM2711 GENET. Expected
//! values are Linux `mii_nway_result` priority and the `bcmgenet`
//! descriptor encodings, not round trips of the driver's encoders.

use crate::defs::*;
use crate::module_probe::{self, resolve_aneg};
use crate::module_test_support as hw;
use core::sync::atomic::{AtomicU32, Ordering};
use std::vec;

#[test]
fn aneg_priority_matches_mii_nway_result() {
    // Everything advertised and answered: 1000FD wins.
    assert_eq!(
        resolve_aneg(0x01e1, 0x01e1, 0x0300, 0x0c00),
        Some((1000, true))
    );
    // Partner answers 1000HD only.
    assert_eq!(
        resolve_aneg(0x01e1, 0x01e1, 0x0300, 0x0400),
        Some((1000, false))
    );
    // No gigabit: 100FD > 100HD > 10FD > 10HD.
    assert_eq!(resolve_aneg(0x01e1, 0x01e1, 0, 0), Some((100, true)));
    assert_eq!(resolve_aneg(0x00a1, 0x00a1, 0, 0), Some((100, false)));
    assert_eq!(resolve_aneg(0x0061, 0x0061, 0, 0), Some((10, true)));
    assert_eq!(resolve_aneg(0x0021, 0x0021, 0, 0), Some((10, false)));
    // Disjoint advertisements prove nothing.
    assert_eq!(resolve_aneg(0x0100, 0x0080, 0x0200, 0x0400), None);
    assert_eq!(resolve_aneg(0, 0, 0, 0), None);
}

#[test]
fn descriptor_encodings_match_bcmgenet() {
    // TX: length+64 status block in the high half, qtag 0x3f,
    // APPEND_CRC 0x40, SOP 0x2000, EOP 0x4000.
    assert_eq!(
        tx_desc_status(60, false),
        Some((124 << 16) | (0x3f << 7) | 0x40 | 0x2000 | 0x4000)
    );
    // DO_CSUM is 0x0010.
    assert_eq!(
        tx_desc_status(60, true),
        Some((124 << 16) | (0x3f << 7) | 0x40 | 0x10 | 0x2000 | 0x4000)
    );
    assert_eq!(tx_desc_status(0, false), None);
    assert_eq!(tx_desc_status(BUF_LENGTH - STATUS_64_LEN + 1, false), None);
    // RX arming: BUF_LENGTH with OWN 0x8000.
    assert_eq!(rx_desc_status(), (2048 << 16) | 0x8000);
    // Completed RX: length includes status block + 2-byte prefix.
    assert_eq!(rx_frame_len((126 << 16) | 0x6000), Some(60));
    // Error bits and runt lengths drop.
    assert_eq!(rx_frame_len((126 << 16) | 0x6000 | 0x0002), None);
    assert_eq!(rx_frame_len((66 << 16) | 0x6000), None);
    assert_eq!(rx_frame_len((126 << 16) | 0x2000), None);
}

// ── The model: the node, the PHY and the two rings ────────────────

const TOKEN: u64 = 1;
/// The `reg` window of the node.
const BAR: u64 = 1;
/// `DMA_STATUS` with `DMA_DISABLED`.
const DMA_STATUS: u64 = 0x08;

#[unsafe(no_mangle)]
extern "C" fn narf_register_dt_driver(
    _: *const u8,
    _: usize,
    _: *const u8,
    _: usize,
    probe: usize,
) -> i32 {
    hw::MODEL.lock().unwrap().probe = probe;
    0
}

/// Give the driver a property.
///
/// # Safety
/// `out` has `cap` writable bytes and `len` is writable.
unsafe fn property(value: Option<&[u8]>, out: *mut u8, cap: usize, len: *mut usize) -> i32 {
    let Some(value) = value else {
        return -2;
    };
    assert!(value.len() <= cap);
    // SAFETY: the caller promises both.
    unsafe {
        core::ptr::copy_nonoverlapping(value.as_ptr(), out, value.len());
        len.write(value.len());
    }
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_dt_property(
    _: u64,
    name: *const u8,
    name_len: usize,
    out: *mut u8,
    cap: usize,
    len: *mut usize,
) -> i32 {
    // SAFETY: the driver passes a live name.
    let value: Option<&[u8]> = match unsafe { core::slice::from_raw_parts(name, name_len) } {
        b"phy-mode" => Some(b"rgmii-rxid\0"),
        b"clock-names" => Some(b"enet\0enet-wol\0"),
        // `<&provider 3>, <&provider 4>`
        b"clocks" => Some(&[0, 0, 0, 7, 0, 0, 0, 3, 0, 0, 0, 7, 0, 0, 0, 4]),
        b"local-mac-address" => Some(&[0xdc, 0xa6, 0x32, 1, 2, 3]),
        _ => None,
    };
    // SAFETY: the driver passes its buffer.
    unsafe { property(value, out, cap, len) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_dt_phandle_property(
    _: u64,
    _: *const u8,
    _: usize,
    _: *const u8,
    _: usize,
    out: *mut u8,
    cap: usize,
    len: *mut usize,
) -> i32 {
    // The PHY is at MDIO address 1, and `#clock-cells` is 1.
    // SAFETY: the driver passes its buffer.
    unsafe { property(Some(&[0, 0, 0, 1]), out, cap, len) }
}

/// How often the main clock is on.
static MAIN_CLOCK: AtomicU32 = AtomicU32::new(0);

/// `spec` has `len` cells.
unsafe fn is_main_clock(phandle: u32, spec: *const u32, len: usize) -> bool {
    // SAFETY: the caller promises it.
    phandle == 7 && unsafe { core::slice::from_raw_parts(spec, len) } == [3]
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_clk_prepare_enable(phandle: u32, spec: *const u32, len: usize) -> i32 {
    // SAFETY: the driver passes its cells.
    assert!(unsafe { is_main_clock(phandle, spec, len) });
    MAIN_CLOCK.fetch_add(1, Ordering::SeqCst);
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_clk_disable_unprepare(phandle: u32, spec: *const u32, len: usize) -> i32 {
    // SAFETY: the driver passes its cells.
    assert!(unsafe { is_main_clock(phandle, spec, len) });
    MAIN_CLOCK.fetch_sub(1, Ordering::SeqCst);
    0
}

fn read(m: &mut hw::Model, bar: u64, off: u64) -> Option<u32> {
    assert_eq!(bar, BAR);
    assert_eq!(MAIN_CLOCK.load(Ordering::SeqCst), 1, "no register answers");
    if off == SYS_REV_CTRL {
        return Some(6 << 24);
    }
    for base in [TDMA_REG_BASE, RDMA_REG_BASE] {
        if off == base + DMA_STATUS {
            return Some(u32::from(m.reg(bar, base + DMA_CTRL) & DMA_EN == 0));
        }
    }
    None
}

fn write(m: &mut hw::Model, bar: u64, off: u64, value: u32) {
    if off == MDIO_CMD && value & MDIO_START_BUSY != 0 {
        let reg = (value >> MDIO_REG_SHIFT) & 0x1f;
        let mut done = value & !MDIO_START_BUSY;
        if value & MDIO_RD == MDIO_RD {
            let data = m.fd_phy.get(&reg).copied().unwrap_or(0);
            done = (done & !0xffff) | u32::from(data);
        } else {
            m.fd_phy.insert(reg, value as u16);
        }
        m.regs.insert((bar, off), done);
    }
    if off == TDMA_PROD_INDEX && m.reg(bar, TDMA_REG_BASE + DMA_CTRL) & DMA_EN != 0 {
        let mut next = m.reg(bar, TDMA_CONS_INDEX);
        while next != value {
            let (bus, status) = descriptor(m, GENET_TX_OFF, next);
            let len = (status >> 16) as usize - STATUS_64_LEN;
            let frame = m.ptr(bus + STATUS_64_LEN as u64);
            // SAFETY: the descriptor names a live buffer of the model.
            let frame = unsafe { core::slice::from_raw_parts(frame, len) }.to_vec();
            m.sent.push(frame);
            next = (next + 1) & 0xffff;
        }
        m.regs.insert((bar, TDMA_CONS_INDEX), next);
    }
}

/// The buffer and the status word of a descriptor.
fn descriptor(m: &hw::Model, base: u64, index: u32) -> (u64, u32) {
    let at = base + u64::from(index % TOTAL_DESCS as u32) * DMA_DESC_SIZE;
    let bus = u64::from(m.reg(BAR, at + DMA_DESC_ADDRESS_LO))
        | (u64::from(m.reg(BAR, at + DMA_DESC_ADDRESS_HI)) << 32);
    (bus, m.reg(BAR, at + DMA_DESC_LENGTH_STATUS))
}

/// A frame arrives.
fn receive(frame: &[u8]) {
    let mut m = hw::MODEL.lock().unwrap();
    let prod = m.reg(BAR, RDMA_PROD_INDEX);
    let (bus, armed) = descriptor(&m, GENET_RX_OFF, prod);
    assert_eq!(armed, (2048 << 16) | 0x8000);
    let buffer = m.ptr(bus + RX_BUF_OFFSET as u64);
    // SAFETY: the descriptor names a live buffer of the model.
    unsafe { core::ptr::copy_nonoverlapping(frame.as_ptr(), buffer, frame.len()) };
    let at = GENET_RX_OFF + u64::from(prod % TOTAL_DESCS as u32) * DMA_DESC_SIZE;
    let status = ((RX_BUF_OFFSET + frame.len()) as u32) << 16 | DMA_SOP | DMA_EOP;
    m.regs.insert((BAR, at + DMA_DESC_LENGTH_STATUS), status);
    m.regs.insert((BAR, RDMA_PROD_INDEX), prod + 1);
}

/// `bcmgenet_suspend` and `bcmgenet_resume`, with registers that are gone after
/// the sleep.
#[test]
fn a_sleep_stops_the_port_and_resume_builds_it_again() {
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.read_hook = Some(read);
        m.write_hook = Some(write);
        // Link up at 1000 Mb/s, full duplex.
        m.fd_phy.extend([
            (0, 0x1140),
            (1, 0x796d),
            (2, 0x600d),
            (3, 0x84a2),
            (4, 0x01e1),
            (5, 0x01e1),
            (9, 0x0300),
            (10, 0x0800),
        ]);
    }
    assert_eq!(module_probe::register(), 0);
    assert_eq!(hw::probe(TOKEN), 0);
    assert_eq!(hw::transmit(TOKEN, &[1; 60]), 0);

    assert_eq!(hw::suspend(), 0);
    assert_eq!(MAIN_CLOCK.load(Ordering::SeqCst), 0);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(BAR, UMAC_CMD) & (CMD_TX_EN | CMD_RX_EN), 0);
        for base in [TDMA_REG_BASE, RDMA_REG_BASE] {
            assert_eq!(m.reg(BAR, base + DMA_CTRL), 0);
        }
        assert_eq!(m.fd_phy[&0], 0x0800, "BMCR_PDOWN");
        assert!(!m.carrier);
        m.regs.clear();
    }
    assert_eq!(hw::transmit(TOKEN, &[2; 60]), -100);
    hw::poll(TOKEN);
    assert!(hw::MODEL.lock().unwrap().regs.is_empty());

    assert_eq!(hw::resume(), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(BAR, UMAC_MAC0), 0xdca6_3201);
        assert_eq!(m.reg(BAR, UMAC_MAC1), 0x0203);
        assert_eq!(m.reg(BAR, UMAC_CMD), CMD_TX_EN | CMD_RX_EN);
        for base in [TDMA_REG_BASE, RDMA_REG_BASE] {
            assert_eq!(m.reg(BAR, base + DMA_CTRL), (1 << 17) | 1);
        }
        assert_eq!(m.fd_phy[&0], 0x1200, "BMCR_ANENABLE and BMCR_ANRESTART");
    }
    receive(&[3; 60]);
    // The link is looked at every hundredth poll.
    for _ in 0..100 {
        hw::poll(TOKEN);
    }
    assert_eq!(hw::transmit(TOKEN, &[4; 60]), 0);
    let m = hw::MODEL.lock().unwrap();
    assert!(m.carrier);
    // The speed of the MAC follows: 1000 Mb/s is 2 at bit 2.
    assert_eq!(m.reg(BAR, UMAC_CMD), CMD_TX_EN | CMD_RX_EN | (2 << 2));
    assert_eq!(m.rx, vec![vec![3; 60]]);
    assert_eq!(m.sent, vec![vec![1; 60], vec![4; 60]]);
    drop(m);

    module_probe::exit();
    assert_eq!(MAIN_CLOCK.load(Ordering::SeqCst), 0);
}

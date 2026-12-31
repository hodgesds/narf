// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/atheros/. See LICENSES.md.

//! The compiled module datapath against a host model of an AR8131 (atl1c
//! L1C). Expected values are Linux atl1c's (`atl1c_configure_mac`,
//! `atl1c_configure_tx`, `atl1c_configure_rx`, `atl1c_configure_dma`,
//! `atl1c_start_mac`, `atl1c_phy_reset`, `atl1c_phy_init`,
//! `IMR_NORMAL_MASK`, the MDIO and descriptor encodings of atl1c_hw.h and
//! atl1c.h), not round trips of the driver's own encoders.

use crate::module_test_support as hw;
use core::sync::atomic::Ordering;
use std::collections::BTreeMap;
use std::sync::{LazyLock, Mutex};
use std::vec::Vec;

/// BAR0, as the model numbers mapped BARs.
const BAR: u64 = 1;

const DEVICE_CTRL: u64 = 0x60;
const PCIE_PHYMISC: u64 = 0x1000;
const PM_CTRL: u64 = 0x12f8;
const MASTER_CTRL: u64 = 0x1400;
const IRQ_MODRT: u64 = 0x1408;
const GPHY_CTRL: u64 = 0x140c;
const MDIO_CTRL: u64 = 0x1414;
const MDIO_EXTN: u64 = 0x1448;
const MAC_CTRL: u64 = 0x1480;
const STA_ADDR: u64 = 0x1488;
const MTU: u64 = 0x149c;
const WOL_CTRL: u64 = 0x14a0;
const LOAD_PTR: u64 = 0x1534;
const RX_BASE_HI: u64 = 0x1540;
const TX_BASE_HI: u64 = 0x1544;
const RFD0_LO: u64 = 0x1550;
const RFD_RING_SIZE: u64 = 0x1560;
const RX_BUF_SIZE: u64 = 0x1564;
const RRD0_LO: u64 = 0x1568;
const RRD_RING_SIZE: u64 = 0x1578;
const TPD1_LO: u64 = 0x157c;
const TPD0_LO: u64 = 0x1580;
const TPD_RING_SIZE: u64 = 0x1584;
const TXQ_CTRL: u64 = 0x1590;
const TSO_THRESH: u64 = 0x1594;
const RXQ_CTRL: u64 = 0x15a0;
const DMA_CTRL: u64 = 0x15c0;
const SMB_TIMER: u64 = 0x15c4;
const RFD_PROD: u64 = 0x15e0;
const TPD_PIDX: u64 = 0x15f2;
const TPD_CIDX: u64 = 0x15f6;
const ISR: u64 = 0x1600;
const IMR: u64 = 0x1604;
const INT_RETRIG: u64 = 0x1608;

const MDIO_START: u32 = 1 << 23;
const MDIO_BUSY: u32 = 1 << 27;
const MDIO_READ: u32 = 1 << 21;
const MDIO_SPRES_PRMBL: u32 = 1 << 22;
const MDIO_MODE_EXT: u32 = 1 << 30;

const ISR_DMAR_TO_RST: u32 = 0x200;
const ISR_GPHY: u32 = 0x1000;
const ISR_TX_PKT_0: u32 = 0x8000;
const ISR_RX_PKT_0: u32 = 0x1_0000;
const ISR_DIS_INT: u32 = 0x8000_0000;
/// Linux `IMR_NORMAL_MASK | ISR_TX_PKT_0 | ISR_RX_PKT_0`.
const LINUX_INTR_MASK: u32 = 0x0401_f71c;
/// Linux `L1C_TXQ_CFGV` | `TXQ_CTRL_EN`.
const LINUX_TXQ_RUNNING: u32 = 0x0200_00f5;
/// Linux `atl1c_configure_rx` for a gigabit L1C (burst 8, ASPM 100M
/// throughput limit) | `RXQ_CTRL_EN`.
const LINUX_RXQ_RUNNING: u32 = 0x8080_0003;
/// Linux `atl1c_configure_dma` with a 512-byte DMA read block.
const LINUX_DMA_CTRL: u32 = 0x0004_7c24;
/// Linux `atl1c_start_mac` at 1000 Mb/s full duplex, with
/// `MAC_CTRL_SPEED_MODE_SW` and all-multicast.
const LINUX_MAC_1000_FULL: u32 = 0x7620_1cef;
/// Linux `RRS_RX_ERR_SUM`.
const RRS_RX_ERR_SUM: u32 = 0x0010_0000;

/// The PHY and the device-side ring cursors of the modelled chip.
#[derive(Default)]
struct Dev {
    phy: [u16; 32],
    phy_isr: u16,
    phy_writes: Vec<(u32, u16)>,
    dbg_addr: u16,
    dbg: BTreeMap<u16, u16>,
    ext: BTreeMap<(u32, u32), u16>,
    mdio: Vec<u32>,
    isr: u32,
    tx_next: usize,
    tx_hold: bool,
    tpd_word1: Vec<u32>,
    rfd_next: usize,
    rrd_next: usize,
    resets: usize,
}

static DEV: LazyLock<Mutex<Dev>> = LazyLock::new(|| Mutex::new(Dev::default()));

fn frame(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| seed.wrapping_add(i as u8)).collect()
}

fn base(m: &hw::Model, hi: u64, lo: u64) -> u64 {
    (u64::from(m.reg(BAR, hi)) << 32) | u64::from(m.reg(BAR, lo))
}

fn raise(m: &mut hw::Model, d: &mut Dev, bits: u32) {
    d.isr |= bits;
    m.regs.insert((BAR, ISR), d.isr);
}

/// One MDIO transaction (`atl1c_read_phy_core` / `atl1c_write_phy_core`).
fn mdio(m: &mut hw::Model, d: &mut Dev, ctrl: u32) {
    d.mdio.push(ctrl);
    let read = ctrl & MDIO_READ != 0;
    let data = (ctrl & 0xffff) as u16;
    let result = if ctrl & MDIO_MODE_EXT != 0 {
        let extn = m.reg(BAR, MDIO_EXTN);
        let key = ((extn >> 16) & 0x1f, extn & 0xffff);
        if read {
            d.ext.get(&key).copied().unwrap_or(0)
        } else {
            d.ext.insert(key, data);
            data
        }
    } else {
        let reg = (ctrl >> 16) & 0x1f;
        if read {
            match reg {
                0x13 => core::mem::take(&mut d.phy_isr),
                0x1e => d.dbg.get(&d.dbg_addr).copied().unwrap_or(0),
                _ => d.phy[reg as usize],
            }
        } else {
            d.phy_writes.push((reg, data));
            match reg {
                0x1d => d.dbg_addr = data,
                0x1e => {
                    let addr = d.dbg_addr;
                    d.dbg.insert(addr, data);
                }
                // BMCR_RESET self-clears.
                0x00 => d.phy[0] = data & !0x8000,
                _ => d.phy[reg as usize] = data,
            }
            data
        }
    };
    m.regs.insert(
        (BAR, MDIO_CTRL),
        (ctrl & !(MDIO_START | MDIO_BUSY | 0xffff)) | u32::from(result),
    );
}

/// The chip's TPD engine: send every TPD up to the producer index.
fn run_tx(m: &mut hw::Model, d: &mut Dev) {
    let pidx = m.reg(BAR, TPD_PIDX) as usize;
    let count = m.reg(BAR, TPD_RING_SIZE) as usize;
    let ring = base(m, TX_BASE_HI, TPD0_LO);
    let mut sent = false;
    while d.tx_next != pidx {
        let tpd = m.ptr(ring + 16 * d.tx_next as u64).cast::<[u32; 4]>();
        // SAFETY: a 16-byte TPD inside the driver's live ring mapping.
        let words = unsafe { tpd.read_unaligned() }.map(u32::from_le);
        let len = (words[0] & 0xffff) as usize;
        let addr = u64::from(words[2]) | (u64::from(words[3]) << 32);
        let data = m.ptr(addr);
        // SAFETY: the TPD names `len` bytes of the driver's TX mapping.
        let bytes = unsafe { core::slice::from_raw_parts(data, len) }.to_vec();
        m.sent.push(bytes);
        d.tpd_word1.push(words[1]);
        d.tx_next = (d.tx_next + 1) % count;
        sent = true;
    }
    m.regs.insert((BAR, TPD_CIDX), pidx as u32);
    if sent {
        raise(m, d, ISR_TX_PKT_0);
    }
}

fn write_hook(m: &mut hw::Model, bar: u64, off: u64, value: u32) {
    if bar != BAR {
        return;
    }
    let mut d = DEV.lock().unwrap();
    let d = &mut *d;
    match off {
        MASTER_CTRL if value & 1 != 0 => {
            // MASTER_CTRL_SOFT_RST self-clears and stops every engine.
            m.regs.insert((BAR, MASTER_CTRL), value & !1);
            for reg in [MAC_CTRL, TXQ_CTRL, RXQ_CTRL, TPD_CIDX, TPD_PIDX, RFD_PROD] {
                m.regs.insert((BAR, reg), 0);
            }
            d.tx_next = 0;
            d.rfd_next = 0;
            d.rrd_next = 0;
            d.resets += 1;
        }
        MDIO_CTRL if value & MDIO_START != 0 => mdio(m, d, value),
        ISR => {
            // Status bits are write-one-to-clear; ISR_DIS_INT is plain.
            d.isr = (d.isr & !(value & !ISR_DIS_INT) & !ISR_DIS_INT) | (value & ISR_DIS_INT);
            m.regs.insert((BAR, ISR), d.isr);
        }
        TPD_PIDX if !d.tx_hold => run_tx(m, d),
        LOAD_PTR => {
            d.tx_next = 0;
            d.rfd_next = 0;
            d.rrd_next = 0;
        }
        _ => {}
    }
}

/// The chip receiving one frame into the next posted RFD.
fn inject(frame: &[u8], error: u32) {
    let mut m = hw::MODEL.lock().unwrap();
    let mut d = DEV.lock().unwrap();
    let count = m.reg(BAR, RFD_RING_SIZE) as usize;
    let idx = d.rfd_next;
    assert_ne!(idx as u32, m.reg(BAR, RFD_PROD), "no RFD posted");
    let rfd = m.ptr(base(&m, RX_BASE_HI, RFD0_LO) + 8 * idx as u64);
    // SAFETY: an 8-byte RFD inside the driver's live ring mapping.
    let buffer = u64::from_le(unsafe { rfd.cast::<u64>().read_unaligned() });
    assert_ne!(buffer, 0, "RFD {idx} has no buffer");
    let data = m.ptr(buffer);
    // SAFETY: the RFD buffer holds RX_BUF_SIZE bytes; frame + FCS fit.
    unsafe {
        core::ptr::copy_nonoverlapping(frame.as_ptr(), data, frame.len());
        core::ptr::write_bytes(data.add(frame.len()), 0xee, 4);
    }
    let rrs = m
        .ptr(base(&m, RX_BASE_HI, RRD0_LO) + 16 * d.rrd_next as u64)
        .cast::<u32>();
    let word0 = (1 << 16) | ((idx as u32) << 20);
    let word3 = 0x8000_0000 | error | (frame.len() as u32 + 4);
    // SAFETY: a 16-byte RRS inside the driver's live ring mapping.
    unsafe {
        rrs.write_unaligned(word0.to_le());
        rrs.add(1).write_unaligned(0);
        rrs.add(2).write_unaligned(0);
        rrs.add(3).write_unaligned(word3.to_le());
    }
    d.rfd_next = (idx + 1) % count;
    d.rrd_next = (d.rrd_next + 1) % count;
    raise(&mut m, &mut d, ISR_RX_PKT_0);
}

fn rrs_updated(slot: usize) -> bool {
    let m = hw::MODEL.lock().unwrap();
    let rrs = m.ptr(base(&m, RX_BASE_HI, RRD0_LO) + 16 * slot as u64 + 12);
    // SAFETY: word3 of an RRS inside the driver's live ring mapping.
    u32::from_le(unsafe { rrs.cast::<u32>().read_unaligned() }) & 0x8000_0000 != 0
}

/// Change the PHY's link state and raise its link-change interrupt.
fn set_link(bmsr_link: bool, pssr: u16) {
    let mut m = hw::MODEL.lock().unwrap();
    let mut d = DEV.lock().unwrap();
    d.phy[1] = if bmsr_link { 0x796d } else { 0x7969 };
    d.phy[0x11] = pssr;
    d.phy_isr = 0x0c00;
    raise(&mut m, &mut d, ISR_GPHY);
}

#[test]
fn module_datapath_matches_atl1c() {
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.vendor = 0x1969;
        m.device = 0x1063;
        m.revision = 0xc0;
        m.write_hook = Some(write_hook);
        // A BIOS-loaded station address 00:11:22:33:44:55.
        m.regs.insert((BAR, STA_ADDR), 0x2233_4455);
        m.regs.insert((BAR, STA_ADDR + 4), 0x0011);
        // PCIe Max_Read_Request_Size 512 bytes.
        m.regs.insert((BAR, DEVICE_CTRL), 2 << 12);
        let mut d = DEV.lock().unwrap();
        d.phy[2] = 0x004d;
        d.phy[3] = 0xd024;
        d.phy[1] = 0x796d;
        // Resolved, 1000 Mb/s, full duplex.
        d.phy[0x11] = 0xa800;
    }
    assert_eq!(crate::register(), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        let mut ids = m.pci_ids.clone();
        ids.sort_unstable();
        assert_eq!(
            ids,
            [
                (0x1969, 0x1062),
                (0x1969, 0x1063),
                (0x1969, 0x1073),
                (0x1969, 0x1083),
                (0x1969, 0x2060),
                (0x1969, 0x2062)
            ],
            "Linux atl1c_pci_tbl"
        );
    }
    assert_eq!(hw::probe(1), 0);
    let rings;
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.dma_bits, [32, 32, 32], "atl1c uses a 32-bit DMA mask");
        rings = base(&m, TX_BASE_HI, TPD0_LO);
        assert!(m.dma.contains_key(&rings));
        assert_eq!(m.reg(BAR, TX_BASE_HI), 0);
        assert_eq!(m.reg(BAR, RX_BASE_HI), 0);
        assert_eq!(u64::from(m.reg(BAR, TPD1_LO)), rings + 128 * 16);
        assert_eq!(u64::from(m.reg(BAR, RFD0_LO)), rings + 256 * 16);
        assert_eq!(u64::from(m.reg(BAR, RRD0_LO)), rings + 256 * 16 + 128 * 8);
        for reg in [TPD_RING_SIZE, RFD_RING_SIZE, RRD_RING_SIZE] {
            assert_eq!(m.reg(BAR, reg), 128);
        }
        assert_eq!(m.reg(BAR, RX_BUF_SIZE), 1522, "Linux AT_RX_BUF_SIZE");
        assert_eq!(m.reg(BAR, MTU), 1522);
        assert_eq!(m.reg(BAR, LOAD_PTR), 1);
        // Every RFD but one posted, each with its own 2 KiB buffer.
        assert_eq!(m.reg(BAR, RFD_PROD), 127);
        let rfd = m.ptr(base(&m, RX_BASE_HI, RFD0_LO)).cast::<[u64; 128]>();
        // SAFETY: the 128 RFDs inside the driver's live ring mapping.
        let addrs = unsafe { rfd.read_unaligned() }.map(u64::from_le);
        assert!(m.dma.contains_key(&addrs[0]));
        for (i, &addr) in addrs.iter().enumerate().take(127) {
            assert_eq!(addr, addrs[0] + 2048 * i as u64);
        }
        assert_eq!(addrs[127], 0, "the last RFD must stay unposted");

        // atl1c_configure_mac / _tx / _rx / _dma.
        assert_eq!(m.reg(BAR, INT_RETRIG), 50_000);
        assert_eq!(m.reg(BAR, IRQ_MODRT), (200 << 16) | 1000);
        assert_eq!(m.reg(BAR, SMB_TIMER), 200_000);
        assert_eq!(m.reg(BAR, TSO_THRESH), 896);
        assert_eq!(
            m.reg(BAR, MASTER_CTRL) & 0x4c80,
            0x0c80,
            "ITIMERs, SA timer"
        );
        assert_eq!(m.reg(BAR, DMA_CTRL), LINUX_DMA_CTRL);
        assert_eq!(m.reg(BAR, TXQ_CTRL), LINUX_TXQ_RUNNING);
        assert_eq!(m.reg(BAR, RXQ_CTRL), LINUX_RXQ_RUNNING);
        assert_eq!(m.reg(BAR, MAC_CTRL), LINUX_MAC_1000_FULL);
        assert_eq!((m.reg(BAR, 0x1490), m.reg(BAR, 0x1494)), (0, 0));
        assert_eq!(m.reg(BAR, STA_ADDR), 0x2233_4455, "station address");
        assert_eq!(m.reg(BAR, STA_ADDR + 4), 0x0011);

        // atl1c_pcie_patch and the L1C ASPM-off state at 1000 Mb/s.
        assert_eq!(m.reg(BAR, PCIE_PHYMISC), 0x4, "FORCE_RCV_DET");
        assert_eq!(m.reg(BAR, MASTER_CTRL) & 0x1000, 0, "CLK_SEL_DIS left set");
        assert_eq!(m.reg(BAR, PM_CTRL), 0xb0);
        // atl1c_phy_reset: hibernation on, PHY out of reset.
        assert_eq!(m.reg(BAR, GPHY_CTRL), 0x1c01);

        assert!(m.pci_commands.contains(&(0x400, 0)), "INTx left disabled");
        assert_ne!(m.intx_cb, 0);
        assert_eq!(m.reg(BAR, IMR), LINUX_INTR_MASK);
        assert_eq!(m.reg(BAR, ISR) & ISR_DIS_INT, 0);
        assert_eq!(m.tx_ring_len, 128);
        assert!(m.budgeted && m.carrier && m.retain);
    }
    {
        let d = DEV.lock().unwrap();
        assert_eq!(d.resets, 1, "one MAC soft reset at probe");
        // atl1c_phy_reset debug-port defaults and the link interrupt.
        for (reg, value) in [
            (0x29, 0x36dd),
            (0x04, 0x88bb),
            (0x00, 0x02ef),
            (0x05, 0x2c46),
            (0x12, 0x4c04),
            (0x36, 0xe1ac),
        ] {
            assert_eq!(d.dbg.get(&reg), Some(&value), "PHY debug {reg:#x}");
        }
        assert!(d.phy_writes.contains(&(0x12, 0x0c00)), "MII_IER");
        // atl1c_phy_init: advertise every mode, restart autonegotiation.
        assert!(d.phy_writes.contains(&(0x04, 0x0de0)));
        assert!(d.phy_writes.contains(&(0x09, 0x0300)));
        assert!(d.phy_writes.contains(&(0x00, 0x9200)));
        // A clause-22 read of PHYSID1: 2.5 MHz clock, suppressed preamble.
        assert!(
            d.mdio
                .contains(&(MDIO_START | MDIO_SPRES_PRMBL | MDIO_READ | (2 << 16))),
            "MDIO read encoding"
        );
    }
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!((m.speed, m.duplex), (1000, 2));
    }

    // TX: one frame, reaped by the interrupt callback; ISR_DIS_INT is
    // raised with the acknowledgement and dropped at the end.
    let big = frame(1514, 0xa0);
    assert_eq!(hw::transmit(1, &big), 0);
    assert_eq!(hw::intx(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.sent, [big.clone()]);
        assert_eq!(m.tx_completed, 1);
        assert_eq!(m.reg(BAR, ISR), 0, "TX_PKT_0 or DIS_INT left set");
        assert_eq!(m.reg(BAR, TPD_PIDX), 1);
        assert_eq!(m.intx_unmasks, 1);
    }
    // A tagged frame carries TPD_ETH_TYPE, an untagged one does not; both
    // end the packet. Oversized frames are refused.
    let mut tagged = frame(64, 3);
    tagged[12] = 0x81;
    tagged[13] = 0x00;
    assert_eq!(hw::transmit(1, &tagged), 0);
    assert_eq!(hw::transmit(1, &frame(1519, 0)), -90);
    assert_eq!(hw::transmit(1, &frame(1518, 0)), 0);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.tx_completed, 3);
        assert!(m.tx_pending.is_empty());
        let d = DEV.lock().unwrap();
        assert_eq!(d.tpd_word1[0], 0x8000_0000);
        assert_eq!(d.tpd_word1[1], 0x8002_0000);
    }

    // RX in interrupt context, with the stack draining a second frame from
    // inside the first delivery; the RFDs are reposted behind them.
    let (a, b) = (frame(100, 1), frame(60, 2));
    inject(&a, 0);
    inject(&b, 0);
    hw::MODEL.lock().unwrap().nested_drain = true;
    assert_eq!(hw::intx(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx, [a.clone(), b.clone()], "FCS must be stripped");
        assert_eq!(m.reg(BAR, RFD_PROD), 1, "freed RFDs not reposted");
        assert_eq!(m.reg(BAR, IMR), LINUX_INTR_MASK);
    }
    assert!(!rrs_updated(0) && !rrs_updated(1), "RRS not handed back");
    // A frame the MAC flagged bad is dropped and its RFD recycled.
    inject(&frame(80, 9), RRS_RX_ERR_SUM);
    let good = frame(90, 4);
    inject(&good, 0);
    assert_eq!(hw::poll(1), 0);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx.len(), 3);
        assert_eq!(m.rx.last(), Some(&good));
        assert_eq!(m.reg(BAR, RFD_PROD), 3);
        m.rx.clear();
    }

    // A DMA timeout (ISR_ERROR) holds interrupts off and is recovered by
    // the poller with the atl1c_common_task reset.
    {
        let mut m = hw::MODEL.lock().unwrap();
        let mut d = DEV.lock().unwrap();
        raise(&mut m, &mut d, ISR_DMAR_TO_RST);
    }
    assert_eq!(hw::intx(1), 0);
    assert_ne!(
        hw::MODEL.lock().unwrap().reg(BAR, ISR) & ISR_DIS_INT,
        0,
        "interrupts re-enabled before the reset"
    );
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(DEV.lock().unwrap().resets, 2);
        assert_eq!(m.tx_resets, 1);
        assert!(m.tx_running);
        assert_eq!(m.reg(BAR, ISR) & ISR_DIS_INT, 0);
        assert_eq!(m.reg(BAR, IMR), LINUX_INTR_MASK);
        assert_eq!(m.reg(BAR, MAC_CTRL), LINUX_MAC_1000_FULL);
        assert_eq!(m.reg(BAR, RFD_PROD), 127, "rings not rebuilt");
    }
    let after = frame(70, 5);
    inject(&after, 0);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().rx, [after]);

    // TX watchdog: frames the chip never sends fill the ring (one TPD stays
    // free), then the 5 s timeout rebuilds the chip and TX resumes.
    DEV.lock().unwrap().tx_hold = true;
    for seed in 0..127 {
        assert_eq!(hw::transmit(1, &frame(60, seed)), 0);
    }
    assert_eq!(hw::transmit(1, &frame(60, 0)), -11, "ring overfilled");
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().tx_resets, 1, "watchdog early");
    hw::CLOCK.fetch_add(7_000_000_000, Ordering::Relaxed);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.tx_resets, 2);
        assert!(m.tx_running && m.tx_pending.is_empty());
        assert_eq!(m.reg(BAR, TXQ_CTRL), LINUX_TXQ_RUNNING);
        let mut d = DEV.lock().unwrap();
        assert_eq!(d.resets, 3);
        d.tx_hold = false;
    }
    let again = frame(70, 6);
    assert_eq!(hw::transmit(1, &again), 0);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.sent.last(), Some(&again));
        assert!(m.tx_pending.is_empty());
    }

    // Link loss (GPHY interrupt): carrier off, MAC reset and left stopped
    // (atl1c_check_link_status).
    set_link(false, 0);
    assert_eq!(hw::intx(1), 0);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(!m.carrier);
        assert_eq!(m.reg(BAR, MAC_CTRL) & 3, 0, "MAC left running");
        assert_eq!(m.reg(BAR, RXQ_CTRL) >> 31, 0);
        assert_eq!(DEV.lock().unwrap().resets, 4);
    }
    assert_eq!(hw::transmit(1, &frame(64, 1)), -100);
    // Link back at 100 Mb/s full duplex: the MAC restarts at that speed.
    set_link(true, 0x6800);
    assert_eq!(hw::intx(1), 0);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.carrier);
        assert_eq!((m.speed, m.duplex), (100, 2));
        let mac = m.reg(BAR, MAC_CTRL);
        assert_eq!((mac >> 20) & 3, 1, "10/100 speed mode");
        assert_eq!(mac & 0x23, 0x23, "TX/RX on, full duplex");
        assert_eq!(m.reg(BAR, RXQ_CTRL), LINUX_RXQ_RUNNING);
    }

    // A system sleep with no wake-up source: MAC reset, PHY without power.
    // The registers are gone afterwards and get the same program again.
    assert_eq!(hw::wol(), (0x21, 0), "atl1c_get_wol");
    assert_eq!(hw::MODEL.lock().unwrap().wakeup, Some(false));
    assert_eq!(hw::suspend(), 0);
    assert_eq!(hw::transmit(1, &frame(64, 1)), -100);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(BAR, IMR), 0);
        assert_eq!(m.reg(BAR, MAC_CTRL) & 3, 0, "MAC left running");
        let gphy = m.reg(BAR, GPHY_CTRL);
        assert_eq!(gphy & 0x4081, 0x4080, "PHY not powered down");
        assert_eq!(m.reg(BAR, WOL_CTRL), 0);
        assert!(!m.carrier && !m.intx_released);
        for reg in [
            STA_ADDR,
            STA_ADDR + 4,
            TPD0_LO,
            RFD0_LO,
            RRD0_LO,
            DMA_CTRL,
            RXQ_CTRL,
            TXQ_CTRL,
            RFD_PROD,
        ] {
            m.regs.insert((BAR, reg), 0);
        }
    }
    // The line may belong to another function that did not sleep yet.
    assert_eq!(hw::intx(1), 0);
    assert_eq!(hw::resume(), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(base(&m, TX_BASE_HI, TPD0_LO), rings);
        assert_eq!(m.reg(BAR, STA_ADDR), 0x2233_4455);
        assert_eq!(m.reg(BAR, DMA_CTRL), LINUX_DMA_CTRL);
        assert_eq!(m.reg(BAR, TXQ_CTRL), LINUX_TXQ_RUNNING);
        assert_eq!(m.reg(BAR, RXQ_CTRL), LINUX_RXQ_RUNNING);
        assert_eq!(m.reg(BAR, IMR), LINUX_INTR_MASK);
        assert_eq!(m.reg(BAR, GPHY_CTRL) & 0x4081, 1);
    }
    hw::MODEL.lock().unwrap().rx.clear();
    let woken = frame(80, 7);
    inject(&woken, 0);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::transmit(1, &woken), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.carrier);
        assert_eq!(m.rx.last(), Some(&woken));
        assert_eq!(m.sent.last(), Some(&woken));
    }

    // atl1c_set_wol, then a sleep with the magic packet and the link change
    // armed: the PHY takes the slowest mode of the partner, the receiver
    // stays on.
    assert_eq!(hw::set_wol(0x02), -95);
    assert_eq!(hw::set_wol(0x21), 0);
    assert_eq!(hw::wol(), (0x21, 0x21));
    assert_eq!(hw::MODEL.lock().unwrap().wakeup, Some(true));
    {
        let mut d = DEV.lock().unwrap();
        // The partner has every 10 and 100 Mb/s mode; 10 full is the slowest.
        d.phy[5] = 0x01e0;
        d.phy[0x11] = 0x2800;
        d.phy_writes.clear();
    }
    assert_eq!(hw::suspend(), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        let d = DEV.lock().unwrap();
        let writes = [(0x04, 0x0c40), (0x09, 0), (0x00, 0x9200), (0x12, 0x0400)];
        assert_eq!(d.phy_writes, writes);
        let mac = m.reg(BAR, MAC_CTRL);
        assert_eq!(
            mac & 0x0430_0023,
            0x0410_0022,
            "receive, broadcast, 10 full"
        );
        assert_eq!(m.reg(BAR, WOL_CTRL), 0x3c);
        assert_eq!(m.reg(BAR, GPHY_CTRL) & 0x4081, 1, "PHY without power");
        assert_eq!(m.reg(BAR, IMR), 0);
    }
    DEV.lock().unwrap().phy_writes.clear();
    assert_eq!(hw::resume(), 0);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(BAR, WOL_CTRL), 0);
        assert!(m.carrier);
        assert_eq!((m.speed, m.duplex), (10, 2));
        let d = DEV.lock().unwrap();
        assert!(d.phy_writes.contains(&(0x04, 0x0de0)), "slow mode kept");
        assert!(d.phy_writes.contains(&(0x09, 0x0300)));
    }

    // Unload: interrupts off, MAC reset, address restored, PHY powered
    // down, line released, bus mastering off, and only then is the DMA
    // retain dropped.
    crate::module_probe::exit();
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.intx_released);
        assert_eq!(m.reg(BAR, IMR), 0);
        assert_eq!(m.reg(BAR, MAC_CTRL) & 3, 0);
        assert_eq!(m.reg(BAR, TXQ_CTRL) & 0x20, 0);
        assert_eq!(m.reg(BAR, RXQ_CTRL) >> 31, 0);
        assert_eq!(m.reg(BAR, STA_ADDR), 0x2233_4455);
        let gphy = m.reg(BAR, GPHY_CTRL);
        assert_eq!(gphy & 0x4080, 0x4080, "PHY not powered down");
        assert_eq!(gphy & 1, 0);
        assert_eq!(m.reg(BAR, MASTER_CTRL) & 0x1000, 0x1000);
        assert_eq!(m.pci_command & 0x4, 0);
        assert!(!m.retain);
    }
    assert_eq!(hw::transmit(1, &frame(64, 1)), -5);
}

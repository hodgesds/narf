// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/igb/. See LICENSES.md.

//! The compiled module path against the host igb model. Register values
//! are checked against Linux e1000_regs.h / e1000_defines.h, not against
//! this driver's own constants.

use crate::module_test_support as hw;
use core::sync::atomic::Ordering;
use std::vec::Vec;

const TOKEN: u64 = 7;
const MAC: [u8; 6] = [2, 1, 2, 3, 4, 5];
// Linux E1000_RXD_STAT_DD | E1000_RXD_STAT_EOP.
const DD_EOP: u32 = 0x3;
// Linux E1000_RXDEXT_STATERR_RXE.
const RXE: u32 = 0x8000_0000;

fn reg(off: u64) -> u32 {
    hw::MODEL.lock().unwrap().reg(1, off)
}

fn frame(tag: u8, len: usize) -> Vec<u8> {
    let mut frame = std::vec![tag; len];
    frame[..6].copy_from_slice(&MAC);
    frame
}

fn inject(packet: &[u8], status: u32) {
    hw::MODEL.lock().unwrap().inject_igb(packet, status);
}

fn received() -> Vec<Vec<u8>> {
    core::mem::take(&mut hw::MODEL.lock().unwrap().rx)
}

/// What a reset and the program after it leave in the registers.
fn checks_after_reset() -> Vec<(&'static str, bool)> {
    std::vec![
        (
            "CTRL.VME clear (no tag stripping)",
            reg(0x0) & 0x4000_0000 == 0,
        ),
        ("CTRL.SLU", reg(0x0) & 0x40 != 0),
        ("RAH0.AV", reg(0x5404) == 0x8000_0504),
        ("TDLEN", reg(0x3808) == 4096),
        ("TXDCTL.ENABLE", reg(0x3828) & 0x0200_0000 != 0),
        ("TCTL.EN | PSP", reg(0x400) & 0xa == 0xa),
        ("RDLEN", reg(0x2808) == 4096),
        ("RXDCTL.ENABLE", reg(0x2828) & 0x0200_0000 != 0),
        ("RDT = count - 1", reg(0x2818) == 255),
        // E1000_SRRCTL_DESCTYPE_ADV_ONEBUF, 2 KiB BSIZEPKT.
        ("SRRCTL", reg(0x280c) & 0x0e00_007f == 0x0200_0002),
        // EN | UPE | MPE | LPE | BAM | SECRC; BSIZE 2048 encoding.
        ("RCTL", reg(0x100) == 0x0400_803a),
        ("RLPML", reg(0x5004) == 1522),
        ("VET", reg(0x38) == 0x8100),
        // NSICR | MULTIPLE_MSIX | EIAME | PBA.
        ("GPIE", reg(0x1514) == 0xc000_0011),
        ("IVAR0 queue 0", reg(0x1700) == 0x8080),
        ("IVAR_MISC", reg(0x1740) == 0x8000),
        ("EIAC", reg(0x152c) == 1),
        ("EIAM", reg(0x1530) == 1),
        ("IMS", reg(0xd0) == 0x9d),
    ]
}

#[test]
fn module_probe_datapath_and_recovery() {
    hw::MODEL.lock().unwrap().setup_igb();
    assert_eq!(crate::register(), 0);
    assert_eq!(hw::probe(TOKEN), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.igb_resets, 1, "one global reset at probe");
        // Memory decode for the reset, bus mastering only afterwards.
        assert_eq!(m.pci_commands, [(0u16, 0x0402u16), (0, 0x0406)]);
        assert!(m.retain, "DMA pinned until a proven quiesce");
        assert!(m.tx_queue && m.tx_running);
        assert_eq!(m.tx_ring_len, 256);
        assert!(m.irq && m.budgeted, "MSI-X vector drives the poller");
        assert_eq!(m.irq_mask, None, "EIAM auto-masks; no zero-write mask");
        assert!(m.carrier);
    }
    let failures: Vec<_> = checks_after_reset()
        .into_iter()
        .filter(|(_, ok)| !ok)
        .collect();
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(reg(0x1524), 0, "vector masked until the poller rearms it");

    // Link details come from STATUS on the first poll; the vector is
    // unmasked again when the poll finds nothing left to do.
    assert_eq!(hw::poll(TOKEN), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!((m.speed, m.duplex), (1000u32, 2u32));
        assert_eq!(m.reg(1, 0x1524), 1, "EIMS rearmed");
    }

    // Queued TX: transmit only posts; the poll reports FIFO completion.
    let out = frame(0x11, 60);
    assert_eq!(hw::transmit(TOKEN, &out), 0);
    assert_eq!(hw::MODEL.lock().unwrap().sent, [out.clone()]);
    assert_eq!(hw::poll(TOKEN), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.tx_completed, 1);
        assert!(m.tx_pending.is_empty());
    }

    // RX: good frame delivered and its slot returned at the tail.
    let good = frame(0x22, 64);
    inject(&good, DD_EOP);
    assert_eq!(hw::poll(TOKEN), 0);
    assert_eq!(received(), [good.clone()]);
    assert_eq!(reg(0x2818), 0);

    // Frame errors are dropped (Linux E1000_RXDEXT_ERR_FRAME_ERR_MASK).
    inject(&frame(0x33, 64), DD_EOP | RXE);
    // A frame without EOP is dropped through the descriptor that ends it.
    inject(&frame(0x44, 64), 0x1);
    inject(&frame(0x44, 64), DD_EOP);
    let after = frame(0x55, 64);
    inject(&after, DD_EOP);
    assert_eq!(hw::poll(TOKEN), 0);
    assert_eq!(received(), [after]);
    assert_eq!(reg(0x2818), 4);

    // The kernel's synchronous RX drain takes one frame at a time.
    let drained = frame(0x60, 64);
    inject(&drained, DD_EOP);
    assert_eq!(hw::drain(TOKEN), 1);
    assert_eq!(received(), [drained]);
    assert_eq!(hw::drain(TOKEN), 0);

    // The drain and the poller share one RX claim; the poller delivers
    // after releasing it, so a drain nested in that delivery progresses.
    let first = frame(0x66, 64);
    let second = frame(0x77, 64);
    inject(&first, DD_EOP);
    inject(&second, DD_EOP);
    hw::MODEL.lock().unwrap().nested_drain = true;
    assert_eq!(hw::poll(TOKEN), 0);
    assert_eq!(received(), [first, second]);
    assert!(!hw::MODEL.lock().unwrap().nested_drain);

    // A TX hang recovers the ring instead of failing the interface.
    hw::MODEL.lock().unwrap().auto_tx = false;
    assert_eq!(hw::transmit(TOKEN, &frame(0x88, 60)), 0);
    assert_eq!(hw::poll(TOKEN), 0);
    assert_eq!(hw::MODEL.lock().unwrap().tx_resets, 0);
    hw::CLOCK.fetch_add(6_000_000_000, Ordering::Relaxed);
    assert_eq!(hw::poll(TOKEN), 0);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!(m.tx_resets, 1);
        assert!(m.tx_running, "TX resumed after ring recovery");
        assert!(m.tx_pending.is_empty());
        assert_eq!((m.reg(1, 0x3810), m.reg(1, 0x3818)), (0u32, 0u32));
        assert_ne!(m.reg(1, 0x3828) & 0x0200_0000, 0);
        assert_eq!(m.igb_resets, 1, "ring recovery needs no MAC reset");
        assert!(m.carrier);
        m.auto_tx = true;
        m.sent.clear();
    }
    let resumed = frame(0x99, 60);
    assert_eq!(hw::transmit(TOKEN, &resumed), 0);
    assert_eq!(hw::MODEL.lock().unwrap().sent, [resumed]);
    assert_eq!(hw::poll(TOKEN), 0);
    assert_eq!(hw::MODEL.lock().unwrap().tx_completed, 2);

    // igb_probe arms the magic packet on port A. A sleep keeps the receiver on
    // for it (__igb_shutdown), and a link that is up is no wake-up source.
    assert_eq!(hw::wol(), (0x2f, 0x20));
    assert_eq!(hw::MODEL.lock().unwrap().wakeup, Some(true));
    assert_eq!(hw::set_wol(0x10), -95, "no ARP filter");
    assert_eq!(hw::set_wol(0x21), 0);
    assert_eq!(hw::suspend(), 0);
    assert_eq!(hw::transmit(TOKEN, &frame(0xa0, 60)), -100);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!((m.reg(1, 0x5800), m.reg(1, 0x5808)), (0x2, 0x2));
        assert_ne!(m.reg(1, 0x0) & 0x0010_0000, 0, "CTRL.ADVD3WUC");
        assert_ne!(m.reg(1, 0x100) & 2, 0, "RCTL.EN");
        assert_eq!(m.reg(1, 0x400) & 2, 0, "TCTL.EN");
        assert_eq!((m.reg(1, 0x2828), m.reg(1, 0x3828)), (0, 0), "queues");
        assert!(!m.carrier);
        // The registers are gone, but for those that the NVM loads.
        m.regs
            .retain(|&(_, off), _| matches!(off, 0x8 | 0x10 | 0x5400 | 0x5404));
        m.igb_resets = 0;
    }
    assert_eq!(hw::resume(), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.igb_resets, 1);
        assert_eq!((m.reg(1, 0x5800), m.reg(1, 0x5808)), (0, 0));
        assert_eq!(m.reg(1, 0x5810), u32::MAX, "WUS is write-1-to-clear");
    }
    for (what, ok) in checks_after_reset() {
        assert!(ok, "{what} after a sleep");
    }
    assert_eq!(reg(0x1524), 1, "EIMS");
    let woken = frame(0xaa, 64);
    inject(&woken, DD_EOP);
    assert_eq!(hw::poll(TOKEN), 0);
    assert_eq!(received(), [woken.clone()]);
    assert_eq!(hw::transmit(TOKEN, &woken), 0);
    assert_eq!(hw::MODEL.lock().unwrap().sent.last(), Some(&woken));
    assert_eq!(hw::poll(TOKEN), 0);

    // Nothing armed: the receiver is off and the PHY has no power, until
    // autonegotiation starts it again.
    assert_eq!(hw::set_wol(0), 0);
    assert_eq!(hw::MODEL.lock().unwrap().wakeup, Some(false));
    assert_eq!(hw::suspend(), 0);
    assert_eq!((reg(0x5800), reg(0x5808)), (0, 0));
    assert_eq!(reg(0x100) & 2, 0, "RCTL.EN");
    assert_eq!(reg(0x20), 0x1420_0800, "BMCR_PDOWN");
    assert_eq!(hw::resume(), 0);
    assert_eq!(reg(0x20), 0x1420_1200, "BMCR_ANENABLE | BMCR_ANRESTART");
    assert_eq!(hw::poll(TOKEN), 0);
    assert!(hw::MODEL.lock().unwrap().carrier);

    // Unload: master drained and bus mastering cleared before the DMA
    // mappings are released.
    crate::module_probe::exit();
    let m = hw::MODEL.lock().unwrap();
    assert_eq!(m.pci_commands.last(), Some(&(0x4u16, 0u16)));
    assert!(!m.retain);
    assert_eq!(m.reg(1, 0x100) & 2, 0, "RCTL.EN cleared");
    assert_eq!(m.reg(1, 0x2828) & 0x0200_0000, 0, "RX queue disabled");
    assert_ne!(m.reg(1, 0x0) & 0x4, 0, "GIO master disable");
}

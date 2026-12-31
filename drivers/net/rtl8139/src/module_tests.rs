// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/realtek/. See LICENSES.md.

//! The compiled module datapath against the host register model. Expected
//! values are Linux 8139too's (`rtl8139_rx_config`, `rtl8139_tx_config`,
//! `rtl8139_intr_mask`, `wrap_copy`, `rtl8139_rx_err`), not round trips of
//! the driver's own encoders.

use crate::module_test_support as hw;
use core::sync::atomic::Ordering;
use std::vec::Vec;

/// BAR1, as the model numbers mapped BARs.
const BAR: u64 = 2;
/// Linux `rtl8139_rx_config` (64 KiB, FIFO 7, DMA 7, no wrap) | AB | APM | AM.
const LINUX_RX_CONFIG: u32 = 0x0000_ff0e;
/// Linux `rtl8139_tx_config`: TxIFG96 | DMA burst 6 | retry 8.
const LINUX_TX_CONFIG: u32 = 0x0300_0680;
/// Linux `rtl8139_intr_mask`.
const LINUX_INTR_MASK: u32 = 0xc07f;

fn frame(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| seed.wrapping_add(i as u8)).collect()
}

fn writes_to(m: &hw::Model, off: u64) -> Vec<u32> {
    m.rtl_writes
        .iter()
        .filter(|&&(o, _, _)| o == off)
        .map(|&(_, v, _)| v)
        .collect()
}

#[test]
fn module_datapath_matches_8139too() {
    hw::MODEL.lock().unwrap().setup_rtl8139();
    assert_eq!(crate::register(), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(
            m.pci_ids.len(),
            20,
            "Linux rtl8139_pci_tbl vendor/device pairs"
        );
        for id in [
            (0x10ec, 0x8139),
            (0x10ec, 0x8138),
            (0x1186, 0x1300),
            (0x16ec, 0xab06),
        ] {
            assert!(m.pci_ids.contains(&id), "{id:04x?} not registered");
        }
    }
    assert_eq!(hw::probe(1), 0);
    let ring;
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.dma_bits, [32, 32], "RxBuf/TxAddr are 32-bit registers");
        ring = u64::from(m.reg(BAR, 0x30));
        assert!(m.dma.contains_key(&ring), "RxBuf is not the ring mapping");
        let tx0 = m.reg(BAR, 0x20);
        assert!(m.dma.contains_key(&u64::from(tx0)));
        for i in 0..4 {
            assert_eq!(m.reg(BAR, 0x20 + 4 * i), tx0 + 2048 * i as u32);
        }
        let rcr = m.reg(BAR, 0x44);
        assert_eq!(rcr & 0x80, 0, "RxCfgWrap set with a 64K ring");
        assert_eq!(rcr, LINUX_RX_CONFIG);
        assert_eq!(m.reg(BAR, 0x40), LINUX_TX_CONFIG);
        assert_eq!(m.reg(BAR, 0x37) & 0x0c, 0x0c, "TX/RX enabled");
        assert_eq!(m.reg(BAR, 0x00), 0x1200_5452, "MAC restored");
        assert_eq!(m.reg(BAR, 0x04), 0x5634);
        assert_eq!((m.reg(BAR, 0x08), m.reg(BAR, 0x0c)), (u32::MAX, u32::MAX));
        assert_eq!(m.reg(BAR, 0x59) & 0x20, 0, "Config3 magic left on");
        assert_eq!(m.reg(BAR, 0x5a) & 0x04, 0, "Config4 LWPTN left on");
        assert_eq!(m.reg(BAR, 0x50), 0, "Cfg9346 left unlocked");
        assert_eq!(m.rtl8139_resets, 2, "init_board and hw_start resets");
        assert!(m.pci_commands.contains(&(0x400, 0)), "INTx left disabled");
        assert_eq!(m.pci_command & 0x400, 0);
        assert_ne!(m.intx_cb, 0);
        assert_eq!(m.reg(BAR, 0x3c), LINUX_INTR_MASK);
        assert_eq!(m.tx_ring_len, 5, "all four TX slots usable");
        assert!(m.budgeted && m.carrier && m.retain);
    }
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(
            (m.speed, m.duplex),
            (100, 2),
            "100 Mb/s, negotiated full duplex"
        );
    }

    // TX: a full frame in slot 0, reaped by the interrupt callback.
    let big = frame(1000, 0xa0);
    assert_eq!(hw::transmit(1, &big), 0);
    assert_eq!(hw::intx(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.sent, [big.clone()]);
        assert_eq!(m.tx_completed, 1);
        assert_eq!(m.reg(BAR, 0x3e) & 0x04, 0, "TxOK not acknowledged");
        assert_eq!(m.intx_unmasks, 1);
        let tsd = writes_to(&m, 0x10)[0];
        assert_eq!(tsd, 0x0008_0000 | 1000, "Linux tx_flag | length");
    }
    // Slots 1..3, then a runt that reuses slot 0: its pad must be zeroes,
    // not the tail of the 1000-byte frame still in the buffer.
    for seed in 1..4 {
        assert_eq!(hw::transmit(1, &frame(100, seed)), 0);
    }
    let runt = frame(20, 0x11);
    assert_eq!(hw::transmit(1, &runt), 0);
    assert_eq!(
        hw::transmit(1, &frame(100, 9)),
        -11,
        "five frames in four slots"
    );
    assert_eq!(
        hw::transmit(1, &frame(1792, 0)),
        -90,
        "Linux TX_BUF_SIZE limit"
    );
    {
        let m = hw::MODEL.lock().unwrap();
        let sent = m.sent.last().unwrap();
        assert_eq!(sent.len(), 60);
        assert_eq!(&sent[..20], &runt[..]);
        assert!(
            sent[20..].iter().all(|&b| b == 0),
            "stale bytes in runt pad"
        );
    }
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.tx_completed, 5);
        assert!(m.tx_pending.is_empty());
    }

    // TX abort: counted, TxClearAbt written without losing the config.
    hw::MODEL.lock().unwrap().rtl8139_tx_abort = true;
    assert_eq!(hw::transmit(1, &frame(64, 3)), 0);
    assert_eq!(hw::intx(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.tx_completed, 6);
        assert!(writes_to(&m, 0x40).contains(&(LINUX_TX_CONFIG | 1)));
        assert_eq!(m.reg(BAR, 0x3e) & 0x08, 0, "TxErr not acknowledged");
    }

    // RX in interrupt context, with the stack draining a second frame from
    // inside the first delivery.
    let (a, b) = (frame(100, 1), frame(200, 2));
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.inject_rtl8139(&a);
        m.inject_rtl8139(&b);
        m.nested_drain = true;
    }
    assert_eq!(hw::intx(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx, [a, b]);
        // (0 + 104 + 4 + 3) & !3 = 108; (108 + 204 + 4 + 3) & !3 = 316.
        assert_eq!(m.reg(BAR, 0x38), 316 - 16);
        assert_eq!(m.reg(BAR, 0x3e) & 0x51, 0, "RxAckBits not acknowledged");
        assert_eq!(m.reg(BAR, 0x3c), LINUX_INTR_MASK);
    }

    // A frame that crosses the end of the 64 KiB ring (no RxCfgWrap) must
    // be reassembled from the ring tail and head (Linux wrap_copy).
    loop {
        let mut m = hw::MODEL.lock().unwrap();
        if 65536 - m.rtl8139_rx_write <= 1524 + 100 {
            break;
        }
        m.inject_rtl8139(&frame(1514, 7));
        drop(m);
        assert_eq!(hw::poll(1), 0);
    }
    let (at, wrapped) = {
        let mut m = hw::MODEL.lock().unwrap();
        m.rx.clear();
        let at = m.rtl8139_rx_write;
        let wrapped = frame(65536 - at - 4 + 50, 0x5a);
        m.inject_rtl8139(&wrapped);
        (at, wrapped)
    };
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(
            m.rx,
            [wrapped.clone()],
            "frame across the ring end corrupted"
        );
        let next = ((at + wrapped.len() + 4 + 4 + 3) & !3) % 65536;
        assert!(next < at, "cursor did not wrap");
        assert_eq!(m.reg(BAR, 0x38), ((next + 65536 - 16) % 65536) as u32);
    }

    // RX header error: the receiver, RxBuf, CAPR and the read offset are
    // re-established together (Linux rtl8139_rx_err), and the next frame
    // at the ring start is read.
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.rx.clear();
        m.rtl_writes.clear();
        m.rtl8139_header((64 << 16) | 0x0004); // CRC error, no RxStatusOK
    }
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.rx.is_empty());
        assert_eq!(m.rtl8139_rx_restarts, 1);
        assert_eq!(writes_to(&m, 0x44), [LINUX_RX_CONFIG]);
        assert_eq!(writes_to(&m, 0x30), [ring as u32]);
        assert_eq!(m.reg(BAR, 0x38), 0xfff0);
        assert_eq!(m.reg(BAR, 0x37) & 0x0c, 0x0c, "receiver left off");
        assert_eq!(m.rtl8139_rx_write, 0);
    }
    let after = frame(80, 0x33);
    hw::MODEL.lock().unwrap().inject_rtl8139(&after);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().rx, [after.clone()]);

    // Early RX: wait for the FIFO copy, then read the finished frame.
    let early_at = {
        let mut m = hw::MODEL.lock().unwrap();
        m.rx.clear();
        let at = m.rtl8139_rx_write;
        m.rtl8139_header(0xfff0 << 16);
        at
    };
    assert_eq!(hw::poll(1), 0);
    let late = frame(90, 0x44);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert!(m.rx.is_empty());
        assert_eq!(m.rtl8139_rx_restarts, 1, "early RX is not an error");
        m.rtl8139_rx_write = early_at;
        m.inject_rtl8139(&late);
    }
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().rx, [late]);
    // ...but a FIFO copy that never finishes resets the receiver.
    hw::MODEL.lock().unwrap().rtl8139_header(0xfff0 << 16);
    assert_eq!(hw::poll(1), 0);
    hw::CLOCK.fetch_add(21_000_000, Ordering::Relaxed);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().rtl8139_rx_restarts, 2);

    // TX watchdog: a frame the chip never completes triggers the Linux
    // rtl8139_tx_timeout_task rebuild, and TX resumes afterwards.
    let resets = {
        let mut m = hw::MODEL.lock().unwrap();
        m.rtl8139_tx_hold = true;
        m.rtl8139_resets
    };
    assert_eq!(hw::transmit(1, &frame(70, 5)), 0);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(
        hw::MODEL.lock().unwrap().tx_resets,
        0,
        "watchdog fired early"
    );
    hw::CLOCK.fetch_add(7_000_000_000, Ordering::Relaxed);
    assert_eq!(hw::poll(1), 0);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rtl8139_resets, resets + 1);
        assert_eq!(m.tx_resets, 1);
        assert!(m.tx_running && m.tx_pending.is_empty());
        assert_eq!(m.reg(BAR, 0x44), LINUX_RX_CONFIG);
        assert_eq!(m.reg(BAR, 0x3c), LINUX_INTR_MASK);
        m.rtl8139_tx_hold = false;
    }
    let again = frame(70, 6);
    assert_eq!(hw::transmit(1, &again), 0);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().sent.last(), Some(&again));

    // Carrier follows MediaStatus LinkB.
    hw::MODEL.lock().unwrap().regs.insert((BAR, 0x58), 0x04);
    assert_eq!(hw::poll(1), 0);
    assert!(!hw::MODEL.lock().unwrap().carrier);
    assert_eq!(hw::transmit(1, &frame(64, 1)), -100);
    hw::MODEL.lock().unwrap().regs.insert((BAR, 0x58), 0x08);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.carrier);
        assert_eq!(m.speed, 10);
    }

    // A system sleep: the chip stands still, loses its registers, and gets the
    // same program again.
    assert_eq!(hw::suspend(), 0);
    assert_eq!(hw::transmit(1, &frame(64, 1)), -100);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(BAR, 0x37) & 0x0c, 0, "the chip still runs");
        assert_eq!(m.reg(BAR, 0x3c), 0);
        assert!(!m.carrier && !m.intx_released);
        m.regs.insert((BAR, 0x30), 0);
        m.regs.insert((BAR, 0x44), 0);
        m.rtl8139_rx_write = 0;
    }
    assert_eq!(hw::resume(), 0);
    let after = frame(100, 0x55);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(BAR, 0x44), LINUX_RX_CONFIG);
        assert_eq!(m.reg(BAR, 0x3c), LINUX_INTR_MASK);
        assert_eq!(m.reg(BAR, 0x37) & 0x0c, 0x0c);
        m.rx.clear();
        m.inject_rtl8139(&after);
    }
    assert_eq!(hw::transmit(1, &frame(72, 7)), 0);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.carrier);
        assert_eq!(m.rx, [after]);
        assert_eq!(m.sent.last(), Some(&frame(72, 7)));
    }

    // Unload: chip stopped, line released, bus mastering off, and only
    // then is the DMA retain dropped.
    crate::module_probe::exit();
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.intx_released);
        assert_eq!(m.reg(BAR, 0x37) & 0x0c, 0);
        assert_eq!(m.reg(BAR, 0x3c), 0);
        assert_eq!(m.pci_command & 0x4, 0);
        assert!(!m.retain);
    }
    assert_eq!(hw::transmit(1, &frame(64, 1)), -5);
}

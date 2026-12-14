// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/realtek/. See LICENSES.md.

use crate::module_test_support as hw;
use core::sync::atomic::Ordering;
#[test]
fn module_firmware_packet_io_and_failures() {
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.setup_realtek();
        m.fw_missing = true;
    }
    assert_eq!(crate::register(), 0);
    assert_eq!(hw::probe(1), 0);
    assert_eq!(
        hw::MODEL.lock().unwrap().reg(3, 0x37) & 0x0c,
        0,
        "DMA must wait for PHY"
    );
    let frame = [0xabu8; 60];
    assert_eq!(hw::transmit(1, &frame), -100, "firmware not ready");
    assert_eq!(hw::poll(1), 0);
    assert!(!hw::MODEL.lock().unwrap().carrier);
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.fw_missing = false;
        // > 1 MiB of valid instructions, crossing seventeen broker chunks.
        m.firmware = std::vec![0, 0, 0, 0x10].repeat(262145);
        // Finish firmware with BMCR_RESET; the PHY remains busy for reads.
        m.firmware.extend_from_slice(&0x8000_8000u32.to_le_bytes());
        m.rtl_phy_reset_reads = 3;
    }
    hw::CLOCK.fetch_add(1_000_000_000, Ordering::Relaxed);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.carrier);
        assert_eq!(m.fw_reads.len(), 17);
        assert_eq!(m.closes, 1);
        assert!(m.retain);
        assert!(
            !m.rtl_phy_reset_config_violation,
            "PHY table ran during firmware reset"
        );
    }
    {
        let m = hw::MODEL.lock().unwrap();
        // Independent Linux MAC_VER_63 values, not driver helper round trips.
        // rtl_hw_start -> rtl_init_rxcfg / rtl_set_tx_config_registers;
        // rtl_set_rx_max_size and rtl_set_rx_tx_desc_registers.
        let pos = |offset| {
            m.rtl_writes
                .iter()
                .position(|&(o, _, _)| o == offset)
                .unwrap()
        };
        let enabled = m
            .rtl_writes
            .iter()
            .position(|&(o, v, _)| o == 0x37 && v == 0x0c)
            .unwrap();
        let checks = [
            // rtl_is_8168evl_up excludes VER_63: AUTO_FIFO must stay off.
            ("TX configuration", m.reg(3, 0x40) == 0x0300_0700),
            ("RX pause slot", m.reg(3, 0x44) == 0x4000_0f0e),
            ("RX maximum", m.reg(3, 0xda) == 16384),
            ("TX base high before low", pos(0x24) < pos(0x20)),
            ("RX base high before low", pos(0xe8) < pos(0xe4)),
            ("TX config after DMA enable", pos(0x40) > enabled),
            (
                "no legacy MTPS write",
                !m.rtl_writes.iter().any(|&(o, _, _)| o == 0xec),
            ),
            (
                "L1 exit triggers",
                m.ocp.get(&0xc0ac).is_some_and(|v| v & 0x1f80 == 0x1f80),
            ),
        ];
        let failures: std::vec::Vec<_> = checks.iter().filter(|(_, ok)| !ok).collect();
        assert!(
            failures.is_empty(),
            "Linux startup mismatches: {failures:?}"
        );
    }
    assert_eq!(hw::transmit(1, &frame), 0);
    assert_eq!(hw::MODEL.lock().unwrap().sent[0], frame);
    // A carrier loss is independent of successful PHY initialization, and
    // renegotiation must restore TX without rerunning firmware.
    let phy = hw::MODEL.lock().unwrap().reg(3, 0x6c);
    hw::MODEL.lock().unwrap().regs.insert((3, 0x6c), phy & !2);
    assert_eq!(hw::poll(1), 0);
    assert!(!hw::MODEL.lock().unwrap().carrier);
    assert_eq!(hw::transmit(1, &frame), -100);
    hw::MODEL.lock().unwrap().regs.insert((3, 0x6c), phy);
    assert_eq!(hw::poll(1), 0);
    assert!(hw::MODEL.lock().unwrap().carrier);
    {
        hw::MODEL.lock().unwrap().inject_rtl(&frame, 0, 0);
    }
    assert_eq!(hw::poll(1), 0);
    assert_eq!(
        hw::MODEL.lock().unwrap().rx[0],
        frame,
        "FCS must not reach stack"
    );
    {
        hw::MODEL.lock().unwrap().inject_rtl(&frame, 1, 1 << 21);
    }
    assert_eq!(hw::poll(1), 0);
    assert_eq!(
        hw::MODEL.lock().unwrap().rx.len(),
        1,
        "bad RX must be dropped"
    );
    // Burst and wrap both descriptor rings. The poll budget must leave the
    // 65th frame for the next callback while preserving FIFO packet order.
    for i in 0..65u16 {
        let mut packet = frame;
        packet[..2].copy_from_slice(&i.to_le_bytes());
        hw::MODEL
            .lock()
            .unwrap()
            .inject_rtl(&packet, usize::from(i) + 2, 0);
    }
    assert!(hw::MODEL.lock().unwrap().budgeted);
    assert_eq!(hw::MODEL.lock().unwrap().tx_ring_len, 256);
    assert_eq!(
        hw::poll(1),
        1,
        "full budget must request an immediate repoll"
    );
    assert_eq!(hw::MODEL.lock().unwrap().rx.len(), 65);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().rx.len(), 66);
    for i in 0..65u16 {
        assert_eq!(
            hw::MODEL.lock().unwrap().rx[usize::from(i) + 1][..2],
            i.to_le_bytes()
        );
    }
    for i in 67..(256 + 67) {
        assert_eq!(hw::transmit(1, &frame), 0);
        hw::MODEL.lock().unwrap().inject_rtl(&frame, i % 256, 0);
        assert_eq!(hw::poll(1), 0);
    }
    assert_eq!(hw::MODEL.lock().unwrap().sent.len(), 257);
    assert_eq!(hw::MODEL.lock().unwrap().rx.len(), 322);
    // Delayed DMA must not block submissions or corrupt a full ring. One
    // descriptor is reserved, matching the kernel's stop/wake geometry.
    hw::MODEL.lock().unwrap().auto_tx = false;
    let before = hw::CLOCK.load(Ordering::Relaxed);
    for _ in 0..255 {
        assert_eq!(hw::transmit(1, &frame), 0);
    }
    assert!(
        hw::CLOCK.load(Ordering::Relaxed) - before < 1_000_000,
        "TX waited for DMA"
    );
    assert_eq!(hw::transmit(1, &[0x55; 60]), -11);
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.complete_rtl(1);
        m.auto_tx = true;
    }
    assert_eq!(hw::poll(1), 0); // reclaim re-rings the doorbell for the rest
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.sent.len(), 512);
        assert!(m.sent.iter().all(|p| p == &frame));
        assert!(m.tx_pending.is_empty());
        assert_eq!(m.tx_completed, 512);
    }
    // A stalled owned descriptor triggers one bounded drain/reset/rearm.
    hw::MODEL.lock().unwrap().auto_tx = false;
    assert_eq!(hw::transmit(1, &frame), 0);
    hw::CLOCK.fetch_add(6_000_000_000, Ordering::Relaxed);
    // A down carrier is not evidence of a wedged TX engine. Keep ownership
    // and recover only once link returns while the descriptor is still stuck.
    hw::MODEL.lock().unwrap().regs.insert((3, 0x6c), phy & !2);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().tx_resets, 0);
    hw::MODEL.lock().unwrap().regs.insert((3, 0x6c), phy);
    hw::STEP.store(100_000, Ordering::Relaxed);
    let before = hw::CLOCK.load(Ordering::Relaxed);
    assert_eq!(hw::poll(1), 0);
    assert!(hw::CLOCK.load(Ordering::Relaxed) - before < 150_000_000);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!(m.tx_resets, 1);
        assert!(m.tx_running && m.carrier && m.retain);
        assert!(m.tx_pending.is_empty());
        let stop = m
            .rtl_writes
            .iter()
            .rposition(|&(o, v, _)| o == 0x37 && v & 0x80 != 0)
            .unwrap();
        let reset = m
            .rtl_writes
            .iter()
            .rposition(|&(o, v, _)| o == 0x37 && v == 0x10)
            .unwrap();
        let start = m
            .rtl_writes
            .iter()
            .rposition(|&(o, v, _)| o == 0x37 && v == 0x0c)
            .unwrap();
        assert!(stop < reset && reset < start);
        m.auto_tx = true;
        m.inject_rtl(&frame, 0, 0);
    }
    assert_eq!(hw::transmit(1, &frame), 0);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().rx.last().unwrap(), &frame);
    assert_eq!(hw::MODEL.lock().unwrap().sent.len(), 513);
    // RTL8125B does not reset for legacy SYSErr. Its Linux IRQ mask is 0x2f.
    hw::MODEL.lock().unwrap().regs.insert((3, 0x3c), 1 << 15);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().tx_resets, 1);
    // A watchdog recovery still proceeds when both FIFO drains time out.
    hw::MODEL.lock().unwrap().auto_tx = false;
    assert_eq!(hw::transmit(1, &frame), 0);
    hw::CLOCK.fetch_add(6_000_000_000, Ordering::Relaxed);
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.regs.insert((3, 0x3c), 1 << 15);
        m.regs.insert((3, 0xd3), 0);
        m.regs.insert((3, 0xe2), 0);
    }
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().tx_resets, 2);
    irq_phy_and_nested_drain(&frame);
    // Failed reset must leave the owned descriptor intact and the interface
    // permanently down, never reusing DMA still possibly owned by hardware.
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.auto_tx = false;
        m.stuck_reset = true;
    }
    assert_eq!(hw::transmit(1, &frame), 0);
    let owned = hw::MODEL.lock().unwrap().rtl_tx_flags(2);
    assert_ne!(owned & (1 << 31), 0);
    hw::CLOCK.fetch_add(6_000_000_000, Ordering::Relaxed);
    let before = hw::CLOCK.load(Ordering::Relaxed);
    assert_eq!(hw::poll(1), 0);
    assert!(hw::CLOCK.load(Ordering::Relaxed) - before < 150_000_000);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rtl_tx_flags(2), owned);
        assert!(!m.carrier && !m.tx_running && m.retain);
    }
    assert_eq!(hw::transmit(1, &frame), -5);
    assert_eq!(hw::poll(1), -5);
    hw::MODEL.lock().unwrap().stuck_reset = false;
    hw::STEP.store(1_000_000, Ordering::Relaxed);
    // Check the shared receive API, not just the module's delivery wrapper:
    // built-in and module users must both receive packets without FCS.
    hw::MODEL.lock().unwrap().firmware = 0x8000_8000u32.to_le_bytes().to_vec();
    let dev = crate::platform::BusDevice::from_token(4).unwrap();
    // SAFETY: this test exclusively owns the model BAR and DMA allocations.
    let nic = unsafe { crate::rtl8125::RtlNic::bring_up(&dev) }.unwrap();
    nic.configure_module_phy().unwrap();
    hw::MODEL.lock().unwrap().auto_tx = true;
    nic.transmit(&[0x5a; 16384], &crate::platform::net::TxMeta::plain())
        .unwrap();
    assert_eq!(hw::MODEL.lock().unwrap().sent.last().unwrap().len(), 16384);
    let completion = nic.reclaim_tx();
    assert_eq!((completion.packets, completion.bytes), (1, 16384));
    hw::MODEL.lock().unwrap().inject_rtl(&frame, 0, 0);
    assert_eq!(nic.receive().unwrap(), frame, "shared RX API includes FCS");

    // IEEE pause resolution against independent advertisement combinations.
    for (local, peer, expected) in [
        (0xc00, 0xc00, (true, true)),
        (0xc00, 0x800, (true, false)),
        (0x800, 0xc00, (false, true)),
        (0x800, 0x800, (false, false)),
        (0x400, 0x800, (false, false)),
        (0, 0xc00, (false, false)),
    ] {
        {
            let mut m = hw::MODEL.lock().unwrap();
            m.ocp.insert(0xa408, local | 0x1e1);
            m.ocp.insert(0xa40a, peer | 0x1e1);
        }
        let link = nic.poll_link(true).unwrap();
        assert_eq!((link.rx_pause, link.tx_pause), expected);
    }
    // Missing extended-config handshake fails boundedly, before DMA restart.
    hw::MODEL.lock().unwrap().csi_stuck = true;
    let before = hw::CLOCK.load(Ordering::Relaxed);
    assert!(nic.configure_module_phy().is_err());
    // Includes rtlgen_resume's mandatory 20-ms PHY settle.
    assert!(hw::CLOCK.load(Ordering::Relaxed) - before < 250_000_000);
    assert_eq!(
        hw::MODEL.lock().unwrap().reg(3, 0x50),
        0,
        "CSI error left config unlocked"
    );
    hw::MODEL.lock().unwrap().csi_stuck = false;

    // MSI-X setup failure must preserve working polling networking.
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.msix_missing = true;
        m.irq = false;
    }
    assert_eq!(hw::probe(6), 0);
    assert_eq!(hw::poll(6), 0);
    assert!(!hw::MODEL.lock().unwrap().irq);
    assert!(hw::MODEL.lock().unwrap().carrier);
    assert_eq!(hw::transmit(6, &frame), 0);
    hw::MODEL.lock().unwrap().inject_rtl(&frame, 0, 0);
    assert_eq!(hw::poll(6), 0);
    assert_eq!(hw::MODEL.lock().unwrap().rx.last(), Some(&frame.to_vec()));
    assert_eq!(hw::MODEL.lock().unwrap().reg(3, 0x38), 0);
    hw::MODEL.lock().unwrap().msix_missing = false;

    // A permanently resetting PHY must fail within its budget, without
    // applying post-firmware settings or publishing carrier.
    hw::MODEL.lock().unwrap().rtl_phy_reset_stuck = true;
    assert_eq!(hw::probe(5), 0);
    let before = hw::CLOCK.load(Ordering::Relaxed);
    assert_eq!(hw::poll(5), 0);
    assert!(hw::CLOCK.load(Ordering::Relaxed) - before < 1_000_000_000);
    assert!(!hw::MODEL.lock().unwrap().rtl_phy_reset_config_violation);
    assert!(!hw::MODEL.lock().unwrap().carrier);
    assert_eq!(hw::transmit(5, &frame), -5);
    assert_eq!(hw::poll(5), -5);
    // Reset wedge returns promptly without publishing another interface.
    hw::MODEL.lock().unwrap().stuck_reset = true;
    let before = hw::CLOCK.load(Ordering::Relaxed);
    assert_ne!(hw::probe(2), 0);
    assert!(hw::CLOCK.load(Ordering::Relaxed) - before < 200_000_000);
    // The actual reader closes a handle on short/zero reads as well as success.
    hw::MODEL.lock().unwrap().short_read = true;
    let closes = hw::MODEL.lock().unwrap().closes;
    assert_eq!(crate::platform::firmware("rtl_nic/rtl8125b-2.fw"), Err(-5));
    assert_eq!(hw::MODEL.lock().unwrap().closes, closes + 1);
    // Valid backward jump with no hardware access must still terminate and
    // restore the page selector after failure.
    hw::STEP.store(100, Ordering::Relaxed);
    let dev = crate::platform::BusDevice::from_token(3).unwrap();
    // SAFETY: the test owns the model and its mapped DMA allocations; pointers and sizes refer to live buffers.
    let mmio = unsafe { crate::platform::map_bar(&dev, 2) }.unwrap();
    let mut phy = crate::phy_access::PhyAccess::new(&mmio);
    phy.mdio_write(0x1f, 0xa43).unwrap();
    assert_eq!(
        phy.run_firmware(&[0x30000000]),
        Err(crate::phy_access::PhyError::FirmwareTimeout)
    );
    assert_eq!(phy.ocp_base(), crate::phy_access::OCP_STD_PHY_BASE);
    drop(nic);
    revision_and_power_matrix(&frame);
    full_control_and_offload_test();
    rtl8127_copper_module(&frame);
}

fn rtl8127_copper_module(frame: &[u8; 60]) {
    const TOKEN: u64 = 8127;
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert!(m.pci_ids.contains(&(0x10ec, 0x8127)));
        m.regs.clear();
        m.ocp.clear();
        m.setup_realtek();
        m.device = 0x8127;
        m.rtl_xid = 0x6c9;
        m.ocp.insert(0xa434, 0x0208); // 10GBASE-T full duplex.
        m.regs.insert((3, 0xd8), 2); // Left in RSS descriptor mode by firmware.
        m.firmware = 0x1000_0000_u32.to_le_bytes().to_vec();
        m.fw_missing = false;
        m.short_read = false;
        m.stuck_reset = false;
        m.power_state = 0;
        m.pm_fail = None;
        m.csi_stuck = false;
        m.rtl_phy_reset_stuck = false;
        m.tx_pending.clear();
        m.msix_missing = true;
        m.aspm = false;
    }
    assert_eq!(hw::probe(TOKEN), 0);
    assert_eq!(hw::poll(TOKEN), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.firmware_names.last().unwrap(), "rtl_nic/rtl8127a-1.fw");
        assert_eq!(m.ocp[&0xe614] & 0xf00, 0xf00);
        assert_eq!(m.ocp[&0xa5d4] & 0x1180, 0x1180);
        assert_eq!(m.reg(3, 0xd8) & 2, 0);
        assert_eq!((m.speed, m.duplex), (10_000, 2));
    }
    assert_eq!(hw::transmit(TOKEN, frame), 0);
    hw::MODEL.lock().unwrap().inject_rtl(frame, 0, 0);
    assert_eq!(hw::poll(TOKEN), 0);
    assert_eq!(hw::MODEL.lock().unwrap().rx.last(), Some(&frame.to_vec()));
    assert_eq!(hw::remove(TOKEN), 0);
    let m = hw::MODEL.lock().unwrap();
    assert_eq!(m.reg(3, 0x37) & 0x1c, 0);
    assert!(!m.retain);
}

// One model owner: exercises the compiled module callbacks rather than a
// second implementation of the PHY state machine or interrupt handoff.
fn irq_phy_and_nested_drain(frame: &[u8; 60]) {
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.irq);
        assert_eq!(m.irq_mask, Some((3, 0x38)));
        assert_eq!(m.reg(3, 0x38), 0x2f);
        assert_eq!(m.csi, 0x27abcdef, "CSI must preserve adjacent config bytes");
        assert_eq!((m.speed, m.duplex), (2500, 2));
    }
    // Cause appears between interrupt unmask and the pending-status read.
    hw::MODEL.lock().unwrap().irq_on_rearm = 1;
    assert_eq!(hw::poll(1), 1, "rearm lost an arriving interrupt");
    assert_eq!(hw::MODEL.lock().unwrap().reg(3, 0x38), 0);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().reg(3, 0x38), 0x2f);
    hw::MODEL.lock().unwrap().irq_on_rearm = u32::MAX;
    assert_eq!(
        hw::poll(1),
        0,
        "inaccessible ISR caused an endless immediate repoll"
    );
    assert_eq!(hw::MODEL.lock().unwrap().reg(3, 0x38), 0);
    assert_eq!(hw::poll(1), 0); // timeout fallback retries after access returns
                                // Missed IRQs are covered by the timer poll; an unchanged MAC status
                                // must still notice PHY autonegotiation completion and speed changes.
    let tick = || {
        hw::CLOCK.fetch_add(1_100_000_000, Ordering::Relaxed);
        assert_eq!(hw::poll(1), 0);
    };
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.an_restart_stuck = true;
        m.ocp.insert(0xa400, 0x1200);
    }
    tick();
    assert!(
        !hw::MODEL.lock().unwrap().carrier,
        "AN restart retained stale carrier"
    );
    hw::MODEL.lock().unwrap().an_restart_stuck = false;
    hw::MODEL.lock().unwrap().ocp.insert(0xa402, 4);
    tick();
    assert!(
        !hw::MODEL.lock().unwrap().carrier,
        "AN incomplete published carrier"
    );
    assert_eq!(hw::MODEL.lock().unwrap().ocp[&0xe040] & 3, 0);
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.ocp.insert(0xa402, 0x24);
        m.ocp.insert(0xa434, 0x28); // 1000 full, not MAC byte's ambiguous >=1G.
        m.ocp.insert(0xa5d2, 2); // partner offers EEE at 100 only.
    }
    tick();
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.carrier);
        assert_eq!((m.speed, m.duplex), (1000, 2));
        assert_eq!(m.ocp[&0xe040] & 3, 0, "wrong-speed EEE enabled LPI");
    }
    hw::MODEL.lock().unwrap().ocp.insert(0xa5d2, 6);
    tick();
    assert_eq!(hw::MODEL.lock().unwrap().ocp[&0xe040] & 3, 3);
    hw::MODEL.lock().unwrap().ocp.insert(0xa434, 0x10); // 100 half
    tick();
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!((m.speed, m.duplex), (100, 1));
        assert_eq!(m.ocp[&0xe040] & 3, 0, "half duplex enabled EEE");
    }
    hw::MODEL.lock().unwrap().phy_stuck = true;
    tick();
    assert!(
        !hw::MODEL.lock().unwrap().carrier,
        "PHY timeout retained stale carrier"
    );
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.phy_stuck = false;
        m.ocp.insert(0xa434, 0x218);
    }
    tick();
    assert_eq!(hw::MODEL.lock().unwrap().speed, 2500);
    // RX delivery simulates a nested synchronous network wait. It must
    // drain the next packet and reclaim TX even with the poll callback live.
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.auto_tx = true;
        m.inject_rtl(frame, 0, 0);
        m.inject_rtl(frame, 1, 0);
        m.nested_drain = true;
    }
    assert_eq!(hw::transmit(1, frame), 0);
    let before = hw::MODEL.lock().unwrap().rx.len();
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx.len(), before + 2);
        assert!(m.tx_pending.is_empty());
    }
    // Drain itself (without the normal poller) also completes admissions.
    assert_eq!(hw::transmit(1, frame), 0);
    let writes = hw::MODEL.lock().unwrap().rtl_writes.len();
    assert_eq!(hw::drain(1), 0);
    let m = hw::MODEL.lock().unwrap();
    assert!(m.tx_pending.is_empty());
    assert_eq!(
        m.rtl_writes.len(),
        writes,
        "packet drain ran PHY/control work"
    );
}

fn revision_and_power_matrix(frame: &[u8; 60]) {
    hw::STEP.store(100, Ordering::Relaxed);
    // Firmware names and revision register expectations from Linux, including
    // upstream a90e3029's CP addition (newer than /usr/src/linux).
    for (index, (xid, name)) in [
        (0x609, "rtl8125a-3.fw"),
        (0xe41, "rtl8125b-2.fw"),
        (0x688, "rtl8125d-1.fw"),
        (0x689, "rtl8125d-2.fw"),
        (0x68a, "rtl8125k-1.fw"),
        (0x68b, "rtl9151a-1.fw"),
        (0x681, "rtl8125bp-2.fw"),
        (0x708, "rtl8125cp-1.fw"),
        (0x7c8, "rtl9151a-1.fw"),
    ]
    .into_iter()
    .enumerate()
    {
        let token = 100 + index as u64;
        {
            let mut m = hw::MODEL.lock().unwrap();
            m.regs.clear();
            m.ocp.clear();
            m.eri.clear();
            m.setup_realtek();
            m.rtl_xid = xid;
            m.device = [0x8125, 0x3000, 0x2502][index % 3];
            m.stuck_reset = false;
            m.rtl_phy_reset_stuck = false;
            m.rtl_phy_reset_reads = 0;
            m.short_read = false;
            m.fw_missing = false;
            m.power_state = 0;
            m.pm_fail = None;
            m.aspm = index % 2 == 0;
            let safe = u16::from(m.aspm);
            m.ocp.insert(0xc0b2, safe);
            m.tx_pending.clear();
            m.tx_running = true;
            m.rtl_writes.clear();
            m.pm_ops.clear();
            m.firmware = std::vec![0, 0, 0, 0x10].repeat(262145);
        }
        assert_eq!(hw::probe(token), 0, "XID {xid:x}");
        assert_eq!(hw::poll(token), 0, "XID {xid:x}");
        {
            let m = hw::MODEL.lock().unwrap();
            assert!(m.carrier, "XID {xid:x}");
            assert_eq!(
                m.firmware_names.last().unwrap(),
                &std::format!("rtl_nic/{name}")
            );
            let b = xid & 0x7cf == 0x641;
            assert_eq!(m.ocp[&0xe614] & 0x700, if b { 0x200 } else { 0x300 });
            assert_eq!(m.ocp[&0xe63e] & 0xc30, if b { 0 } else { 0x20 });
            assert_eq!(m.rtl_writes.iter().any(|&(off, _, _)| off == 0x7a), b);
            assert_eq!(
                m.rtl_writes
                    .iter()
                    .filter(|&&(o, _, _)| (0xa00..0xb00).contains(&o))
                    .count(),
                if b { 32 } else { 64 }
            );
            if xid == 0x609 {
                assert_eq!(m.ocp[&4], 0xd000);
                assert_eq!(m.reg(3, 0x44) & (1 << 11), 0);
            }
            if b {
                assert_eq!(m.ocp[&0xb], 0xa908);
            }
            if m.aspm {
                assert_eq!(m.ocp[&0xcdd4], 0x8c30);
                assert_eq!(m.ocp[&0xe092] & 0xff, 4);
            }
        }
        assert_eq!(hw::pm(token, 0), -16, "active link autosuspended");
        let saved_wol = if index % 2 == 0 { 0x20 } else { 0 };
        assert_eq!(hw::pm(token, 0x200 | saved_wol), 0);
        assert_eq!(hw::pm(token, 3), saved_wol as i32);
        let reads = hw::MODEL.lock().unwrap().fw_reads.len();
        // Owned TX is discarded only after confirmed reset; host FIFO follows.
        hw::MODEL.lock().unwrap().auto_tx = false;
        assert_eq!(hw::transmit(token, frame), 0);
        assert_eq!(hw::pm(token, 0x100), 0);
        {
            let m = hw::MODEL.lock().unwrap();
            assert_eq!(m.power_state, 3);
            assert!(!m.carrier && !m.tx_running && m.tx_pending.is_empty());
            assert_ne!(m.ocp[&0xa400] & 0x0800, 0, "PHY power down");
        }
        assert_eq!(hw::transmit(token, frame), -100);
        assert_eq!(hw::poll(token), 0, "poll touched sleeping hardware");
        assert_eq!(hw::drain(token), 0, "drain touched sleeping hardware");
        assert_eq!(hw::pm(token, 2), 0);
        hw::MODEL.lock().unwrap().pme_pending = true;
        assert_eq!(hw::pm(token, 2), 1);
        // No filesystem/broker access is available during resume.
        hw::MODEL.lock().unwrap().fw_missing = true;
        assert_eq!(hw::pm(token, 1), 0);
        assert_eq!(hw::poll(token), 0);
        {
            let m = hw::MODEL.lock().unwrap();
            assert!(m.carrier && m.tx_running && m.bus_master);
            assert_eq!(m.fw_reads.len(), reads, "resume fetched firmware");
            assert_eq!(m.reg(3, 0xda), 16384);
            assert_eq!(m.reg(3, 0x6048), 1546);
            assert_eq!(m.reg(3, 0x38), 0x2f);
        }
        hw::MODEL.lock().unwrap().auto_tx = true;
        assert_eq!(hw::transmit(token, frame), 0);
        hw::MODEL.lock().unwrap().inject_rtl(frame, 0, 0);
        assert_eq!(hw::poll(token), 0);
        assert_eq!(hw::MODEL.lock().unwrap().rx.last(), Some(&frame.to_vec()));
        // Link loss qualifies for runtime PM; WAKE_PHY must retain the PLL.
        hw::MODEL.lock().unwrap().regs.insert((3, 0x6c), 0);
        assert_eq!(hw::poll(token), 0);
        assert_eq!(hw::pm(token, 0), 0);
        assert_eq!(hw::pm(token, 0x101), 0);
        {
            let m = hw::MODEL.lock().unwrap();
            assert_eq!(m.pm_ops.last(), Some(&(1, 1)));
            assert_eq!(m.reg(3, 0x6f) & 0xc0, 0xc0);
            assert_eq!(m.ocp[&0xa400] & 0x0800, 0);
            assert_eq!(m.ocp[&0xe0c6] & 0x3f, 0x13);
            assert_eq!(m.reg(3, 0xf0) & (1 << 19), 0);
        }
        assert_eq!(hw::pm(token, 1), 0);
        assert_eq!(
            hw::pm(token, 3),
            saved_wol as i32,
            "temporary runtime WoL became persistent"
        );
        hw::MODEL.lock().unwrap().regs.insert((3, 0x6c), 2);
        assert_eq!(hw::poll(token), 0);
        assert_eq!(hw::pm(token, 0x10120), 0);
        assert_eq!(hw::MODEL.lock().unwrap().pm_ops.last(), Some(&(1, 2)));
        assert_eq!(hw::MODEL.lock().unwrap().ocp[&0xc0b6] & 1, 1);
        assert_eq!(hw::pm(token, 1), 0);
        assert_eq!(hw::poll(token), 0);
        // D3 entry failure rolls back through full D0/PHY/ring restoration.
        hw::MODEL.lock().unwrap().pm_fail = Some(1);
        assert_eq!(hw::pm(token, 0x100), -5);
        assert_eq!(hw::poll(token), 0);
        assert!(hw::MODEL.lock().unwrap().carrier);
        hw::MODEL.lock().unwrap().pm_fail = None;
        if xid == 0x681 {
            // DASH management stays powered and prevents runtime autosuspend.
            let mut m = hw::MODEL.lock().unwrap();
            m.eri.insert(0x128, 1);
            m.fw_missing = false;
            drop(m);
            assert_eq!(hw::probe(199), 0);
            assert_eq!(hw::poll(199), 0);
            hw::MODEL.lock().unwrap().regs.insert((3, 0x6c), 0);
            assert_eq!(hw::poll(199), 0);
            assert_eq!(hw::pm(199, 0), -16);
            assert_eq!(hw::pm(199, 0x100), 0);
            assert_eq!(hw::MODEL.lock().unwrap().eri[&0x14], 6);
            assert_eq!(hw::MODEL.lock().unwrap().ocp[&0xa400] & 0x0800, 0);
            assert_eq!(hw::pm(199, 1), 0);
            assert_eq!(hw::MODEL.lock().unwrap().eri[&0x14], 5);
        }
    }
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.setup_realtek();
        m.fw_missing = false;
        m.pm_fail = None;
    }
    assert_eq!(hw::probe(250), 0);
    assert_eq!(hw::poll(250), 0);
    hw::MODEL.lock().unwrap().auto_tx = false;
    assert_eq!(hw::transmit(250, frame), 0);
    let owned = hw::MODEL.lock().unwrap().rtl_tx_flags(0);
    hw::MODEL.lock().unwrap().stuck_reset = true;
    assert_eq!(hw::pm(250, 0x100), -5);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rtl_tx_flags(0), owned, "unconfirmed reset reused DMA");
        assert!(!m.bus_master && m.retain && !m.tx_running);
    }
    hw::MODEL.lock().unwrap().stuck_reset = false;
    assert_eq!(hw::probe(251), 0);
    assert_eq!(hw::poll(251), 0);
    assert_eq!(hw::pm(251, 0x100), 0);
    hw::MODEL.lock().unwrap().phy_stuck = true;
    assert_eq!(hw::pm(251, 1), -5);
    assert!(!hw::MODEL.lock().unwrap().bus_master);
    assert_eq!(hw::poll(251), -5);
    hw::MODEL.lock().unwrap().phy_stuck = false;
    // Unknown extended silicon must fail before allocating DMA or firmware.
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.rtl_xid = 0x7c8;
        m.regs.insert((3, 0x60b0), 1);
    }
    let dma = hw::MODEL.lock().unwrap().dma.len();
    assert_ne!(hw::probe(299), 0);
    assert_eq!(hw::MODEL.lock().unwrap().dma.len(), dma);
}

fn full_control_and_offload_test() {
    fn word(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
    }
    fn put(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    let token = 301;
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.setup_realtek();
        m.fw_missing = false;
        m.pm_fail = None;
        m.phy_stuck = false;
        m.stuck_reset = false;
        m.rtl_xid = 0x641;
        m.regs.insert((3, 0x60b0), 0);
    }
    assert_eq!(hw::probe(token), 0);
    assert_eq!(hw::poll(token), 0);
    let mut state = [0; 48];
    assert_eq!(hw::control(token, 1, &mut state), 0);
    let defaults = state;
    let mut permanent = [0; 6];
    assert_eq!(hw::control(token, 7, &mut permanent), 0);
    // Advertisement is independently checked against MII/OCP register bits.
    put(&mut state, 0, 8);
    put(&mut state, 4, 7);
    put(&mut state, 12, 0x20);
    assert_eq!(hw::control(token, 2, &mut state), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.ocp[&0xa408] & 0xde0, 0x100);
        assert_eq!(m.ocp[&0xa412] & 0x300, 0);
        assert_eq!(m.ocp[&0xa5d4] & 0x80, 0);
        assert_eq!(m.ocp[&0xa5d0] & 6, 0);
    }
    assert_eq!(hw::control(token, 6, &mut []), 0);
    // Forced 100/full; restart is invalid until autoneg is restored.
    put(&mut state, 4, 2);
    put(&mut state, 8, 100);
    assert_eq!(hw::control(token, 2, &mut state), 0);
    assert_eq!(hw::MODEL.lock().unwrap().ocp[&0xa400] & 0x3140, 0x2100);
    assert_eq!(hw::control(token, 6, &mut []), -22);
    state = defaults;
    assert_eq!(hw::control(token, 2, &mut state), 0);
    // A rejected link mode must leave the old settings intact.
    put(&mut state, 0, 0x40);
    assert_eq!(hw::control(token, 2, &mut state), -22);
    state = defaults;
    assert_eq!(hw::control(token, 2, &mut state), 0);
    let mut config = [0; 24];
    put(&mut config, 0, 9000);
    config[4..10].copy_from_slice(&[2, 3, 4, 5, 6, 7]);
    config[16..22].copy_from_slice(&[0x33, 0x33, 0, 0, 0, 1]);
    config[4] = 3;
    assert_eq!(hw::control(token, 3, &mut config), -22);
    config[4] = 2;
    assert_eq!(hw::control(token, 3, &mut config), 0);
    assert_eq!(word(&config, 12), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(3, 0), 0x05040302);
        assert_eq!(m.reg(3, 4), 0x0706);
        assert_eq!(m.reg(3, 8), 0x40);
        assert_eq!(m.reg(3, 12), 0);
        assert_eq!(m.reg(3, 0x44) & 15, 14);
        assert_eq!(m.ocp[&0xa408] & 0xc00, 0);
    }
    assert_eq!(hw::poll(token), 0);
    let jumbo = std::vec![0xab;9014];
    assert_eq!(hw::transmit(token, &jumbo), 0);
    assert_eq!(hw::poll(token), 0);
    hw::MODEL.lock().unwrap().inject_rtl(&jumbo, 0, 0);
    assert_eq!(hw::poll(token), 0);
    assert_eq!(hw::MODEL.lock().unwrap().rx.last(), Some(&jumbo));
    // Nondefault configuration survives D3 and a full cached-firmware replay.
    assert_eq!(hw::pm(token, 0x100), 0);
    assert_eq!(hw::pm(token, 1), 0);
    assert_eq!(hw::poll(token), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(3, 0), 0x05040302);
        assert_eq!(m.reg(3, 8), 0x40);
        assert_eq!(m.reg(3, 0x6048), 9046);
        assert_eq!(m.ocp[&0xa408] & 0xc00, 0);
    }
    assert_eq!(hw::control(token, 7, &mut permanent), 0);
    assert_eq!(&permanent, &defaults[20..26]);
    // Promiscuous and all-multicast reprogram the live filter.
    config[10] = 1;
    assert_eq!(hw::control(token, 3, &mut config), 0);
    assert_eq!(hw::MODEL.lock().unwrap().reg(3, 0x44) & 15, 15);
    config[10] = 0;
    config[11] = 1;
    assert_eq!(hw::control(token, 3, &mut config), 0);
    assert_eq!(hw::MODEL.lock().unwrap().reg(3, 8), u32::MAX);
    put(&mut config, 0, 1500);
    assert_eq!(hw::control(token, 3, &mut config), 0);
    assert_eq!(word(&config, 12), 3);
    assert_eq!(hw::poll(token), 0);
    let mut tcp = std::vec![0;4096];
    tcp[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    tcp[14] = 0x45;
    tcp[23] = 6;
    tcp[46] = 0x50;
    let metadata = 1 | 4 | 8 | (1460u64 << 16) | (123u64 << 32);
    assert_eq!(hw::transmit_meta(token, &tcp, metadata), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        let ring = u64::from(m.reg(3, 0x20)) | (u64::from(m.reg(3, 0x24)) << 32);
        // SAFETY: model owns this descriptor ring; first TX after D3 is slot 0.
        let d = unsafe { core::slice::from_raw_parts(m.ptr(ring).cast::<u32>(), 4) };
        assert_eq!(d[0] & (1 << 26), 1 << 26);
        assert_eq!(d[1] & (0x7ff << 18), 1460 << 18);
        assert_eq!(d[1], (1460 << 18) | 0x27b00);
    }
    assert_eq!(hw::poll(token), 0);
    assert_eq!(hw::transmit_meta(token, &tcp, 3), -22);
    let mut tcp6 = std::vec![0;4096];
    tcp6[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    tcp6[14] = 0x60;
    tcp6[18..20].copy_from_slice(&4042u16.to_be_bytes());
    tcp6[20] = 6;
    tcp6[37] = 1;
    tcp6[53] = 2;
    tcp6[66] = 0x50;
    tcp6[70..72].copy_from_slice(&4051u16.to_be_bytes());
    assert_eq!(hw::transmit_meta(token, &tcp6, 1 | 4 | (512u64 << 16)), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        let ring = u64::from(m.reg(3, 0x20)) | (u64::from(m.reg(3, 0x24)) << 32);
        // SAFETY: slot 1 is the second descriptor since resume.
        let d = unsafe { core::slice::from_raw_parts(m.ptr(ring).add(16).cast::<u32>(), 4) };
        assert_eq!(d[0] & (1 << 25), 1 << 25);
        assert_eq!(d[1], 512 << 18);
        let sent = m.sent.last().unwrap();
        assert_eq!(&sent[18..20], &[0, 0]);
        assert_eq!(&sent[70..72], &[0, 9]);
    }
    assert_eq!(&tcp6[18..20], &4042u16.to_be_bytes()); // caller's frame stays untouched
    assert_eq!(hw::poll(token), 0);
    tcp[23] = 17;
    assert_eq!(hw::transmit_meta(token, &tcp, metadata), -5);

    // Tally DMA uses independent CPU/bus addresses and mixed-width fields.
    let mut stats = [0; 39 * 8];
    assert_eq!(hw::control(token, 4, &mut stats), 0);
    assert_eq!(word(&stats, 0), 123);
    assert_eq!(word(&stats, 3 * 8), 7);
    assert_eq!(word(&stats, 4 * 8), 3);
    assert_eq!(
        u64::from_le_bytes(stats[14 * 8..15 * 8].try_into().unwrap()),
        0x123456789
    );
    assert_eq!(word(&stats, 38 * 8), 19);
    let mut regs = [0; 256];
    assert_eq!(hw::control(token, 5, &mut regs), 0);
    assert_eq!(word(&regs, 0), 0x05040302);
    hw::MODEL.lock().unwrap().counters_stuck = true;
    assert_eq!(hw::control(token, 4, &mut stats), -110);
    assert_eq!(hw::control(token, 4, &mut stats), -16);
    hw::MODEL.lock().unwrap().counters_stuck = false;
}

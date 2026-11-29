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
    assert!(hw::CLOCK.load(Ordering::Relaxed) - before < 200_000_000);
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

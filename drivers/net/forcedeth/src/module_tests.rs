// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/nvidia/. See LICENSES.md.

//! The compiled module datapath against the host register model. Expected
//! values are Linux forcedeth's (`pci_tbl`, `nv_probe`'s MAC decode,
//! `nv_open`, `nv_update_linkspeed`, `nv_rx_process`/`nv_getlen`,
//! `nv_gear_backoff_reseed`), not round trips of the driver's own encoders.

use crate::module_test_support as hw;
use core::sync::atomic::Ordering;
use std::vec::Vec;

/// BAR0, as the model numbers mapped BARs.
const BAR: u64 = 1;
const RX_RING: usize = 128;
/// Where the model keeps the configuration space.
const CONFIG: u64 = 0;

// Descriptor bits (Linux NV_TX*/NV_RX* and NV_TX2*/NV_RX2*).
const V1_TX_LAST: u32 = 1 << 16;
const V1_RX_VALID: u32 = 1 << 16;
const V1_RX_CRCERR: u32 = 1 << 27;
const V2_TX_LAST: u32 = 1 << 29;
const V2_RX_VALID: u32 = 1 << 29;
const V2_RX_SUBTRACT1: u32 = 1 << 25;
const V2_RX_ERROR4: u32 = 1 << 21;
const V2_RX_CRCERR: u32 = 1 << 22;
const V2_RX_FRAMINGERR: u32 = 1 << 24;
const RX_ERROR: u32 = 1 << 30;

fn frame(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| seed.wrapping_add(i as u8)).collect()
}

/// An 802.3 frame whose length field says `payload` bytes.
fn length_frame(len: usize, payload: u16) -> Vec<u8> {
    let mut f = frame(len, 7);
    f[12..14].copy_from_slice(&payload.to_be_bytes());
    f
}

fn reset_model() {
    *hw::MODEL.lock().unwrap() = hw::Model::default();
}

fn inject(packet: &[u8], flaglen: u32) {
    hw::MODEL.lock().unwrap().inject_forcedeth(packet, flaglen);
}

fn advance_ms(ms: u64) {
    hw::CLOCK.fetch_add(ms * 1_000_000, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
extern "C" fn narf_pci_config_write32(_: u64, offset: u16, value: u32) -> i32 {
    let mut m = hw::MODEL.lock().unwrap();
    m.regs.insert((CONFIG, u64::from(offset)), value);
    0
}

/// The function was in D3cold: its registers are gone.
fn lose_registers() {
    let mut m = hw::MODEL.lock().unwrap();
    m.regs.retain(|&(bar, _), _| bar != BAR);
}

#[test]
fn module_datapath_matches_linux_forcedeth() {
    nforce3_desc_v2_polled(1);
    mcp65_desc_v3_msi_gigabit(2);
    nforce_desc_v1_rev_bit(3);
}

/// 10de:0086 (nForce3): DESC_VER_2, no MSI, BIOS-order MAC.
fn nforce3_desc_v2_polled(token: u64) {
    reset_model();
    hw::MODEL.lock().unwrap().setup_forcedeth(0x0086);
    assert_eq!(crate::register(), 0);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!(m.pci_ids.len(), 40, "Linux forcedeth pci_tbl");
        for id in [0x01c3, 0x0086, 0x0372, 0x0451, 0x0760, 0x0ab3, 0x0d7d] {
            assert!(m.pci_ids.contains(&(0x10de, id)), "{id:04x} missing");
        }
        m.device = 0x1234;
    }
    assert_eq!(hw::probe(99), -19, "unknown device claimed");
    hw::MODEL.lock().unwrap().device = 0x0086;

    assert_eq!(hw::probe(token), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(
            m.dma_bits,
            [32, 32, 32],
            "DESC_VER_2 holds 32-bit addresses"
        );
        let rx_ring = u64::from(m.reg(BAR, 0x104));
        assert!(m.dma.contains_key(&rx_ring));
        assert_eq!(
            u64::from(m.reg(BAR, 0x100)),
            rx_ring + RX_RING as u64 * 8,
            "TX ring follows the RX ring (setup_hw_rings)"
        );
        assert!(!m.regs.contains_key(&(BAR, 0x148)), "no high ring address");
        assert_eq!(m.reg(BAR, 0x108), (127 << 16) | 63);
        assert_eq!(m.reg(BAR, 0x090), 1564, "OffloadConfig = rx_buf_sz");
        // BIOS order reversed, the REV bit set, the corrected address
        // written back by nv_copy_mac_to_hw.
        assert_eq!(m.reg(BAR, 0xa8), 0x3322_1100);
        assert_eq!(m.reg(BAR, 0xac), 0x5544);
        assert_ne!(m.reg(BAR, 0x10c) & 0x8000, 0, "MAC_ADDR_REV not set");
        assert_eq!(m.reg(BAR, 0x144), 0x2500 | 2, "DESC_2 | RXCHECK | BIT1");
        assert_eq!(m.reg(BAR, 0x08c), 0x007f_0028, "ALWAYS|MYADDR|PAUSE_RX");
        assert_eq!((m.reg(BAR, 0xb0), m.reg(BAR, 0xb4)), (1, 0));
        assert_eq!((m.reg(BAR, 0xb8), m.reg(BAR, 0xbc)), (0, 0), "all-multi");
        // Autonegotiated 100/full (nv_update_linkspeed).
        assert_eq!(m.reg(BAR, 0x110), 0x1_0064);
        assert_eq!(m.reg(BAR, 0x080), 0x3b_0f3c, "Misc1 full duplex");
        assert_eq!(m.reg(BAR, 0x0c0), 1, "PhyInterface 100");
        assert_eq!(m.reg(BAR, 0x0a0), 0x15_050f);
        assert_eq!(m.reg(BAR, 0x13c), 0x1e0_8000);
        assert_eq!(m.reg(BAR, 0x09c), 0x8000_7f5a, "LEGBF | 10_100_FULL | seed");
        assert_eq!(m.reg(BAR, 0x00c), 65535, "throughput poll interval");
        assert_eq!(m.reg(BAR, 0x188), (1 << 24) | 0x40000 | 0x100000);
        assert_eq!(
            m.fd_phy[&((1 << 5) | 4)],
            0x0de1,
            "advertise 10/100 + pause"
        );
        assert_eq!(m.reg(BAR, 0x084) & 1, 1, "TX engine on");
        assert_eq!(m.reg(BAR, 0x094) & 1, 1, "RX engine on");
        assert_eq!(m.reg(BAR, 0x004), 0, "polled: IrqMask stays clear");
        assert_eq!(m.fd_mac_resets, 0, "no POWER_CNTRL, no MAC reset");
        assert!(m.budgeted && !m.irq);
        assert_eq!(m.tx_ring_len, 64);
        assert_eq!(m.fd_rx_armed(), RX_RING - 1, "one RX slot stays unarmed");
        assert!(m.carrier);
        assert!(m.retain, "DMA retained while the device runs");
    }
    hw::poll(token);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!((m.speed, m.duplex), (100, 2));
    }

    // TX: one descriptor, length field = len - 1, LASTPACKET.
    let first = frame(60, 1);
    assert_eq!(hw::transmit(token, &first), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.sent, [first]);
        assert_eq!(m.fd_flags(true, 0), 59 | V2_TX_LAST);
    }
    hw::poll(token);
    assert_eq!(hw::MODEL.lock().unwrap().tx_completed, 1);
    assert_eq!(hw::transmit(token, &frame(1519, 2)), -90);

    // TX ring full while the chip holds the descriptors.
    hw::MODEL.lock().unwrap().fd_tx_hold = true;
    for i in 0..63 {
        assert_eq!(hw::transmit(token, &frame(100, i as u8)), 0, "frame {i}");
    }
    assert_eq!(hw::transmit(token, &frame(100, 0)), -11);
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.fd_tx_hold = false;
        m.fd_kick();
        assert_eq!(m.sent.len(), 64);
    }
    hw::poll(token);
    assert_eq!(hw::MODEL.lock().unwrap().tx_completed, 64);

    // RX validity and errors (nv_rx_process / nv_getlen).
    let good = frame(64, 3);
    inject(&good, V2_RX_VALID | 64);
    inject(&frame(64, 4), 64); // no DESCRIPTORVALID
    inject(&frame(64, 5), V2_RX_VALID | RX_ERROR | V2_RX_CRCERR | 64);
    let padded = length_frame(100, 64);
    inject(&padded, V2_RX_VALID | RX_ERROR | V2_RX_ERROR4 | 100);
    inject(
        &length_frame(64, 64),
        V2_RX_VALID | RX_ERROR | V2_RX_ERROR4 | 64,
    );
    let framing = frame(65, 6);
    inject(
        &framing,
        V2_RX_VALID | RX_ERROR | V2_RX_FRAMINGERR | V2_RX_SUBTRACT1 | 65,
    );
    hw::poll(token);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(
            m.rx,
            [good, padded[..78].to_vec(), framing[..64].to_vec()],
            "only valid frames, trimmed as Linux does"
        );
        assert_eq!(m.fd_rx_armed(), RX_RING - 1, "dropped slots re-armed");
    }

    // The stack's nested drain while the poller holds the RX pass.
    let (a, b) = (frame(70, 8), frame(80, 9));
    inject(&a, V2_RX_VALID | 70);
    inject(&b, V2_RX_VALID | 80);
    hw::MODEL.lock().unwrap().nested_drain = true;
    hw::poll(token);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx[3..], [a, b]);
    }

    // Link down through the MII link-change interrupt, up via the timer.
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.fd_phy_set(1, 0x7809);
        let status = m.reg(BAR, 0x180) | 8;
        m.regs.insert((BAR, 0x180), status);
        let events = m.reg(BAR, 0) | 0x40;
        m.regs.insert((BAR, 0), events);
    }
    hw::poll(token);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(!m.carrier);
        assert_eq!(m.reg(BAR, 0x094) & 1, 0, "receiver stopped without link");
        assert_eq!(m.reg(BAR, 0x080), 0x3b_0f3c | 2, "10/half while down");
    }
    assert_eq!(hw::transmit(token, &frame(60, 0)), -100);
    hw::MODEL.lock().unwrap().fd_phy_set(1, 0x782d);
    advance_ms(4_000);
    hw::poll(token);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.carrier);
        assert_eq!((m.speed, m.duplex), (100, 2));
        assert_eq!(m.reg(BAR, 0x094) & 1, 1);
        assert_eq!(m.reg(BAR, 0x110), 0x1_0064);
    }

    // NVREG_IRQ_RECOVER_ERROR rebuilds the rings (nv_do_nic_poll).
    let resets = hw::MODEL.lock().unwrap().fd_txrx_resets;
    {
        let mut m = hw::MODEL.lock().unwrap();
        let events = m.reg(BAR, 0) | 0x8000;
        m.regs.insert((BAR, 0), events);
    }
    hw::poll(token);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.tx_resets, 1);
        assert!(m.tx_running);
        assert!(m.fd_txrx_resets > resets);
        assert_eq!(m.fd_rx_armed(), RX_RING - 1);
        assert_eq!(m.reg(BAR, 0x084) & 1, 1);
        assert_eq!(m.reg(BAR, 0x094) & 1, 1);
    }
    let after = frame(90, 10);
    inject(&after, V2_RX_VALID | 90);
    hw::poll(token);
    assert_eq!(hw::MODEL.lock().unwrap().rx.last(), Some(&after));

    // A transmit the chip never completes: recovered, not failed.
    hw::MODEL.lock().unwrap().fd_tx_hold = true;
    assert_eq!(hw::transmit(token, &frame(60, 11)), 0);
    advance_ms(6_000);
    hw::poll(token);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!(m.tx_resets, 2, "TX timeout recovery");
        assert!(m.tx_running && m.tx_pending.is_empty());
        m.fd_tx_hold = false;
    }
    let resent = frame(61, 12);
    assert_eq!(hw::transmit(token, &resent), 0);
    hw::poll(token);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.sent.last(), Some(&resent));
        assert_eq!(m.tx_completed, 65);
    }

    // nv_suspend: the transmitter stops, the receiver stays on with the
    // station filter and no buffer. nv_resume brings every register back.
    assert_eq!(hw::suspend(), 0);
    assert_eq!(hw::transmit(token, &frame(60, 13)), -100);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!((m.reg(BAR, 0x084) & 1, m.reg(BAR, 0x094) & 1), (0, 1));
        assert_eq!(m.reg(BAR, 0x08c), 0x007f_0020, "ALWAYS|MYADDR");
        assert_eq!(m.reg(BAR, 0x200), 0, "no wake-up filter");
        assert_eq!(m.fd_rx_armed(), 0);
        assert!(!m.carrier);
    }
    lose_registers();
    assert_eq!(hw::resume(), 0);
    let woken = frame(64, 14);
    inject(&woken, V2_RX_VALID | 64);
    hw::poll(token);
    assert_eq!(hw::transmit(token, &woken), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(BAR, 0xa8), 0x3322_1100, "station address");
        assert_ne!(m.reg(BAR, 0x10c) & 0x8000, 0);
        assert_eq!(m.reg(BAR, 0x090), 1564);
        assert_eq!(m.reg(BAR, 0x110), 0x1_0064);
        assert!(m.carrier);
        assert_eq!(m.rx.last(), Some(&woken));
        assert_eq!(m.sent.last(), Some(&woken));
        assert!(!m.regs.contains_key(&(CONFIG, 0x68)), "no DEV_NEED_MSI_FIX");
    }

    crate::module_probe::exit();
    let m = hw::MODEL.lock().unwrap();
    assert_eq!(m.reg(BAR, 0xa8), 0x2233_4455, "nv_restore_mac_addr");
    assert_eq!(m.reg(BAR, 0xac), 0x0011);
    assert_eq!(m.reg(BAR, 0x10c) & 0x8000, 0);
    assert_eq!(m.reg(BAR, 0x084) & 1, 0);
    assert_eq!(m.reg(BAR, 0x094) & 1, 0);
    assert!(!m.retain, "engines and bus mastering off: DMA released");
}

/// 10de:0451 (MCP65): DESC_VER_3, MSI, TX limit, gear backoff, RGMII
/// gigabit PHY, correct-order MAC.
fn mcp65_desc_v3_msi_gigabit(token: u64) {
    reset_model();
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.setup_forcedeth(0x0451);
        m.regs.insert((BAR, 0xa8), 0x3322_1100);
        m.regs.insert((BAR, 0xac), 0x5544);
        m.regs.insert((BAR, 0x0c0), 0x1000_0000); // RGMII
        m.fd_phy_set(1, 0x792d); // extended status: gigabit
        m.fd_phy_set(9, 0x0300);
        m.fd_phy_set(10, 0x0800);
    }
    assert_eq!(crate::register(), 0);
    assert_eq!(hw::probe(token), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.dma_bits, [39, 39, 39], "DESC_VER_3: Linux 39-bit mask");
        assert_eq!(m.reg(BAR, 0x14c), 1, "high RX ring address");
        assert_eq!(m.reg(BAR, 0x148), 1, "high TX ring address");
        assert_eq!(m.fd_desc, 3);
        assert_eq!(m.reg(BAR, 0xa8), 0x3322_1100, "CORRECT_MACADDR kept");
        assert_eq!(m.reg(BAR, 0xac), 0x5544);
        assert_eq!(m.reg(BAR, 0x10c) & 0x8000, 0, "REV bit untouched");
        assert_eq!(m.fd_mac_resets, 1, "POWER_CNTRL: nv_mac_reset in nv_open");
        assert_eq!(m.reg(BAR, 0x600) & 0x0f15, 0, "powered up");
        assert_eq!(m.fd_phy[&((1 << 5) | 9)], 0x0200, "1000FULL only on RGMII");
        assert_eq!(m.reg(BAR, 0x110), 0x1_0032, "1000/full");
        assert_eq!(m.reg(BAR, 0x09c), 0x3ff00);
        assert_eq!(m.reg(BAR, 0x0a0), 0x14_050f);
        assert_eq!(m.reg(BAR, 0x13c), 0xfe0_8000);
        assert_eq!(m.reg(BAR, 0x0c0), 0x1000_0002);
        assert_eq!(m.reg(BAR, 0x0c4), 0x7000_0008, "nv_gear_backoff_reseed");
        assert_eq!(m.reg(BAR, 0x170), 0x0180_0010, "TX pause V1 enabled");
        assert_eq!(m.reg(BAR, 0x080), 0x3b_0f3d);
        assert!(m.msi_enabled);
        assert!(m.irq);
        assert_eq!(m.irq_mask, Some((BAR, 0x004)), "hard-IRQ mask on IrqMask");
        assert_eq!(m.reg(BAR, 0x030), 1, "MSI vector 0 enabled");
        assert_eq!(m.reg(BAR, 0x004), 0xdf, "throughput irqmask");
        assert_eq!(m.tx_ring_len, 17, "NV_TX_LIMIT_COUNT frames in flight");
    }
    hw::poll(token);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!((m.speed, m.duplex), (1000, 2));
        assert_eq!(m.reg(BAR, 0x004), 0xdf, "re-armed after the pass");
    }

    let out = frame(1514, 20);
    assert_eq!(hw::transmit(token, &out), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.sent, [out]);
        assert_eq!(m.fd_flags(true, 0), 1513 | V2_TX_LAST);
    }
    hw::poll(token);
    hw::MODEL.lock().unwrap().fd_tx_hold = true;
    for i in 0..16 {
        assert_eq!(hw::transmit(token, &frame(64, i)), 0);
    }
    assert_eq!(hw::transmit(token, &frame(64, 0)), -11, "TX limit");
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.fd_tx_hold = false;
        m.fd_kick();
    }
    hw::poll(token);
    assert_eq!(hw::MODEL.lock().unwrap().tx_completed, 17);

    // Wrap the RX ring twice: DESC_VER_3 re-arm must rewrite buflow.
    let mut expected = Vec::new();
    for i in 0..300usize {
        let f = frame(64 + i % 64, i as u8);
        inject(&f, V2_RX_VALID | f.len() as u32);
        expected.push(f);
        if i % 32 == 31 {
            hw::poll(token);
        }
    }
    hw::poll(token);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx, expected);
        assert_eq!(m.fd_rx_armed(), RX_RING - 1);
    }

    // nv_set_wol knows the magic packet only and leaves the rest alone. The
    // filter and the interrupts are there again after a sleep.
    assert_eq!(hw::wol(), (0x20, 0));
    assert_eq!(hw::set_wol(0x20), 0);
    assert_eq!(hw::set_wol(0x01), 0);
    assert_eq!(hw::wol(), (0x20, 0x20));
    assert_eq!(hw::suspend(), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.wakeup, Some(true));
        assert_eq!(m.reg(BAR, 0x200), 0x1111, "NVREG_WAKEUPFLAGS_ENABLE");
        assert_eq!((m.reg(BAR, 0x004), m.reg(BAR, 0x030)), (0, 0));
        assert_eq!(m.reg(BAR, 0x094) & 1, 1);
    }
    lose_registers();
    assert_eq!(hw::resume(), 0);
    hw::poll(token);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(BAR, 0x200), 0x1111);
        assert_eq!((m.reg(BAR, 0x004), m.reg(BAR, 0x030)), (0xdf, 1));
        assert_eq!(m.reg(CONFIG, 0x68), 0xffff_ffff, "NV_MSI_PRIV_VALUE");
        assert_eq!((m.speed, m.duplex), (1000, 2));
        assert_eq!(m.fd_rx_armed(), RX_RING - 1);
    }
    assert_eq!(hw::set_wol(0), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!((m.wakeup, m.reg(BAR, 0x200)), (Some(false), 0));
    }

    crate::module_probe::exit();
    let m = hw::MODEL.lock().unwrap();
    assert!(!m.msi_enabled);
    assert_eq!((m.reg(BAR, 0x004), m.reg(BAR, 0x030)), (0, 0));
    assert_eq!(m.reg(BAR, 0x170), 0x0fff_0080, "TX pause off before stop");
    assert_eq!(m.reg(BAR, 0xa8), 0x3322_1100);
    assert_eq!(m.reg(BAR, 0xac), 0x5544);
    assert!(!m.retain);
}

/// 10de:01c3 (nForce): DESC_VER_1, MAC already corrected by an earlier
/// driver (REV bit set).
fn nforce_desc_v1_rev_bit(token: u64) {
    reset_model();
    {
        let mut m = hw::MODEL.lock().unwrap();
        m.setup_forcedeth(0x01c3);
        m.regs.insert((BAR, 0xa8), 0x3322_1100);
        m.regs.insert((BAR, 0xac), 0x5544);
        m.regs.insert((BAR, 0x10c), 0x8000);
    }
    assert_eq!(crate::register(), 0);
    assert_eq!(hw::probe(token), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.dma_bits, [32, 32, 32]);
        assert_eq!(m.fd_desc, 1);
        assert_eq!(m.reg(BAR, 0xa8), 0x3322_1100);
        assert_eq!(m.reg(BAR, 0xac), 0x5544);
        assert_ne!(m.reg(BAR, 0x10c) & 0x8000, 0);
        assert!(
            !m.regs.contains_key(&(BAR, 0x300)),
            "VlanControl is outside the VER1 register window"
        );
        assert_eq!(m.reg(BAR, 0x09c), 0x7f5a, "DESC_VER_1 slot time");
        assert_eq!(m.reg(BAR, 0x13c), 0x020_0010);
        assert_eq!(m.tx_ring_len, 64);
    }
    let out = frame(42, 30);
    assert_eq!(hw::transmit(token, &out), 0);
    assert_eq!(hw::MODEL.lock().unwrap().fd_flags(true, 0), 41 | V1_TX_LAST);
    let good = frame(60, 31);
    inject(&good, V1_RX_VALID | 60);
    inject(&frame(60, 32), V1_RX_VALID | RX_ERROR | V1_RX_CRCERR | 60);
    inject(&frame(60, 33), V2_RX_VALID | 60); // not the V1 valid bit
    hw::poll(token);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx, [good]);
        assert_eq!(m.tx_completed, 1);
    }
    crate::module_probe::exit();
    let m = hw::MODEL.lock().unwrap();
    // nv_probe recomputed orig_mac in the reversed order for removal.
    assert_eq!(m.reg(BAR, 0xa8), 0x2233_4455);
    assert_eq!(m.reg(BAR, 0xac), 0x0011);
    assert_eq!(m.reg(BAR, 0x10c) & 0x8000, 0);
}

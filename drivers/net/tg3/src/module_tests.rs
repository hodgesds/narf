// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/broadcom/. See LICENSES.md.

//! The compiled module datapath against a host model of a PCIe BCM5751.
//! Expected values are Linux tg3's (`tg3_reset_hw`, `tg3_rings_reset`,
//! `tg3_setup_rxbd_thresholds`, `tg3_test_dma`, `tg3_phy_autoneg_cfg`,
//! `tg3_setup_flow_control`, `tg3_rx`, `tg3_tx`, `tg3_power_down_prepare`),
//! not round trips of the driver's own encoders.

use crate::module_test_support as hw;
use core::sync::atomic::Ordering;
use std::vec::Vec;

/// BAR0, as the model numbers mapped BARs.
const BAR: u64 = 1;
/// Pseudo-BARs keyed in the model's register map: NIC SRAM, PHY
/// registers, PCI configuration space and event counters.
const SRAM: u64 = 100;
const PHY: u64 = 101;
const CONFIG: u64 = 102;
const COUNTERS: u64 = 103;
const CHIP_RESETS: u64 = 0;
/// `device_set_wakeup_enable` as the driver left it.
const WAKEUP: u64 = 4;

/// BCM5751 A1: ASIC 5750, chip revision id 0x4001.
const MISC_5751: u32 = 0x4001_0000;
/// PCI Express capability offset in the model's config space.
const PCIE_CAP: u16 = 0xd0;
const MAC: [u8; 6] = [0x00, 0x10, 0x18, 0x12, 0x34, 0x56];

fn frame(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| seed.wrapping_add(i as u8)).collect()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn narf_pci_config_read32(_: u64, offset: u16, out: *mut u32) -> i32 {
    assert!((0x40..=0xffc).contains(&offset) && offset % 4 == 0);
    let value = hw::MODEL.lock().unwrap().reg(CONFIG, u64::from(offset));
    // SAFETY: the caller supplies one writable u32.
    unsafe { out.write(value) };
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_pci_config_write32(_: u64, offset: u16, value: u32) -> i32 {
    // Only tg3's vendor registers, never a capability structure.
    assert!(matches!(offset, 0x68 | 0x70), "config write at {offset:#x}");
    hw::MODEL
        .lock()
        .unwrap()
        .regs
        .insert((CONFIG, u64::from(offset)), value);
    0
}

/// `CtlFn` of the control ABI.
type Ethtool = extern "C" fn(u64, u32, *const u8, usize, *mut u8, usize, *mut usize) -> i32;
static ETHTOOL: std::sync::Mutex<Option<(Ethtool, u64)>> = std::sync::Mutex::new(None);

#[unsafe(no_mangle)]
extern "C" fn narf_netif_set_ethtool_callback(
    _: u64,
    _: u32,
    version: u32,
    callback: usize,
    cookie: u64,
    _: *const u8,
    names: usize,
) -> i32 {
    assert_eq!((version, names), (2, 0));
    // SAFETY: the driver passes a function of this signature.
    let callback = unsafe { core::mem::transmute::<usize, Ethtool>(callback) };
    *ETHTOOL.lock().unwrap() = Some((callback, cookie));
    0
}

#[unsafe(no_mangle)]
extern "C" fn narf_pci_pm_op(_: u64, op: u32, arg: u32) -> i32 {
    assert_eq!(op, 4, "device_set_wakeup_enable");
    let mut m = hw::MODEL.lock().unwrap();
    m.regs.insert((COUNTERS, WAKEUP), arg);
    0
}

/// `ETH_OP_WOL`: the supported and the armed options.
fn wol() -> (u32, u32) {
    let (callback, cookie) = ETHTOOL.lock().unwrap().unwrap();
    let (mut reply, mut len) = ([0u8; 32], 0);
    let rc = callback(
        cookie,
        26,
        core::ptr::null(),
        0,
        reply.as_mut_ptr(),
        reply.len(),
        &mut len,
    );
    assert_eq!((rc, len), (0, 16));
    let word = |at: usize| u32::from_ne_bytes(reply[at..at + 4].try_into().unwrap());
    (word(0), word(4))
}

/// `ETH_OP_SET_WOL`.
fn set_wol(wolopts: u32) -> i32 {
    let (callback, cookie) = ETHTOOL.lock().unwrap().unwrap();
    let mut info = [0u8; 16];
    info[4..8].copy_from_slice(&wolopts.to_ne_bytes());
    let mut len = 0;
    callback(
        cookie,
        27,
        info.as_ptr(),
        info.len(),
        core::ptr::null_mut(),
        0,
        &mut len,
    )
}

/// tg3 register side effects: the PCI memory window onto NIC SRAM, the
/// core-clock reset, the NVRAM arbiter and the MI_COM PHY engine.
fn tg3_write(m: &mut hw::Model, bar: u64, off: u64, value: u32) {
    if bar != BAR {
        return;
    }
    match off {
        0x84 => {
            let base = u64::from(m.reg(BAR, 0x7c));
            m.regs.insert((SRAM, base), value);
        }
        0x6804 if value & 1 != 0 => {
            // GRC_MISC_CFG_CORECLK_RESET: the bootcode runs and answers.
            m.regs.insert((SRAM, 0xb50), !0x4b65_7654);
            let resets = m.reg(COUNTERS, CHIP_RESETS);
            m.regs.insert((COUNTERS, CHIP_RESETS), resets + 1);
        }
        0x7020 if value & 0x2 != 0 => {
            m.regs.insert((BAR, off), 0x200);
        }
        0x44c => {
            let reg = u64::from((value >> 16) & 0x1f);
            assert_eq!((value >> 21) & 0x1f, 1, "PHY address");
            let mut data = value & 0xffff;
            if value & 0x0800_0000 != 0 {
                data = m.reg(PHY, reg);
            } else if value & 0x0400_0000 != 0 {
                let stored = if reg == 0 { data & !0x8000 } else { data };
                m.regs.insert((PHY, reg), stored);
            }
            m.regs.insert((BAR, off), (value & !0x2000_ffff) | data);
        }
        _ => {}
    }
}

fn tg3_read(m: &mut hw::Model, bar: u64, off: u64) -> Option<u32> {
    (bar == BAR && off == 0x84).then(|| {
        let base = u64::from(m.reg(BAR, 0x7c));
        m.reg(SRAM, base)
    })
}

fn setup(m: &mut hw::Model) {
    m.vendor = 0x14e4;
    m.device = 0x1677;
    m.write_hook = Some(tg3_write);
    m.read_hook = Some(tg3_read);
    m.regs.insert((CONFIG, 0x68), 0x0100_0000);
    m.regs.insert((CONFIG, u64::from(PCIE_CAP)), 0x0000_0010);
    // PCI_CAPABILITY_LIST in BAR0's config shadow.
    m.regs.insert((BAR, 0x34), u32::from(PCIE_CAP));
    m.regs.insert((SRAM, 0xb50), !0x4b65_7654);
    m.regs.insert((SRAM, 0xb54), 0x4b65_7654);
    // Copper NIC, EEPROM writable, no ASF; LED mode PHY_2 in DATA_CFG_2.
    m.regs.insert((SRAM, 0xb58), 0);
    m.regs.insert((SRAM, 0xb5c), 0x0001_0000);
    m.regs.insert((SRAM, 0xd38), 0x0000_0008);
    m.regs.insert(
        (SRAM, 0xc14),
        0x484b_0000 | (u32::from(MAC[0]) << 8) | u32::from(MAC[1]),
    );
    m.regs.insert(
        (SRAM, 0xc18),
        u32::from_be_bytes([MAC[2], MAC[3], MAC[4], MAC[5]]),
    );
    // Copper PHY with link, autonegotiated 1000/full against a partner
    // advertising symmetric pause.
    m.regs.insert((PHY, 0x00), 0x1140);
    m.regs.insert((PHY, 0x01), 0x796d);
    m.regs.insert((PHY, 0x05), 0x45e1);
    m.regs.insert((PHY, 0x0a), 0x3c00);
    m.regs.insert((PHY, 0x19), 0x0700);
}

fn sram(m: &hw::Model, addr: u64) -> u32 {
    m.reg(SRAM, addr)
}

fn word(m: &hw::Model, bus: u64, off: usize) -> u32 {
    // SAFETY: `bus` names a live model DMA allocation covering `off`.
    u32::from_le(unsafe { m.ptr(bus).add(off).cast::<u32>().read_unaligned() })
}

fn set_word(m: &hw::Model, bus: u64, off: usize, value: u32) {
    // SAFETY: `bus` names a live model DMA allocation covering `off`.
    unsafe {
        m.ptr(bus)
            .add(off)
            .cast::<u32>()
            .write_unaligned(value.to_le())
    };
}

/// Publish chip progress in the status block: RX return producer, TX
/// consumer and status bits.
fn status(m: &hw::Model, rx_prod: u32, tx_cons: u32, bits: u32) {
    let sblk = u64::from(m.reg(BAR, 0x3c3c));
    set_word(m, sblk, 0x10, (tx_cons << 16) | rx_prod);
    set_word(m, sblk, 0, bits);
}

#[test]
fn module_datapath_matches_linux_tg3() {
    setup(&mut hw::MODEL.lock().unwrap());
    assert_eq!(crate::register(), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.pci_ids.len(), 20, "5750/5752/5755/5787 tg3_pci_tbl rows");
        for id in [
            (0x14e4, 0x1677),
            (0x14e4, 0x1600),
            (0x14e4, 0x167b),
            (0x14e4, 0x169b),
        ] {
            assert!(m.pci_ids.contains(&id), "{id:04x?} not registered");
        }
        assert!(!m.pci_ids.contains(&(0x14e4, 0x1644)), "5700 claimed");
    }
    // A 5700-class chip revision behind a claimed id is refused.
    assert_eq!(hw::probe(2), -19);
    hw::MODEL
        .lock()
        .unwrap()
        .regs
        .insert((CONFIG, 0x68), MISC_5751);
    assert_eq!(hw::probe(1), 0);
    let (std_ring, ret_ring, tx_ring, sblk);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(COUNTERS, CHIP_RESETS), 1, "tg3_reset_hw chip reset");
        assert!(m.dma_bits.iter().all(|&bits| bits == 32));
        // tg3_get_invariants: chip revision kept, MASK_PCI_INT,
        // WORD_SWAP, PCISTATE_RW and INDIR_ACCESS set.
        assert_eq!(m.reg(CONFIG, 0x68), 0x4001_009a);
        assert_eq!(m.reg(CONFIG, 0x70), 0x60, "ROM_ENABLE | ROM_RETRY");
        // INTx bound: chip interrupts unmasked in MISC_HOST_CTRL.
        assert_eq!(m.reg(BAR, 0x68), 0x4001_0098);
        assert!(m.pci_commands.contains(&(0x400, 0)), "INTx left disabled");
        assert_eq!(m.pci_command & 0x406, 0x006);
        // tg3_test_dma, PCI Express: write cmd 7, read cmd 6, boundaries.
        assert_eq!(m.reg(BAR, 0x6c), 0x7618_0000);
        // GRC_MODE: swaps | HOST_SENDBDS | NO_TX_PHDR_CSUM |
        // IRQ_ON_MAC_ATTN | HOST_STACKUP.
        assert_eq!(m.reg(BAR, 0x6800), 0x0413_0034);
        assert_eq!(m.reg(BAR, 0x4800), 0x0803_03fe, "RDMAC_MODE");
        assert_eq!(m.reg(BAR, 0x4c00), 0x0000_03fe, "WDMAC_MODE");
        assert_eq!(m.reg(BAR, 0x4400), 0x6, "BUFMGR_MODE");
        assert_eq!(m.reg(BAR, 0x4418), 0x60, "MB high water");
        assert_eq!(m.reg(BAR, 0x2c18), 8, "rx_std_max_post on 5750");
        assert_eq!(m.reg(BAR, 0x2400), 0x12, "RCVDBDI enable | inv ring size");
        assert_eq!(m.reg(BAR, 0xc00), 0xa, "SNDDATAI with HW TSO");
        assert_eq!(m.reg(BAR, 0x45c), 0x2, "TX_MODE");
        assert_eq!(m.reg(BAR, 0x43c), 1522, "RX MTU");
        assert_eq!(m.reg(BAR, 0x464), 0x2620, "TX_LENGTHS");
        assert_eq!(m.reg(BAR, 0x454), 0xc0000, "MI_MODE, no auto-poll");
        assert_eq!(m.reg(BAR, 0x40c), 0x1000, "LED_CTRL_MODE_PHY_2");
        assert_eq!(m.reg(BAR, 0x480), 0x4200_0000, "receive rule 0");
        assert_eq!(m.reg(BAR, 0x488), 0x0600_0004, "receive rule 1");
        for slot in 0..4 {
            assert_eq!(m.reg(BAR, 0x410 + 8 * slot), 0x0010);
            assert_eq!(m.reg(BAR, 0x414 + 8 * slot), 0x1812_3456);
        }
        let seed = MAC.iter().map(|&b| u32::from(b)).sum::<u32>() & 0x3ff;
        assert_eq!(m.reg(BAR, 0x438), seed);
        for reg in 0..4 {
            assert_eq!(m.reg(BAR, 0x470 + 4 * reg), u32::MAX, "hash filter");
        }
        // Standard ring BDINFO, return and send RCBs in SRAM.
        assert_eq!(m.reg(BAR, 0x2450), 0);
        std_ring = u64::from(m.reg(BAR, 0x2454));
        assert_eq!(m.reg(BAR, 0x2458), 512 << 16);
        assert_eq!(m.reg(BAR, 0x245c), 0x6000);
        assert_eq!(sram(&m, 0x100), 0);
        tx_ring = u64::from(sram(&m, 0x104));
        assert_eq!(sram(&m, 0x108), 512 << 16);
        ret_ring = u64::from(sram(&m, 0x204));
        assert_eq!(sram(&m, 0x208), 512 << 16);
        assert_eq!(m.reg(BAR, 0x3c38), 0);
        sblk = u64::from(m.reg(BAR, 0x3c3c));
        for bus in [std_ring, ret_ring, tx_ring, sblk] {
            assert!(m.dma.contains_key(&bus), "{bus:#x} is not a mapping");
        }
        assert_eq!(m.reg(BAR, 0x26c), 200, "TG3_DEF_RX_RING_PENDING posted");
        assert_eq!(m.reg(BAR, 0x204), 0, "interrupt mailbox open");
        // Standard ring: every entry END with 1536 bytes, RING_STD opaque.
        for slot in [0usize, 199, 200, 511] {
            assert_eq!(word(&m, std_ring, slot * 32 + 8), 1536);
            assert_eq!(word(&m, std_ring, slot * 32 + 12), 0x4);
            assert_eq!(word(&m, std_ring, slot * 32 + 28), 0x10000 | slot as u32);
        }
        assert_ne!(word(&m, std_ring, 199 * 32 + 4), 0);
        assert_eq!(word(&m, std_ring, 200 * 32 + 4), 0);
        // tg3_phy_autoneg_cfg: all modes plus symmetric pause.
        assert_eq!(m.reg(PHY, 0x04), 0x05e1);
        assert_eq!(m.reg(PHY, 0x09), 0x0300);
        assert!(m.carrier && m.tx_queue && m.budgeted);
        assert_eq!(m.tx_ring_len, 129);
    }
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!((m.speed, m.duplex), (1000, 2));
        assert_eq!(m.reg(BAR, 0x400) & 0xe, 0x8, "GMII, full duplex");
    }

    // TX: one frame, padded to ETH_ZLEN, then completed by the status block.
    let short = frame(42, 7);
    assert_eq!(hw::transmit(1, &short), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(BAR, 0x304), 1, "send producer mailbox");
        assert_eq!(word(&m, tx_ring, 0), 0);
        assert_eq!(word(&m, tx_ring, 8), (60 << 16) | 0x4, "len | TXD_FLAG_END");
        let buf = u64::from(word(&m, tx_ring, 4));
        // SAFETY: the descriptor names a live 2 KiB bounce slot.
        let sent = unsafe { core::slice::from_raw_parts(m.ptr(buf), 60) };
        assert_eq!(&sent[..42], &short[..]);
        assert!(
            sent[42..].iter().all(|&b| b == 0),
            "runt padded with zeroes"
        );
        status(&m, 0, 1, 0x1);
    }
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().tx_completed, 1);

    // RX: the chip fills standard buffer 0 and returns it.
    let packet = frame(64, 3);
    {
        let m = hw::MODEL.lock().unwrap();
        let buf = u64::from(word(&m, std_ring, 4));
        // SAFETY: the standard descriptor names a live RX buffer.
        unsafe { core::ptr::copy_nonoverlapping(packet.as_ptr(), m.ptr(buf), 64) };
        set_word(&m, ret_ring, 8, 64 + 4);
        set_word(&m, ret_ring, 12, 0x4);
        set_word(&m, ret_ring, 20, 0);
        set_word(&m, ret_ring, 28, 0x10000);
        // A second return entry with a CRC error (RXD_ERR_BAD_CRC).
        set_word(&m, ret_ring, 32 + 8, 64 + 4);
        set_word(&m, ret_ring, 32 + 20, 0x0001_0000);
        set_word(&m, ret_ring, 32 + 28, 0x10001);
        status(&m, 2, 1, 0x1);
    }
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.rx, [packet], "error frame delivered");
        assert_eq!(m.reg(BAR, 0x284), 2, "return-ring consumer");
        assert_eq!(m.reg(BAR, 0x26c), 202, "both buffers recycled");
        // tg3_recycle_rx: buffers 0 and 1 moved to producer slots 200, 201.
        assert_eq!(word(&m, std_ring, 200 * 32 + 4), word(&m, std_ring, 4));
        assert_eq!(word(&m, std_ring, 201 * 32 + 4), word(&m, std_ring, 32 + 4));
        assert_eq!(word(&m, sblk, 0) & 0x1, 0, "SD_STATUS_UPDATED consumed");
    }

    // Link attention: autonegotiation now matches, pause resolves both
    // ways (tg3_setup_flow_control).
    status(&hw::MODEL.lock().unwrap(), 2, 1, 0x3);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(word(&m, sblk, 0) & 0x2, 0, "SD_STATUS_LINK_CHG consumed");
        assert_eq!(m.reg(BAR, 0x468) & 0x4, 0x4, "RX_MODE_FLOW_CTRL_ENABLE");
        assert_eq!(m.reg(BAR, 0x45c) & 0x10, 0x10, "TX_MODE_FLOW_CTRL_ENABLE");
        assert_eq!(m.reg(BAR, 0x468) & 0x402, 0x402, "enable | keep VLAN tag");
        assert!(m.carrier);
    }

    // INTx: tg3_interrupt with fresh status services the ring and reopens
    // the interrupt mailbox; a foreign interrupt leaves it alone.
    let unmasks = {
        let m = hw::MODEL.lock().unwrap();
        status(&m, 2, 1, 0x1);
        m.intx_unmasks
    };
    assert_eq!(hw::intx(1), 0);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!(m.intx_unmasks, unmasks + 1);
        assert_eq!(m.reg(BAR, 0x204), 0, "interrupt mailbox reopened");
        assert_eq!(word(&m, sblk, 0) & 0x1, 0);
        m.regs.insert((BAR, 0x70), 0x2);
        m.regs.insert((BAR, 0x204), 0x7);
    }
    assert_eq!(hw::intx(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.intx_unmasks, unmasks + 2);
        assert_eq!(m.reg(BAR, 0x204), 0x7, "foreign interrupt claimed");
    }

    // TX watchdog: a frame the chip never completes triggers the
    // tg3_reset_task halt and full re-initialisation.
    let resets = hw::MODEL.lock().unwrap().reg(COUNTERS, CHIP_RESETS);
    assert_eq!(hw::transmit(1, &frame(100, 9)), 0);
    assert_eq!(hw::poll(1), 0);
    assert_eq!(
        hw::MODEL.lock().unwrap().tx_resets,
        0,
        "watchdog fired early"
    );
    hw::CLOCK.fetch_add(6_000_000_000, Ordering::Relaxed);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(COUNTERS, CHIP_RESETS), resets + 2, "halt + init_hw");
        assert_eq!(m.tx_resets, 1);
        assert!(m.tx_running && m.tx_pending.is_empty());
        assert_eq!(m.reg(BAR, 0x26c), 200, "standard ring re-posted");
        assert_eq!(m.reg(BAR, 0x304), 0, "send ring restarted");
        assert!(m.carrier);
    }
    let again = frame(80, 4);
    assert_eq!(hw::transmit(1, &again), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(BAR, 0x304), 1);
        status(&m, 0, 1, 0x1);
    }
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().tx_completed, 2);
    assert_eq!(hw::transmit(1, &frame(1519, 1)), -90, "oversized frame");

    // tg3_get_wol and tg3_set_wol: the magic packet, off on this board.
    const WAKE_MAGIC: u32 = 0x20;
    assert_eq!(wol(), (WAKE_MAGIC, 0));
    assert_eq!(
        set_wol(WAKE_MAGIC | 0x1),
        -22,
        "tg3 wakes on no link change"
    );
    assert_eq!(set_wol(WAKE_MAGIC), 0);
    assert_eq!(wol(), (WAKE_MAGIC, WAKE_MAGIC));

    // tg3_suspend with Wake-on-LAN: the halted chip looks for the magic
    // packet at 10 or 100 Mbps, on auxiliary power.
    let resets = hw::MODEL.lock().unwrap().reg(COUNTERS, CHIP_RESETS);
    assert_eq!(hw::suspend(), 0);
    assert_eq!(hw::transmit(1, &again), -100);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(!m.carrier);
        assert_eq!(m.reg(COUNTERS, WAKEUP), 1);
        assert_eq!(m.reg(COUNTERS, CHIP_RESETS), resets + 1, "tg3_halt");
        assert_eq!(m.reg(BAR, 0x4c00) & 0x2, 0, "write DMA stopped");
        assert_eq!(m.reg(BAR, 0x68) & 0x2, 0x2, "chip interrupts masked");
        assert_eq!(m.reg(BAR, 0x400), 0x0004_0004, "MAGIC_PKT_ENABLE, MII");
        assert_eq!(m.reg(BAR, 0x468), 0x2, "receiver on");
        assert_eq!(sram(&m, 0xd30), 0x474c_0007, "NIC_SRAM_WOL_MBOX");
        assert_eq!(m.reg(PHY, 0x04), 0x05e1);
        assert_eq!(m.reg(PHY, 0x09), 0, "no gigabit on auxiliary power");
        assert_eq!(m.reg(PHY, 0x18), 0x005a, "PWRCTL for Wake-on-LAN");
        assert_eq!(m.reg(PHY, 0x00) & 0x0800, 0, "the PHY stays up");
        assert_eq!(m.reg(BAR, 0x74) & 0x0010_1000, 0x0010_1000, "slow clocks");
        assert_eq!(m.reg(BAR, 0x6808) & 0x1_f800, 0x0_f800, "Vaux");
        assert_eq!(m.reg(BAR, 0x5000), 0x400, "RX CPU halted on a 5750 Ax");
    }
    // An interrupt of a neighbour on the line touches no register.
    let unmasks = hw::MODEL.lock().unwrap().intx_unmasks;
    assert_eq!(hw::intx(1), 0);
    {
        let mut m = hw::MODEL.lock().unwrap();
        assert_eq!(m.intx_unmasks, unmasks + 1);
        assert_eq!(m.reg(BAR, 0x204), 1, "interrupt mailbox opened");
        // D3 loses the registers.
        for reg in [0x400, 0x468, 0x2454, 0x26c, 0x3c3c, 0x4800, 0x4c00, 0x6800] {
            m.regs.insert((BAR, reg), 0);
        }
    }
    // tg3_resume: the whole bring-up with empty rings.
    assert_eq!(hw::resume(), 0);
    assert_eq!(hw::poll(1), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.carrier && m.tx_running);
        assert_eq!(m.reg(BAR, 0x2454), std_ring as u32);
        assert_eq!(m.reg(BAR, 0x3c3c), sblk as u32);
        assert_eq!(m.reg(BAR, 0x26c), 200);
        assert_eq!(m.reg(BAR, 0x4800), 0x0803_03fe, "RDMAC_MODE");
        assert_eq!(m.reg(BAR, 0x6800), 0x0413_0034, "GRC_MODE");
        assert_eq!(
            m.reg(BAR, 0x400) & 0x0004_000c,
            0x8,
            "GMII, no magic packet"
        );
        assert_eq!(m.reg(BAR, 0x204), 0, "interrupt mailbox open");
        assert_eq!(m.reg(PHY, 0x09), 0x0300);
    }
    assert_eq!(hw::transmit(1, &again), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(BAR, 0x304), 1);
        status(&m, 0, 1, 0x1);
    }
    assert_eq!(hw::poll(1), 0);
    assert_eq!(hw::MODEL.lock().unwrap().tx_completed, 3);

    // Without Wake-on-LAN the PHY is powered down and the card stays on the
    // main supply.
    assert_eq!(set_wol(0), 0);
    assert_eq!(wol(), (WAKE_MAGIC, 0));
    assert_eq!(hw::suspend(), 0);
    {
        let m = hw::MODEL.lock().unwrap();
        assert_eq!(m.reg(COUNTERS, WAKEUP), 0);
        assert_eq!(m.reg(PHY, 0x00), 0x0800, "BMCR_PDOWN");
        assert_eq!(m.reg(BAR, 0x400) & 0x0004_0000, 0);
        assert_eq!(m.reg(BAR, 0x468) & 0x2, 0, "receiver off");
        assert_eq!(m.reg(BAR, 0x6808) & 0x1_f800, 0x0_9000, "Vmain");
    }
    assert_eq!(hw::resume(), 0);
    assert_eq!(hw::poll(1), 0);
    assert!(hw::MODEL.lock().unwrap().carrier);

    // Unload: chip halted, line released, bus mastering off, and only then
    // is the DMA retain dropped.
    crate::module_probe::exit();
    {
        let m = hw::MODEL.lock().unwrap();
        assert!(m.intx_released);
        assert_eq!(m.pci_command & 0x4, 0);
        assert_eq!(m.reg(BAR, 0x4c00) & 0x2, 0, "write DMA stopped");
        assert_eq!(m.reg(BAR, 0x4800) & 0x2, 0, "read DMA stopped");
        assert_eq!(m.reg(BAR, 0x68) & 0x2, 0x2, "chip interrupts masked");
        assert!(!m.retain);
    }
    assert_eq!(hw::transmit(1, &frame(64, 1)), -5);
}

// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/igc/. See LICENSES.md.

//! Host tests of the loadable driver (`cargo test -p narf-drivers-net-igc
//! --no-default-features --features module`) on a model of one I225. The
//! register values are those of Linux `igc_regs.h` and `igc_defines.h`.

use super::*;
use std::vec;

#[allow(dead_code)] // `e1000.ko` uses the rest.
#[path = "../../module_test_bench.rs"]
mod bench;
use bench::{with_port, Port};

const CTRL: u64 = 0x0000;
const STATUS: u64 = 0x0008;
const EECD: u64 = 0x0010;
const CTRL_EXT: u64 = 0x0018;
const MDIC: u64 = 0x0020;
const RCTL: u64 = 0x0100;
const TCTL: u64 = 0x0400;
const PHPM: u64 = 0x0E14;
const IVAR0: u64 = 0x1700;
const ICR: u64 = 0x1500;
const IMS: u64 = 0x1508;
const RAL0: u64 = 0x5400;
const RAH0: u64 = 0x5404;
const WUC: u64 = 0x5800;
const WUFC: u64 = 0x5808;
const WUS: u64 = 0x5810;
const WUPL: u64 = 0x5900;
const WUPM: u64 = 0x5A00;
const SWSM: u64 = 0x5B50;
const RDBAL0: u64 = 0xC000;
const RDT0: u64 = 0xC018;
const RXDCTL0: u64 = 0xC028;
const TDBAL0: u64 = 0xE000;
const TDLEN0: u64 = 0xE008;
const TDH0: u64 = 0xE010;
const TDT0: u64 = 0xE018;
const TXDCTL0: u64 = 0xE028;

const CTRL_MASTER_DISABLE: u32 = 0x0000_0004;
const CTRL_SLU: u32 = 0x0000_0040;
const CTRL_ADVD3WUC: u32 = 0x0010_0000;
const CTRL_DEV_RST: u32 = 0x0400_0000;
const CTRL_PHY_RST: u32 = 0x8000_0000;
const STATUS_LU: u32 = 0x0000_0002;
const EECD_AUTO_RD: u32 = 0x0000_0200;
const CTRL_EXT_DRV_LOAD: u32 = 0x1000_0000;
const UNIT_EN: u32 = 0x0000_0002;
const QUEUE_ENABLE: u32 = 0x0200_0000;
const MII_CR_POWER_DOWN: u16 = 0x0800;

const MAC: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

/// What a power-on or a reset leaves: the EEPROM is loaded.
fn power_on(p: &mut Port) {
    p.regs.clear();
    p.regs.insert(STATUS, STATUS_LU);
    p.regs.insert(EECD, EECD_AUTO_RD);
    p.regs.insert(PHPM, 0x100);
    p.regs.insert(RAL0, 0x3322_1102);
    p.regs.insert(RAH0, 0x8000_5544);
}

fn read(p: &mut Port, off: u64) -> u32 {
    let value = p.reg(off);
    match off {
        // The read takes the semaphore bit.
        SWSM => p.regs.insert(off, value | 1),
        ICR => p.regs.insert(off, 0),
        _ => None,
    };
    value
}

fn write(p: &mut Port, off: u64, value: u32) {
    match off {
        CTRL if value & CTRL_DEV_RST != 0 => {
            // The wake status and the packet outlive it.
            let woke = p.regs.range(WUS..WUPM + 0x80);
            let woke: vec::Vec<_> = woke.map(|(reg, value)| (*reg, *value)).collect();
            power_on(p);
            p.regs.extend(woke);
        }
        CTRL if value & CTRL_PHY_RST != 0 => {
            p.phy.insert(0, 0x1140);
        }
        MDIC => {
            let index = (value >> 16) & 31;
            let mut done = value | 0x1000_0000;
            if p.phy_errors != 0 {
                p.phy_errors -= 1;
                done |= 0x4000_0000;
            } else if value & 0x0400_0000 != 0 {
                p.phy.insert(index, value as u16);
            } else {
                let data = p.phy.get(&index).copied().unwrap_or(0);
                done = (done & !0xffff) | u32::from(data);
            }
            p.regs.insert(off, done);
        }
        WUS => {
            let status = p.reg(off) & !value;
            p.regs.insert(off, status);
        }
        _ => {
            p.regs.insert(off, value);
        }
    }
    if off == TDT0 {
        send_queued(p, value);
    }
}

fn ring(p: &Port, base: u64) -> u64 {
    u64::from(p.reg(base)) | (u64::from(p.reg(base + 4)) << 32)
}

fn send_queued(p: &mut Port, tail: u32) {
    if p.reg(TXDCTL0) & QUEUE_ENABLE == 0 || p.reg(TCTL) & UNIT_EN == 0 {
        return;
    }
    let mut head = p.reg(TDH0);
    while head != tail {
        let at = ring(p, TDBAL0) + u64::from(head) * 16;
        let desc = p.dma_bytes(at, 16);
        let buffer = u64::from_le_bytes(desc[..8].try_into().unwrap());
        let len = usize::from(u16::from_le_bytes([desc[8], desc[9]]));
        let frame = p.dma_bytes(buffer, len);
        p.sent.push(frame);
        p.dma_put(at + 12, &[1]); // DD
        head = (head + 1) % (p.reg(TDLEN0) / 16);
    }
    p.regs.insert(TDH0, head);
}

/// A frame of 60 bytes arrives in `slot`.
fn receive(p: &mut Port, slot: u64, byte: u8) {
    let at = ring(p, RDBAL0) + slot * 16;
    let buffer = u64::from_le_bytes(p.dma_bytes(at, 8).try_into().unwrap());
    p.dma_put(buffer, &[byte; 60]);
    let mut done = [0; 16];
    done[8] = 3; // DD, EOP
    done[12] = 60;
    p.dma_put(at, &done);
}

fn probed(msix: bool) -> u64 {
    let mut port = Port {
        msix,
        ..Port::default()
    };
    port.phy.extend([(0, 0x1140), (2, 0x67c9), (3, 0xdc10)]);
    power_on(&mut port);
    let token = bench::add(port);
    assert_eq!(probe_c(token, 0), 0);
    token
}

fn send(token: u64, byte: u8) -> i32 {
    net_tx(token, [byte; 60].as_ptr(), 60)
}

fn set_wol(token: u64, wolopts: u32) -> i32 {
    let request = bench::wol_request(wolopts);
    let mut len = 0;
    ethtool(
        token,
        27,
        request.as_ptr(),
        request.len(),
        core::ptr::null_mut(),
        0,
        &mut len,
    )
}

/// `__igc_shutdown` and `__igc_resume`, with registers that are gone after the
/// sleep.
#[test]
fn a_sleep_arms_the_magic_packet_and_resume_programs_the_port_again() {
    let _g = bench::serial();
    let token = probed(true);
    let state = device_state(token).unwrap();
    assert_eq!(state.wol(), (0x2f, 0x20), "igc_probe arms IGC_WUFC_MAG");
    with_port(token, |p| {
        assert_eq!(p.mac, MAC);
        assert_eq!(p.sleep_callback, system_sleep as usize);
        assert_eq!(p.ethtool_callback, ethtool as usize);
        assert_eq!(p.wakeup, Some(true));
    });
    assert_eq!(set_wol(token, 0x10), -95, "no ARP filter");
    assert_eq!(send(token, 1), 0);

    // A pass that runs is waited for.
    state.rx_busy.store(true, Ordering::Release);
    assert_eq!(system_sleep(token, 1, 0), 1);
    state.rx_busy.store(false, Ordering::Release);
    assert_eq!(system_sleep(token, 1, 0), 0);
    let accesses = with_port(token, |p| {
        assert_eq!((p.reg(WUC), p.reg(WUFC)), (2, 2), "PME_EN, MAG");
        assert_ne!(p.reg(CTRL) & CTRL_ADVD3WUC, 0);
        assert_ne!(p.reg(CTRL) & CTRL_MASTER_DISABLE, 0);
        assert_ne!(p.reg(RCTL) & UNIT_EN, 0);
        assert_eq!(p.reg(TCTL) & UNIT_EN, 0);
        assert_eq!((p.reg(RXDCTL0), p.reg(TXDCTL0)), (0, 0));
        assert_eq!(p.reg(CTRL_EXT) & CTRL_EXT_DRV_LOAD, 0);
        assert_eq!(p.phy[&0] & MII_CR_POWER_DOWN, 0);
        p.accesses
    });
    // The poller, the vector and the stack leave the function alone.
    assert_eq!(datapath_poll(token), 0);
    assert_eq!(send(token, 2), -100);
    assert_eq!(set_wol(token, 0), -16);
    let rings = with_port(token, |p| {
        assert_eq!(p.accesses, accesses);
        let rings = (ring(p, TDBAL0), ring(p, RDBAL0));
        power_on(p);
        p.regs.insert(WUS, 2);
        rings
    });

    assert_eq!(system_sleep(token, 2, 0), 0);
    with_port(token, |p| {
        assert_eq!((p.reg(WUC), p.reg(WUFC), p.reg(WUS)), (0, 0, 0));
        assert_eq!((ring(p, TDBAL0), ring(p, RDBAL0)), rings);
        assert_eq!((p.reg(TDH0), p.reg(TDT0), p.reg(RDT0)), (0, 0, 255));
        assert_ne!(p.reg(RXDCTL0) & QUEUE_ENABLE, 0);
        assert_ne!(p.reg(TXDCTL0) & QUEUE_ENABLE, 0);
        assert_ne!(p.reg(RCTL) & UNIT_EN, 0);
        assert_eq!(p.reg(CTRL) & (CTRL_SLU | CTRL_MASTER_DISABLE), CTRL_SLU);
        assert_ne!(p.reg(CTRL_EXT) & CTRL_EXT_DRV_LOAD, 0);
        assert_eq!((p.reg(IVAR0), p.reg(IMS)), (0x8080, IMS_DEFAULT));
        receive(p, 0, 3);
    });
    assert_eq!(datapath_poll(token), 0);
    assert_eq!(send(token, 4), 0);
    with_port(token, |p| {
        assert_eq!(p.received, vec![vec![3; 60]]);
        assert_eq!(p.sent, vec![vec![1; 60], vec![4; 60]]);
    });
}

/// `igc_deliver_wake_packet`: the stack gets the packet that woke the system,
/// ahead of the frames of the ring.
#[test]
fn a_resume_delivers_the_packet_that_woke_the_system() {
    let _g = bench::serial();
    let token = probed(true);
    assert_eq!(set_wol(token, 2), 0);
    assert_eq!(system_sleep(token, 1, 0), 0);
    with_port(token, |p| {
        assert_eq!(p.reg(WUFC), 4, "EX");
        power_on(p);
        p.regs.extend([(WUS, 4), (WUPL, 60)]);
        p.regs.extend((0..15).map(|i| (WUPM + i * 4, 0x0807_0605)));
    });
    assert_eq!(system_sleep(token, 2, 0), 0);
    with_port(token, |p| {
        assert_eq!(p.received, vec![[5, 6, 7, 8].repeat(15)]);
        assert_eq!(p.reg(WUS), 0);
        receive(p, 0, 9);
    });
    assert_eq!(datapath_poll(token), 0);
    with_port(token, |p| assert_eq!(p.received[1], vec![9; 60]));

    // It comes only once.
    assert_eq!(system_sleep(token, 1, 0), 0);
    assert_eq!(system_sleep(token, 2, 0), 0);
    with_port(token, |p| assert_eq!(p.received.len(), 2));
}

/// Without a wake option the PHY powers down (`igc_power_down_phy_copper_base`)
/// and the function does not wake.
#[test]
fn a_sleep_without_wake_options_powers_the_phy_down() {
    let _g = bench::serial();
    let token = probed(false);
    assert_eq!(set_wol(token, 0), 0);
    assert_eq!(system_sleep(token, 1, 0), 0);
    with_port(token, |p| {
        assert_eq!(p.wakeup, Some(false));
        assert_eq!((p.reg(WUC), p.reg(WUFC)), (0, 0));
        assert_ne!(p.phy[&0] & MII_CR_POWER_DOWN, 0);
    });
    assert_eq!(system_sleep(token, 2, 0), 0);
    with_port(token, |p| {
        assert_eq!(p.phy[&0] & MII_CR_POWER_DOWN, 0);
        assert_eq!(p.reg(IMS), 0, "the poller works alone");
    });
    assert_eq!(send(token, 5), 0);
}

/// A PHY that does not answer refuses the sleep, and the port runs on.
#[test]
fn a_failed_suspend_leaves_a_running_port() {
    let _g = bench::serial();
    let token = probed(true);
    with_port(token, |p| p.phy_errors = 1);
    assert_eq!(system_sleep(token, 1, 0), -5);
    with_port(token, |p| {
        assert_eq!((p.reg(WUC), p.reg(WUFC)), (0, 0));
        receive(p, 0, 6);
    });
    assert_eq!(datapath_poll(token), 0);
    assert_eq!(send(token, 7), 0);
    with_port(token, |p| assert_eq!(p.received, vec![vec![6; 60]]));
    // A resume without a suspend before it does nothing.
    let accesses = with_port(token, |p| p.accesses);
    assert_eq!(system_sleep(token, 2, 0), 0);
    assert_eq!(with_port(token, |p| p.accesses), accesses);
}

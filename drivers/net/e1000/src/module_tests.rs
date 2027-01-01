// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/intel/e1000/. See LICENSES.md.

//! Host tests of the loadable driver (`cargo test -p narf-drivers-net-e1000
//! --no-default-features --features module`) on a model of one 82540EM. The
//! register values are those of Linux `e1000_hw.h`.

use super::*;
use std::vec;

#[allow(dead_code)] // `igc.ko` uses the rest.
#[path = "../../module_test_bench.rs"]
mod bench;
use bench::{with_port, Port};

const CTRL: u64 = 0x0000;
const STATUS: u64 = 0x0008;
const EECD: u64 = 0x0010;
const ICR: u64 = 0x00C0;
const IMS: u64 = 0x00D0;
const RCTL: u64 = 0x0100;
const TCTL: u64 = 0x0400;
const RDBAL: u64 = 0x2800;
const RDT: u64 = 0x2818;
const TDBAL: u64 = 0x3800;
const TDLEN: u64 = 0x3808;
const TDH: u64 = 0x3810;
const TDT: u64 = 0x3818;
const RAL: u64 = 0x5400;
const RAH: u64 = 0x5404;
const WUC: u64 = 0x5800;
const WUFC: u64 = 0x5808;
const WUS: u64 = 0x5810;

const CTRL_SLU: u32 = 0x0000_0040;
const CTRL_RST: u32 = 0x0400_0000;
/// `E1000_CTRL_ADVD3WUC` and `E1000_CTRL_EN_PHY_PWR_MGMT`.
const CTRL_WAKE: u32 = 0x0030_0000;
const STATUS_LU: u32 = 0x0000_0002;
const STATUS_FUNC_1: u32 = 0x0000_0004;
const EECD_DO: u32 = 0x0008;
const EECD_REQ: u32 = 0x0040;
const EECD_GNT: u32 = 0x0080;
const UNIT_EN: u32 = 0x0000_0002;

/// What a power-on leaves: the EEPROM is loaded.
fn power_on(p: &mut Port) {
    p.regs.clear();
    p.regs.insert(STATUS, STATUS_LU);
    p.regs.insert(RAL, 0x1200_5452);
    p.regs.insert(RAH, 0x8000_5634);
}

fn read(p: &mut Port, off: u64) -> u32 {
    let value = p.reg(off);
    match off {
        ICR => {
            p.regs.insert(off, 0);
            value
        }
        // An EEPROM with every bit set, so also `EEPROM_APME`.
        EECD if value & EECD_REQ != 0 => value | EECD_GNT | EECD_DO,
        _ => value,
    }
}

fn write(p: &mut Port, off: u64, value: u32) {
    match off {
        CTRL if value & CTRL_RST != 0 => {
            // The wake registers live in the power domain of the PHY.
            let kept = [WUC, WUFC, WUS, STATUS].map(|reg| (reg, p.reg(reg)));
            power_on(p);
            p.regs.extend(kept);
        }
        WUS => {
            let status = p.reg(off) & !value;
            p.regs.insert(off, status);
        }
        _ => {
            p.regs.insert(off, value);
        }
    }
    if off == TDT {
        send_queued(p, value);
    }
}

fn ring(p: &Port, base: u64) -> u64 {
    u64::from(p.reg(base)) | (u64::from(p.reg(base + 4)) << 32)
}

fn send_queued(p: &mut Port, tail: u32) {
    if p.reg(TCTL) & UNIT_EN == 0 {
        return;
    }
    let mut head = p.reg(TDH);
    while head != tail {
        let at = ring(p, TDBAL) + u64::from(head) * 16;
        let desc = p.dma_bytes(at, 16);
        let buffer = u64::from_le_bytes(desc[..8].try_into().unwrap());
        let len = usize::from(u16::from_le_bytes([desc[8], desc[9]]));
        let frame = p.dma_bytes(buffer, len);
        p.sent.push(frame);
        p.dma_put(at + 12, &[1]); // DD
        head = (head + 1) % (p.reg(TDLEN) / 16);
    }
    p.regs.insert(TDH, head);
}

/// A frame of 60 bytes arrives in `slot`.
fn receive(p: &mut Port, slot: u64, byte: u8) {
    let at = ring(p, RDBAL) + slot * 16;
    let buffer = u64::from_le_bytes(p.dma_bytes(at, 8).try_into().unwrap());
    p.dma_put(buffer, &[byte; 60]);
    p.dma_put(at + 8, &[60, 0, 0, 0, 3, 0]); // length, checksum, DD and EOP
}

fn probed(msix: bool) -> u64 {
    let mut port = Port {
        msix,
        ..Port::default()
    };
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

/// `__e1000_shutdown` and `e1000_resume`, with registers that are gone after
/// the sleep.
#[test]
fn a_sleep_arms_the_filters_and_resume_programs_the_port_again() {
    let _g = bench::serial();
    let token = probed(true);
    let state = device_state(token).unwrap();
    assert_eq!(state.wol(), (0x2e, 0x20), "the EEPROM asks for the magic");
    with_port(token, |p| {
        assert_eq!(p.sleep_callback, system_sleep as usize);
        assert_eq!(p.ethtool_callback, ethtool as usize);
        assert_eq!(p.wakeup, Some(true));
    });
    assert_eq!(set_wol(token, 1), -95, "no link change");
    assert_eq!(set_wol(token, 0x24), 0);
    assert_eq!(send(token, 1), 0);

    // A pass that runs is waited for.
    state.tx_busy.store(true, Ordering::Release);
    assert_eq!(system_sleep(token, 1, 0), 1);
    state.tx_busy.store(false, Ordering::Release);
    assert_eq!(system_sleep(token, 1, 0), 0);
    let accesses = with_port(token, |p| {
        assert_eq!((p.reg(WUC), p.reg(WUFC)), (2, 0xa), "PME_EN, MAG and MC");
        assert_eq!(p.reg(CTRL) & CTRL_WAKE, CTRL_WAKE);
        assert_ne!(p.reg(RCTL) & UNIT_EN, 0);
        assert_eq!(p.reg(TCTL) & UNIT_EN, 0);
        assert_eq!(p.wakeup, Some(true));
        p.accesses
    });
    // The poller, the vector and the stack leave the function alone.
    assert_eq!(datapath_poll(token), 0);
    assert_eq!(send(token, 2), -100);
    assert_eq!(set_wol(token, 0), -16);
    let rings = with_port(token, |p| {
        assert_eq!(p.accesses, accesses);
        let rings = (ring(p, TDBAL), ring(p, RDBAL));
        power_on(p);
        p.regs.insert(WUS, 2);
        rings
    });

    assert_eq!(system_sleep(token, 2, 0), 0);
    with_port(token, |p| {
        assert_eq!((p.reg(WUC), p.reg(WUS)), (0, 0));
        assert_eq!((ring(p, TDBAL), ring(p, RDBAL)), rings);
        assert_eq!((p.reg(TDH), p.reg(TDT), p.reg(RDT)), (0, 0, 255));
        assert_ne!(p.reg(RCTL) & UNIT_EN, 0);
        assert_eq!(p.reg(CTRL) & (CTRL_SLU | CTRL_WAKE), CTRL_SLU);
        assert_eq!(p.reg(IMS), IMS_DEFAULT);
        receive(p, 0, 3);
    });
    assert_eq!(datapath_poll(token), 0);
    assert_eq!(send(token, 4), 0);
    with_port(token, |p| {
        assert_eq!(p.received, vec![vec![3; 60]]);
        assert_eq!(p.sent, vec![vec![1; 60], vec![4; 60]]);
    });

    // With no option the receiver stays off and the function does not wake.
    assert_eq!(set_wol(token, 0), 0);
    assert_eq!(system_sleep(token, 1, 0), 0);
    with_port(token, |p| {
        assert_eq!((p.reg(WUC), p.reg(WUFC)), (0, 0));
        assert_eq!(p.reg(RCTL) & UNIT_EN, 0);
        assert_eq!(p.wakeup, Some(false));
    });
    assert_eq!(system_sleep(token, 2, 0), 0);
    // A second resume finds nothing to do.
    let accesses = with_port(token, |p| p.accesses);
    assert_eq!(system_sleep(token, 2, 0), 0);
    assert_eq!(with_port(token, |p| p.accesses), accesses);
}

/// A transmit timeout that still waits for its reset is over with the resume.
#[test]
fn a_sleep_takes_over_a_reset_that_waits() {
    let _g = bench::serial();
    let token = probed(false);
    // The transmit unit stops, so that no descriptor completes.
    with_port(token, |p| p.regs.insert(TCTL, 0));
    assert_eq!(send(token, 1), -110);
    assert_eq!(system_sleep(token, 1, 0), 0);
    assert_eq!(datapath_poll(token), 0);
    with_port(token, power_on);
    assert_eq!(system_sleep(token, 2, 0), 0);
    let accesses = with_port(token, |p| p.accesses);
    assert_eq!(datapath_poll(token), 0);
    // The poll reads the cause of the interrupt and nothing else.
    assert_eq!(with_port(token, |p| p.accesses), accesses + 1);
    assert_eq!(send(token, 2), 0);
    assert_eq!(with_port(token, |p| p.sent.clone()), vec![vec![2; 60]]);
}

/// `e1000_wol_exclusion`: the second port of a board wakes only when its
/// EEPROM says so.
#[test]
fn an_excluded_port_has_no_wake_options() {
    let _g = bench::serial();
    let token = probed(false);
    let state = device_state(token).unwrap();
    with_port(token, |p| p.regs.insert(STATUS, STATUS_LU | STATUS_FUNC_1));
    assert_eq!(state.wol(), (0x2e, 0x20));
    state.eeprom_wol.store(0, Ordering::Release);
    assert_eq!(state.wol(), (0, 0));
    assert_eq!(set_wol(token, 0x20), -95);
    assert_eq!(set_wol(token, 0), 0);
}

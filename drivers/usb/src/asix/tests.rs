// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Related Linux sources: drivers/net/usb/asix_common.c,
// drivers/net/usb/asix_devices.c, drivers/net/usb/ax88172a.c,
// drivers/net/usb/usbnet.c (the behaviour that is tested).

//! The driver against an adapter in software.

mod model;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_net::iface::{self, DeviceConfig, DeviceControl, HwAddr, LinkDuplex};
use narf_net::nic::{LinkKsettingsSet, NicControl, Pause, WolInfo};
use narf_power::system_pm::AsyncSystemPm;
use narf_time::Deadline;

use super::chip::{AsixError, Chip, Pipe};
use super::hw::{self, BadTransfer, Family, Filter, Framer, Model, MONITOR_LINK, MONITOR_MAGIC};
use super::net::{publish_port, Port};
use super::phy::{mii, mode};
use super::Endpoints;
use crate::device::UsbError;
use model::{Adapter, ModelPhy, LPA_ALL};

/// The model answers at once, so nothing waits here.
fn run<F: core::future::Future>(f: F) -> F::Output {
    narf_scheduler::block_on_spin(f)
}

fn by_family(family: Family) -> Model {
    let plain =
        |m: &&(u16, u16, Model)| m.2.family == family && !m.2.eeprom_mac && !m.2.keep_on_open;
    hw::DEVICES
        .iter()
        .find(plain)
        .map_or(hw::DEVICES[0].2, |m| m.2)
}

fn bound(adapter: &Arc<Adapter>, family: Family) -> Result<Chip, AsixError> {
    run(Chip::bind(adapter.clone(), by_family(family)))
}

macro_rules! ok {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(_) => return TestResult::Fail(concat!("asix: failed: ", stringify!($e))),
        }
    };
}

// ── formats ───────────────────────────────────────────────────────────

fn smoke_asix_devices() -> TestResult {
    kt_assert_eq!(hw::DEVICES.len(), 39);
    for (i, (vendor, product, _)) in hw::DEVICES.iter().enumerate() {
        // Zeros would match anything in the class registry.
        kt_assert!(*vendor != 0 && *product != 0);
        let again = hw::DEVICES[i + 1..]
            .iter()
            .any(|d| (d.0, d.1) == (*vendor, *product));
        kt_assert!(!again);
        kt_assert_eq!(super::MATCHES[i].vendor_id, *vendor);
    }
    let family = |v, p| hw::model_of(v, p).map(|m| m.family);
    kt_assert_eq!(family(0x0b95, 0x7720), Some(Family::Ax88772));
    kt_assert_eq!(family(0x0b95, 0x1720), Some(Family::Ax88172));
    kt_assert_eq!(family(0x0b95, 0x1780), Some(Family::Ax88178));
    kt_assert_eq!(family(0x0b95, 0x172a), Some(Family::Ax88172a));
    // That one is the AX88179 driver's.
    kt_assert_eq!(family(0x0b95, 0x1790), None);
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_devices);

fn smoke_asix_endpoints() -> TestResult {
    let config: &[u8] = &[
        9, 2, 0, 0, 1, 1, 0, 0xa0, 50, // configuration
        9, 4, 0, 0, 1, 0xff, 0xff, 0, 0, // a setting that has no data
        7, 5, 0x81, 3, 8, 0, 11, //
        9, 4, 0, 1, 3, 0xff, 0xff, 0, 0, // the one to use
        7, 5, 0x81, 3, 8, 0, 11, //
        7, 5, 0x82, 2, 0, 2, 0, //
        7, 5, 0x03, 2, 0, 2, 0, //
        9, 4, 1, 0, 2, 0xff, 0xff, 0, 0, // another interface
        7, 5, 0x84, 2, 64, 0, 0, //
        7, 5, 0x05, 2, 64, 0, 0,
    ];
    let Some(e) = Endpoints::find(config) else {
        return TestResult::Fail("asix: no endpoints found");
    };
    kt_assert_eq!((e.interface, e.setting), (0, 1));
    kt_assert_eq!((e.data_in.ep_addr, e.data_in.max_packet), (0x82, 512));
    kt_assert_eq!((e.data_out.ep_addr, e.data_out.max_packet), (0x03, 512));
    let status = e.status.map(|s| (s.ep_addr, s.max_packet, s.interval));
    kt_assert_eq!(status, Some((0x81, 8, 11)));
    // Without a way out, and cut off.
    kt_assert!(Endpoints::find(&config[..config.len() - 7 * 3 - 9 - 7]).is_none());
    kt_assert!(Endpoints::find(&[0, 0, 0]).is_none());
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_endpoints);

fn smoke_asix_pieces() -> TestResult {
    let all = |length: usize, last: usize| {
        let mut progress = super::Progress { length, moved: 0 };
        let mut pieces = Vec::new();
        loop {
            let piece = progress.piece();
            let n = piece.len().min(last.saturating_sub(piece.start));
            pieces.push((piece.start, piece.len()));
            if let Some(moved) = progress.ended(n) {
                return (pieces, moved);
            }
        }
    };
    kt_assert_eq!(all(8, 8), (vec![(0, 8)], 8));
    kt_assert_eq!(all(4096, 4096), (vec![(0, 4096)], 4096));
    let three = vec![(0, 4096), (4096, 4096), (8192, 832)];
    kt_assert_eq!(all(9024, 9024), (three, 9024));
    // A short packet ends it, also one that carries nothing.
    kt_assert_eq!(all(16384, 5000), (vec![(0, 4096), (4096, 4096)], 5000));
    kt_assert_eq!(all(16384, 4096), (vec![(0, 4096), (4096, 4096)], 4096));
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_pieces);

/// The frames `transfers` contain, and what was wrong with the last one.
fn unframe(transfers: &[&[u8]], most: usize, jumbo: bool) -> (Vec<Vec<u8>>, Option<BadTransfer>) {
    let mut framer = Framer::default();
    let mut frames = Vec::new();
    let mut bad = None;
    for t in transfers {
        let r = framer.feed(t, most, jumbo, |f| frames.push(f.to_vec()));
        bad = r.err();
    }
    (frames, bad)
}

fn smoke_asix_framing() -> TestResult {
    // The length, its complement above it.
    let sent = hw::wrap(&[7; 60], 512);
    kt_assert_eq!(sent.len(), 64);
    kt_assert_eq!(sent[..4], [60, 0, 0xc3, 0xff]);
    // A full packet is followed by an empty header.
    let full = hw::wrap(&[7; 508], 512);
    kt_assert_eq!(full.len(), 516);
    kt_assert_eq!(full[512..], [0, 0, 0xff, 0xff]);
    kt_assert_eq!(hw::bare(&[7; 60], 512).len(), 60);
    kt_assert_eq!(hw::bare(&[7; 512], 512).len(), 513);

    // Two frames in a transfer; the first is odd and padded.
    let mut two = hw::wrap(&[1; 61], 4096);
    two.push(0xee);
    two.extend(hw::wrap(&[2; 64], 4096));
    let (frames, bad) = unframe(&[&two], 1518, false);
    kt_assert_eq!((frames.len(), bad), (2, None));
    kt_assert_eq!((frames[0].len(), frames[1].len()), (61, 64));
    kt_assert!(frames[0].iter().all(|b| *b == 1) && frames[1].iter().all(|b| *b == 2));

    // The same cut anywhere a transfer can end.
    for cut in (2..two.len()).step_by(2) {
        let (frames, bad) = unframe(&[&two[..cut], &two[cut..]], 1518, false);
        kt_assert_eq!((frames.len(), bad), (2, None));
        kt_assert_eq!((frames[0].len(), frames[1].len()), (61, 64));
    }

    // A lost transfer in the middle of a frame: the next one starts anew.
    let long = hw::wrap(&[3; 1000], 4096);
    let mut after = hw::wrap(&[4; 700], 4096);
    after.extend(hw::wrap(&[5; 64], 4096));
    let (frames, bad) = unframe(&[&long[..512], &after], 1518, false);
    kt_assert_eq!((frames.len(), bad), (2, None));
    kt_assert_eq!(frames[0], vec![4; 700]);

    // Nonsense.
    let (frames, bad) = unframe(&[&[1, 2, 3, 4, 5, 6]], 1518, false);
    kt_assert_eq!((frames.len(), bad), (0, Some(BadTransfer::Header)));
    let (_, bad) = unframe(&[&hw::wrap(&[0; 1600], 4096)], 1518, false);
    kt_assert_eq!(bad, Some(BadTransfer::TooLong));
    let (frames, bad) = unframe(&[&hw::wrap(&[1; 61], 4096)], 1518, false);
    kt_assert_eq!((frames.len(), bad), (1, Some(BadTransfer::Length)));

    // The chip's flags above the length don't count, except where the length
    // is longer.
    let mut flagged = hw::wrap(&[6; 64], 4096);
    flagged[1] |= 0x80;
    kt_assert_eq!(unframe(&[&flagged], 1518, false).0.len(), 1);
    kt_assert_eq!(unframe(&[&flagged], 9000, true).0.len(), 0);
    let jumbo = hw::wrap(&[8; 5000], 65536);
    let (frames, bad) = unframe(&[&jumbo[..2048], &jumbo[2048..]], 9018, true);
    kt_assert_eq!((frames.len(), bad), (1, None));
    kt_assert_eq!(frames[0].len(), 5000);
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_framing);

fn smoke_asix_filter() -> TestResult {
    use hw::rx_ctl::{AM, AMALL, PRO};
    let group = [0x01, 0x00, 0x5e, 0, 0, 1];
    let mut f = Filter::default();
    kt_assert_eq!(hw::filter_program(&f), (0, None));
    f.multicast = vec![group];
    let (bits, hash) = hw::filter_program(&f);
    kt_assert_eq!(bits, AM);
    // The top six bits of the CRC pick one of 64.
    let ones: u32 = hash.iter().flatten().map(|b| b.count_ones()).sum();
    kt_assert_eq!(ones, 1);
    f.multicast = vec![group; hw::MAX_MCAST + 1];
    kt_assert_eq!(hw::filter_program(&f), (AMALL, None));
    f.multicast.clear();
    f.all_multicast = true;
    kt_assert_eq!(hw::filter_program(&f), (AMALL, None));
    f.promiscuous = true;
    kt_assert_eq!(hw::filter_program(&f), (PRO, None));
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_filter);

// ── the chips ─────────────────────────────────────────────────────────

fn smoke_asix_ax88772() -> TestResult {
    // The first of them has its own reset sequence.
    let a = Adapter::new(|s| s.chipcode = hw::CHIPCODE_AX88772);
    let chip = ok!(bound(&a, Family::Ax88772));
    kt_assert_eq!(chip.mac, [0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    kt_assert_eq!(a.with(|s| s.gpios.clone()), [0xb0]);
    kt_assert_eq!(a.with(|s| s.phy_select), Some(1));
    kt_assert_eq!(a.with(|s| s.resets.clone()), [0x40, 0x00, 0x28]);
    kt_assert_eq!(a.with(|s| (s.ipg, s.unknown)), ((0x1d, 0x12), 0));

    let a = Adapter::new(|s| {
        if let Some(phy) = s.phys.get_mut(&hw::EMBD_PHY_ADDR) {
            phy.id = 0x003b_1861;
            phy.mute = true;
        }
    });
    let mut chip = ok!(bound(&a, Family::Ax88772));
    let (resets, select) = a.with(|s| (s.resets.clone(), s.phy_select));
    kt_assert_eq!(resets, [0x60, 0x20, 0x00, 0x20]);
    kt_assert_eq!(select, Some(0x11));
    // The registers its reset doesn't restore, and off until it is opened.
    kt_assert_eq!(
        a.phy(|p| p.regs[0x14..0x17].to_vec()),
        [0x442c, 0x03c8, 0x4044]
    );
    kt_assert!(a.phy(|p| p.bmcr()) & mii::BMCR_PDOWN != 0);

    ok!(run(chip.open()));
    kt_assert_eq!(a.with(|s| (s.rx_ctl, s.medium)), (0x0088, 0x0306));
    kt_assert!(a.phy(|p| p.bmcr()) & mii::BMCR_PDOWN == 0);
    kt_assert!(!ok!(run(chip.check_link(None))).carrier);
    // It doesn't tell what the partner can, so its own state counts.
    a.phy(|p| p.plug(Some(LPA_ALL)));
    let link = ok!(run(chip.check_link(None)));
    kt_assert_eq!(link.speed_mbps, Some(100));
    kt_assert_eq!(link.duplex, Some(LinkDuplex::Full));
    kt_assert_eq!(a.with(|s| s.medium), 0x0306);
    // Unplugged, it is reset and negotiates anew.
    let restarts = a.phy(|p| p.restarts);
    a.phy(|p| p.plug(None));
    kt_assert!(!ok!(run(chip.check_link(None))).carrier);
    kt_assert_eq!(a.with(|s| s.medium), 0);
    kt_assert!(a.phy(|p| p.restarts) > restarts);

    ok!(run(chip.close()));
    kt_assert!(a.phy(|p| p.bmcr()) & mii::BMCR_PDOWN != 0);

    // A PHY outside: the one inside is switched off.
    let a = Adapter::new(|s| {
        s.chipcode = 0x20;
        s.phy_ids = [0xe0, 3];
        s.phys.insert(3, ModelPhy::new(0x0022_1550));
    });
    ok!(bound(&a, Family::Ax88772));
    kt_assert_eq!(
        a.with(|s| (s.phy_select, s.qct)),
        (Some(0x10), (0x8000, 0x8001))
    );
    kt_assert!(a.phy(|p| p.bmcr()) & mii::BMCR_PDOWN != 0);

    // No PHY at all, and no answer.
    let a = Adapter::new(|s| s.phys.clear());
    kt_assert_eq!(bound(&a, Family::Ax88772).err(), Some(AsixError::NoPhy));
    let a = Adapter::new(|s| s.gone = true);
    kt_assert_eq!(bound(&a, Family::Ax88772).err(), Some(AsixError::Gone));
    // An address of nobody's is replaced by one of ours.
    let a = Adapter::new(|s| s.node = [0xff; 6]);
    let chip = ok!(bound(&a, Family::Ax88772));
    kt_assert_eq!(chip.mac[0] & 3, 2);
    kt_assert_eq!(a.with(|s| s.node), chip.mac);
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_ax88772);

fn set(speed: u32, duplex: u8, autoneg: u8, advertising: u128) -> LinkKsettingsSet {
    LinkKsettingsSet {
        speed,
        duplex,
        port: 0,
        phy_address: 0,
        autoneg,
        mdio_support: 0,
        eth_tp_mdix: 0,
        eth_tp_mdix_ctrl: 0,
        supported: 0,
        advertising,
        lp_advertising: 0,
        legacy: false,
        lanes: 0,
    }
}

fn smoke_asix_phy() -> TestResult {
    let a = Adapter::new(|_| {});
    let mut chip = ok!(bound(&a, Family::Ax88772));
    a.phy(|p| p.plug(Some(LPA_ALL)));
    ok!(run(chip.open()));
    let link = ok!(run(chip.check_link(None)));
    kt_assert_eq!(link.speed_mbps, Some(100));
    // Both sides heed pause frames.
    kt_assert_eq!(a.with(|s| s.medium), 0x0336);
    let s = ok!(run(chip.settings()));
    kt_assert!(s.autoneg);
    kt_assert_eq!((s.speed_mbps, s.full_duplex), (Some(100), Some(true)));
    kt_assert!(s.supported & s.advertising & mode::PAUSE != 0);
    kt_assert!(s.lp_advertising & mode::AUTONEG != 0);
    kt_assert_eq!(a.phy(|p| p.regs[4]), 0x0de1);

    // A partner that can do less.
    a.phy(|p| p.plug(None));
    ok!(run(chip.check_link(None)));
    a.phy(|p| p.plug(Some(0x4021)));
    let link = ok!(run(chip.check_link(None)));
    kt_assert_eq!(link.speed_mbps, Some(10));
    kt_assert_eq!(link.duplex, Some(LinkDuplex::Half));
    kt_assert_eq!(a.with(|s| s.medium), 0x0104);

    // Forced, then negotiated with less on offer.
    ok!(run(chip.set_settings(&set(100, 1, 0, 0))));
    kt_assert_eq!(a.phy(|p| p.bmcr()), 0x2100);
    let link = ok!(run(chip.check_link(None)));
    kt_assert_eq!(
        (link.speed_mbps, link.duplex),
        (Some(100), Some(LinkDuplex::Full))
    );
    let refused = run(chip.set_settings(&set(100, 1, 1, 1 << 47)));
    kt_assert_eq!(refused, Err(AsixError::Invalid));
    kt_assert_eq!(
        run(chip.set_settings(&set(40, 1, 0, 0))),
        Err(AsixError::Invalid)
    );
    ok!(run(chip.set_settings(&set(0, 0, 1, mode::T10_FULL))));
    kt_assert_eq!(a.phy(|p| p.regs[4]), 0x0041);
    kt_assert!(a.phy(|p| p.bmcr()) & mii::BMCR_ANENABLE != 0);

    // Pause frames by hand.
    let pause = |autoneg, rx, tx| Pause { autoneg, rx, tx };
    kt_assert_eq!(chip.pause(), Ok(pause(true, false, false)));
    a.phy(|p| p.plug(Some(LPA_ALL)));
    ok!(run(chip.check_link(None)));
    ok!(run(chip.set_pause(pause(false, true, false))));
    kt_assert_eq!(a.with(|s| s.medium) & 0x30, hw::medium::RFC);
    kt_assert_eq!(a.phy(|p| p.regs[4]) & 0x0c00, 0x0c00);
    ok!(run(chip.set_pause(pause(false, false, true))));
    kt_assert_eq!(a.with(|s| s.medium) & 0x30, hw::medium::TFC);
    kt_assert_eq!(a.phy(|p| p.regs[4]) & 0x0c00, 0x0800);
    let restarts = a.phy(|p| p.restarts);
    ok!(run(chip.restart_link()));
    kt_assert_eq!(a.phy(|p| p.restarts), restarts + 1);
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_phy);

fn smoke_asix_t1l() -> TestResult {
    let a = Adapter::new(|s| {
        s.phy_ids = [0, 0x10];
        s.phy_status = hw::PHY_SELECT_EXTERNAL;
        s.phys.insert(0, ModelPhy::new(0x2000_0181));
    });
    let mut chip = ok!(bound(&a, Family::Ax88172a));
    ok!(run(chip.open()));
    let t1l = |f: &mut dyn FnMut(&mut ModelPhy)| a.phy_at(0, |p| f(p));
    // It offers its one mode and starts to negotiate.
    let mut offered = (0, 0);
    t1l(&mut |p| {
        let mmd = |r| p.mmd.get(&(7, r)).copied().unwrap_or(0);
        offered = (mmd(515), mmd(512));
    });
    kt_assert_eq!(offered, (0x4000, 0x1200));
    kt_assert!(!ok!(run(chip.check_link(None))).carrier);
    t1l(&mut |p| {
        p.regs[0x10] = 1;
        p.mmd.insert((7, 518), 0x4000);
    });
    let link = ok!(run(chip.check_link(None)));
    kt_assert_eq!(
        (link.speed_mbps, link.duplex),
        (Some(10), Some(LinkDuplex::Full))
    );
    kt_assert_eq!(a.with(|s| s.medium), 0x0106);
    let s = ok!(run(chip.settings()));
    kt_assert_eq!(s.supported & mode::T1L_FULL, mode::T1L_FULL);
    kt_assert_eq!(s.lp_advertising, mode::T1L_FULL | mode::AUTONEG);
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_t1l);

fn smoke_asix_ax88172() -> TestResult {
    let a = Adapter::new(|_| {});
    let mut chip = ok!(bound(&a, Family::Ax88172));
    kt_assert_eq!(a.with(|s| s.gpios.clone()), [0x13, 0x01, 0x03]);
    kt_assert_eq!(a.phy(|p| p.regs[4]), 0x05e1);
    a.phy(|p| p.plug(Some(0x41e1)));
    ok!(run(chip.open()));
    kt_assert_eq!(a.with(|s| (s.medium, s.rx_ctl)), (0x16, 0x8c));
    let link = ok!(run(chip.check_link(Some(true))));
    kt_assert_eq!(link.speed_mbps, Some(100));
    a.phy(|p| p.plug(Some(0x40a1)));
    kt_assert!(!ok!(run(chip.check_link(Some(false)))).carrier);
    let link = ok!(run(chip.check_link(Some(true))));
    kt_assert_eq!(
        (link.speed_mbps, link.duplex),
        (Some(100), Some(LinkDuplex::Half))
    );
    kt_assert_eq!(a.with(|s| s.medium), 0x14);

    ok!(run(chip.set_settings(&set(10, 1, 0, 0))));
    kt_assert_eq!(a.phy(|p| p.bmcr()), 0x0100);
    let s = ok!(run(chip.settings()));
    kt_assert!(!s.autoneg && s.supported & mode::T1000_FULL == 0);
    kt_assert_eq!((s.speed_mbps, s.full_duplex), (Some(10), Some(true)));
    kt_assert_eq!(run(chip.restart_link()), Err(AsixError::Invalid));
    kt_assert_eq!(chip.pause(), Err(AsixError::Unsupported));
    // It can't be told an address.
    let node = a.with(|s| s.node);
    ok!(run(chip.set_mac([2; 6])));
    kt_assert_eq!((a.with(|s| s.node), chip.mac), (node, [2; 6]));
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_ax88172);

fn smoke_asix_ax88178() -> TestResult {
    let a = Adapter::new(|s| {
        s.phy_ids = [0, 0x18];
        let mut phy = ModelPhy::new(0x0141_0cc2);
        phy.gigabit = true;
        phy.partner_gigabit = 0x0800;
        phy.regs[0x18] = 0x4100;
        s.phys.insert(0x18, phy);
        // A Marvell with its LED at 5, powered by the first GPIO.
        s.eeprom[0x17] = 0x0500;
    });
    let mut chip = ok!(bound(&a, Family::Ax88178));
    kt_assert_eq!(a.with(|s| s.resets.clone()), [0x00, 0x48]);
    ok!(run(chip.open()));
    let phy = |f: fn(&mut ModelPhy) -> u16| a.phy_at(0x18, f);
    kt_assert_eq!(a.with(|s| s.gpios.clone()), [0x8c, 0x3c, 0x1c, 0x3c]);
    kt_assert_eq!(phy(|p| p.regs[0x14]), 0x0082);
    kt_assert_eq!(phy(|p| p.regs[0x18]), 0x4101);
    kt_assert_eq!(phy(|p| p.regs[9]), 0x0200);
    kt_assert_eq!(a.with(|s| (s.medium, s.rx_ctl)), (0x0376, 0x0088));

    a.phy_at(0x18, |p| p.plug(Some(LPA_ALL)));
    let link = ok!(run(chip.check_link(Some(true))));
    kt_assert_eq!(link.speed_mbps, Some(1000));
    kt_assert_eq!(a.with(|s| s.medium), 0x037f);
    kt_assert_eq!(phy(|p| p.regs[0x19]), 0x03e0);
    // Longer frames come in longer transfers.
    ok!(run(chip.set_mtu(9000)));
    kt_assert_eq!(a.with(|s| (s.medium, s.rx_ctl)), (0x037f, 0x0388));
    ok!(run(chip.set_mtu(1500)));
    kt_assert_eq!(a.with(|s| (s.medium, s.rx_ctl)), (0x033f, 0x0088));
    let s = ok!(run(chip.settings()));
    kt_assert!(s.advertising & s.lp_advertising & mode::T1000_FULL != 0);

    // A Realtek, whose GPIOs are wired the other way.
    let a = Adapter::new(|s| {
        s.phy_ids = [0, 0x18];
        s.phys.insert(0x18, ModelPhy::new(0x001c_c912));
        s.eeprom[0x17] = 0x010c;
    });
    let mut chip = ok!(bound(&a, Family::Ax88178));
    ok!(run(chip.open()));
    kt_assert_eq!(a.with(|s| s.gpios.clone()), [0x8c, 0x04, 0x0c]);
    kt_assert_eq!(a.phy_at(0x18, |p| p.regs[1] & 0x0080), 0x0080);
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_ax88178);

fn smoke_asix_ax88172a() -> TestResult {
    let a = Adapter::new(|_| {});
    let mut chip = ok!(bound(&a, Family::Ax88172a));
    kt_assert!(!chip.has_phy());
    kt_assert_eq!(run(chip.settings()).err(), Some(AsixError::Gone));
    a.phy(|p| p.plug(Some(LPA_ALL)));
    a.with(|s| s.resets.clear());
    ok!(run(chip.open()));
    kt_assert_eq!(a.with(|s| s.resets.clone()), [0x40, 0x00, 0x20]);
    ok!(run(chip.check_link(None)));
    // Its MAC does not do pause frames, so none are offered.
    kt_assert_eq!(a.with(|s| s.medium), 0x0306);
    kt_assert_eq!(a.phy(|p| p.regs[4]) & 0x0c00, 0);
    ok!(run(chip.close()));
    ok!(run(chip.open()));
    kt_assert!(chip.has_phy());
    // Neither PHY is chosen.
    let a = Adapter::new(|s| s.phy_status = 0x08);
    let refused = bound(&a, Family::Ax88172a).err();
    kt_assert_eq!(refused, Some(AsixError::Unsupported));
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_ax88172a);

fn smoke_asix_eeprom() -> TestResult {
    let a = Adapter::new(|_| {});
    let chip = ok!(bound(&a, Family::Ax88772));
    let read = |at, len| run(chip.regs.read_eeprom(at, len));
    kt_assert_eq!(read(0, 4), Ok(vec![0x00, 0x40, 0x01, 0x40]));
    kt_assert_eq!(read(1, 2), Ok(vec![0x40, 0x01]));
    kt_assert_eq!(read(0x1ff, 1), Ok(vec![0x40]));
    kt_assert_eq!(read(0, 0x200).map(|b| b.len()), Ok(0x200));
    // Halves of words keep their other half.
    ok!(run(chip.regs.write_eeprom(3, &[1, 2, 3, 4])));
    let words = a.with(|s| s.eeprom[..5].to_vec());
    kt_assert_eq!(words, [0x4000, 0x0101, 0x0302, 0x4004, 0x4004]);
    ok!(run(chip.regs.write_eeprom(2, &[9])));
    kt_assert_eq!(a.with(|s| s.eeprom[1]), 0x0109);
    // Written off again.
    kt_assert!(run(chip.regs.write(hw::cmd::WRITE_EEPROM, 0, 0, &[])).is_err());

    // An adapter that keeps its address there.
    let mut model = by_family(Family::Ax88772);
    model.eeprom_mac = true;
    a.with(|s| s.eeprom[4..7].copy_from_slice(&[0x1202, 0x5634, 0x9a78]));
    let chip = ok!(run(Chip::bind(a.clone(), model)));
    kt_assert_eq!(chip.mac, [0x02, 0x12, 0x34, 0x56, 0x78, 0x9a]);
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_eeprom);

fn smoke_asix_sleep() -> TestResult {
    let a = Adapter::new(|_| {});
    let mut chip = ok!(bound(&a, Family::Ax88772));
    a.phy(|p| p.plug(Some(LPA_ALL)));
    ok!(run(chip.open()));
    ok!(run(chip.check_link(None)));
    ok!(run(chip.set_monitor(MONITOR_MAGIC)));
    kt_assert_eq!(run(chip.read_monitor()), Ok(MONITOR_MAGIC));
    ok!(run(chip.suspend()));
    // It has something to wait for, so the PHY stays on.
    kt_assert!(a.phy(|p| p.bmcr()) & mii::BMCR_PDOWN == 0);
    kt_assert_eq!(a.with(|s| (s.medium & hw::medium::RE, s.wakeup)), (0, true));
    // Its power was gone, and everything with it.
    a.with(|s| {
        (s.rx_ctl, s.medium, s.monitor) = (0, 0, 0);
        s.node = [0; 6];
    });
    ok!(run(chip.resume()));
    ok!(run(chip.check_link(None)));
    let now = a.with(|s| (s.rx_ctl, s.medium, s.monitor, s.wakeup));
    kt_assert_eq!(now, (0x0088, 0x0336, MONITOR_MAGIC, false));
    kt_assert_eq!(a.with(|s| s.node), chip.mac);

    // Closed, it stays closed, and quiet without a reason to wake.
    ok!(run(chip.set_monitor(0)));
    ok!(run(chip.close()));
    ok!(run(chip.suspend()));
    kt_assert!(!a.with(|s| s.wakeup));
    ok!(run(chip.resume()));
    kt_assert!(!ok!(run(chip.check_link(None))).carrier);
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_sleep);

// ── the interface ─────────────────────────────────────────────────────

/// An adapter with its interface and tasks.
struct Rig {
    a: Arc<Adapter>,
    port: TcbArc<Port>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.port.forget();
        // The tasks see it, and let go of the port.
        self.a.change(|_| {});
        let port = &self.port;
        wait(|| TcbArc::strong_count(port) == 1);
        PUMPED.store(false, Ordering::Release);
    }
}

/// Whether [`pump`] is to do anything, and whether the kernel has it.
static PUMPED: AtomicBool = AtomicBool::new(false);
static PUMP_IS_THERE: AtomicBool = AtomicBool::new(false);

/// What the running kernel does while somebody waits for an answer: the tasks
/// get on. The kernel that runs the tests leaves that to them.
fn pump() {
    if PUMPED.swap(false, Ordering::AcqRel) {
        narf_scheduler::poll_one_round_nested();
        PUMPED.store(true, Ordering::Release);
    }
}

/// Let the driver's tasks run until `done`.
fn wait(done: impl FnMut() -> bool) -> bool {
    wait_for(5_000, done)
}
fn wait_for(ms: u64, mut done: impl FnMut() -> bool) -> bool {
    let step = || {
        narf_scheduler::poll_one_round();
        done()
    };
    narf_scheduler::responsive_spin_until(step, Deadline::after_ms(ms))
}

impl Rig {
    fn new(family: Family, change: impl FnOnce(&mut model::State)) -> Option<Self> {
        let a = Adapter::new(change);
        let chip = bound(&a, family).ok()?;
        if !PUMP_IS_THERE.swap(true, Ordering::AcqRel) {
            narf_scheduler::sleep_pumps::register_nested_only(pump);
        }
        PUMPED.store(true, Ordering::Release);
        let port = publish_port(chip, None, String::from("model"));
        let r = Self { a, port };
        (wait(|| r.port.is_open()) && r.admin(true)).then_some(r)
    }
    /// Plug the cable in and wait for the link.
    fn link(&self, up: bool) -> bool {
        self.a.phy(|p| p.plug(up.then_some(LPA_ALL)));
        self.a.change(|s| s.status = Some(up));
        wait(|| self.port.link_up() == up)
    }
    fn stats(&self) -> iface::IfaceCounterSnapshot {
        iface::lookup(self.port.name())
            .expect("the interface is there until the rig goes")
            .stats
    }
    fn sent(&self) -> usize {
        self.a.with(|s| s.sent.len())
    }
    fn admin(&self, up: bool) -> bool {
        narf_net::stack::kernel_admin(self.port.name()).is_some_and(|h| h.set_link(up).is_ok())
    }
}

macro_rules! rig {
    ($family:expr, $change:expr) => {
        match Rig::new($family, $change) {
            Some(r) => r,
            None => return TestResult::Fail("asix: the interface did not come up"),
        }
    };
}

/// A frame for somebody else, which the stack drops after counting it.
fn frame(len: usize, mark: u8) -> Vec<u8> {
    let mut f = vec![mark; len];
    f[..12].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 2, 0, 0, 0, 0, 9]);
    f[12..14].copy_from_slice(&[0x88, 0xb5]);
    f
}

fn smoke_asix_traffic() -> TestResult {
    let r = rig!(Family::Ax88772, |_| {});
    let name = r.port.name();
    // Nothing goes out without a link.
    kt_assert!(iface::send_on(name, &frame(60, 1)).is_err());
    kt_assert!(r.link(true));
    let link = iface::lookup(name).map(|i| (i.link_up, i.speed_mbps));
    kt_assert_eq!(link, Some((true, Some(100))));

    kt_assert!(iface::send_on(name, &frame(60, 1)).is_ok());
    kt_assert!(iface::send_on(name, &frame(508, 2)).is_ok());
    kt_assert!(wait(|| r.sent() == 2));
    let sent = r.a.with(|s| core::mem::take(&mut s.sent));
    kt_assert_eq!(sent[0], hw::wrap(&frame(60, 1), 512));
    kt_assert_eq!(sent[1].len(), 516);

    let before = r.stats().rx_packets;
    let mut two = hw::wrap(&frame(60, 1), 4096);
    two.extend(hw::wrap(&frame(1514, 2), 4096));
    let rest = two.split_off(900);
    r.a.change(|s| s.incoming.extend([two, rest]));
    kt_assert!(wait(|| r.stats().rx_packets == before + 2));

    // What makes no sense is counted, and what follows is received.
    let errors = r.stats().rx_errs;
    r.a.change(|s| {
        s.incoming.push_back(vec![1, 2, 3, 4]);
        s.incoming.push_back(hw::wrap(&[0; 10], 4096));
        s.incoming.push_back(hw::wrap(&frame(60, 3), 4096));
    });
    kt_assert!(wait(|| r.stats().rx_packets == before + 3));
    kt_assert_eq!(r.stats().rx_errs, errors + 2);
    kt_assert_eq!(r.port.troubles.bad_transfers.load(Ordering::Relaxed), 1);

    // No link, no receiving.
    kt_assert!(r.link(false));
    kt_assert!(wait(|| r.a.with(|s| s.stops[Pipe::In as usize]) != 0));
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_traffic);

fn smoke_asix_full_queue() -> TestResult {
    let r = rig!(Family::Ax88772, |s| s.stuck = true);
    kt_assert!(r.link(true));
    let name = r.port.name();
    // 60 * 1518 / 1514 frames wait.
    let mut taken = 0;
    while iface::send_on(name, &frame(1514, taken as u8)).is_ok() && taken < 100 {
        taken += 1;
    }
    kt_assert_eq!(taken, 60);
    r.a.change(|s| s.stuck = false);
    kt_assert!(wait(|| r.sent() == 60));
    kt_assert!(wait(|| iface::send_on(name, &frame(60, 0)).is_ok()));
    let inside =
        r.a.with(|s| s.sent.iter().map(|t| t[20]).collect::<Vec<_>>());
    kt_assert!(inside
        .iter()
        .take(60)
        .eq((0..60u8).collect::<Vec<_>>().iter()));
    kt_assert!(wait(|| r.sent() == 61));

    // A device that never sends: they are given up.
    r.a.with(|s| s.stuck = true);
    let errors = r.stats().tx_errs;
    for _ in 0..3 {
        kt_assert!(iface::send_on(name, &frame(60, 0)).is_ok());
    }
    narf_net::watchdog::NetdevWatchdog::tx_timeout(&*r.port);
    kt_assert!(wait(|| r.stats().tx_errs == errors + 3));
    r.a.change(|s| s.stuck = false);
    kt_assert!(iface::send_on(name, &frame(60, 0)).is_ok());
    kt_assert!(wait(|| r.sent() == 62));
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_full_queue);

fn smoke_asix_troubles() -> TestResult {
    let r = rig!(Family::Ax88772, |_| {});
    kt_assert!(r.link(true));
    let name = r.port.name();
    // Halts are cleared, on either side.
    r.a.change(|s| s.failures[Pipe::In as usize].push_back(UsbError::Stall));
    kt_assert!(wait(|| r.port.troubles.halts.load(Ordering::Relaxed) == 1));
    let before = r.stats().rx_packets;
    r.a.change(|s| s.incoming.push_back(hw::wrap(&frame(60, 0), 4096)));
    kt_assert!(wait(|| r.stats().rx_packets == before + 1));
    r.a.with(|s| s.failures[Pipe::Out as usize].push_back(UsbError::Stall));
    kt_assert!(iface::send_on(name, &frame(60, 0)).is_ok());
    kt_assert!(wait(|| r.port.troubles.halts.load(Ordering::Relaxed) == 2));
    kt_assert_eq!((r.stats().tx_errs, r.sent()), (1, 0));
    kt_assert!(wait(|| iface::send_on(name, &frame(60, 0)).is_ok()));
    kt_assert!(wait(|| r.sent() == 1));

    // An overrun counts as one. After many errors the receiving pauses.
    r.a.change(|s| s.failures[Pipe::In as usize].push_back(UsbError::Babble));
    kt_assert!(wait(|| r.stats().rx_over_errors == 1));
    r.a.change(|s| {
        let many = core::iter::repeat_n(UsbError::Babble, 40);
        s.failures[Pipe::In as usize].extend(many);
    });
    let pauses = |r: &Rig| r.port.troubles.pauses.load(Ordering::Relaxed);
    kt_assert!(wait(|| pauses(&r) == 1));
    let before = r.stats().rx_packets;
    r.a.change(|s| s.incoming.push_back(hw::wrap(&frame(60, 0), 4096)));
    kt_assert!(wait(|| r.stats().rx_packets == before + 1));

    // A transfer that can't be taken back is taken back later, and the
    // endpoint goes on.
    r.a.with(|s| s.stubborn = 2);
    r.a.change(|s| s.failures[Pipe::In as usize].push_back(UsbError::TransactionError));
    kt_assert!(wait(|| r.a.with(|s| s.stubborn) == 0));
    r.a.change(|s| s.incoming.push_back(hw::wrap(&frame(60, 0), 4096)));
    kt_assert!(wait(|| r.stats().rx_packets == before + 2));

    // An interface that does not come up is tried again.
    kt_assert!(r.admin(true) && r.admin(false) && wait(|| !r.port.is_open()));
    r.a.with(|s| s.deaf = true);
    kt_assert!(r.admin(true));
    kt_assert!(!wait_for(50, || r.port.is_open()));
    r.a.with(|s| s.deaf = false);
    kt_assert!(wait(|| r.port.is_open()) && r.link(true));
    r.a.change(|s| s.incoming.push_back(hw::wrap(&frame(60, 0), 4096)));
    kt_assert!(wait(|| r.stats().rx_packets == before + 3));
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_troubles);

fn smoke_asix_administration() -> TestResult {
    let r = rig!(Family::Ax88772, |_| {});
    kt_assert!(r.link(true));
    let port = &*r.port;
    let config = |mac, mtu| DeviceConfig {
        mac,
        mtu,
        promiscuous: false,
        all_multicast: false,
        addresses: Vec::new(),
    };
    let mac = port.station_address();
    kt_assert_eq!(port.configure(&config([2; 6], 1500)), Err(16));
    // 1010 bytes and the header are two packets.
    kt_assert_eq!(port.configure(&config(mac, 1010)), Err(33));
    kt_assert_eq!(port.configure(&config(mac, 1501)), Err(22));
    kt_assert!(port.configure(&config(mac, 1400)).is_ok());
    kt_assert!(iface::send_on(port.name(), &frame(1500, 0)).is_err());

    let mut c = config(mac, 1500);
    let addr = |addr, unicast| HwAddr {
        addr,
        unicast,
        refcount: 1,
    };
    c.addresses = vec![addr([1, 0, 0x5e, 0, 0, 1], false)];
    kt_assert!(port.configure(&c).is_ok());
    kt_assert!(wait(|| r
        .a
        .with(|s| s.rx_ctl == 0x0098 && s.hash.is_some())));
    // Another address of its own is only found among everything.
    c.addresses.push(addr([2, 0, 0, 0, 0, 7], true));
    kt_assert!(port.configure(&c).is_ok());
    kt_assert!(wait(|| r.a.with(|s| s.rx_ctl) == 0x0089));

    // The stack has it down until told otherwise, the driver up.
    kt_assert!(r.admin(true));
    kt_assert!(r.admin(false));
    kt_assert!(wait(|| !port.is_open() && !port.link_up()));
    kt_assert!(wait(|| r.a.phy(|p| p.bmcr()) & mii::BMCR_PDOWN != 0));
    kt_assert!(iface::send_on(port.name(), &frame(60, 0)).is_err());
    kt_assert_eq!(port.configure(&config([3; 6], 1500)), Err(99));
    kt_assert!(port.configure(&config([2; 6], 1500)).is_ok());
    kt_assert!(r.admin(true));
    kt_assert!(wait(|| port.link_up()));
    kt_assert_eq!(r.a.with(|s| (s.node, s.rx_ctl)), ([2; 6], 0x0088));
    kt_assert_eq!(port.permanent_mac(), Ok(mac));

    let gone = String::from(port.name());
    drop(r);
    kt_assert!(iface::lookup(&gone).is_none());
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_administration);

fn smoke_asix_ethtool() -> TestResult {
    let r = rig!(Family::Ax88772, |_| {});
    let nic: &dyn NicControl = &*r.port;
    // Without a link a frame can't come round.
    let tests = ok!(nic.diagnostics(true));
    kt_assert!(!tests[0].passed && tests[1].passed && !tests[3].passed);
    kt_assert!(r.link(true));
    let s = ok!(nic.link_ksettings());
    kt_assert_eq!((s.autoneg, s.speed_mbps), (true, Some(100)));
    kt_assert!(nic.set_link_ksettings(&set(10, 0, 0, 0)).is_ok());
    kt_assert!(wait(|| {
        let link = iface::lookup(r.port.name());
        link.is_some_and(|l| l.speed_mbps == Some(10))
    }));
    let bad = set(11, 0, 0, 0);
    kt_assert_eq!(nic.set_link_ksettings(&bad), Err(22));
    kt_assert!(nic.set_link_ksettings(&set(0, 0, 1, 0xf)).is_ok());
    kt_assert!(nic.restart_link().is_ok());

    let wol = |wolopts| WolInfo {
        supported: 0,
        wolopts,
        sopass: [0; 6],
    };
    kt_assert_eq!(nic.wol().map(|w| (w.supported, w.wolopts)), Ok((0x21, 0)));
    kt_assert!(nic.set_wol(wol(0x20)).is_ok());
    kt_assert_eq!(nic.wol().map(|w| w.wolopts), Ok(0x20));
    kt_assert_eq!(nic.set_wol(wol(0x02)), Err(22));
    kt_assert!(nic.set_wol(wol(0x21)).is_ok());
    kt_assert_eq!(r.a.with(|s| s.monitor), MONITOR_LINK | MONITOR_MAGIC);

    kt_assert_eq!(nic.nvm_info(), Ok((0x200, 0xdead_beef)));
    kt_assert_eq!(nic.nvm(2, 2), Ok(vec![0x01, 0x40]));
    kt_assert_eq!(nic.nvm(0x1ff, 2), Err(22));
    kt_assert_eq!(nic.nvm(0, 0), Err(22));
    kt_assert_eq!(nic.set_nvm(0, 2, &[1]), Err(22));
    kt_assert!(nic.set_nvm(0xdead_beef, 2, &[1]).is_ok());
    kt_assert_eq!(nic.nvm(2, 2), Ok(vec![0x01, 0x40]));

    let pause = Pause {
        autoneg: false,
        rx: true,
        tx: true,
    };
    kt_assert!(nic.set_pauseparam(pause).is_ok());
    kt_assert_eq!(nic.pauseparam(), Ok(pause));

    // Through the PHY and back, all of it.
    kt_assert!(wait(|| r.port.link_up()));
    let tests = ok!(nic.diagnostics(true));
    kt_assert_eq!(tests.len(), 7);
    kt_assert!(tests.iter().all(|t| t.passed));
    kt_assert!(ok!(nic.diagnostics(false)).iter().all(|t| !t.passed));
    kt_assert_eq!(r.a.phy(|p| p.bmcr()) & mii::BMCR_LOOPBACK, 0);

    // Requests don't hang on a device that is gone.
    r.a.change(|s| s.gone = true);
    kt_assert_eq!(nic.link_ksettings().map(|_| ()), Ok(()));
    kt_assert_eq!(nic.restart_link(), Err(19));
    r.port.forget();
    kt_assert_eq!(nic.restart_link(), Err(19));

    // The others have less to offer.
    let r = rig!(Family::Ax88172, |_| {});
    kt_assert_eq!(r.port.pauseparam(), Err(95));
    kt_assert_eq!(r.port.diagnostics(true).map(|_| ()), Err(95));
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_ethtool);

fn smoke_asix_other_families() -> TestResult {
    // The first chip has no headers.
    let r = rig!(Family::Ax88172, |_| {});
    kt_assert!(r.link(true));
    kt_assert!(iface::send_on(r.port.name(), &frame(512, 1)).is_ok());
    kt_assert!(wait(|| r.sent() == 1));
    kt_assert_eq!(r.a.with(|s| s.sent[0].len()), 513);
    let before = r.stats().rx_packets;
    r.a.change(|s| s.incoming.push_back(frame(60, 1)));
    kt_assert!(wait(|| r.stats().rx_packets == before + 1));
    drop(r);

    // Without a status endpoint the PHY is asked.
    let gigabit = |s: &mut model::State| {
        s.has_status = false;
        s.phy_ids = [0, 0x10];
        if let Some(phy) = s.phys.get_mut(&0x10) {
            phy.gigabit = true;
            phy.partner_gigabit = 0x0800;
            phy.partner = Some(LPA_ALL);
        }
    };
    let r = rig!(Family::Ax88178, gigabit);
    kt_assert!(wait(|| r.port.link_up()));
    let config = |mtu| DeviceConfig {
        mac: r.port.station_address(),
        mtu,
        promiscuous: false,
        all_multicast: false,
        addresses: Vec::new(),
    };
    kt_assert_eq!(r.port.configure(&config(16367)), Err(22));
    kt_assert_eq!(r.port.configure(&config(2030)), Err(33));
    kt_assert!(r.port.configure(&config(5000)).is_ok());
    kt_assert!(wait(|| r.a.with(|s| s.rx_ctl) == 0x0288));
    // Once a transfer has ended, the next is as long as the frames may be.
    let before = r.stats().rx_packets;
    r.a.change(|s| s.incoming.push_back(hw::wrap(&frame(60, 0), 65536)));
    kt_assert!(wait(|| r.stats().rx_packets == before + 1));
    r.a.change(|s| s.incoming.push_back(hw::wrap(&frame(5014, 0), 65536)));
    kt_assert!(wait(|| r.stats().rx_packets == before + 2));
    kt_assert!(iface::send_on(r.port.name(), &frame(5014, 0)).is_ok());
    kt_assert!(wait(|| r.sent() == 1));
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_other_families);

fn smoke_asix_suspend() -> TestResult {
    static STEP: AtomicU32 = AtomicU32::new(0);
    STEP.store(0, Ordering::Release);
    let r = rig!(Family::Ax88772, |_| {});
    kt_assert!(r.link(true));
    // The stack may have joined groups of its own once there was a link.
    let Some(dev) = iface::lookup(r.port.name()) else {
        return TestResult::Fail("asix: the interface is gone");
    };
    let group = [1, 0, 0x5e, 0, 0, 1];
    // Busy while the stack sets the interface up.
    let join = || iface::dev_hw_addr_add(dev.net_ns_id, dev.ifindex, group, false).is_ok();
    kt_assert!(wait(join));
    kt_assert!(wait(|| r.a.with(|s| s.rx_ctl) == 0x0098));
    let port = r.port.clone();
    narf_scheduler::spawn(async move {
        let _ = port.prepare_suspend().await;
        STEP.store(1, Ordering::Release);
    });
    kt_assert!(wait(|| STEP.load(Ordering::Acquire) == 1));
    // Nothing moves, and what is asked of the interface waits.
    kt_assert!(!r.port.device_present() && !r.port.link_up());
    kt_assert_eq!(r.a.with(|s| s.medium) & hw::medium::RE, 0);
    r.a.change(|s| s.incoming.push_back(hw::wrap(&frame(60, 0), 4096)));
    let before = r.stats().rx_packets;
    r.a.with(|s| (s.rx_ctl, s.medium, s.hash) = (0, 0, None));
    let port = r.port.clone();
    narf_scheduler::spawn(async move {
        let _ = port.resume_from_suspend().await;
        STEP.store(2, Ordering::Release);
    });
    kt_assert!(wait(|| STEP.load(Ordering::Acquire) == 2));
    kt_assert!(wait(|| r.port.link_up()));
    // The filter for the groups is back too.
    kt_assert_eq!(r.a.with(|s| (s.rx_ctl, s.hash.is_some())), (0x0098, true));
    kt_assert!(wait(|| r.stats().rx_packets == before + 1));
    TestResult::Pass
}
kernel_test_in!("drivers/usb/asix", smoke_asix_suspend);

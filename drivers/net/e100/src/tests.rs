// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Expected values follow Linux v6.8 drivers/net/ethernet/intel/e100.c.
// Linux kernel credits: see LICENSES.md.

//! e100 smokes: the encoders, and a live QEMU `i8255x` when there is one.

use core::fmt::Write as _;
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};
use narf_net::nic::{NicControl, LINK_100_FULL, LINK_10_HALF};
use narf_scheduler::responsive_spin_until;
use narf_time::Deadline;

use crate::chip::mii;
use crate::hw::{self, cb, eeprom, Config, Dump, Loopback, Mac};
use crate::netdev::{self, Port};

fn smoke_e100_mac_generations() -> TestResult {
    // An ICH function's own revision says nothing about its MAC.
    kt_assert_eq!(Mac::new(0x42, true), Mac::D101M);
    kt_assert_eq!(Mac::new(0x0D, false), Mac(13));
    kt_assert_eq!(Mac::new(0xFF, false), Mac::D100_A);
    kt_assert_eq!(Mac::D100_C.dump_complete_at(), 64);
    kt_assert_eq!(Mac(5).dump_complete_at(), 76);
    kt_assert_eq!(Mac::D101M.dump_complete_at(), 80);
    kt_assert_eq!(Mac::D101M.ucode(true), None);
    kt_assert_eq!(
        Mac::D102_F.ucode(false),
        Some(("e100/d102e_ucode.bin", true))
    );
    kt_assert_eq!(Mac::D102.ucode(false), None);
    let mut ids = hw::DEVICES.to_vec();
    ids.dedup_by_key(|(id, _)| *id);
    kt_assert_eq!(ids.len(), 42);
    TestResult::Pass
}
kernel_test_in!("drivers/net/e100", smoke_e100_mac_generations);

const BASE: Config = Config {
    mac: Mac::D101M,
    mii: true,
    adaptive_ifs: 0,
    force_full_duplex: false,
    promiscuous: false,
    all_multicast: false,
    loopback: Loopback::None,
};

/// The bytes `e100_configure` logs on a running 82559, and how each option
/// and generation differs from them.
fn smoke_e100_config_block() -> TestResult {
    let c = BASE.encode();
    kt_assert_eq!(
        c[..24],
        [
            0x16, 0x08, 0x00, 0x01, 0x00, 0x00, 0x26, 0x07, 0x01, 0x00, 0x2E, 0x00, 0x60, 0x00,
            0xF2, 0x48, 0x00, 0x40, 0xFA, 0x86, 0x3F, 0x05, 0x00, 0x00
        ]
    );
    let old = Config {
        mac: Mac::D100_C,
        mii: false,
        ..BASE
    }
    .encode();
    kt_assert_eq!(
        (old[3], old[6], old[8], old[18], old[19]),
        (0, 0x32, 0, 0xF2, 0x82)
    );
    let d101 = Config {
        mac: Mac::D101_A4,
        ..BASE
    }
    .encode();
    kt_assert_eq!(d101[6], 0x02);
    let d102 = Config {
        mac: Mac::D102_10,
        ..BASE
    }
    .encode();
    kt_assert_eq!((d102[0], d102[22]), (0x20, 0x01));
    let open = Config {
        promiscuous: true,
        all_multicast: true,
        force_full_duplex: true,
        adaptive_ifs: 15,
        ..BASE
    }
    .encode();
    kt_assert_eq!(
        (open[2], open[6], open[7], open[15], open[19], open[21]),
        (15, 0xA6, 0x06, 0x49, 0xC6, 0x0D)
    );
    let turned = Config {
        loopback: Loopback::Phy,
        ..BASE
    }
    .encode();
    kt_assert_eq!((turned[10], turned[15]), (0xEE, 0x49));
    TestResult::Pass
}
kernel_test_in!("drivers/net/e100", smoke_e100_config_block);

fn smoke_e100_transmit_block() -> TestResult {
    let b = hw::tcb(0x1234_0040, 0x0055_AA00, 1514, 0xE0);
    // The descriptor list is inside the block, after its 16 byte head.
    kt_assert_eq!(b[..4], 0x1234_0050u32.to_le_bytes());
    kt_assert_eq!(b[4..8], [0, 0, 0xE0, 1]);
    kt_assert_eq!(b[8..12], 0x0055_AA00u32.to_le_bytes());
    kt_assert_eq!(b[12..], [0xEA, 0x05, 0, 0]);
    kt_assert_eq!(cb::TBD, cb::BODY + 8);
    TestResult::Pass
}
kernel_test_in!("drivers/net/e100", smoke_e100_transmit_block);

fn smoke_e100_microcode_patch() -> TestResult {
    let mut image = alloc::vec![0x11u8; hw::UCODE_WORDS * 4 + 3];
    let at = image.len() - 3;
    image[at..].copy_from_slice(&[70, 71, 133]);
    let Some(code) = hw::patch_ucode(&image) else {
        return TestResult::Fail("e100: microcode image refused");
    };
    kt_assert_eq!(code[280..288], [0x00, 0x06, 0x11, 0x11, 6, 0, 0x11, 0x11]);
    kt_assert_eq!(code[532..536], [0xFF, 0xFF, 0x11, 0x11]);
    // An offset outside the code, and an image of another size.
    image[at] = 134;
    kt_assert!(hw::patch_ucode(&image).is_none());
    kt_assert!(hw::patch_ucode(&image[1..]).is_none());
    kt_assert!(hw::patch_ucode(&[]).is_none());
    TestResult::Pass
}
kernel_test_in!("drivers/net/e100", smoke_e100_microcode_patch);

fn smoke_e100_counters() -> TestResult {
    let mut b = [0u8; hw::DUMP_BYTES];
    for (i, w) in b.chunks_exact_mut(4).enumerate() {
        w.copy_from_slice(&(i as u32 + 0x1_0001).to_le_bytes());
    }
    let new = Dump::decode(&b, Mac::D101M);
    kt_assert_eq!((new.tx_good, new.rx_short), (0x1_0001, 0x1_0010));
    kt_assert_eq!((new.tx_pause, new.rx_fc_unsupported), (0x1_0011, 0x1_0013));
    kt_assert_eq!((new.tx_tco, new.rx_tco), (0x14, 1));
    // An 82557 ends its dump before the flow control counters.
    let old = Dump::decode(&b, Mac::D100_C);
    kt_assert_eq!((old.rx_short, old.tx_pause, old.tx_tco), (0x1_0010, 0, 0));
    TestResult::Pass
}
kernel_test_in!("drivers/net/e100", smoke_e100_counters);

fn smoke_e100_adaptive_ifs() -> TestResult {
    // Busy and colliding: more spacing, up to 60.
    kt_assert_eq!(hw::adapt_ifs(0, 3200, 101, 100), 5);
    kt_assert_eq!(hw::adapt_ifs(60, 3200, 101, 100), 60);
    // Busy without trouble: as it is. Idle: back down.
    kt_assert_eq!(hw::adapt_ifs(20, 3200, 100, 100), 20);
    kt_assert_eq!(hw::adapt_ifs(20, 10, 0, 100), 15);
    kt_assert_eq!(hw::adapt_ifs(0, 10, 0, 100), 0);
    kt_assert_eq!(hw::adapt_ifs(0, 200, 50, 10), 5);
    TestResult::Pass
}
kernel_test_in!("drivers/net/e100", smoke_e100_adaptive_ifs);

fn smoke_e100_eeprom_image() -> TestResult {
    let mut words = [0u16; 64];
    words[0] = 0x1100;
    words[eeprom::PHY_IFACE] = 0x4701;
    let sum = words.iter().fold(0u16, |s, w| s.wrapping_add(*w));
    words[63] = eeprom::SUM.wrapping_sub(sum);
    kt_assert!(eeprom::valid(&words));
    kt_assert!(!eeprom::without_mii(&words));
    words[1] ^= 1;
    kt_assert!(!eeprom::valid(&words));
    kt_assert!(!eeprom::valid(&[]));
    words[eeprom::PHY_IFACE] = 0x0300;
    kt_assert!(eeprom::without_mii(&words));
    TestResult::Pass
}
kernel_test_in!("drivers/net/e100", smoke_e100_eeprom_image);

fn smoke_e100_advertisement() -> TestResult {
    kt_assert_eq!(netdev::advertise_of(0xF), mii::ADVERTISE_ALL);
    kt_assert_eq!(netdev::modes_of(mii::ADVERTISE_ALL | 1), 0xF);
    kt_assert_eq!(netdev::advertise_of(LINK_10_HALF), mii::ADVERTISE_10HALF);
    kt_assert_eq!(netdev::modes_of(mii::ADVERTISE_100FULL), LINK_100_FULL);
    TestResult::Pass
}
kernel_test_in!("drivers/net/e100", smoke_e100_advertisement);

// ── live ──────────────────────────────────────────────────────────

fn live() -> Option<TcbArc<Port>> {
    netdev::ports().first().cloned()
}

const NO_DEVICE: TestResult = TestResult::Skip("no 8255x (QEMU -device i82559a)");

/// The receive task runs on the CPU that takes the interrupt, which under
/// the test runner may be one that runs no tasks: poll here too.
fn settle(mut cond: impl FnMut() -> bool) -> bool {
    let step = || {
        while netdev::drain() {}
        cond()
    };
    responsive_spin_until(step, Deadline::after_ms(3_000))
}

fn smoke_e100_claim_excludes() -> TestResult {
    kt_assert!(crate::dev::__claim_excludes_for_test());
    TestResult::Pass
}
kernel_test_in!("drivers/net/e100", smoke_e100_claim_excludes);

/// Ask QEMU's user network (10.0.2.2) for its address and wait for frames to
/// come back.
fn ping(p: &Port, rounds: usize) -> bool {
    let mac = p.dev.station_address();
    let mut arp = [0u8; 60];
    arp[..6].fill(0xFF);
    arp[6..12].copy_from_slice(&mac);
    arp[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
    arp[22..28].copy_from_slice(&mac);
    arp[28..32].copy_from_slice(&[10, 0, 2, 15]);
    arp[38..42].copy_from_slice(&[10, 0, 2, 2]);
    let before = p.dev.totals();
    for _ in 0..rounds {
        if p.dev.transmit(&arp).is_err() {
            narf_console::write_str("e100: no room to send\n");
            return false;
        }
    }
    // The kernel's own network stack may be sending too.
    let n = rounds as u64;
    let done = settle(|| {
        let t = p.dev.totals();
        t.rx_packets >= before.rx_packets + n && t.tx_packets >= before.tx_packets + n
    });
    if !done {
        let _ = writeln!(
            narf_console::Writer,
            "e100: {n} rounds, from {before:?} to {:?}",
            p.dev.totals()
        );
    }
    done
}

/// `stat_ack_frame_rx`, as `Chip::scb_word` has it.
const FRAME_RX: u32 = 0x40 << 8;

/// Frames go out and come back through more rounds than either ring has
/// entries, and the device interrupts for them.
fn smoke_e100_live_traffic() -> TestResult {
    let Some(p) = live() else { return NO_DEVICE };
    kt_assert!(eeprom::valid(&p.dev.eeprom()));
    let Some(vector) = p.dev.vector() else {
        return TestResult::Fail("e100: no interrupt");
    };
    kt_assert!(settle(|| {
        let _ = p.dev.service();
        p.dev.link_sample().carrier
    }));
    for _ in 0..12 {
        kt_assert!(ping(&p, 32));
    }
    kt_assert!(ping(&p, 1));
    // The runner masks interrupts on this CPU, which may be the one the line
    // is routed to. It runs no timer either: spin, do not halt.
    let masked = !narf_arch::interrupts_enabled();
    // SAFETY: a test in process context, with no lock held.
    unsafe { narf_arch::enable_interrupts() };
    // Only the handler acknowledges that a frame came. The number of
    // interrupts need not grow: one that was counted before the frame may be
    // the one to do it. It masks the device after that, hence the unmasking.
    let taken = settle(|| {
        p.dev.unmask();
        p.dev.chip.scb_word() & FRAME_RX == 0
    });
    if masked {
        // SAFETY: back to how the runner had it.
        unsafe { narf_arch::disable_interrupts() };
    }
    kt_assert!(taken);
    kt_assert!(narf_interrupts::dispatch::fire_count(vector) != 0);
    kt_assert!(p.dev.transmit(&[0; 1519]).is_err());
    kt_assert!(p.dev.transmit(&[]).is_err());
    kt_assert!(!p.dev.transmit_stuck(u64::MAX, u64::MAX - 1));
    TestResult::Pass
}
kernel_test_in!("drivers/net/e100", smoke_e100_live_traffic);

/// What `ethtool` reads is there and agrees with itself.
fn smoke_e100_live_ethtool() -> TestResult {
    let Some(p) = live() else { return NO_DEVICE };
    let nic: &dyn NicControl = &*p;
    let regs = nic.registers();
    kt_assert_eq!(regs.map(|r| r.len() as u32 * 4), nic.registers_len());
    let Ok((_, len)) = nic.nvm_info() else {
        return TestResult::Fail("e100: no EEPROM");
    };
    let Ok(image) = nic.nvm(0, len) else {
        return TestResult::Fail("e100: EEPROM not readable");
    };
    kt_assert_eq!(image[..6], p.dev.permanent_mac);
    kt_assert_eq!(nic.nvm(len - 1, 2), Err(22));
    kt_assert_eq!(nic.set_nvm(0, 0, &[0]), Err(22));
    // Writing the words that are there leaves the image as it is.
    kt_assert_eq!(nic.set_nvm(0x1234, 0, &image[..6]), Ok(()));
    kt_assert!(eeprom::valid(&p.dev.eeprom()));
    let Ok(ks) = nic.link_ksettings() else {
        return TestResult::Fail("e100: no link settings");
    };
    kt_assert!(ks.autoneg && ks.supported & 0xF == 0xF);
    kt_assert_eq!(nic.statistics().map(|s| s.len()), Ok(31));
    kt_assert_eq!(nic.restart_link(), Ok(()));
    TestResult::Pass
}
kernel_test_in!("drivers/net/e100", smoke_e100_live_ethtool);

/// A reset, a failed restart, the offline self-test and a suspend each leave
/// a working interface.
fn smoke_e100_live_restart() -> TestResult {
    let Some(p) = live() else { return NO_DEVICE };
    let up = || {
        settle(|| {
            let _ = p.dev.service();
            p.dev.link_sample().carrier
        })
    };
    p.dev.recover();
    kt_assert!(up() && ping(&p, 40));
    // A restart that failed is made good by the periodic service.
    kt_assert_eq!(p.dev.__fail_restart_for_test(), Ok(()));
    kt_assert!(!p.dev.is_up());
    kt_assert!(up() && ping(&p, 40));
    // QEMU has no loopback; the self-test is what it can pass.
    kt_assert!(matches!(p.dev.diagnose(), Ok([true, ..])));
    kt_assert!(up() && ping(&p, 40));
    kt_assert_eq!(p.dev.suspend(), Ok(()));
    // But a suspended device stays down.
    kt_assert!(p.dev.service().is_none());
    kt_assert!(!p.dev.is_up() && p.dev.transmit(&[0; 60]).is_err());
    kt_assert_eq!(p.dev.resume(), Ok(()));
    kt_assert!(up() && ping(&p, 40));
    TestResult::Pass
}
kernel_test_in!("drivers/net/e100", smoke_e100_live_restart);

/// Filters change under a running interface.
fn smoke_e100_live_filters() -> TestResult {
    use crate::dev::Filter;
    let Some(p) = live() else { return NO_DEVICE };
    let own = p.dev.station_address();
    let other = [0x52, 0x54, 0x00, 0xE1, 0x00, 0x01];
    p.dev.set_filter(Filter {
        mac: other,
        multicast: (0..70).map(|i| [1, 0, 0x5E, 0, 0, i]).collect(),
        ..Filter::default()
    });
    let moved = ping(&p, 4);
    p.dev.set_filter(Filter {
        mac: own,
        ..Filter::default()
    });
    kt_assert!(moved);
    kt_assert!(ping(&p, 4));
    TestResult::Pass
}
kernel_test_in!("drivers/net/e100", smoke_e100_live_filters);

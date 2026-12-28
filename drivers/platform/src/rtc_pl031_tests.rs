// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The PL031 alarm: the AMBA id read and match, the devicetree decode
//! (`reg` translation, the SPI, the bus id), the alarm through the RTC
//! class core against a register model, and QEMU `virt`'s PL031 raising
//! its interrupt.

use alloc::sync::Arc;
use narf_lib::tcb_arena::TcbArc;
use core::sync::atomic::{AtomicI64, Ordering};

use narf_bus::of_cpu::FdtBuilder;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_time::rtc::pl031::regs::{RTCIMSC, RTCLR, RTCMR, RTCRIS};

use super::*;

/// A 4 KiB PL031 register file: MIS reads RIS & IMSC, ICR clears RIS.
struct Model {
    regs: IrqSafeSpinLock<[u32; 1024]>,
}

impl Model {
    fn new(dr: u32) -> Arc<Self> {
        let m = Arc::new(Self {
            regs: IrqSafeSpinLock::new([0; 1024]),
        });
        m.set(RTCDR, dr);
        m
    }

    fn get(&self, off: usize) -> u32 {
        self.regs.lock()[off / 4]
    }

    fn set(&self, off: usize, val: u32) {
        self.regs.lock()[off / 4] = val;
    }

    /// PeriphID0..3 / CellID0..3 at the end of the window.
    fn ids(&self, pid: u32, cid: u32) {
        for i in 0..4 {
            self.set(0xfe0 + 4 * i, (pid >> (8 * i)) & 0xff);
            self.set(0xff0 + 4 * i, (cid >> (8 * i)) & 0xff);
        }
    }
}

struct Shared(Arc<Model>);

impl Pl031Io for Shared {
    fn read(&self, off: usize) -> u32 {
        match off {
            RTCMIS => self.0.get(RTCRIS) & self.0.get(RTCIMSC),
            _ => self.0.get(off),
        }
    }

    fn write(&self, off: usize, val: u32) {
        match off {
            RTCICR => self.0.set(RTCRIS, self.0.get(RTCRIS) & !val),
            // RTCLR loads the counter: RTCDR takes the written value.
            RTCLR => {
                self.0.set(RTCLR, val);
                self.0.set(RTCDR, val);
            }
            _ => self.0.set(off, val),
        }
    }
}

fn smoke_pl031_periphid_and_id_table() -> TestResult {
    let m = Model::new(0);
    m.ids(0x0004_1031, AMBA_CID);
    let io = Shared(m.clone());
    if read_periphid(&io, 0x1000) != 0x0004_1031 {
        return TestResult::Fail("PeriphID0..3 not assembled from the low bytes");
    }
    // A short window has no id registers; a wrong CellID is no PrimeCell.
    if read_periphid(&io, 0x10) != 0 {
        return TestResult::Fail("window under 0x20 bytes must read no id");
    }
    m.ids(0x0004_1031, 0xb105_f00e);
    if read_periphid(&io, 0x1000) != 0 {
        return TestResult::Fail("id without AMBA_CID must be 0");
    }
    // `pl031_ids`: the ARM part at any revision, the ST parts recognised.
    let cases = [
        (0x0004_1031, Some(Variant::Arm)),
        (0x0014_1031, Some(Variant::Arm)),
        (0x0034_1031, Some(Variant::Arm)),
        (0x0018_0031, Some(Variant::St)),
        (0x0028_0031, Some(Variant::St)),
        (0x0004_1030, None),
        (0x0000_0000, None),
    ];
    for (pid, want) in cases {
        if match_periphid(pid) != want {
            return TestResult::Fail("amba_lookup against pl031_ids");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/rtc_pl031",
    smoke_pl031_periphid_and_id_table
);

/// QEMU `virt`'s layout: the PL031 at the root, SPI 2 level-high.
fn virt_blob() -> alloc::vec::Vec<u8> {
    let mut b = FdtBuilder::new();
    b.cells("#address-cells", &[2])
        .cells("#size-cells", &[2])
        .cells("interrupt-parent", &[1]);
    b.begin("intc@8000000")
        .string("compatible", "arm,gic-v3")
        .prop("interrupt-controller", &[])
        .cells("#interrupt-cells", &[3])
        .cells("reg", &[0, 0x0800_0000, 0, 0x10000])
        .cells("phandle", &[1])
        .end();
    b.begin("pl031@9010000")
        .prop("compatible", b"arm,pl031\0arm,primecell\0")
        .cells("reg", &[0, 0x0901_0000, 0, 0x1000])
        .cells("interrupts", &[0, 2, 4])
        .string("clock-names", "apb_pclk")
        .end();
    b.finish()
}

/// A PL031 behind a translating bus, a disabled one, and one behind a bus
/// without `ranges`.
fn soc_blob() -> alloc::vec::Vec<u8> {
    let mut b = FdtBuilder::new();
    b.cells("#address-cells", &[2])
        .cells("#size-cells", &[2])
        .cells("interrupt-parent", &[1]);
    b.begin("interrupt-controller@2f000000")
        .string("compatible", "arm,gic-400")
        .prop("interrupt-controller", &[])
        .cells("#interrupt-cells", &[3])
        .cells("phandle", &[1])
        .end();
    b.begin("bus@8000000")
        .string("compatible", "simple-bus")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[1])
        .cells("ranges", &[0x0, 0x0, 0x1c00_0000, 0x0400_0000]);
    b.begin("rtc@170000")
        .prop("compatible", b"arm,pl031\0arm,primecell\0")
        .cells("reg", &[0x17_0000, 0x1000])
        .cells("interrupts", &[0, 4, 1])
        .cells("arm,primecell-periphid", &[0x0034_1031])
        .end();
    b.begin("rtc@180000")
        .prop("compatible", b"arm,pl031\0arm,primecell\0")
        .cells("reg", &[0x18_0000, 0x1000])
        .string("status", "disabled")
        .end();
    b.end();
    b.begin("isolated")
        .cells("#address-cells", &[1])
        .cells("#size-cells", &[1]);
    b.begin("rtc@1000")
        .prop("compatible", b"arm,pl031\0arm,primecell\0")
        .cells("reg", &[0x1000, 0x1000])
        .end();
    b.end();
    b.finish()
}

fn smoke_pl031_devicetree_decode() -> TestResult {
    let virt = virt_blob();
    let nodes = find_nodes(&virt);
    let want = Pl031Node {
        path: "/pl031@9010000".into(),
        base: 0x0901_0000,
        size: 0x1000,
        bus_id: "9010000.pl031".into(),
        periphid: None,
        irq: Some((34, true)),
    };
    if nodes != [want] {
        return TestResult::Fail("virt PL031: reg, SPI 34 level, 9010000.pl031");
    }
    let soc = soc_blob();
    let nodes = find_nodes(&soc);
    let want = Pl031Node {
        path: "/bus@8000000/rtc@170000".into(),
        base: 0x1c17_0000,
        size: 0x1000,
        bus_id: "1c170000.rtc".into(),
        periphid: Some(0x0034_1031),
        irq: Some((36, false)),
    };
    // The disabled node is skipped; the one behind a bus without `ranges`
    // has no CPU address (`of_translate_address` fails).
    if nodes != [want] {
        return TestResult::Fail("translated PL031 through the bus ranges");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/rtc_pl031", smoke_pl031_devicetree_decode);

/// The wall clock the class core sees in [`smoke_pl031_class_alarm`].
static WALL: AtomicI64 = AtomicI64::new(0);
const T0: i64 = 1_800_000_000;

fn wall() -> i64 {
    WALL.load(Ordering::Acquire)
}

/// Restores the class core's hardware and clock on drop.
struct ClassFixture {
    old: Option<TcbArc<dyn RtcHardware>>,
}

impl ClassFixture {
    fn install(dev: Arc<Pl031>) -> Self {
        WALL.store(T0, Ordering::Release);
        rtc_class::__set_clock_for_test(Some(wall));
        let old = rtc_class::__swap_hardware_for_test(Some(dev as TcbArc<dyn RtcHardware>));
        Self { old }
    }
}

impl Drop for ClassFixture {
    fn drop(&mut self) {
        rtc_class::__swap_hardware_for_test(self.old.take());
        rtc_class::__set_clock_for_test(None);
    }
}

fn smoke_pl031_class_alarm() -> TestResult {
    let m = Model::new(1000);
    let dev = Arc::new(Pl031::new(Box::new(Shared(m.clone())), "9010000.pl031"));
    let fx = ClassFixture::install(dev.clone());
    if rtc_class::name_show() != "rtc-pl031 9010000.pl031\n" {
        return TestResult::Fail("rtc0 name");
    }
    // A stale alarm is pending: arming clears it (`pl031_alarm_irq_enable`).
    m.set(RTCRIS, 1);
    if rtc_class::set_alarm(T0 + 60, true).is_err() {
        return TestResult::Fail("set_alarm 60 s ahead");
    }
    if m.get(RTCMR) != 1060 || m.get(RTCIMSC) & 1 == 0 || m.get(RTCRIS) != 0 {
        return TestResult::Fail("RTC_MR = counter + 60, AI unmasked, pending cleared");
    }
    match rtc_class::read_alarm() {
        Ok(a) if a.enabled && a.time == T0 + 60 => {}
        _ => return TestResult::Fail("read_alarm after set_alarm"),
    }
    m.set(RTCRIS, 0);
    if rtc_class::alarm_irq_enable(true).is_err() || m.get(RTCIMSC) & 1 == 0 {
        return TestResult::Fail("RTC_AIE_ON sets AI");
    }
    if rtc_class::alarm_irq_enable(false).is_err() || m.get(RTCIMSC) & 1 != 0 {
        return TestResult::Fail("RTC_AIE_OFF clears AI");
    }
    // Past the 32-bit counter: ERANGE (`rtc_valid_range`).
    m.set(RTCDR, u32::MAX - 10);
    if rtc_class::set_alarm(T0 + 60, true) != Err(ERANGE) {
        return TestResult::Fail("alarm past U32_MAX must be ERANGE");
    }
    drop(fx);
    TestResult::Pass
}
kernel_test_in!("drivers/platform/rtc_pl031", smoke_pl031_class_alarm);

/// `pl031_interrupt` on a device outside the class core: an unmasked match
/// is cleared and counted, a masked one is not this device's.
fn smoke_pl031_interrupt_handler() -> TestResult {
    let m = Model::new(5000);
    let dev = Pl031::new(Box::new(Shared(m.clone())), "9010000.pl031");
    if dev.alarm_irq_enable(true).is_err() {
        return TestResult::Fail("alarm_irq_enable");
    }
    let before = irq_count();
    m.set(RTCRIS, 1);
    if !matches!(dev.handle_interrupt(), IrqStatus::Handled)
        || m.get(RTCRIS) != 0
        || irq_count() != before + 1
    {
        return TestResult::Fail("alarm interrupt cleared and counted");
    }
    if !matches!(dev.handle_interrupt(), IrqStatus::None) {
        return TestResult::Fail("no pending alarm is IRQ_NONE");
    }
    m.set(RTCIMSC, 0);
    m.set(RTCRIS, 1);
    if !matches!(dev.handle_interrupt(), IrqStatus::None)
        || m.get(RTCRIS) != 1
        || irq_count() != before + 1
    {
        return TestResult::Fail("a masked alarm is IRQ_NONE and left pending");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/rtc_pl031", smoke_pl031_interrupt_handler);

/// Boot bound QEMU `virt`'s PL031: rtc0 is it, and an alarm two seconds
/// out arrives as an interrupt through the GIC.
#[cfg(target_arch = "aarch64")]
fn smoke_pl031_qemu_alarm_interrupt() -> TestResult {
    let Some(dev) = bound() else {
        return TestResult::Skip("no arm,pl031 node bound");
    };
    if !rtc_class::has_alarm() || !rtc_class::name_show().starts_with("rtc-pl031 ") {
        return TestResult::Fail("rtc0 is not the PL031");
    }
    // An earlier smoke's kick may still be due to run the class core's
    // timer work, whose `alarm_disable` (no timers queued) would mask the
    // alarm armed below; swapping the hardware in place drops the kick.
    let hw = rtc_class::__swap_hardware_for_test(None);
    rtc_class::__swap_hardware_for_test(hw);
    for _attempt in 0..2 {
        let before = irq_count();
        let now = i64::from(dev.read_time());
        if dev.set_alarm(now + 2, now, true).is_err() {
            return TestResult::Fail("set_alarm two seconds out");
        }
        // A test-only wait with interrupts deliverable: the driver never
        // polls.
        let deadline = narf_time::monotonic_ns() + 4_000_000_000;
        while irq_count() == before && narf_time::monotonic_ns() < deadline {
            narf_scheduler::block_on(narf_time::sleep_ms(50));
        }
        let disarmed = dev.io.read(RTCIMSC) & RTC_BIT_AI == 0;
        let _ = dev.alarm_irq_enable(false);
        if irq_count() != before {
            return TestResult::Pass;
        }
        // Masked under us by a late timer-work run: arm once more.
        if !disarmed {
            break;
        }
    }
    TestResult::Fail("no PL031 alarm interrupt within four seconds")
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!(
    "drivers/platform/rtc_pl031",
    smoke_pl031_qemu_alarm_interrupt
);

/// `pl031_set_time` writes RTCLR (loading the counter), `pl031_read_time`
/// reads it back, a time outside the 32-bit counter is ERANGE, and the
/// alarm translation re-derives from the new counter after a set: an
/// alarm 60 s of wall time out lands 60 s past the set counter, not the
/// old one.
fn smoke_pl031_set_time() -> TestResult {
    let m = Model::new(1000);
    let dev = Arc::new(Pl031::new(Box::new(Shared(m.clone())), "9010000.pl031"));
    if RtcHardware::set_time(&*dev, T0 + 7200).is_err()
        || m.get(RTCLR) != (T0 + 7200) as u32
        || dev.read_time() != (T0 + 7200) as u32
        || RtcHardware::read_time(&*dev) != Ok(T0 + 7200)
    {
        return TestResult::Fail("set_time did not load the counter via RTCLR");
    }
    if RtcHardware::set_time(&*dev, -1) != Err(ERANGE)
        || RtcHardware::set_time(&*dev, i64::from(u32::MAX) + 1) != Err(ERANGE)
        || m.get(RTCLR) != (T0 + 7200) as u32
    {
        return TestResult::Fail("out-of-range set_time is not ERANGE / wrote RTCLR");
    }
    let fx = ClassFixture::install(dev.clone());
    if rtc_class::set_alarm(T0 + 60, true).is_err() || m.get(RTCMR) != (T0 + 7260) as u32 {
        return TestResult::Fail("alarm after set_time is not counter + wall delta");
    }
    drop(fx);
    TestResult::Pass
}
kernel_test_in!("drivers/platform/rtc_pl031", smoke_pl031_set_time);

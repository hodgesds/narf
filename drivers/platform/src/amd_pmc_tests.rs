// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use crate::amd_pmc_quirks::{lookup, Dmi, Quirk};
use alloc::vec::Vec;
use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use narf_kernel_test::{kernel_test_in, TestResult};

/// A PMC: the response register holds the last result, and a message
/// write replaces it with `answer` (0 never answers) and puts the reply
/// in the argument register. The clock advances 1 ms per read, plus any
/// wait. The metrics table is a word array.
struct Fake {
    regs: [u32; 0x400],
    writes: Vec<(u32, u32)>,
    answer: u32,
    /// Data replies by message.
    replies: Vec<(u32, u32)>,
    info: CpuInfo,
    now: u64,
    /// The sum of every wait's minimum, in µs.
    delayed_us: u64,
    /// Every `usleep_range(min, max)` the protocol asked for.
    waits: Vec<(u64, u64)>,
    /// The wait mode the last lock holder set.
    mode: Option<WaitMode>,
    /// Response reads that see 0 after each message (PMFW still busy).
    busy: u32,
    busy_reads: u32,
    table: Option<u64>,
    table_words: [u32; (METRICS_SIZE / 4) as usize],
    fch_clears: u32,
    /// Seconds to the RTC's alarm, taken by `rtc_alarm_off`.
    alarm_in: Option<i64>,
    /// The words that went into the smart trace buffer.
    marks: Vec<u32>,
    /// The buffer in DRAM: its address and length.
    stb: Option<(u64, u64)>,
    /// The mailbox of the buffer, and its replies by argument.
    s2d: Option<(amd_smu::MailboxRegs, Vec<(u32, u32)>)>,
}
impl Fake {
    fn new(info: CpuInfo, answer: u32) -> Self {
        let mut regs = [0; 0x400];
        regs[info.response as usize / 4] = RESULT_OK;
        Self {
            regs,
            writes: Vec::new(),
            answer,
            replies: Vec::new(),
            info,
            now: 0,
            delayed_us: 0,
            waits: Vec::new(),
            mode: None,
            busy: 0,
            busy_reads: 0,
            table: None,
            table_words: [0; (METRICS_SIZE / 4) as usize],
            fch_clears: 0,
            alarm_in: None,
            marks: Vec::new(),
            stb: None,
            s2d: None,
        }
    }
    /// (argument, message) pairs, in order.
    fn messages(&self) -> Vec<(u32, u32)> {
        let mut out = Vec::new();
        let mut arg = 0;
        for &(reg, value) in &self.writes {
            if reg == self.info.argument {
                arg = value;
            } else if reg == self.info.message {
                out.push((arg, value));
            }
        }
        out
    }
}
impl SmuMailbox for Fake {
    fn read32(&mut self, offset: u32) -> u32 {
        if offset == self.info.response && self.busy_reads > 0 {
            self.busy_reads -= 1;
            return 0;
        }
        self.regs[offset as usize / 4]
    }
    fn write32(&mut self, offset: u32, value: u32) {
        self.writes.push((offset, value));
        self.regs[offset as usize / 4] = value;
        if offset == self.info.message {
            self.busy_reads = self.busy;
            self.regs[self.info.response as usize / 4] = self.answer;
            if let Some(&(_, reply)) = self.replies.iter().find(|(m, _)| *m == value) {
                self.regs[self.info.argument as usize / 4] = reply;
            }
        }
        let Some((port, replies)) = &self.s2d else {
            return;
        };
        if offset == port.message {
            let arg = self.regs[port.argument as usize / 4];
            let reply = replies.iter().find(|(a, _)| *a == arg);
            self.regs[port.response as usize / 4] = reply.map_or(0xfe, |_| RESULT_OK);
            self.regs[port.argument as usize / 4] = reply.map_or(0, |(_, reply)| *reply);
        }
    }
    fn now_ns(&mut self) -> u64 {
        self.now += 1_000_000;
        self.now
    }
    fn set_wait_mode(&mut self, mode: WaitMode) {
        self.mode = Some(mode);
    }
    fn usleep_range(&mut self, min_us: u64, max_us: u64) {
        self.waits.push((min_us, max_us));
        self.delayed_us += min_us;
        self.now += min_us * 1000;
    }
}
impl Mailbox for Fake {
    fn map_table(&mut self, phys: u64) -> bool {
        self.table = Some(phys);
        phys != 0
    }
    fn table_read32(&mut self, offset: u64) -> u32 {
        self.table
            .map_or(0, |_| self.table_words[offset as usize / 4])
    }
    fn table_zero(&mut self) {
        self.table_words = [0; (METRICS_SIZE / 4) as usize];
    }
    fn clear_fch_scratch_bit0(&mut self) {
        self.fch_clears += 1;
    }
    fn rtc_alarm_in(&mut self) -> Result<Option<i64>, i32> {
        Ok(self.alarm_in)
    }
    fn rtc_alarm_off(&mut self) -> Result<(), i32> {
        self.alarm_in = None;
        Ok(())
    }
    fn smn_write(&mut self, address: u32, value: u32) -> bool {
        self.marks.push(value);
        address == stb::STB_PMI_0
    }
    /// The FIFO counts its words.
    fn smn_read(&mut self, _address: u32) -> Option<u32> {
        self.fch_clears += 1;
        Some(self.fch_clears)
    }
    fn map_stb(&mut self, phys: u64, len: u64) -> bool {
        self.stb = Some((phys, len));
        true
    }
    /// Each byte is the number of its 64 KiB.
    fn copy_stb(&mut self, offset: u64, out: &mut [u8]) {
        for (slot, at) in out.iter_mut().zip(offset..) {
            *slot = (at >> 16) as u8;
        }
    }
}
fn state(cpu: u16) -> State {
    State::new(
        cpu,
        cpu_info(cpu).unwrap(),
        Quirk::default(),
        Options::default(),
    )
}
/// A PMC whose SMU reports `version` and keeps its table at 0x1_2340_0000.
fn pmc(cpu: u16, version: u32) -> (Fake, State) {
    let mut mb = Fake::new(cpu_info(cpu).unwrap(), RESULT_OK);
    mb.replies = alloc::vec![
        (SMU_MSG_GETSMUVERSION, version),
        (SMU_MSG_GET_SUP_CONSTRAINTS, 0x7ff),
        (SMU_MSG_LOG_GETDRAM_ADDR_LO, 0x2340_0000),
        (SMU_MSG_LOG_GETDRAM_ADDR_HI, 0x1),
    ];
    (mb, state(cpu))
}

/// `pmc_pci_ids`. Raphael (CB) and Phoenix (PS) take Rembrandt's
/// `amd_yc_cpu_info`: the 0x538/0x9bc/0x980 mailbox, `MSG_OS_HINT_RN` and
/// idle-mask scratch 0xd14. Cezanne's scratch is 0x94, and Picasso and
/// Van Gogh have none. 1Ah M80h has its own registers. The server parts (SP,
/// SHP) refuse, and an unlisted root is unknown. The window base keeps the
/// low word's bits 31:20 and the high word's bits 15:0, plus 0x10000.
fn amd_pmc_cpu_table_and_window_follow_linux() -> TestResult {
    use cpu_id::*;
    let yc = CpuInfo {
        message: 0x538,
        argument: 0x9bc,
        response: 0x980,
        os_hint: 3,
        scratch: Some(0xd14),
    };
    if [CB, PS, YC].iter().any(|&id| cpu_info(id) != Ok(yc))
        || cpu_info(CZN).map(|i| (i.os_hint, i.scratch)) != Ok((3, Some(0x94)))
        || cpu_info(VG).map(|i| (i.os_hint, i.scratch)) != Ok((3, None))
        || cpu_info(PCO).map(|i| (i.os_hint, i.scratch)) != Ok((2, None))
        || cpu_info(M80H_ROOT).map(|i| (i.message, i.argument, i.response, i.scratch))
            != Ok((0xa10, 0xa18, 0xa14, Some(0xf14)))
        || cpu_info(M20H_ROOT).map(|i| (i.message, i.scratch)) != Ok((0x938, Some(0xf14)))
        || cpu_info(SP) != Err(PmcError::NoS0i3)
        || cpu_info(SHP) != Err(PmcError::NoS0i3)
        || cpu_info(0x1234) != Err(PmcError::UnknownCpu(0x1234))
    {
        return TestResult::Fail("pmc_pci_ids");
    }
    if window(0xfedc_1234, 0xabcd_0001) != 0x1_fed0_0000 + 0x1_0000 {
        return TestResult::Fail("the window's SMN masks");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/amd_pmc",
    amd_pmc_cpu_table_and_window_follow_linux
);

/// `amd_pmc_send_cmd`: wait for a response, clear it, write the argument,
/// then the message, and decode the reply. A data reply is the argument
/// register read after `DELAY_MIN_US`. A PMC that never answers times out
/// within a bounded wait, and failure codes map as Linux maps them.
fn amd_pmc_mailbox_follows_amd_pmc_send_cmd() -> TestResult {
    let rn = cpu_info(cpu_id::CB).unwrap();
    let mut mb = Fake::new(rn, RESULT_OK);
    if send(&mut mb, &rn, 1, 3).is_err() || mb.writes != [(0x980, 0), (0x9bc, 1), (0x538, 3)] {
        return TestResult::Fail("the message sequence");
    }
    mb.replies = alloc::vec![(SMU_MSG_GETSMUVERSION, 0x0040_3500)];
    if send_read(&mut mb, &rn, 0, SMU_MSG_GETSMUVERSION) != Ok(0x0040_3500) || mb.delayed_us != 2000
    {
        return TestResult::Fail("a data reply");
    }
    for (answer, want) in [
        (0xfc, PmcError::Busy),
        (0xfe, PmcError::Unknown),
        (0xfd, PmcError::Failed(0xfd)),
        (0xff, PmcError::Failed(0xff)),
        (0, PmcError::Timeout),
    ] {
        if send(&mut Fake::new(rn, answer), &rn, 1, 3) != Err(want) {
            return TestResult::Fail("a failure response");
        }
    }
    // A PMC still busy with an earlier message: nothing is written.
    let mut mb = Fake::new(rn, RESULT_OK);
    mb.regs[0x980 / 4] = 0;
    if send(&mut mb, &rn, 1, 3) != Err(PmcError::Timeout) || !mb.writes.is_empty() {
        return TestResult::Fail("sent over an unanswered message");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/amd_pmc",
    amd_pmc_mailbox_follows_amd_pmc_send_cmd
);

/// `amd_pmc_s2idle_prepare`/`_restore`. Prepare fetches the active IPs and
/// the table address once, zeroes the table, resets and starts logging,
/// then sends the OS hint with 1. Restore sends the hint with 0, the log
/// dump, and reads the deepest-state metrics. Picasso has no SMU logging
/// and no dump.
fn amd_pmc_prepare_and_restore_follow_amd_pmc_s2idle() -> TestResult {
    let (mut mb, mut st) = pmc(cpu_id::CB, 0x004c_1a00);
    mb.table_words = [7; (METRICS_SIZE / 4) as usize];
    if prepare(&mut mb, &mut st).is_err()
        || mb.messages()
            != [
                (0, SMU_MSG_GET_SUP_CONSTRAINTS),
                (0, SMU_MSG_LOG_GETDRAM_ADDR_LO),
                (0, SMU_MSG_LOG_GETDRAM_ADDR_HI),
                (0, SMU_MSG_LOG_RESET),
                (0, SMU_MSG_LOG_START),
                (1, MSG_OS_HINT_RN),
            ]
        || mb.table != Some(0x1_2340_0000)
        || mb.table_words.iter().any(|&w| w != 0)
        || (st.active_ips, st.first_check) != (Some(0x7ff), true)
    {
        return TestResult::Fail("prepare");
    }
    // A second prepare reuses the table address and the IP list.
    mb.writes.clear();
    let _ = prepare(&mut mb, &mut st);
    if mb.messages()
        != [
            (0, SMU_MSG_LOG_RESET),
            (0, SMU_MSG_LOG_START),
            (1, MSG_OS_HINT_RN),
        ]
    {
        return TestResult::Fail("a second prepare re-fetched the table");
    }
    mb.writes.clear();
    mb.table_words[2] = 1; // s0i3_last_entry_status
    mb.table_words[12] = 5000; // timein_s0i3_lastcapture, low word
    let (hint, deepest) = restore(&mut mb, &mut st);
    if hint.is_err()
        || mb.messages() != [(0, MSG_OS_HINT_RN), (0, SMU_MSG_LOG_DUMP_DATA)]
        || deepest
            != Some(Metrics {
                s0i3_last_entry_status: 1,
                timein_s0i3_lastcapture: 5000,
            })
        || mb.fch_clears != 0
    {
        return TestResult::Fail("restore");
    }
    let (mut mb, mut st) = pmc(cpu_id::PCO, 0);
    let _ = prepare(&mut mb, &mut st);
    let (_, deepest) = restore(&mut mb, &mut st);
    if mb.messages() != [(1, MSG_OS_HINT_PCO), (0, MSG_OS_HINT_PCO)] || deepest.is_some() {
        return TestResult::Fail("Picasso logged or dumped");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/amd_pmc",
    amd_pmc_prepare_and_restore_follow_amd_pmc_s2idle
);

/// `amd_pmc_s2idle_check`. The first check after a prepare does not delay;
/// every later check of the same suspend (re-entry after an intermediate
/// wakeup) delays 2.5 s, whatever the metrics table says; the next prepare
/// makes the next check a first one again. On the first check the
/// `need_suspend_delay` quirk delays unless `delay_suspend=0` or
/// `disable_workarounds`, and `delay_suspend=1` always delays. The idle
/// mask is the CPU's scratch register; Cezanne's needs SMU 55.37. Before
/// any prepare `is_first_check_after_suspend` is still false (the device
/// struct starts zeroed), so such a check delays.
fn amd_pmc_check_delays_as_linux_does() -> TestResult {
    let (mut mb, mut st) = pmc(cpu_id::CB, 0);
    if st.first_check || !check_needs_delay(&st) {
        return TestResult::Fail(
            "a check before any prepare must delay, as Linux's zeroed flag does",
        );
    }
    let _ = prepare(&mut mb, &mut st);
    mb.waits.clear();
    mb.regs[0xd14 / 4] = 0xabc;
    // The last wakeup reached S0i3: no longer a reason to delay.
    mb.table_words[(METRICS_S0I3_LAST_ENTRY_STATUS / 4) as usize] = 1;
    let first = check(&mut mb, &mut st);
    mb.table_words[(METRICS_S0I3_LAST_ENTRY_STATUS / 4) as usize] = 0;
    let again = check(&mut mb, &mut st);
    if first
        != (Check {
            delayed: false,
            idle_mask: Some(0xabc),
        })
        || again
            != (Check {
                delayed: true,
                idle_mask: Some(0xabc),
            })
        || mb.waits != [(SUSPEND_DELAY_US, SUSPEND_DELAY_US)]
        || st.first_check
    {
        return TestResult::Fail("!is_first_check_after_suspend: only later checks delay");
    }
    let _ = prepare(&mut mb, &mut st);
    if !st.first_check || check(&mut mb, &mut st).delayed {
        return TestResult::Fail("prepare must make the next check a first one");
    }
    let quirk = Quirk {
        need_suspend_delay: true,
        ..Quirk::default()
    };
    for (delay_suspend, disable, have_quirk, want) in [
        (-1, false, true, true),
        (0, false, true, false),
        (-1, true, true, false),
        (1, true, true, true),
        (-1, false, false, false),
        (1, false, false, true),
    ] {
        let (mut mb, mut st) = pmc(cpu_id::CB, 0);
        st.quirk = if have_quirk { quirk } else { Quirk::default() };
        st.options = Options {
            delay_suspend,
            disable_workarounds: disable,
        };
        let _ = prepare(&mut mb, &mut st);
        if check(&mut mb, &mut st).delayed != want {
            return TestResult::Fail("amd_pmc_want_suspend_delay");
        }
        if !check(&mut mb, &mut st).delayed {
            return TestResult::Fail("a later check must delay whatever the options");
        }
    }
    // Cezanne: the idle mask needs SMU 55.37 or newer.
    for (version, want) in [
        (0x0037_2400, None),
        (0x0037_2500, Some(9)),
        (0x0037_2600, Some(9)),
        (0x0039_0000, Some(9)),
    ] {
        let (mut mb, mut st) = pmc(cpu_id::CZN, version);
        mb.regs[0x94 / 4] = 9;
        if idle_mask(&mut mb, &mut st).ok() != want {
            return TestResult::Fail("Cezanne's idle-mask version gate");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/amd_pmc",
    amd_pmc_check_delays_as_linux_does
);

/// `fwbug_list` matches every listed field by substring, in its order.
/// `s2idle_bug_mmio` clears the FCH PM scratch byte's bit 0 at restore.
/// Cezanne's prepare reads the SMU version for its RTC gate after the
/// logging setup, as Linux does, and sends the hint with 1 when no RTC
/// alarm is pending.
fn amd_pmc_quirks_follow_pmc_quirks() -> TestResult {
    let dmi = |sys: &str, product: &str, board_vendor: &str, board: &str, bios: &str| Dmi {
        sys_vendor: sys.into(),
        product_name: product.into(),
        board_vendor: board_vendor.into(),
        board_name: board.into(),
        bios_version: bios.into(),
    };
    let lenovo = |product: &str| dmi("LENOVO", product, "LENOVO", "LNVNB161216", "N2XET40W");
    let framework = |bios: &str| {
        dmi(
            "Framework",
            "Laptop 13 (AMD Ryzen 7040Series)",
            "Framework",
            "FRANMDCP07",
            bios,
        )
    };
    let quirk = |d: Dmi| lookup(&d).map(|(_, q)| q);
    if quirk(lenovo("20XKCTO1WW"))
        != Some(Quirk {
            s2idle_bug_mmio: true,
            spurious_8042: true,
            need_suspend_delay: false,
        })
        || quirk(lenovo("82YTABCD")).map(|q| (q.s2idle_bug_mmio, q.spurious_8042))
            != Some((true, false))
        || quirk(lenovo("82X70006US")).map(|q| q.need_suspend_delay) != Some(true)
        || quirk(framework("03.05")).map(|q| q.spurious_8042) != Some(true)
        || quirk(framework("03.04")).is_some()
        || quirk(dmi(
            "ASUSTeK COMPUTER INC.",
            "",
            "ASUSTeK COMPUTER INC.",
            "RC73YA",
            "",
        ))
        .map(|q| q.spurious_8042)
            != Some(true)
        || quirk(lenovo("21ZZ")).is_some()
    {
        return TestResult::Fail("fwbug_list");
    }
    let (mut mb, mut st) = pmc(cpu_id::CB, 0);
    st.quirk.s2idle_bug_mmio = true;
    let _ = restore(&mut mb, &mut st);
    if mb.fch_clears != 1 {
        return TestResult::Fail("the s2idle_bug_mmio restore quirk");
    }
    let (mut mb, mut st) = pmc(cpu_id::CZN, 0x0040_3500);
    st.reaches_s0i3 = true;
    if prepare(&mut mb, &mut st).is_err()
        || mb.messages()[mb.messages().len() - 2..]
            != [(0, SMU_MSG_GETSMUVERSION), (1, MSG_OS_HINT_RN)]
        || st.version != Some([0, 0x40, 0x35, 0])
    {
        return TestResult::Fail("Cezanne's RTC gate");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/amd_pmc", amd_pmc_quirks_follow_pmc_quirks);

/// `amd_pmc_verify_czn_rtc`: from SMU 64.53 the seconds to the alarm go into the
/// hint's upper half and the RTC's interrupt is off; an alarm that does not fit
/// fails the hint and stays. A sleep that does not reach S0i3, where alone the SMU
/// can wake the machine, leaves the alarm to the RTC. Without a listed quirk, only
/// Cezanne's IRQ1 may not wake the machine.
fn amd_pmc_hands_the_rtc_alarm_to_cezanne() -> TestResult {
    let shallow = pmc(cpu_id::CZN, 0x0040_3500);
    if shallow.1.reaches_s0i3 {
        return TestResult::Fail("S0i3 is reached only when the sleep says so");
    }
    let hint_in = |reaches_s0i3: bool, version: u32, alarm_in: Option<i64>| {
        let (mut mb, mut st) = pmc(cpu_id::CZN, version);
        st.reaches_s0i3 = reaches_s0i3;
        mb.alarm_in = alarm_in;
        let sent = prepare(&mut mb, &mut st).map(|()| mb.messages()[mb.messages().len() - 1]);
        (sent, mb.alarm_in)
    };
    let hint = |version, alarm_in| hint_in(true, version, alarm_in);
    let sent = |arg| Ok((arg, MSG_OS_HINT_RN));
    if hint_in(false, 0x0040_3500, Some(20)) != (sent(1), Some(20))
        || hint_in(false, 0x0040_3500, Some(0x1_0000)) != (sent(1), Some(0x1_0000))
    {
        return TestResult::Fail("the RTC lost an alarm that nothing else can raise");
    }
    if hint(0x0040_3500, Some(20)) != (sent(20 << 16 | 1), None) {
        return TestResult::Fail("the alarm was not handed to the SMU");
    }
    if hint(0x0040_3400, Some(20)) != (sent(1), Some(20))
        || hint(0x0040_3500, Some(-3)) != (sent(1), Some(-3))
    {
        return TestResult::Fail("an old SMU or a past alarm must leave the RTC alone");
    }
    for seconds in [4, 0x1_0000] {
        let refused = (Err(PmcError::Rtc(EINVAL)), Some(seconds));
        if hint(0x0040_3500, Some(seconds)) != refused {
            return TestResult::Fail("an alarm the SMU cannot take must fail the hint");
        }
    }
    let listed = |spurious_8042| {
        Some(Quirk {
            spurious_8042,
            ..Quirk::default()
        })
    };
    if !disable_8042_wakeup(cpu_id::CZN, None)
        || disable_8042_wakeup(cpu_id::CB, None)
        || !disable_8042_wakeup(cpu_id::CB, listed(true))
        || disable_8042_wakeup(cpu_id::CZN, listed(false))
    {
        return TestResult::Fail("which machines keep IRQ1 from waking them");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/amd_pmc",
    amd_pmc_hands_the_rtc_alarm_to_cezanne
);

/// The hook says anew at each sleep whether the SoC can reach S0i3: one sleep
/// hands the alarm over, the next, lighter one does not.
fn amd_pmc_prepare_takes_the_depth_of_this_sleep() -> TestResult {
    let (mb, st) = pmc(cpu_id::CZN, 0x0040_3500);
    match TEST_PMC.lock.try_lock() {
        Some(mut slot) => {
            *slot = Some(Bound {
                mmio: mb,
                state: st,
            })
        }
        None => return TestResult::Fail("test PMC lock held at start"),
    }
    let hint = |reaches_s0i3| {
        TEST_PMC.with_suspend(|bound| bound.mmio.alarm_in = Some(20));
        lps0_prepare(&TEST_PMC, reaches_s0i3);
        TEST_PMC.with_suspend(|bound| (bound.mmio.messages().last().copied(), bound.mmio.alarm_in))
    };
    let deep = hint(true);
    let light = hint(false);
    if let Some(mut slot) = TEST_PMC.lock.try_lock() {
        *slot = None;
    }
    if deep != Some((Some((20 << 16 | 1, MSG_OS_HINT_RN)), None)) {
        return TestResult::Fail("a sleep that reaches S0i3 left the alarm with the RTC");
    }
    if light != Some((Some((1, MSG_OS_HINT_RN)), Some(20))) {
        return TestResult::Fail("a lighter sleep took the RTC's alarm away");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/amd_pmc",
    amd_pmc_prepare_takes_the_depth_of_this_sleep
);

/// `/sys/kernel/debug/amd_pmc` texts, laid out from Linux 7.4-rc6
/// `smu_fw_info_show`, `s0ix_stats_show` and `amd_pmc_idlemask_read`: the
/// whole metrics table (u32s as `%d`, u64s as `%lld`) and the not-met time
/// of each IP block PMFW listed as a constraint, by the CPU's block table;
/// the FCH residency in µs from 48 MHz ticks; the idle mask in hex.
fn amd_pmc_debugfs_texts_follow_linux() -> TestResult {
    use super::debugfs::{idlemask_text, ip_blocks, s0ix_stats_text, smu_fw_info_text, table};
    use cpu_id::*;

    let (mut mb, mut st) = pmc(YC, 0x004c_4a00);
    // The first read sets logging up (and zeroes the table).
    if table(&mut mb, &mut st).is_err() || st.active_ips != Some(0x7ff) {
        return TestResult::Fail("first table read");
    }
    let set64 = |mb: &mut Fake, offset: usize, v: u64| {
        mb.table_words[offset / 4] = v as u32;
        mb.table_words[offset / 4 + 1] = (v >> 32) as u32;
    };
    mb.table_words[0] = 3;
    mb.table_words[1] = 7;
    mb.table_words[2] = 1;
    set64(&mut mb, 16, 1500);
    set64(&mut mb, 32, 2000);
    set64(&mut mb, 48, 123_456_789_012);
    for i in 0..32 {
        set64(&mut mb, 80 + 8 * i, 100 + i as u64);
    }
    let Ok(t) = table(&mut mb, &mut st) else {
        return TestResult::Fail("table read");
    };
    let want = "\n=== SMU Statistics ===\nTable Version: 3\nHint Count: 7\n\
                Last S0i3 Status: Success\nTime (in us) to S0i3: 1500\n\
                Time (in us) in S0i3: 123456789012\n\
                Time (in us) to resume from S0i3: 2000\n\n=== Active time (in us) ===\n\
                DISPLAY  : 100\nCPU      : 101\nGFX      : 102\nVDD      : 103\n\
                ACP      : 104\nVCN      : 105\nISP      : 106\nNBIO     : 107\n\
                DF       : 108\nUSB3_0   : 109\nUSB3_1   : 110\n";
    if smu_fw_info_text(&t, ip_blocks(YC, 0x75), 0x7ff) != want {
        return TestResult::Fail("smu_fw_info text");
    }
    let mut failed = t;
    failed.table_version = u32::MAX;
    failed.s0i3_last_entry_status = 0;
    let text = smu_fw_info_text(&failed, ip_blocks(YC, 0x75), 0);
    if !text.contains("Table Version: -1\n")
        || !text.contains("Last S0i3 Status: Unknown/Fail\n")
        || !text.ends_with("=== Active time (in us) ===\n")
    {
        return TestResult::Fail("smu_fw_info signed fields and no constraints");
    }
    let (mut pco, mut pco_state) = pmc(PCO, 0);
    if table(&mut pco, &mut pco_state).is_ok() {
        return TestResult::Fail("Picasso has no metrics table");
    }
    if ip_blocks(YC, 0).len() != 12
        || ip_blocks(PS, 0).len() != 21
        || ip_blocks(M20H_ROOT, 0x20).len() != 22
        || ip_blocks(M60H_ROOT, 0x70).get(4) != Some(&"VDD_CCX")
        || ip_blocks(M80H_ROOT, 0).first() != Some(&"VDDCR")
        || !ip_blocks(SP, 0).is_empty()
    {
        return TestResult::Fail("IP block tables");
    }
    if s0ix_stats_text(4800, 9600)
        != "=== S0ix statistics ===\nS0ix Entry Time: 4800\nS0ix Exit Time: 9600\nResidency Time: 100\n"
        || idlemask_text(0x1f) != "SMU idlemask : 0x1f\n"
        || idlemask_text(0) != "SMU idlemask : 0x0\n"
    {
        return TestResult::Fail("s0ix_stats or idlemask text");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/amd_pmc",
    amd_pmc_debugfs_texts_follow_linux
);

/// `readx_poll_timeout(..., PMC_MSG_DELAY_MIN_US, PMC_MSG_DELAY_MIN_US *
/// RESPONSE_REGISTER_LOOP_MAX)`: between two response reads the mailbox
/// waits `usleep_range(13, 50)` through its wait hook (which sleeps or
/// spins as the caller's context allows), never in a hidden spin. A busy
/// PMFW costs one wait per read that still sees 0; a PMFW that never
/// answers times out only after the whole second. The data reply waits
/// `usleep_range(DELAY_MIN_US, 10 * DELAY_MAX_US)`. A masked context never
/// sleeps, and the raw-counter wait lasts at least what it was asked.
fn amd_pmc_mailbox_waits_follow_readx_poll_timeout() -> TestResult {
    let rn = cpu_info(cpu_id::CB).unwrap();
    let poll = (amd_smu::POLL_SLEEP_MIN_US, amd_smu::MSG_DELAY_MIN_US);
    if poll != (13, 50) {
        return TestResult::Fail("poll_timeout_us sleeps usleep_range((50 >> 2) + 1, 50)");
    }
    let mut mb = Fake::new(rn, RESULT_OK);
    mb.busy = 5;
    if send(&mut mb, &rn, 1, 3).is_err() || mb.waits != [poll; 5] {
        return TestResult::Fail("a busy PMFW: one usleep_range(13, 50) per busy read");
    }
    let mut mb = Fake::new(rn, 0);
    if send(&mut mb, &rn, 1, 3) != Err(PmcError::Timeout)
        || mb.waits.is_empty()
        || mb.waits.iter().any(|&w| w != poll)
        || mb.now < amd_smu::RESPONSE_TIMEOUT_NS
    {
        return TestResult::Fail("a silent PMFW: poll waits only, timeout after 1 s");
    }
    let mut mb = Fake::new(rn, RESULT_OK);
    mb.replies = alloc::vec![(SMU_MSG_GETSMUVERSION, 7)];
    if send_read(&mut mb, &rn, 0, SMU_MSG_GETSMUVERSION) != Ok(7)
        || mb.waits != [(DELAY_MIN_US, 10 * DELAY_MAX_US)]
    {
        return TestResult::Fail("the data reply waits usleep_range(2000, 30000)");
    }
    if narf_lib::sync::without_interrupts(WaitMode::current) != WaitMode::Spin {
        return TestResult::Fail("a context with interrupts masked chose to sleep");
    }
    let start = amd_smu::raw_ns();
    amd_smu::usleep_range(WaitMode::Spin, 200, 400);
    if amd_smu::raw_ns().saturating_sub(start) < 200_000 {
        return TestResult::Fail("the spinning wait ended early");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/amd_pmc",
    amd_pmc_mailbox_waits_follow_readx_poll_timeout
);

fn poll_once<F: Future>(fut: core::pin::Pin<&mut F>) -> Poll<F::Output> {
    fut.poll(&mut Context::from_waker(Waker::noop()))
}

static TEST_PMC: Pmc<Fake> = Pmc::new();
/// The suspend delays `lps0_check` ran, and whether `TEST_PMC.lock` was
/// held during each.
static DELAYS: IrqSafeSpinLock<Vec<(u64, bool)>> = IrqSafeSpinLock::new(Vec::new());
fn record_delay(us: u64) {
    DELAYS.lock().push((us, TEST_PMC.lock.is_locked()));
}

/// `pmc.lock` is a mutex, and a suspend-to-idle holds it from its async
/// prepare to its resume. The hooks then use the hold: no lock wait inside
/// the park, where nothing can sleep. Without a hold (the synchronous
/// suspend_to_idle) each hook takes and drops the lock itself, and the
/// 2.5 s delay runs between two lock sections, as Linux's `msleep(2500)`
/// runs outside `dev->lock`. The prepare waits for a reader by awaiting
/// (Pending), not by spinning, and a reader that comes during the suspend
/// waits until the resume releases the hold. The hooks' waits spin.
fn amd_pmc_s2idle_hooks_use_the_suspend_hold() -> TestResult {
    let (mut mb, mut st) = pmc(cpu_id::CB, 0);
    st.quirk.need_suspend_delay = true;
    mb.regs[0xd14 / 4] = 0x5a;
    match TEST_PMC.lock.try_lock() {
        Some(mut slot) => {
            *slot = Some(Bound {
                mmio: mb,
                state: st,
            })
        }
        None => return TestResult::Fail("test PMC lock held at start"),
    }
    DELAYS.lock().clear();
    let result = (|| {
        lps0_prepare(&TEST_PMC, false);
        lps0_check(&TEST_PMC, record_delay);
        if TEST_PMC.lock.is_locked() || *DELAYS.lock() != [(SUSPEND_DELAY_US, false)] {
            return TestResult::Fail("without a hold the delay must run with the lock dropped");
        }
        let mode = TEST_PMC
            .lock
            .try_lock()
            .and_then(|g| g.as_ref().and_then(|b| b.mmio.mode));
        if mode != Some(WaitMode::Spin) {
            return TestResult::Fail("the hooks' mailbox waits must spin");
        }
        // The hold: taken at once when the lock is free, kept across the
        // hooks.
        if poll_once(pin!(TEST_PMC.hold())).is_pending() {
            return TestResult::Fail("the s2idle prepare did not take a free lock");
        }
        if !TEST_PMC.held() || TEST_PMC.lock.try_lock().is_some() {
            return TestResult::Fail("the hold was not kept");
        }
        DELAYS.lock().clear();
        lps0_check(&TEST_PMC, record_delay);
        lps0_restore(&TEST_PMC);
        if *DELAYS.lock() != [(SUSPEND_DELAY_US, true)] || !TEST_PMC.held() {
            return TestResult::Fail("the hooks did not run on the hold");
        }
        // A reader during the suspend (a debugfs read) waits for the
        // resume.
        let mut reader = pin!(TEST_PMC.with_lock_async(|b| b.state.cpu));
        if poll_once(reader.as_mut()).is_ready() {
            return TestResult::Fail("a reader got the lock during the suspend");
        }
        TEST_PMC.release();
        if poll_once(reader.as_mut()) != Poll::Ready(Some(cpu_id::CB)) {
            return TestResult::Fail("the resume did not hand the lock to the queued reader");
        }
        // A reader holding the lock: the prepare queues and returns
        // Pending, and gets the lock when the reader drops it.
        let Some(guard) = TEST_PMC.lock.try_lock() else {
            return TestResult::Fail("the reader left the lock held");
        };
        let mut hold = pin!(TEST_PMC.hold());
        if poll_once(hold.as_mut()).is_ready() {
            return TestResult::Fail("the prepare took a held lock");
        }
        drop(guard);
        if poll_once(hold.as_mut()).is_pending() || !TEST_PMC.held() {
            return TestResult::Fail("the prepare did not get the lock its reader released");
        }
        TEST_PMC.release();
        let messages = TEST_PMC
            .lock
            .try_lock()
            .and_then(|g| g.as_ref().map(|b| b.mmio.messages()))
            .unwrap_or_default();
        if !messages.contains(&(1, MSG_OS_HINT_RN)) || !messages.contains(&(0, MSG_OS_HINT_RN)) {
            return TestResult::Fail("the hooks did not reach the PMC");
        }
        TestResult::Pass
    })();
    TEST_PMC.release();
    if let Some(mut slot) = TEST_PMC.lock.try_lock() {
        *slot = None;
    }
    result
}
kernel_test_in!(
    "drivers/platform/amd_pmc",
    amd_pmc_s2idle_hooks_use_the_suspend_hold
);

static SPIN_LOCK: Mutex<()> = Mutex::new(());
static SPIN_HELD: IrqSafeSpinLock<Option<MutexGuard<'static, ()>>> = IrqSafeSpinLock::new(None);
static SPIN_HOOK_CALLS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
fn release_spin_lock() {
    SPIN_HOOK_CALLS.fetch_add(1, Ordering::Relaxed);
    let guard = SPIN_HELD.lock().take();
    drop(guard);
}

/// A mailbox-lock waiter that cannot sleep (interrupts masked) keeps
/// servicing TLB shootdowns while it waits, as every masked spin must: the
/// spin-wait hook, here releasing the lock, is what ends its wait.
fn amd_pmc_spinning_lock_waiter_services_masked_work() -> TestResult {
    let Some(guard) = SPIN_LOCK.try_lock() else {
        return TestResult::Fail("test lock held at start");
    };
    *SPIN_HELD.lock() = Some(guard);
    SPIN_HOOK_CALLS.store(0, Ordering::Relaxed);
    let previous = narf_lib::sync::__test_swap_lock_spin_hook(Some(release_spin_lock));
    narf_lib::sync::without_interrupts(|| drop(amd_smu::lock(&SPIN_LOCK, WaitMode::Spin)));
    let _ = narf_lib::sync::__test_swap_lock_spin_hook(previous);
    let leftover = SPIN_HELD.lock().take();
    drop(leftover);
    if SPIN_HOOK_CALLS.load(Ordering::Relaxed) == 0 || SPIN_LOCK.is_locked() {
        return TestResult::Fail("a masked lock waiter did not service the spin-wait hook");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/amd_pmc",
    amd_pmc_spinning_lock_waiter_services_masked_work
);

/// `mp1_stb.c`: the marks of a suspend cycle, in order, and none after a hint
/// that failed.
fn amd_pmc_marks_a_sleep_in_the_trace_buffer() -> TestResult {
    let (mut mb, mut st) = pmc(cpu_id::YC, 0x004c_4a00);
    let _ = prepare(&mut mb, &mut st);
    let _ = check(&mut mb, &mut st);
    let _ = restore(&mut mb, &mut st);
    if mb.marks != [0xc600_0001, 0xc600_0003, 0xc600_0002] {
        return TestResult::Fail("the marks of prepare, check and restore");
    }
    let mut mb = Fake::new(st.info, 0xff);
    if prepare(&mut mb, &mut st).is_ok() || !mb.marks.is_empty() {
        return TestResult::Fail("a failed hint left a mark");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/amd_pmc",
    amd_pmc_marks_a_sleep_in_the_trace_buffer
);

/// `amd_stb_s2d_init`: which SoC spills the buffer to DRAM, on which mailbox and
/// with which message, and what the firmware may answer.
fn amd_pmc_finds_the_trace_buffer() -> TestResult {
    use amd_smu::MailboxRegs;
    use cpu_id::*;
    use stb::{Cpu, Source};
    let port = |message, argument, response| MailboxRegs {
        message,
        argument,
        response,
    };
    let s2d = port(0xa20, 0xa88, 0xa80);
    let gnr = port(0x524, 0xa40, 0x570);
    let good = [(1, 0x10_0000), (2, 0x5000_0000), (3, 0x4), (5, 0x200_0000)];
    // The source, and the message and the registers that it was asked by.
    let find = |root, family, model, regs: MailboxRegs, replies: &[(u32, u32)]| {
        let mut st = state(root);
        let mut mb = Fake::new(st.info, RESULT_OK);
        mb.regs[regs.response as usize / 4] = RESULT_OK;
        mb.s2d = Some((regs, replies.to_vec()));
        let source = stb::init(&mut mb, &mut st, Cpu { family, model });
        let message = mb.writes.iter().find(|(reg, _)| *reg == regs.message);
        (source, message.map(|(_, id)| *id), mb.stb)
    };
    for (root, family, model, regs, message) in [
        (YC, 0x19, 0x44, s2d, 0x9b),
        (CB, 0x19, 0x61, s2d, 0xbe),
        (CB, 0x1a, 0x44, gnr, 0x9b),
        (PS, 0x19, 0x74, s2d, 0x85),
        (M20H_ROOT, 0x1a, 0x24, s2d, 0xde),
        (M60H_ROOT, 0x1a, 0x70, s2d, 0xf1),
    ] {
        let found = find(root, family, model, regs, &good);
        let mapped = Some((0x4_5000_0000, 0x200_0000));
        if found != (Ok(Source::Dram), Some(message), mapped) {
            return TestResult::Fail("the mailbox of the spill to DRAM");
        }
    }
    if find(CZN, 0x19, 0x50, s2d, &good) != (Ok(Source::Fifo), None, None) {
        return TestResult::Fail("an SoC without the spill reads the FIFO");
    }
    // No size of the DRAM: the default. A wrong size or address: no buffer.
    let (_, _, mapped) = find(PS, 0x19, 0x74, s2d, &good[..3]);
    if mapped != Some((0x4_5000_0000, 0x100_0000)) {
        return TestResult::Fail("the default size of the DRAM");
    }
    let small = [(1, 0x1000)];
    let nowhere = [(1, 0x10_0000), (2, 0), (3, 0)];
    for replies in [&small[..], &nowhere[..]] {
        let (source, _, mapped) = find(PS, 0x19, 0x74, s2d, replies);
        if source.is_ok() || mapped.is_some() {
            return TestResult::Fail("a buffer that the firmware does not have");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/amd_pmc", amd_pmc_finds_the_trace_buffer);

/// `stb_read`: the FIFO in order; from DRAM the samples so far, a ring that has
/// wrapped from its oldest byte on, or, with `dump_custom_stb`, everything before
/// the reserved part.
fn amd_pmc_reads_the_trace_buffer() -> TestResult {
    static LOG_PMC: Pmc<Fake> = Pmc::new();
    let port = amd_smu::MailboxRegs {
        message: 0xa20,
        argument: 0xa88,
        response: 0xa80,
    };
    let bind = |samples: u32| {
        let (mut mb, mut st) = pmc(cpu_id::PS, 0x004c_4a00);
        mb.regs[0xa80 / 4] = RESULT_OK;
        let replies = [
            (1, 0x10_0000),
            (2, 0x5000_0000),
            (3, 0),
            (4, samples),
            (5, 0x14_0000),
        ];
        mb.s2d = Some((port, replies.to_vec()));
        let cpu = stb::Cpu {
            family: 0x19,
            model: 0x74,
        };
        let found = stb::init(&mut mb, &mut st, cpu).is_ok();
        *amd_smu::lock(&LOG_PMC.lock, WaitMode::Spin) = Some(Bound {
            mmio: mb,
            state: st,
        });
        found
    };
    let dram = |whole| narf_scheduler::block_on_spin(stb::read_dram(&LOG_PMC, whole));
    let result = (|| {
        if !bind(0x1_8000) {
            return Err("the buffer was not found");
        }
        let log = dram(false).map_err(|_| "reading some samples failed")?;
        if log.len() != 0x1_8000 || log[0] != 0 || log[0x1_7fff] != 1 {
            return Err("the samples so far");
        }
        // The last push was 128 KiB into the second round.
        let _ = bind(0x12_0000);
        let log = dram(false).map_err(|_| "reading a full ring failed")?;
        let ends = [log[0], log[0xd_ffff], log[0xe_0000], log[0xf_ffff]];
        if log.len() != 0x10_0000 || ends != [2, 15, 0, 1] {
            return Err("a ring that has wrapped");
        }
        let log = dram(true).map_err(|_| "reading everything failed")?;
        if log.len() != 0x4_0000 || log[0x3_ffff] != 3 {
            return Err("the whole buffer without its reserved part");
        }
        let marked = LOG_PMC.with_lock(WaitMode::Spin, |bound| bound.mmio.marks.clone());
        if marked != Some(alloc::vec![stb::DUMMY_PC; 2]) {
            return Err("a read leaves its mark");
        }
        let fifo = narf_scheduler::block_on_spin(stb::read_fifo(&LOG_PMC))
            .map_err(|_| "reading the FIFO failed")?;
        if fifo.len() != 0x4000 || fifo[..8] != [1, 0, 0, 0, 2, 0, 0, 0] {
            return Err("the words of the FIFO");
        }
        Ok(())
    })();
    *amd_smu::lock(&LOG_PMC.lock, WaitMode::Spin) = None;
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers/platform/amd_pmc", amd_pmc_reads_the_trace_buffer);

/// `/sys/module/amd_pmc/parameters`: `dump_custom_stb` takes effect at once, and
/// both parameters are 0644.
fn amd_pmc_trace_buffer_parameters() -> TestResult {
    stb::install_params();
    let Some(params) = narf_filesystem::sysfs::find_module_kobject("amd_pmc")
        .and_then(|module| module.get_child("parameters"))
    else {
        return TestResult::Fail("no parameters");
    };
    let modes = ["enable_stb", "dump_custom_stb"].map(|name| params.attr_mode(name));
    let before = stb::dump_whole();
    let stored = params.attr_store("dump_custom_stb", b"1") == Some(Ok(()));
    let on = stb::dump_whole() && params.attr_show("dump_custom_stb").as_deref() == Some("Y\n");
    let _ = params.attr_store("dump_custom_stb", if before { b"1" } else { b"0" });
    if modes != [Some(0o644); 2] || !stored || !on || stb::dump_whole() != before {
        return TestResult::Fail("the parameters of the trace buffer");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/platform/amd_pmc", amd_pmc_trace_buffer_parameters);

/// An MP2 with a log: `valid` is its mark, and it answers a command after `busy`
/// reads, or never.
struct FakeMp2 {
    valid: u32,
    busy: Option<u32>,
    asked: bool,
    writes: Vec<(u32, u32)>,
    regions: Vec<usize>,
}
impl mp2::Port for FakeMp2 {
    fn read(&mut self, reg: u32) -> u32 {
        match (reg, self.busy.as_mut()) {
            (mp2::P2C_MSG1, _) => self.valid,
            (_, Some(0)) if self.asked => 0xffff_f02a,
            (_, Some(left)) if self.asked => {
                *left -= 1;
                0x12a
            }
            _ => 0,
        }
    }
    fn write(&mut self, reg: u32, value: u32) {
        self.asked |= reg == mp2::C2P_MSG0;
        self.writes.push((reg, value));
    }
    fn region(&mut self, len: usize) -> Option<u64> {
        self.regions.push(len);
        Some(0x1_2345_6000)
    }
    fn copy(&mut self, out: &mut [u8]) {
        out.fill(0x5a);
    }
}

/// `mp2_stb.c`: the MP2 is asked for its log once, by the length that it tells,
/// and only if it has one.
fn amd_pmc_reads_the_trace_buffer_of_the_boot_before() -> TestResult {
    use narf_filesystem::FsError;
    // Two reads: what they gave, what was written, and the memory it took.
    let ask = |valid, busy: Option<u32>| {
        let port = FakeMp2 {
            valid,
            busy,
            asked: false,
            writes: Vec::new(),
            regions: Vec::new(),
        };
        let timeout_ms = busy.map_or(1, |_| mp2::RESP_TIMEOUT_MS);
        let mut mp2 = mp2::Mp2::new(port, timeout_ms);
        let results = [(); 2].map(|()| {
            narf_scheduler::block_on_spin(mp2.read())
                .map(|log| (log.len(), log.iter().all(|b| *b == 0x5a)))
        });
        (results, mp2.port.writes, mp2.port.regions)
    };
    let command = [
        (mp2::C2P_MSG1, 0x2345_6000),
        (mp2::C2P_MSG1 + 4, 1),
        (mp2::C2P_MSG0, 0x3a),
    ];
    for (valid, len) in [(0x1_000a, 0x800), (0x4_000a, 0x4000)] {
        let (results, writes, regions) = ask(valid, Some(3));
        if results != [Ok((len, true)); 2] || writes != command || regions != [len] {
            return TestResult::Fail("the log and the one command for it");
        }
    }
    for (valid, error) in [
        (0x1_000b, FsError::BadChecksum),
        (0x2_000a, FsError::InvalidData),
    ] {
        let (results, writes, regions) = ask(valid, Some(0));
        if results != [Err(error); 2] || !writes.is_empty() || !regions.is_empty() {
            return TestResult::Fail("an MP2 without a log was asked for it");
        }
    }
    // No answer: a second read asks again, with the same memory.
    let (results, writes, regions) = ask(0x1_000a, None);
    if results != [Err(FsError::OperationNotSupported); 2]
        || writes.len() != 2 * command.len()
        || regions != [0x800]
    {
        return TestResult::Fail("an MP2 that does not answer");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/platform/amd_pmc",
    amd_pmc_reads_the_trace_buffer_of_the_boot_before
);

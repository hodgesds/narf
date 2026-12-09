// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc6): arch/x86/kernel/cpu/mce/core.c
//   (do_machine_check) and arch/x86/kernel/cpu/mce/severity.c.

//! Smokes for the `#MC` path: synthetic errors in the fake bank set go
//! through [`super::do_machine_check`] as frame/'s vector-18 entry would
//! hand them over, without raising a real `#MC`; and Linux's grading rows.

use core::fmt;
use core::sync::atomic::Ordering;

use narf_kernel_test::TestResult;

use super::super::mce::{MCG_STATUS_EIPV, MCG_STATUS_LMCE, MCG_STATUS_MCIP, MCG_STATUS_RIPV};
use super::super::mce_core::{
    self as core_mce, McRecord, MCI_STATUS_ADDRV, MCI_STATUS_DEFERRED, MCI_STATUS_EN,
    MCI_STATUS_MISCV, MCI_STATUS_OVER, MCI_STATUS_PCC, MCI_STATUS_S, MCI_STATUS_UC, MCI_STATUS_VAL,
};
use super::super::mce_severity::{
    error_context, mce_severity, severity_amd, Context, SevConfig, MCE_AO_SEVERITY,
    MCE_AR_SEVERITY, MCE_DEFERRED_SEVERITY, MCE_KEEP_SEVERITY, MCE_PANIC_SEVERITY,
    MCE_SOME_SEVERITY, MCE_UCNA_SEVERITY, MCE_UC_SEVERITY, MCI_STATUS_AR,
};
use super::{do_machine_check, drain, write_panic, McAction, McRegs};

/// A fixed buffer for the panic report.
struct Buf {
    bytes: [u8; 1024],
    len: usize,
}

impl fmt::Write for Buf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &b in s.as_bytes() {
            if self.len < self.bytes.len() {
                self.bytes[self.len] = b;
                self.len += 1;
            }
        }
        Ok(())
    }
}

impl Buf {
    fn text(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

static SEEN: narf_lib::sync::IrqSafeSpinLock<([McRecord; 4], usize)> =
    narf_lib::sync::IrqSafeSpinLock::new(([McRecord::ZERO; 4], 0));

fn capture(rec: &McRecord) -> bool {
    let mut g = SEEN.lock();
    let n = g.1;
    if n < 4 {
        g.0[n] = *rec;
        g.1 = n + 1;
    }
    true
}

const USER_CS: u64 = 0x33;
const KERNEL_CS: u64 = 0x08;
const IP: u64 = 0x4000_1000;
const STARTED: u64 = MCG_STATUS_RIPV | MCG_STATUS_EIPV | MCG_STATUS_MCIP;

fn fake_exception_checks(cpu: u32) -> Result<(), &'static str> {
    let fake = core_mce::fake();
    let user = McRegs {
        ip: IP,
        cs: USER_CS,
    };
    // A recoverable uncorrected error (no SER: "Uncorrected", MCE_UC in user
    // context) in bank 0 beside a corrected one in bank 1.
    let uc = MCI_STATUS_VAL | MCI_STATUS_UC | MCI_STATUS_EN | MCI_STATUS_ADDRV | 0x0134;
    let ce = MCI_STATUS_VAL | MCI_STATUS_EN | 0x009f;
    fake.status[0].store(uc, Ordering::Relaxed);
    fake.addr[0].store(0xdead_0000, Ordering::Relaxed);
    fake.status[1].store(ce, Ordering::Relaxed);
    fake.mcgstatus.store(STARTED, Ordering::Relaxed);
    SEEN.lock().1 = 0;
    let before = super::exceptions();
    if !matches!(do_machine_check(&user), McAction::Return) {
        return Err("a recoverable user-mode error did not return");
    }
    if super::exceptions() != before + 1 {
        return Err("#MC not counted");
    }
    if fake.status[0].load(Ordering::Relaxed) != 0 {
        return Err("the graded bank was not cleared");
    }
    if fake.status[1].load(Ordering::Relaxed) != ce {
        return Err("#MC took the corrected error from the poller");
    }
    if fake.mcgstatus.load(Ordering::Relaxed) != 0 {
        return Err("MCG_STATUS not cleared on return");
    }
    if drain() != 1 {
        return Err("the record pool did not hold exactly one record");
    }
    let (rec, seen) = {
        let g = SEEN.lock();
        (g.0[0], g.1)
    };
    if seen != 1
        || rec.bank != 0
        || rec.status != uc
        || rec.addr != 0xdead_0000
        || rec.cpu != cpu
        || rec.ip != IP
        || rec.cs != USER_CS
        || rec.mcgstatus != STARTED
        || rec.severity != MCE_UC_SEVERITY
        || rec.tsc == 0
    {
        return Err("the decoder chain saw a different record");
    }
    fake.status[1].store(0, Ordering::Relaxed);

    // Processor context corrupt, broadcast (no LMCES): no rendezvous, so
    // the current CPU panics; the banks and MCG_STATUS stay latched.
    let pcc = MCI_STATUS_VAL | MCI_STATUS_UC | MCI_STATUS_EN | MCI_STATUS_PCC;
    fake.status[2].store(pcc, Ordering::Relaxed);
    fake.mcgstatus.store(STARTED, Ordering::Relaxed);
    let McAction::Panic(p) = do_machine_check(&user) else {
        return Err("PCC did not panic");
    };
    if p.msg != "Fatal machine check on current CPU"
        || p.exp != Some("Processor context corrupt")
        || p.worst.bank != 2
    {
        return Err("PCC panic carries the wrong reason");
    }
    if fake.status[2].load(Ordering::Relaxed) != pcc
        || fake.mcgstatus.load(Ordering::Relaxed) != STARTED
    {
        return Err("a fatal #MC cleared the banks");
    }
    let mut out = Buf {
        bytes: [0; 1024],
        len: 0,
    };
    write_panic(&mut out, &p);
    let text = out.text();
    if !text.contains("mce: [Hardware Error]: CPU ")
        || !text.contains(": Machine Check Exception: 7 Bank 2: ")
        || !text.contains("mce: [Hardware Error]: RIP 33:<0000000040001000> \n")
        || !text.ends_with("mce: [Hardware Error]: Machine check: Processor context corrupt\n")
    {
        return Err("panic report format");
    }
    drain();

    // The same error signalled locally (LMCES): "Fatal local machine check".
    fake.mcgstatus
        .store(STARTED | MCG_STATUS_LMCE, Ordering::Relaxed);
    match do_machine_check(&user) {
        McAction::Panic(p) if p.msg == "Fatal local machine check" => {}
        _ => return Err("local PCC is not a fatal local machine check"),
    }
    fake.status[2].store(0, Ordering::Relaxed);
    drain();

    // Kernel mode without RIPV: "In kernel and no restart IP".
    fake.status[0].store(
        MCI_STATUS_VAL | MCI_STATUS_UC | MCI_STATUS_EN,
        Ordering::Relaxed,
    );
    fake.mcgstatus
        .store(MCG_STATUS_EIPV | MCG_STATUS_MCIP, Ordering::Relaxed);
    let kernel = McRegs {
        ip: 0xffff_ffff_8000_1000,
        cs: KERNEL_CS,
    };
    match do_machine_check(&kernel) {
        McAction::Panic(p) if p.exp == Some("In kernel and no restart IP") => {}
        _ => return Err("kernel #MC without RIPV did not panic"),
    }
    // MCIP clear: "MCIP not set in MCA handler".
    fake.mcgstatus
        .store(MCG_STATUS_RIPV | MCG_STATUS_EIPV, Ordering::Relaxed);
    match do_machine_check(&user) {
        McAction::Panic(p) if p.exp == Some("MCIP not set in MCA handler") => {}
        _ => return Err("#MC without MCIP did not panic"),
    }
    fake.status[0].store(0, Ordering::Relaxed);
    fake.mcgstatus.store(0, Ordering::Relaxed);
    drain();
    Ok(())
}

fn smoke_mce_exception_fake_banks() -> TestResult {
    if !crate::x86_64::mce::is_supported() {
        return TestResult::Skip("MCA not advertised");
    }
    core_mce::late_init();
    core_mce::register_decoder(capture);
    // The harness runs smokes on one CPU; the fake bank set is that CPU's,
    // as a `#MC` reads the banks of the CPU it lands on.
    let cpu = narf_lib::percpu::current_cpu() as u32;
    core_mce::fake_enable(4, cpu);
    let r = if narf_lib::percpu::current_cpu() as u32 == cpu {
        fake_exception_checks(cpu)
    } else {
        Err("the smoke moved off the fake CPU")
    };
    core_mce::fake_disable();
    core_mce::unregister_decoder(capture);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
narf_kernel_test::kernel_test_in!("arch/mce", smoke_mce_exception_fake_banks);

fn rec(status: u64, mcgstatus: u64, cs: u64) -> McRecord {
    McRecord {
        status,
        mcgstatus,
        cs,
        ..McRecord::ZERO
    }
}

/// Linux's grading rows: Intel with and without SER (no
/// `CONFIG_MEMORY_FAILURE`), and AMD's.
fn smoke_mce_severity_rules() -> TestResult {
    let ser = SevConfig {
        ser: true,
        ..SevConfig::default()
    };
    let noser = SevConfig::default();
    let s = MCI_STATUS_VAL | MCI_STATUS_EN;
    let cases: [(u64, u64, u64, &SevConfig, u8, &str); 9] = [
        // Without memory_failure, a data-load SRAR is "unknown MCACOD".
        (
            s | MCI_STATUS_UC
                | MCI_STATUS_S
                | MCI_STATUS_AR
                | MCI_STATUS_ADDRV
                | MCI_STATUS_MISCV
                | 0x0134,
            STARTED,
            USER_CS,
            &ser,
            MCE_PANIC_SEVERITY,
            "Action required: unknown MCACOD",
        ),
        (
            s | MCI_STATUS_UC | MCI_STATUS_S | 0x00c3,
            STARTED,
            USER_CS,
            &ser,
            MCE_AO_SEVERITY,
            "Action optional: memory scrubbing error",
        ),
        (
            s | MCI_STATUS_UC | 0x0005,
            STARTED,
            KERNEL_CS,
            &ser,
            MCE_UCNA_SEVERITY,
            "Uncorrected no action required",
        ),
        (
            s | 0x0005,
            STARTED,
            KERNEL_CS,
            &ser,
            MCE_KEEP_SEVERITY,
            "Non signaled machine check",
        ),
        (
            s | MCI_STATUS_UC | MCI_STATUS_S | 0x0005,
            STARTED,
            KERNEL_CS,
            &ser,
            MCE_SOME_SEVERITY,
            "Action optional: unknown MCACOD",
        ),
        (
            s | 0x0005,
            STARTED,
            KERNEL_CS,
            &noser,
            MCE_KEEP_SEVERITY,
            "Corrected error",
        ),
        (
            s | MCI_STATUS_UC,
            STARTED,
            KERNEL_CS,
            &noser,
            MCE_PANIC_SEVERITY,
            "Uncorrected in kernel",
        ),
        (
            s | MCI_STATUS_UC | MCI_STATUS_OVER,
            STARTED,
            USER_CS,
            &noser,
            MCE_PANIC_SEVERITY,
            "Overflowed uncorrected",
        ),
        (
            s | MCI_STATUS_UC,
            MCG_STATUS_MCIP,
            USER_CS,
            &noser,
            MCE_PANIC_SEVERITY,
            "Neither restart nor error IP",
        ),
    ];
    for (status, mcg, cs, cfg, sev, msg) in cases {
        if mce_severity(&rec(status, mcg, cs), true, cfg) != (sev, Some(msg)) {
            return TestResult::Fail("an Intel severity row graded differently");
        }
    }
    // "Not enabled" only applies to an exception.
    let off = rec(MCI_STATUS_VAL | MCI_STATUS_UC, STARTED, USER_CS);
    if mce_severity(&off, true, &noser).0 != 0 || mce_severity(&off, false, &noser).0 == 0 {
        return TestResult::Fail("EN=0 is not graded by context");
    }
    if error_context(&rec(0, 0, USER_CS)) != Context::User
        || error_context(&rec(0, STARTED, KERNEL_CS)) != Context::Kernel
    {
        return TestResult::Fail("error_context");
    }

    let amd = SevConfig {
        amd: true,
        succor: true,
        ..SevConfig::default()
    };
    let uc = s | MCI_STATUS_UC;
    let amd_cases: [(u64, Context, &SevConfig, u8, Option<&str>); 6] = [
        (
            uc | MCI_STATUS_PCC,
            Context::User,
            &amd,
            MCE_PANIC_SEVERITY,
            Some("Processor Context Corrupt"),
        ),
        (
            uc | MCI_STATUS_DEFERRED,
            Context::User,
            &amd,
            MCE_DEFERRED_SEVERITY,
            None,
        ),
        (s, Context::Kernel, &amd, MCE_KEEP_SEVERITY, None),
        (
            uc | MCI_STATUS_OVER,
            Context::User,
            &amd,
            MCE_PANIC_SEVERITY,
            Some("Overflowed uncorrected error without MCA Overflow Recovery"),
        ),
        (
            uc,
            Context::Kernel,
            &amd,
            MCE_PANIC_SEVERITY,
            Some("Uncorrected unrecoverable error in kernel context"),
        ),
        (uc, Context::User, &amd, MCE_AR_SEVERITY, None),
    ];
    for (status, ctx, cfg, sev, msg) in amd_cases {
        if severity_amd(&rec(status, STARTED, 0), ctx, cfg) != (sev, msg) {
            return TestResult::Fail("an AMD severity rule graded differently");
        }
    }
    let no_succor = SevConfig {
        succor: false,
        ..amd
    };
    if severity_amd(&rec(uc, STARTED, USER_CS), Context::User, &no_succor).0 != MCE_PANIC_SEVERITY {
        return TestResult::Fail("UC without SUCCOR is not a panic");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("arch/mce", smoke_mce_severity_rules);

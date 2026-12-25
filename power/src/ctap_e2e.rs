// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `narf.ctap_e2e=acceptance`: the guest half of
//! `cargo narf smoke ctap-e2e` (#1007).
//!
//! QEMU has no CTAP HID device model, so the fixture CTAP2 token
//! runs in-guest, speaking real CTAPHID reports through the same
//! `HidPipe` seam the xHCI binding uses, and the fixture TPM
//! answers the real TPM 2.0 command stream the anchor emits.
//! The acceptance sequence enrolls primary + backup tokens
//! (touch + PIN), seals a token-policy image, resumes through
//! each token, counts wrong-PIN retries, refuses a forged
//! assertion and an unplugged token, then runs the fixture-TPM
//! slot conversation: seal/unseal round trip, PCR-drift
//! refusal, absent-TPM unavailability, and the NV epoch. Every
//! line the host parses starts with [`MARKER`]; the verdict is
//! `PASS` or `FAIL <stage>: <reason>`, followed by a QEMU
//! debug-exit. Inert without the parameter.
//!
//! This module exists only in `ctap-e2e` builds (fixture token +
//! fixture TPM); it must never ship in a production kernel. The
//! silicon remainder — a real token and a real TPM — is
//! hardware validation, not something this harness can claim.

pub const MARKER: &str = "CTAP-E2E:";
/// Debug-exit codes: QEMU exits with `code << 1 | 1` on x86_64.
pub const EXIT_PASS: u32 = 0x20;
pub const EXIT_FAIL: u32 = 0x21;

fn say(text: &str) {
    narf_console::write_str(&alloc::format!("{MARKER} {text}\n"));
}

fn exit(code: u32) -> ! {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: port 0xF4 is QEMU's debug-exit device; elsewhere it halts.
    unsafe {
        narf_arch::x86_64::exit_qemu(code)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: semihosting SYS_EXIT_EXTENDED; elsewhere it halts.
    unsafe {
        narf_arch::aarch64::exit_qemu(code)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = code;
        narf_arch::halt_forever()
    }
}

async fn run_acceptance() {
    say("start");
    let mut progress = |stage: &str| say(stage);
    if let Err((stage, msg)) = crate::token_resume_tests::acceptance(&mut progress) {
        say(&alloc::format!("FAIL {stage}: {msg}"));
        exit(EXIT_FAIL);
    }
    say("token-enrolled token-resumed");
    if let Err((stage, msg)) = crate::tpm_anchor_tests::acceptance(&mut progress) {
        say(&alloc::format!("FAIL {stage}: {msg}"));
        exit(EXIT_FAIL);
    }
    say("tpm-sealed tpm-unsealed");
    say("PASS");
    exit(EXIT_PASS);
}

/// The Stage::Late initcall: spawn the acceptance sequence when
/// `narf.ctap_e2e=acceptance` is on the kernel command line.
pub fn initcall() -> narf_init::InitResult {
    match narf_boot::args().value("narf.ctap_e2e") {
        Some("acceptance") => {
            narf_scheduler::spawn(run_acceptance());
            narf_init::InitResult::Ok
        }
        _ => narf_init::InitResult::NotPresent,
    }
}

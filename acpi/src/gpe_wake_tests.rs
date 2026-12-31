// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

fn fixed_gpe_gas_never_reinterprets_memory_or_wrapping_ports() -> TestResult {
    let valid = GpeBlockInfo {
        address: 0x700,
        byte_count: 4,
        base_gsi: 64,
        address_space: 1,
        bit_offset: 0,
        access_size: 1,
    };
    if !super::super::gpe_byte_ports_valid(valid) {
        return TestResult::Fail("literal fixed GPE byte-port GAS rejected");
    }
    for malformed in [
        GpeBlockInfo {
            address_space: 0,
            ..valid
        },
        GpeBlockInfo {
            address_space: 2,
            ..valid
        },
        GpeBlockInfo {
            address: 0x1_0700,
            ..valid
        },
        GpeBlockInfo {
            address: 0xfffe,
            ..valid
        },
        GpeBlockInfo {
            bit_offset: 1,
            ..valid
        },
        GpeBlockInfo {
            access_size: 2,
            ..valid
        },
        GpeBlockInfo {
            byte_count: 3,
            ..valid
        },
        GpeBlockInfo {
            byte_count: 0,
            ..valid
        },
    ] {
        if super::super::gpe_byte_ports_valid(malformed) {
            return TestResult::Fail("unsupported GAS geometry became byte-port authority");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "acpi/gpe_wake",
    fixed_gpe_gas_never_reinterprets_memory_or_wrapping_ports
);

#[cfg(target_arch = "x86_64")]
fn native_wake_gpe_retains_shared_runtime_enables_and_failed_readback_owner() -> TestResult {
    let block = GpeBlockInfo {
        address: 0x700,
        byte_count: 4,
        base_gsi: 64,
        address_space: 1,
        bit_offset: 0,
        access_size: 1,
    };
    // EC69 pending+enabled, stale70 pending.
    let mut bytes = [0x60, 0, 0x20, 0];
    // SAFETY: this serialized kernel smoke owns the complete scoped model;
    // every live lease is released before the model guard restores FADT.
    let mut registers = match unsafe { __test_registers(block, &mut bytes) } {
        Ok(model) => model,
        Err(_) => return TestResult::Fail("GPE byte model registration failed"),
    };
    let claim_model = |number| {
        // SAFETY: the scoped fixture above owns the exact RAM/W1C registers,
        // and all claims below retire before that fixture is restored.
        unsafe { claim(number) }
    };
    let release_model = |lease: &mut WakeGpe| {
        // SAFETY: this token belongs to the same live scoped register model;
        // the test retains its exact ownership until release returns.
        unsafe { release(lease) }
    };
    let mut lease = match claim_model(70) {
        Ok(lease) => lease,
        Err(_) => return TestResult::Fail("disabled actual bit could not be claimed"),
    };
    if !lease.enabled() || !armed(70) || registers.byte(0) != 0x20 || registers.byte(2) != 0x60 {
        return TestResult::Fail(
            "wake arm erased shared runtime status or failed to clear disabled stale status",
        );
    }
    if !matches!(claim_model(70), Err(WakeGpeError::Busy)) || registers.byte(2) != 0x60 {
        return TestResult::Fail("duplicate wake owner changed the shared enable register");
    }
    // A runtime consumer enabled while a lease exists must survive terminal
    // wake cleanup, even when it shares the same physical enable byte.
    super::super::enable_gpe(71);
    if release_model(&mut lease).is_err() || armed(70) || registers.byte(2) != 0xa0 {
        return TestResult::Fail(
            "wake cleanup lost another runtime enable or retained its own bit",
        );
    }
    registers.set_byte(0, 0xa0);
    let mut existing = claim_model(71).unwrap();
    if registers.byte(0) != 0xa0 {
        return TestResult::Fail("claim erased an already-enabled runtime GPE event");
    }
    if release_model(&mut existing).is_err() || registers.byte(2) != 0xa0 {
        return TestResult::Fail("already-enabled runtime GPE was disabled after wake");
    }
    registers.set_stuck_enable(0x40);
    let mut failed = claim_model(70).unwrap();
    if failed.enabled() || armed(70) || !matches!(claim_model(70), Err(WakeGpeError::Busy)) {
        return TestResult::Fail(
            "failed enable readback released ambiguous ownership or armed wake",
        );
    }
    if release_model(&mut failed).is_err() {
        return TestResult::Fail("failed enable claim could not be explicitly retired");
    }
    registers.set_stuck_enable(0);
    let mut again = claim_model(70).unwrap();
    if !again.enabled() || release_model(&mut again).is_err() {
        return TestResult::Fail("terminal cleanup prevented a new exact GPE claim");
    }
    let (status, count) = super::super::gpe_block_status_irq(block);
    if count != 2 || status[..2] != [0xa0, 0] {
        return TestResult::Fail("real SCI register reader did not use the scoped W1C result");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "acpi/gpe_wake",
    native_wake_gpe_retains_shared_runtime_enables_and_failed_readback_owner
);

/// ACPICA `acpi_enable_gpe` / `acpi_disable_gpe` reference counting, the
/// wake mask and the whole-block rewrites of `acpi_hw_legacy_sleep`.
#[cfg(target_arch = "x86_64")]
fn acpi_gpe_references_wake_mask_and_block_rewrites() -> TestResult {
    let block = GpeBlockInfo {
        address: 0x700,
        byte_count: 4,
        base_gsi: 64,
        address_space: 1,
        bit_offset: 0,
        access_size: 1,
    };
    // GPE 66 has a stale status.
    let mut bytes = [0x04, 0, 0, 0];
    // SAFETY: serialized smoke owning the scoped register model.
    let registers = match unsafe { __test_registers(block, &mut bytes) } {
        Ok(model) => model,
        Err(_) => return TestResult::Fail("GPE byte model registration failed"),
    };
    // First reference: stale status cleared, enable set; the second is a
    // count only.
    if acpi_enable_gpe(66).is_err()
        || registers.byte(0) != 0
        || registers.byte(2) != 0x04
        || acpi_enable_gpe(66).is_err()
        || runtime_refs(66) != 2
    {
        return TestResult::Fail("acpi_ev_add_gpe_reference differs from ACPICA");
    }
    if acpi_disable_gpe(66).is_err()
        || registers.byte(2) != 0x04
        || acpi_disable_gpe(66).is_err()
        || registers.byte(2) != 0
        || acpi_disable_gpe(66) != Err(WakeGpeError::Stale)
    {
        return TestResult::Fail("acpi_ev_remove_gpe_reference differs from ACPICA");
    }
    if acpi_enable_gpe(200) != Err(WakeGpeError::Unsupported) {
        return TestResult::Fail("a GPE outside the block must be refused");
    }
    // GPE 70 may wake, GPE 65 runs: disable_all clears both enables and
    // the status; the wake set brings back 70 only, the runtime set 65.
    if acpi_set_gpe_wake_mask(70, true) != Err(WakeGpeError::NotWake)
        || acpi_mark_gpe_for_wake(70).is_err()
        || in_wake_mask(70)
        || acpi_set_gpe_wake_mask(70, true).is_err()
        || !in_wake_mask(70)
    {
        return TestResult::Fail("only a GPE marked for wake enters the wake mask");
    }
    super::super::enable_gpe(65);
    if registers.byte(2) != 0x02 {
        return TestResult::Fail("runtime enable missing");
    }
    disable_all_gpes();
    if registers.byte(2) != 0 || registers.byte(3) != 0 {
        return TestResult::Fail("acpi_hw_disable_all_gpes left an enable");
    }
    enable_all_wakeup_gpes();
    if registers.byte(2) != 0x40 || registers.byte(3) != 0 {
        return TestResult::Fail("acpi_hw_enable_all_wakeup_gpes differs from ACPICA");
    }
    enable_all_runtime_gpes();
    if registers.byte(2) != 0x02 {
        return TestResult::Fail("acpi_hw_enable_all_runtime_gpes differs from ACPICA");
    }
    drop(registers);
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "acpi/gpe_wake",
    acpi_gpe_references_wake_mask_and_block_rewrites
);

/// `acpi_ev_gpe_dispatch` / `acpi_ev_finish_gpe`: a GPE is off from its
/// interrupt until it was served. The status of an edge GPE is cleared before,
/// that of a level GPE after; a raw handler's GPE stays on.
#[cfg(target_arch = "x86_64")]
fn gpe_is_off_while_it_is_served() -> TestResult {
    let block = GpeBlockInfo {
        address: 0x700,
        byte_count: 4,
        base_gsi: 64,
        address_space: 1,
        bit_offset: 0,
        access_size: 1,
    };
    // GPEs 65 (level), 66 (edge) and 67 (raw) are latched.
    let mut bytes = [0x0e, 0, 0, 0];
    // SAFETY: serialized smoke owning the scoped register model.
    let mut registers = match unsafe { __test_registers(block, &mut bytes) } {
        Ok(model) => model,
        Err(_) => return TestResult::Fail("GPE byte model registration failed"),
    };
    if begin_dispatch_irq(block, 65, GpeDispatch::Level) || registers.byte(0) != 0x0e {
        return TestResult::Fail("a GPE that is off was dispatched");
    }
    for number in 65..68 {
        super::super::enable_gpe(number);
    }
    let level = begin_dispatch_irq(block, 65, GpeDispatch::Level);
    let edge = begin_dispatch_irq(block, 66, GpeDispatch::Edge);
    let raw = begin_dispatch_irq(block, 67, GpeDispatch::Raw);
    if [level, edge, raw] != [true; 3] {
        return TestResult::Fail("an enabled and latched GPE must be dispatched");
    }
    if registers.byte(0) != 0x02 || registers.byte(2) != 0x08 {
        return TestResult::Fail("dispatch must turn level and edge off and clear edge and raw");
    }
    // The level source is still asserted: no second dispatch, no interrupt.
    if begin_dispatch_irq(block, 65, GpeDispatch::Level) {
        return TestResult::Fail("a GPE being served was dispatched again");
    }
    // Unmasking does not turn it on early either.
    if acpi_mask_gpe(65, true).is_err()
        || acpi_mask_gpe(65, false).is_err()
        || registers.byte(2) != 0x08
    {
        return TestResult::Fail("unmask turned on a GPE that is being served");
    }
    // An edge that comes while the method runs stays latched for the enable.
    registers.set_byte(0, 0x06);
    if finish_dispatch(65, true) || finish_dispatch(66, true) || finish_dispatch(67, true) {
        return TestResult::Fail("a claimed GPE was left off");
    }
    if registers.byte(0) != 0x04 || registers.byte(2) != 0x0e {
        return TestResult::Fail("finish must clear level only and turn the GPEs on");
    }
    // Off by the time its method is done: it stays off.
    registers.set_byte(0, 0x02);
    let again = begin_dispatch_irq(block, 65, GpeDispatch::Level);
    if !again
        || drop_runtime_reference(65).is_err()
        || finish_dispatch(65, true)
        || registers.byte(2) != 0x0c
    {
        return TestResult::Fail("finish turned on a GPE without a runtime enable");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi/gpe_wake", gpe_is_off_while_it_is_served);

/// A GPE nothing serves stays off after its first event; one a wake lease or an
/// ACPI reference wants comes back on.
#[cfg(target_arch = "x86_64")]
fn unclaimed_gpe_stays_off_unless_it_may_wake() -> TestResult {
    let block = GpeBlockInfo {
        address: 0x700,
        byte_count: 4,
        base_gsi: 64,
        address_space: 1,
        bit_offset: 0,
        access_size: 1,
    };
    let mut bytes = [0x02, 0, 0, 0];
    // SAFETY: serialized smoke owning the scoped register model; the lease is
    // released before the model guard restores the FADT blocks.
    let mut registers = match unsafe { __test_registers(block, &mut bytes) } {
        Ok(model) => model,
        Err(_) => return TestResult::Fail("GPE byte model registration failed"),
    };
    super::super::enable_gpe(65);
    if !begin_dispatch_irq(block, 65, GpeDispatch::Level)
        || !finish_dispatch(65, false)
        || registers.byte(0) != 0
        || registers.byte(2) != 0
    {
        return TestResult::Fail("a GPE nothing serves must stay off");
    }
    enable_all_runtime_gpes();
    if registers.byte(2) != 0 {
        return TestResult::Fail("a resume turned on a GPE nothing serves");
    }
    // Its latch alone does not dispatch it again.
    registers.set_byte(0, 0x02);
    if begin_dispatch_irq(block, 65, GpeDispatch::Level) {
        return TestResult::Fail("a GPE that was left off was dispatched");
    }
    // A wake lease turns it on, sees its event and keeps it on.
    // SAFETY: the scoped model owns the registers.
    let Ok(mut lease) = (unsafe { claim(65) }) else {
        return TestResult::Fail("claim of the wake GPE");
    };
    registers.set_byte(0, 0x02);
    if !lease.enabled()
        || !begin_dispatch_irq(block, 65, GpeDispatch::Level)
        || !armed(65)
        || registers.byte(2) != 0
        || finish_dispatch(65, false)
        || registers.byte(0) != 0
        || registers.byte(2) != 0x02
    {
        return TestResult::Fail("a wake lease lost its GPE");
    }
    // Released while an event is being served: the enable it found was none.
    registers.set_byte(0, 0x02);
    let served = begin_dispatch_irq(block, 65, GpeDispatch::Level);
    // SAFETY: the token belongs to this live model.
    let released = unsafe { release(&mut lease) };
    if !served || released.is_err() || registers.byte(2) != 0 {
        return TestResult::Fail("release during a dispatch differs");
    }
    if finish_dispatch(65, true) || registers.byte(0) != 0 || registers.byte(2) != 0 {
        return TestResult::Fail("finish turned on a GPE whose lease is gone");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi/gpe_wake", unclaimed_gpe_stays_off_unless_it_may_wake);

/// A GPE that was left off since nothing served it is an ordinary one again
/// once something enables it: unmasking it and releasing a lease leave it on.
#[cfg(target_arch = "x86_64")]
fn left_off_gpe_can_be_enabled_again() -> TestResult {
    let block = GpeBlockInfo {
        address: 0x700,
        byte_count: 4,
        base_gsi: 64,
        address_space: 1,
        bit_offset: 0,
        access_size: 1,
    };
    let mut bytes = [0x02, 0, 0, 0];
    // SAFETY: serialized smoke owning the scoped register model; the lease is
    // released before the model guard restores the FADT blocks.
    let mut registers = match unsafe { __test_registers(block, &mut bytes) } {
        Ok(model) => model,
        Err(_) => return TestResult::Fail("GPE byte model registration failed"),
    };
    super::super::enable_gpe(65);
    if !begin_dispatch_irq(block, 65, GpeDispatch::Level) || !finish_dispatch(65, false) {
        return TestResult::Fail("a GPE nothing serves must be left off");
    }
    // A method came with a table: its first event is kept.
    registers.set_byte(0, 0x02);
    if enable_method_gpe(65).is_err() || registers.byte(0) != 0x02 || registers.byte(2) != 0x02 {
        return TestResult::Fail("a method's GPE must be turned on with its status kept");
    }
    if acpi_mask_gpe(65, true).is_err()
        || acpi_mask_gpe(65, false).is_err()
        || registers.byte(2) != 0x02
    {
        return TestResult::Fail("unmask left an enabled GPE off");
    }
    // SAFETY: the scoped model owns the registers.
    let Ok(mut lease) = (unsafe { claim(65) }) else {
        return TestResult::Fail("claim of the wake GPE");
    };
    // SAFETY: the token belongs to this live model.
    if unsafe { release(&mut lease) }.is_err() || registers.byte(2) != 0x02 {
        return TestResult::Fail("the release of a lease turned an enabled GPE off");
    }
    if !begin_dispatch_irq(block, 65, GpeDispatch::Level)
        || finish_dispatch(65, true)
        || registers.byte(0) != 0
        || registers.byte(2) != 0x02
    {
        return TestResult::Fail("the GPE is not served any more");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi/gpe_wake", left_off_gpe_can_be_enabled_again);

/// `acpi_set_gpe`: off while its handler polls the device, whatever else
/// writes the enable register, and on again only when the handler says so.
#[cfg(target_arch = "x86_64")]
fn polled_gpe_stays_off_until_its_handler_is_done() -> TestResult {
    let block = GpeBlockInfo {
        address: 0x700,
        byte_count: 4,
        base_gsi: 64,
        address_space: 1,
        bit_offset: 0,
        access_size: 1,
    };
    let mut bytes = [0, 0, 0, 0];
    // SAFETY: serialized smoke owning the scoped register model.
    let registers = match unsafe { __test_registers(block, &mut bytes) } {
        Ok(model) => model,
        Err(_) => return TestResult::Fail("GPE byte model registration failed"),
    };
    super::super::enable_gpe(67);
    if acpi_set_gpe(67, false).is_err() || registers.byte(2) != 0 {
        return TestResult::Fail("ACPI_GPE_DISABLE left the GPE on");
    }
    enable_all_runtime_gpes();
    if acpi_mask_gpe(67, true).is_err()
        || acpi_mask_gpe(67, false).is_err()
        || registers.byte(2) != 0
    {
        return TestResult::Fail("a polled GPE was turned on behind its handler");
    }
    if acpi_set_gpe(67, true).is_err() || registers.byte(2) != 0x08 {
        return TestResult::Fail("ACPI_GPE_ENABLE left the GPE off");
    }
    if acpi_set_gpe(200, true) != Err(WakeGpeError::Unsupported) {
        return TestResult::Fail("a GPE outside the block must be refused");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "acpi/gpe_wake",
    polled_gpe_stays_off_until_its_handler_is_done
);

/// While only the wake GPEs are on (`acpi_enable_all_wakeup_gpes`): the EC's
/// GPE is left out of the check for others, a GPE that is off counts for
/// nothing, and one that was being served comes back on only if it wakes.
#[cfg(target_arch = "x86_64")]
fn wake_only_gpes_are_checked_and_served() -> TestResult {
    let block = GpeBlockInfo {
        address: 0x700,
        byte_count: 4,
        base_gsi: 64,
        address_space: 1,
        bit_offset: 0,
        access_size: 1,
    };
    let mut bytes = [0, 0, 0, 0];
    // SAFETY: serialized smoke owning the scoped register model.
    let mut registers = match unsafe { __test_registers(block, &mut bytes) } {
        Ok(model) => model,
        Err(_) => return TestResult::Fail("GPE byte model registration failed"),
    };
    // GPE 66 is the EC's and wakes; 73 only runs.
    super::super::enable_gpe(66);
    super::super::enable_gpe(73);
    let marked = acpi_mark_gpe_for_wake(66).is_ok() && acpi_set_gpe_wake_mask(66, true).is_ok();
    registers.set_byte(1, 0x02);
    let running = any_gpe_status_set(Some(66)) && !any_gpe_status_set(Some(73));
    let begun = begin_dispatch_irq(block, 73, GpeDispatch::Edge);
    enable_all_wakeup_gpes();
    let served = !finish_dispatch(73, true) && registers.byte(2) == 0x04 && registers.byte(3) == 0;
    registers.set_byte(1, 0x02);
    let off = !any_gpe_status_set(Some(66));
    registers.set_byte(0, 0x04);
    let ec = !any_gpe_status_set(Some(66)) && any_gpe_status_set(None);
    enable_all_runtime_gpes();
    let back = registers.byte(2) == 0x04 && registers.byte(3) == 0x02;
    drop(registers);
    if !marked || !running || !off || !ec {
        return TestResult::Fail("acpi_any_gpe_status_set differs from ACPICA");
    }
    if !begun || !served || !back {
        return TestResult::Fail("a run-time GPE must stay off among the wake GPEs");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("acpi/gpe_wake", wake_only_gpes_are_checked_and_served);

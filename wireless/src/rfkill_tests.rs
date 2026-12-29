// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use alloc::string::String;
use narf_kernel_test::{kernel_test_in, TestResult};

static REGISTERED: IrqSafeSpinLock<Vec<String>> = IrqSafeSpinLock::new(Vec::new());
static UNREGISTERED: IrqSafeSpinLock<Vec<usize>> = IrqSafeSpinLock::new(Vec::new());
fn register(name: &str) -> usize {
    let mut registered = REGISTERED.lock();
    registered.push(String::from(name));
    100 + registered.len() - 1
}
fn unregister(handle: usize) {
    UNREGISTERED.lock().push(handle);
}
static HARD: IrqSafeSpinLock<Vec<(usize, bool, u8)>> = IrqSafeSpinLock::new(Vec::new());
fn set_hard(handle: usize, blocked: bool, reasons: u8) {
    HARD.lock().push((handle, blocked, reasons));
}

/// cfg80211's wiphy rfkill: a wiphy seen before the core is connected is
/// registered on install, a later one at once; the core's switch blocks
/// and unblocks exactly that wiphy; the last interface leaving
/// unregisters it.
fn smoke_wiphy_rfkill_registration_and_block() -> TestResult {
    __test_reset();
    REGISTERED.lock().clear();
    UNREGISTERED.lock().clear();
    const EARLY: u64 = 0x51_0001;
    const LATE: u64 = 0x51_0002;
    wiphy_added(EARLY);
    wiphy_added(EARLY);
    if !REGISTERED.lock().is_empty() || blocked(EARLY) {
        return TestResult::Fail("registered or blocked without an rfkill core");
    }
    install(Backend {
        register,
        unregister,
        set_hard,
    });
    wiphy_added(LATE);
    if REGISTERED.lock().len() != 2 || !REGISTERED.lock().iter().all(|n| n.starts_with("phy")) {
        return TestResult::Fail("each wiphy is not one phyN radio");
    }
    // Handles 100 (EARLY) and 101 (LATE).
    if !set_soft_blocked(100, true) || !blocked(EARLY) || blocked(LATE) {
        return TestResult::Fail("soft block did not reach exactly its wiphy");
    }
    if wowlan_arm_allowed(EARLY) || !wowlan_arm_allowed(LATE) {
        return TestResult::Fail("WoWLAN arm gate does not follow the soft block");
    }
    if !set_soft_blocked(100, false) || blocked(EARLY) {
        return TestResult::Fail("soft block not cleared");
    }
    if set_soft_blocked(7, true) {
        return TestResult::Fail("unknown radio accepted");
    }
    wiphy_removed(LATE);
    if *UNREGISTERED.lock() != [101] || set_soft_blocked(101, true) {
        return TestResult::Fail("removed wiphy still registered");
    }
    __test_reset();
    TestResult::Pass
}
kernel_test_in!("wireless/rfkill", smoke_wiphy_rfkill_registration_and_block);

/// `wiphy_rfkill_set_hw_state`: a hardware block reported before the
/// wiphy registers reaches the core at registration; later changes reach it
/// at once and only on a change; the hard block blocks the wiphy whatever
/// the soft state, and clearing the soft block leaves it blocked.
fn smoke_wiphy_rfkill_hardware_block() -> TestResult {
    __test_reset();
    REGISTERED.lock().clear();
    HARD.lock().clear();
    const PHY: u64 = 0x51_0003;
    set_hw_blocked(PHY, true);
    if wowlan_arm_allowed(PHY) {
        return TestResult::Fail("WoWLAN arm gate ignores the hardware block");
    }
    if !blocked(PHY) || !hw_blocked(PHY) || !REGISTERED.lock().is_empty() {
        return TestResult::Fail("early hardware block not kept or registered early");
    }
    install(Backend {
        register,
        unregister,
        set_hard,
    });
    wiphy_added(PHY);
    if REGISTERED.lock().len() != 1 || *HARD.lock() != [(100, true, HARD_BLOCK_SIGNAL)] {
        return TestResult::Fail("early hardware block not reported at registration");
    }
    set_hw_blocked(PHY, true);
    if HARD.lock().len() != 1 {
        return TestResult::Fail("unchanged hardware state reported again");
    }
    if !set_soft_blocked(100, false) || !blocked(PHY) {
        return TestResult::Fail("soft unblock cleared a hardware block");
    }
    set_hw_blocked(PHY, false);
    let reports = [
        (100, true, HARD_BLOCK_SIGNAL),
        (100, false, HARD_BLOCK_SIGNAL),
    ];
    if blocked(PHY) || hw_blocked(PHY) || *HARD.lock() != reports {
        return TestResult::Fail("hardware unblock not applied or not reported");
    }
    // Two reasons: the radio is blocked until both are gone.
    set_hw_blocked(PHY, true);
    set_hw_blocked_for(PHY, true, HARD_BLOCK_NOT_OWNER);
    set_hw_blocked(PHY, false);
    let still = hw_blocked(PHY);
    set_hw_blocked_for(PHY, false, HARD_BLOCK_NOT_OWNER);
    if !still || hw_blocked(PHY) || HARD.lock().len() != 6 {
        return TestResult::Fail("a hardware block with two reasons");
    }
    wiphy_added(PHY);
    if REGISTERED.lock().len() != 1 {
        return TestResult::Fail("registered wiphy registered twice");
    }
    __test_reset();
    TestResult::Pass
}
kernel_test_in!("wireless/rfkill", smoke_wiphy_rfkill_hardware_block);

/// A driver reports its switch from its own domain; netlink, sysfs and the
/// other drivers read the list, so it may not be that domain's memory.
fn smoke_wiphy_rfkill_state_is_shared() -> TestResult {
    __test_reset();
    const FIRST: u64 = 0x51_0100;
    {
        let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
            narf_lib::id::DomainId::DRIVER_0,
        );
        for wiphy in FIRST..FIRST + 40 {
            set_hw_blocked(wiphy, true);
        }
    }
    let shared = narf_memory::is_shared(PHYS.lock().as_slice());
    let kept = hw_blocked(FIRST) && hw_blocked(FIRST + 39);
    __test_reset();
    if !shared || !kept {
        return TestResult::Fail("the wiphys' switch states belong to one driver's domain");
    }
    TestResult::Pass
}
kernel_test_in!("wireless/rfkill", smoke_wiphy_rfkill_state_is_shared);

// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Clock framework smokes: refcounting, deferred resolution, DT
//! `clocks`/`clock-names` decoding, and fixed/fixed-factor
//! provider registration from a fixture tree. The DTB builder is
//! adapted from `firmware/fdt/src/pci_tests.rs` (`build_rooted`).

extern crate alloc;

use super::*;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

/// A provider that records every transition, so refcounting is
/// observable rather than assumed.
// NOTE: no `#[derive(Default)]` — `IrqSafeSpinLock` has no
// `Default` impl, so `new()` constructs each lock explicitly.
struct MockProvider {
    rate_hz: u64,
    prepares: IrqSafeSpinLock<u32>,
    unprepares: IrqSafeSpinLock<u32>,
    enables: IrqSafeSpinLock<u32>,
    disables: IrqSafeSpinLock<u32>,
}

impl MockProvider {
    fn new(rate_hz: u64) -> Arc<Self> {
        Arc::new(Self {
            rate_hz,
            prepares: IrqSafeSpinLock::new(0),
            unprepares: IrqSafeSpinLock::new(0),
            enables: IrqSafeSpinLock::new(0),
            disables: IrqSafeSpinLock::new(0),
        })
    }
}

impl ClockProvider for MockProvider {
    fn rate(&self, _specifier: &[u32]) -> Result<u64, ClockError> {
        Ok(self.rate_hz)
    }
    fn prepare(&self, _specifier: &[u32]) -> Result<(), ClockError> {
        *self.prepares.lock() += 1;
        Ok(())
    }
    fn unprepare(&self, _specifier: &[u32]) {
        *self.unprepares.lock() += 1;
    }
    fn enable(&self, _specifier: &[u32]) -> Result<(), ClockError> {
        *self.enables.lock() += 1;
        Ok(())
    }
    fn disable(&self, _specifier: &[u32]) {
        *self.disables.lock() += 1;
    }
}

fn smoke_clk_prepare_enable_refcounted() -> TestResult {
    let provider = MockProvider::new(24_000_000);
    let clock = Clock::from_provider(provider.clone(), Vec::new());
    // Enable before prepare is refused, as in Linux.
    if clock.enable() != Err(ClockError::NotPrepared) {
        return TestResult::Fail("enable without prepare must fail");
    }
    if clock.prepare_enable().is_err() || clock.prepare_enable().is_err() {
        return TestResult::Fail("prepare_enable failed");
    }
    // Two consumers, one provider transition each.
    if *provider.prepares.lock() != 1 || *provider.enables.lock() != 1 {
        return TestResult::Fail("provider transitions must be 0->1 only");
    }
    if !clock.is_prepared() || !clock.is_enabled() {
        return TestResult::Fail("clock must report prepared+enabled");
    }
    clock.disable_unprepare();
    if *provider.disables.lock() != 0 || *provider.unprepares.lock() != 0 {
        return TestResult::Fail("gate must stay up while a consumer holds it");
    }
    clock.disable_unprepare();
    if *provider.disables.lock() != 1 || *provider.unprepares.lock() != 1 {
        return TestResult::Fail("last consumer must drop the gate");
    }
    if clock.is_prepared() || clock.is_enabled() {
        return TestResult::Fail("clock must report idle after teardown");
    }
    // Unmatched teardown is a no-op, not an underflow.
    clock.disable_unprepare();
    if *provider.disables.lock() != 1 {
        return TestResult::Fail("unmatched disable must not reach the provider");
    }
    if clock.rate() != Ok(24_000_000) {
        return TestResult::Fail("rate round-trip");
    }
    TestResult::Pass
}
kernel_test_in!("clk", smoke_clk_prepare_enable_refcounted);

/// A provider behind a firmware mailbox: it waits for each answer.
struct MailboxProvider {
    calls: IrqSafeSpinLock<u32>,
    masked: IrqSafeSpinLock<u32>,
}

impl MailboxProvider {
    fn transaction(&self) {
        let locked = narf_lib::sync::irq_safe_locks_held().unwrap_or(0) != 0;
        *self.calls.lock() += 1;
        *self.masked.lock() += u32::from(locked);
    }
}

impl ClockProvider for MailboxProvider {
    fn rate(&self, _specifier: &[u32]) -> Result<u64, ClockError> {
        Err(ClockError::RateUnknown)
    }
    fn prepare(&self, _specifier: &[u32]) -> Result<(), ClockError> {
        self.transaction();
        Ok(())
    }
    fn unprepare(&self, _specifier: &[u32]) {
        self.transaction();
    }
}

/// The provider's transactions run with interrupts on: the counts were under a
/// spin lock that masked them for as long as the firmware took.
fn smoke_clk_provider_waits_unmasked() -> TestResult {
    let provider = Arc::new(MailboxProvider {
        calls: IrqSafeSpinLock::new(0),
        masked: IrqSafeSpinLock::new(0),
    });
    let clock = Clock::from_provider(provider.clone(), Vec::new());
    if clock.prepare_enable().is_err() {
        return TestResult::Fail("prepare_enable failed");
    }
    clock.disable_unprepare();
    if *provider.calls.lock() != 2 {
        return TestResult::Fail("each transition must reach the provider once");
    }
    if *provider.masked.lock() != 0 {
        return TestResult::Fail("a provider ran under a spin lock that masks interrupts");
    }
    TestResult::Pass
}
kernel_test_in!("clk", smoke_clk_provider_waits_unmasked);

/// An interrupt handler may enable and disable a prepared clock and, through it,
/// the clock's parent, also while a task prepares it: gating waited for that
/// task, and was not for handlers at all.
fn smoke_clk_enable_in_an_interrupt() -> TestResult {
    let provider = MockProvider::new(24_000_000);
    let parent = Clock::from_provider(provider.clone(), Vec::new());
    let Some(factor) = FixedFactorClock::new(parent.clone(), 1, 2) else {
        return TestResult::Fail("valid factor refused");
    };
    let clock = Clock::from_provider(Arc::new(factor), Vec::new());
    if clock.prepare().is_err() {
        return TestResult::Fail("prepare failed");
    }
    let preparing = (
        clock.inner.preparing.lock(),
        parent.inner.preparing.lock_chained(),
    );
    let (enabled, on, off) = narf_lib::sync::without_interrupts(|| {
        narf_lib::context::enter_irq();
        let enabled = clock.enable();
        let on = parent.is_enabled();
        clock.disable();
        let off = !parent.is_enabled();
        narf_lib::context::exit_irq();
        (enabled, on, off)
    });
    drop(preparing);
    clock.unprepare();
    if enabled.is_err() || !on || !off {
        return TestResult::Fail("a handler could not gate the clock and its parent");
    }
    if *provider.enables.lock() != 1 || *provider.disables.lock() != 1 {
        return TestResult::Fail("each transition must reach the provider once");
    }
    if parent.is_prepared() {
        return TestResult::Fail("the parent stayed prepared");
    }
    TestResult::Pass
}
kernel_test_in!("clk", smoke_clk_enable_in_an_interrupt);

fn smoke_clk_registry_deferred_then_resolves() -> TestResult {
    // A phandle no other clk test touches.
    let phandle = 0xC10C_0001;
    unregister_provider(phandle);
    if lookup(phandle, &[7]).err() != Some(ClockError::Deferred) {
        return TestResult::Fail("unregistered provider must defer, not fail hard");
    }
    let provider = MockProvider::new(100_000_000);
    register_provider(phandle, provider);
    if !provider_registered(phandle) {
        return TestResult::Fail("provider must report registered");
    }
    let first = match lookup(phandle, &[7]) {
        Ok(clock) => clock,
        Err(_) => return TestResult::Fail("registered provider must resolve"),
    };
    let second = match lookup(phandle, &[7]) {
        Ok(clock) => clock,
        Err(_) => return TestResult::Fail("second resolution must succeed"),
    };
    // Same (phandle, specifier) shares refcounts.
    if first.prepare_enable().is_err() {
        return TestResult::Fail("prepare_enable failed");
    }
    if !second.is_enabled() {
        return TestResult::Fail("consumers of one clock must share refcounts");
    }
    first.disable_unprepare();
    // A different specifier is a different clock at the provider.
    match lookup(phandle, &[8]) {
        Ok(other) => {
            if other.is_enabled() || other.specifier() != &[8][..] {
                return TestResult::Fail("distinct specifier must be a distinct clock");
            }
        }
        Err(_) => return TestResult::Fail("distinct specifier must resolve"),
    }
    unregister_provider(phandle);
    if lookup(phandle, &[7]).err() != Some(ClockError::Deferred) {
        return TestResult::Fail("unregistered provider must defer again");
    }
    TestResult::Pass
}
kernel_test_in!("clk", smoke_clk_registry_deferred_then_resolves);

fn be(cells: &[u32]) -> Vec<u8> {
    cells.iter().flat_map(|c| c.to_be_bytes()).collect()
}

fn smoke_clk_parse_dt_clocks_names_and_cells() -> TestResult {
    // <&cprman 2> <&fixed> with names uartclk/apb_pclk: a 1-cell
    // controller entry followed by a 0-cell fixed entry. The
    // specifier value is a fixture placeholder; nothing here
    // interprets CPRMAN clock ids.
    let clocks = be(&[0x10, 2, 0x11]);
    let names: &[u8] = b"uartclk\0apb_pclk\0";
    let specs = match parse_dt_clocks(&clocks, Some(names), |phandle| match phandle {
        0x10 => Some(1),
        0x11 => Some(0),
        _ => None,
    }) {
        Ok(specs) => specs,
        Err(_) => return TestResult::Fail("well-formed clocks must parse"),
    };
    if specs.len() != 2
        || specs[0].phandle != 0x10
        || specs[0].cells != [2]
        || specs[0].name.as_deref() != Some("uartclk")
        || specs[1].phandle != 0x11
        || !specs[1].cells.is_empty()
        || specs[1].name.as_deref() != Some("apb_pclk")
    {
        return TestResult::Fail("parsed specifiers wrong");
    }
    // Unknown name is NotFound; a declared name whose provider
    // never registered is Deferred. The two must not collapse:
    // one is a board-description bug, the other is probe order.
    unregister_provider(0x10);
    if resolve_dt_clock_by_name(&specs, "nope").err() != Some(ClockError::NotFound) {
        return TestResult::Fail("undeclared clock name must be NotFound");
    }
    if resolve_dt_clock_by_name(&specs, "uartclk").err() != Some(ClockError::Deferred) {
        return TestResult::Fail("unregistered provider must be Deferred");
    }
    if resolve_dt_clock_index(&specs, 2).err() != Some(ClockError::NotFound) {
        return TestResult::Fail("out-of-range index must be NotFound");
    }
    // Malformed shapes refuse rather than guess entry lengths.
    if parse_dt_clocks(&[], None, |_| Some(0)) != Err(ClockError::InvalidSpecifier) {
        return TestResult::Fail("empty clocks must be malformed");
    }
    if parse_dt_clocks(&be(&[0x10]), None, |_| Some(1)) != Err(ClockError::InvalidSpecifier) {
        return TestResult::Fail("truncated specifier must be malformed");
    }
    if parse_dt_clocks(&be(&[0x99, 1]), None, |_| None) != Err(ClockError::InvalidSpecifier) {
        return TestResult::Fail("provider without #clock-cells must be malformed");
    }
    TestResult::Pass
}
kernel_test_in!("clk", smoke_clk_parse_dt_clocks_names_and_cells);

fn smoke_clk_fixed_and_factor_rates() -> TestResult {
    let fixed = Clock::from_provider(Arc::new(FixedClock::new(48_000_000)), Vec::new());
    if fixed.rate() != Ok(48_000_000) {
        return TestResult::Fail("fixed rate round-trip");
    }
    if fixed.set_rate(48_000_000) != Ok(48_000_000) {
        return TestResult::Fail("setting a fixed clock to its own rate is a no-op");
    }
    if fixed.set_rate(24_000_000) != Err(ClockError::Unsupported) {
        return TestResult::Fail("fixed clock must refuse a different rate");
    }
    if fixed.round_rate(1) != Ok(48_000_000) {
        return TestResult::Fail("fixed clock rounds everything to itself");
    }
    // A zero-rate fixed clock states no rate; it must not report
    // one consumers would divide by.
    let unknown = Clock::from_provider(Arc::new(FixedClock::new(0)), Vec::new());
    if unknown.rate() != Err(ClockError::RateUnknown) {
        return TestResult::Fail("zero fixed rate must be RateUnknown");
    }
    let factor = match FixedFactorClock::new(fixed.clone(), 1, 2) {
        Some(factor) => Clock::from_provider(Arc::new(factor), Vec::new()),
        None => return TestResult::Fail("valid factor refused"),
    };
    if factor.rate() != Ok(24_000_000) {
        return TestResult::Fail("fixed-factor rate must scale the parent");
    }
    if factor.prepare_enable().is_err() || !fixed.is_enabled() {
        return TestResult::Fail("fixed-factor must propagate prepare/enable to parent");
    }
    factor.disable_unprepare();
    if fixed.is_enabled() {
        return TestResult::Fail("fixed-factor teardown must release the parent");
    }
    if FixedFactorClock::new(fixed, 0, 1).is_some()
        || FixedFactorClock::new(
            Clock::from_provider(Arc::new(FixedClock::new(1)), Vec::new()),
            1,
            0,
        )
        .is_some()
    {
        return TestResult::Fail("zero mult/div must be refused");
    }
    TestResult::Pass
}
kernel_test_in!("clk", smoke_clk_fixed_and_factor_rates);

// ── Fixture DTB (adapted from firmware/fdt pci_tests) ──────────

struct TreeNode<'a> {
    name: &'a str,
    props: &'a [(&'a str, &'a [u8])],
    children: &'a [TreeNode<'a>],
}

fn emit(s: &mut Vec<u8>, strings: &mut Vec<u8>, node: &TreeNode<'_>) {
    s.extend_from_slice(&fdt::FDT_BEGIN_NODE.to_be_bytes());
    s.extend_from_slice(node.name.as_bytes());
    s.push(0);
    while s.len() % 4 != 0 {
        s.push(0);
    }
    for (name, value) in node.props {
        let off = strings.len() as u32;
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
        s.extend_from_slice(&fdt::FDT_PROP.to_be_bytes());
        s.extend_from_slice(&(value.len() as u32).to_be_bytes());
        s.extend_from_slice(&off.to_be_bytes());
        s.extend_from_slice(value);
        while s.len() % 4 != 0 {
            s.push(0);
        }
    }
    for child in node.children {
        emit(s, strings, child);
    }
    s.extend_from_slice(&fdt::FDT_END_NODE.to_be_bytes());
}

fn build_tree(root: &[TreeNode<'_>]) -> Vec<u8> {
    let mut s = Vec::new();
    let mut strings = Vec::new();
    let top = TreeNode {
        name: "",
        props: &[],
        children: root,
    };
    emit(&mut s, &mut strings, &top);
    s.extend_from_slice(&fdt::FDT_END.to_be_bytes());
    let off_struct = 40u32 + 16;
    let off_strings = off_struct + s.len() as u32;
    let total = off_strings + strings.len() as u32;
    let mut out = Vec::new();
    for v in [
        fdt::FDT_MAGIC,
        total,
        off_struct,
        off_strings,
        40,
        17,
        16,
        0,
        strings.len() as u32,
        s.len() as u32,
    ] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&s);
    out.extend_from_slice(&strings);
    out
}

fn smoke_clk_register_dt_fixed_clocks() -> TestResult {
    // QEMU-virt-shaped fixed uartclk (24 MHz as the tree states
    // it) plus a fixed-factor child halving it, a disabled fixed
    // clock that must not register, and a factor over a missing
    // parent that must be skipped rather than guessed.
    let fixed_ph = be(&[0xC10C_0010]);
    let factor_ph = be(&[0xC10C_0011]);
    let disabled_ph = be(&[0xC10C_0012]);
    let orphan_ph = be(&[0xC10C_0013]);
    let rate = be(&[24_000_000]);
    let zero = be(&[0]);
    let one = be(&[1]);
    let two = be(&[2]);
    let parent = be(&[0xC10C_0010]);
    let missing_parent = be(&[0xC10C_0099]);
    for phandle in [0xC10C_0010, 0xC10C_0011, 0xC10C_0012, 0xC10C_0013] {
        unregister_provider(phandle);
    }
    let children = [
        TreeNode {
            name: "uartclk",
            props: &[
                ("compatible", b"fixed-clock\0"),
                ("#clock-cells", &zero[..]),
                ("clock-frequency", &rate[..]),
                ("phandle", &fixed_ph[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "uartclk-div2",
            props: &[
                ("compatible", b"fixed-factor-clock\0"),
                ("#clock-cells", &zero[..]),
                ("clocks", &parent[..]),
                ("clock-mult", &one[..]),
                ("clock-div", &two[..]),
                ("phandle", &factor_ph[..]),
            ],
            children: &[],
        },
        TreeNode {
            name: "disabled-clk",
            props: &[
                ("compatible", b"fixed-clock\0"),
                ("#clock-cells", &zero[..]),
                ("clock-frequency", &rate[..]),
                ("phandle", &disabled_ph[..]),
                ("status", b"disabled\0"),
            ],
            children: &[],
        },
        TreeNode {
            name: "orphan-factor",
            props: &[
                ("compatible", b"fixed-factor-clock\0"),
                ("#clock-cells", &zero[..]),
                ("clocks", &missing_parent[..]),
                ("clock-mult", &one[..]),
                ("clock-div", &one[..]),
                ("phandle", &orphan_ph[..]),
            ],
            children: &[],
        },
    ];
    let blob = build_tree(&children);
    if register_dt_fixed_clocks(&blob) != 2 {
        return TestResult::Fail("exactly the fixed + factor clocks must register");
    }
    match lookup(0xC10C_0010, &[]) {
        Ok(clock) => {
            if clock.rate() != Ok(24_000_000) {
                return TestResult::Fail("DT fixed rate must be the stated rate");
            }
        }
        Err(_) => return TestResult::Fail("DT fixed clock must resolve"),
    }
    match lookup(0xC10C_0011, &[]) {
        Ok(clock) => {
            if clock.rate() != Ok(12_000_000) {
                return TestResult::Fail("DT fixed-factor rate must scale its parent");
            }
        }
        Err(_) => return TestResult::Fail("DT fixed-factor clock must resolve"),
    }
    if lookup(0xC10C_0012, &[]).err() != Some(ClockError::Deferred)
        || lookup(0xC10C_0013, &[]).err() != Some(ClockError::Deferred)
    {
        return TestResult::Fail("disabled/orphan clocks must not register");
    }
    // Idempotent: a second scan (another consumer probe) keeps
    // the same providers resolvable.
    if register_dt_fixed_clocks(&blob) != 2 {
        return TestResult::Fail("fixed-clock scan must be idempotent");
    }
    for phandle in [0xC10C_0010, 0xC10C_0011] {
        unregister_provider(phandle);
    }
    TestResult::Pass
}
kernel_test_in!("clk", smoke_clk_register_dt_fixed_clocks);

/// A clock without a devicetree is found by its name, and is one clock for all
/// who ask.
fn smoke_clk_named_lookup_shares_the_clock() -> TestResult {
    let clock = Clock::from_provider(MockProvider::new(1), Vec::new());
    const NAME: &str = "clk-test";
    if lookup_named(NAME).err() != Some(ClockError::NotFound) {
        return TestResult::Fail("a clock that nobody registered");
    }
    register_named(NAME, clock.clone());
    let shared = lookup_named(NAME).is_ok_and(|found| found.prepare_enable().is_ok());
    unregister_named(NAME);
    if !shared || !clock.is_enabled() || lookup_named(NAME).is_ok() {
        return TestResult::Fail("the name does not lead to the clock");
    }
    TestResult::Pass
}
kernel_test_in!("clk", smoke_clk_named_lookup_shares_the_clock);

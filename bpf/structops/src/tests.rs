// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! In-kernel smokes for contract-bound atomic struct-ops.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use core::task::{Context as TaskContext, Poll, Waker};

use narf_bpf::prog::{BpfProg, BpfProgLoad, LoadError, LoadMetadata, LoadRequest};
use narf_bpf_isa::encode::encode;
use narf_bpf_isa::{AluOp, CallTarget, Decoded, Insn, Reg, Size, Source};
use narf_bpf_verifier::kfunc::Context;
use narf_capabilities::{Cap, CapKind, CapType, Grant};
use narf_kernel_test::{kernel_test_in, TestResult};

fn load_cap() -> &'static Cap<BpfProgLoad, Grant> {
    use narf_lib::sync::IrqSafeSpinLock;
    static SLOT: IrqSafeSpinLock<Option<&'static Cap<BpfProgLoad, Grant>>> =
        IrqSafeSpinLock::new(None);
    let mut slot = SLOT.lock();
    if slot.is_none() {
        *slot = Some(Box::leak(Box::new(
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)"),
        )));
    }
    slot.expect("just installed")
}

fn r(number: u8) -> Reg {
    Reg::new(number).expect("register in range")
}

fn asm(items: &[Decoded]) -> Vec<Insn> {
    let mut out = Vec::new();
    for item in items {
        out.extend_from_slice(encode(*item).slots());
    }
    out
}

fn mov_imm(dst: u8, value: i32) -> Decoded {
    Decoded::Mov {
        wide: true,
        dst: r(dst),
        src: Source::Imm(value),
        sign_extend: None,
    }
}

fn ldx(dst: u8, src: u8, off: i16) -> Decoded {
    Decoded::Load {
        size: Size::Dw,
        sign_extend: false,
        dst: r(dst),
        src: r(src),
        off,
    }
}

fn alu_reg(op: AluOp, dst: u8, src: u8) -> Decoded {
    Decoded::Alu {
        wide: true,
        op,
        dst: r(dst),
        src: Source::Reg(r(src)),
    }
}

const EXIT: Decoded = Decoded::Exit;

fn request(name: &str, insns: Vec<Insn>, context: Context) -> LoadRequest {
    LoadRequest {
        name: String::from(name),
        insns,
        context,
        maps: Vec::new(),
        map_indices: Vec::new(),
        load_references: Vec::new(),
    }
}

fn fallback_select(_expected_idle_ns: u64) -> u32 {
    11
}

fn validate_select(raw: u64) -> Option<u32> {
    u32::try_from(raw).ok()
}

fn fallback_init() -> i32 {
    -7
}

fn validate_init(raw: u64) -> Option<i32> {
    i32::try_from(raw).ok()
}

static SLEEPABLE_GUARDS_DROPPED: AtomicUsize = AtomicUsize::new(0);
static SLEEPABLE_ENTERED_BPF: AtomicBool = AtomicBool::new(false);
static SLEEPABLE_RESUMED_BPF: AtomicBool = AtomicBool::new(false);

struct SleepableCallGuard;

impl Drop for SleepableCallGuard {
    fn drop(&mut self) {
        SLEEPABLE_GUARDS_DROPPED.fetch_add(1, Ordering::AcqRel);
    }
}

narf_bpf::kfunc! {
    /// Multi-poll kfunc used to prove struct-ops cancellation and confinement.
    pub async fn narf_structops_test_suspend(n: u32) -> u64 {
        let _guard = SleepableCallGuard;
        SLEEPABLE_ENTERED_BPF.store(
            narf_lib::assert::current_domain() == narf_lib::id::DomainId::BPF,
            Ordering::Release,
        );
        narf_bpf::interp::yield_now().await;
        SLEEPABLE_RESUMED_BPF.store(
            narf_lib::assert::current_domain() == narf_lib::id::DomainId::BPF,
            Ordering::Release,
        );
        narf_bpf::interp::yield_now().await;
        u64::from(n)
    }
}

async fn fallback_sleepable(value: u64) -> u32 {
    value as u32 + 40
}

fn validate_sleepable(raw: u64) -> Option<u32> {
    let value = u32::try_from(raw).ok()?;
    (value <= 10).then_some(value)
}

async fn fallback_sleepable_optional() -> u32 {
    55
}

fn validate_sleepable_optional(raw: u64) -> Option<u32> {
    u32::try_from(raw).ok()
}

crate::struct_ops! {
    /// Test target covering typed construction, lifecycle, and fallback.
    #[target("narf.test.DemoGovernor")]
    #[version(1)]
    #[cap(IdleGovernor)]
    #[install(install_bpf_demo_governor)]
    #[desc(DEMO_GOVERNOR_OPS)]
    #[adapter(BpfDemoGovernor)]
    #[builder(BpfDemoGovernorPrograms)]
    #[commit(commit_demo_governor)]
    #[detach(detach_demo_governor)]
    #[optional(init)]
    pub trait DemoGovernor {
        /// Pick an idle state.
        #[fallback(fallback_select)]
        #[validate(validate_select)]
        #[fuel(32)]
        #[kfuncs()]
        fn select_state(&self, expected_idle_ns: u64) -> u32;

        /// Optional setup operation.
        #[fallback(fallback_init)]
        #[validate(validate_init)]
        #[fuel(16)]
        #[kfuncs()]
        fn init(&self) -> i32;
    }
}

crate::struct_ops! {
    /// Test target combining immediate and future-returning operations.
    #[target("narf.test.MixedDemo")]
    #[version(1)]
    #[context(Mixed)]
    #[cap(IdleGovernor)]
    #[install(install_bpf_mixed_demo)]
    #[desc(MIXED_DEMO_OPS)]
    #[adapter(BpfMixedDemo)]
    #[builder(BpfMixedDemoPrograms)]
    #[commit(commit_mixed_demo)]
    #[detach(detach_mixed_demo)]
    pub trait MixedDemo {
        /// Execute without suspension.
        #[context(Atomic)]
        #[fallback(fallback_select)]
        #[validate(validate_select)]
        #[fuel(32)]
        #[kfuncs()]
        fn immediate(&self, value: u64) -> u32;

        /// Execute through the sleepable interpreter.
        #[context(Sleepable)]
        #[fallback(fallback_sleepable)]
        #[validate(validate_sleepable)]
        #[fuel(32)]
        #[kfuncs(narf_bpf::kfunc::id_for("narf_structops_test_suspend"))]
        async fn deferred(&self, value: u64) -> u32;
    }
}

crate::struct_ops! {
    /// Test target for future-returning, process-context struct ops.
    #[target("narf.test.SleepableDemo")]
    #[version(1)]
    #[context(Sleepable)]
    #[cap(IdleGovernor)]
    #[install(install_bpf_sleepable_demo)]
    #[desc(SLEEPABLE_DEMO_OPS)]
    #[adapter(BpfSleepableDemo)]
    #[builder(BpfSleepableDemoPrograms)]
    #[commit(commit_sleepable_demo)]
    #[detach(detach_sleepable_demo)]
    #[optional(optional_value)]
    pub trait SleepableDemo {
        /// Suspend twice and return a validated value.
        #[fallback(fallback_sleepable)]
        #[validate(validate_sleepable)]
        #[fuel(32)]
        #[kfuncs(narf_bpf::kfunc::id_for("narf_structops_test_suspend"))]
        async fn compute(&self, value: u64) -> u32;

        /// Exercise an asynchronous native fallback for an omitted method.
        #[fallback(fallback_sleepable_optional)]
        #[validate(validate_sleepable_optional)]
        #[fuel(16)]
        #[kfuncs()]
        async fn optional_value(&self) -> u32;
    }
}

struct NativeDemoGovernor;

impl DemoGovernor for NativeDemoGovernor {
    fn select_state(&self, expected_idle_ns: u64) -> u32 {
        if expected_idle_ns > 1_000_000 {
            2
        } else {
            0
        }
    }

    fn init(&self) -> i32 {
        0
    }
}

struct LiveEntry {
    generation: u64,
    governor: Arc<dyn DemoGovernor>,
}

static LIVE_GOVERNOR: narf_lib::sync::IrqSafeSpinLock<Option<LiveEntry>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

struct SleepableLiveEntry {
    generation: u64,
    ops: Arc<dyn SleepableDemo>,
}

static LIVE_SLEEPABLE: narf_lib::sync::IrqSafeSpinLock<Option<SleepableLiveEntry>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

struct MixedLiveEntry {
    generation: u64,
    ops: Arc<dyn MixedDemo>,
}

static LIVE_MIXED: narf_lib::sync::IrqSafeSpinLock<Option<MixedLiveEntry>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

fn commit_demo_governor<M: CapType>(
    cap: &Cap<M, Grant>,
    generation: u64,
    governor: Arc<BpfDemoGovernor>,
) -> Result<(), crate::structops::StructOpsError> {
    cap.check_live()?;
    let next = LiveEntry {
        generation,
        governor,
    };
    let old = {
        let mut slot = LIVE_GOVERNOR.lock();
        slot.replace(next)
    };
    drop(old);
    Ok(())
}

fn detach_demo_governor(generation: u64) -> bool {
    let old = {
        let mut slot = LIVE_GOVERNOR.lock();
        if slot
            .as_ref()
            .is_some_and(|entry| entry.generation == generation)
        {
            slot.take()
        } else {
            return false;
        }
    };
    drop(old);
    true
}

fn commit_sleepable_demo<M: CapType>(
    cap: &Cap<M, Grant>,
    generation: u64,
    ops: Arc<BpfSleepableDemo>,
) -> Result<(), crate::structops::StructOpsError> {
    cap.check_live()?;
    let old = LIVE_SLEEPABLE
        .lock()
        .replace(SleepableLiveEntry { generation, ops });
    drop(old);
    Ok(())
}

fn detach_sleepable_demo(generation: u64) -> bool {
    let old = {
        let mut slot = LIVE_SLEEPABLE.lock();
        if slot
            .as_ref()
            .is_some_and(|entry| entry.generation == generation)
        {
            slot.take()
        } else {
            return false;
        }
    };
    drop(old);
    true
}

fn live_sleepable() -> Option<Arc<dyn SleepableDemo>> {
    LIVE_SLEEPABLE
        .lock()
        .as_ref()
        .map(|entry| entry.ops.clone())
}

fn commit_mixed_demo<M: CapType>(
    cap: &Cap<M, Grant>,
    generation: u64,
    ops: Arc<BpfMixedDemo>,
) -> Result<(), crate::structops::StructOpsError> {
    cap.check_live()?;
    let old = LIVE_MIXED
        .lock()
        .replace(MixedLiveEntry { generation, ops });
    drop(old);
    Ok(())
}

fn detach_mixed_demo(generation: u64) -> bool {
    let old = {
        let mut slot = LIVE_MIXED.lock();
        if slot
            .as_ref()
            .is_some_and(|entry| entry.generation == generation)
        {
            slot.take()
        } else {
            return false;
        }
    };
    drop(old);
    true
}

fn live_mixed() -> Option<Arc<dyn MixedDemo>> {
    LIVE_MIXED.lock().as_ref().map(|entry| entry.ops.clone())
}

fn live_select(expected_idle_ns: u64) -> Option<u32> {
    let governor = LIVE_GOVERNOR
        .lock()
        .as_ref()
        .map(|entry| entry.governor.clone());
    governor.map(|governor| governor.select_state(expected_idle_ns))
}

struct LockObservingGovernor {
    dropped_outside_lock: Arc<AtomicBool>,
}

impl DemoGovernor for LockObservingGovernor {
    fn select_state(&self, _expected_idle_ns: u64) -> u32 {
        if LIVE_GOVERNOR.try_lock().is_some() {
            77
        } else {
            0
        }
    }

    fn init(&self) -> i32 {
        0
    }
}

impl Drop for LockObservingGovernor {
    fn drop(&mut self) {
        self.dropped_outside_lock
            .store(LIVE_GOVERNOR.try_lock().is_some(), Ordering::Release);
    }
}

#[derive(Copy, Clone, Debug)]
struct IdleGovInstall;

impl CapType for IdleGovInstall {
    const KIND: CapKind = CapKind::IdleGovernor;
}

fn smoke_bpf_structops_native_impl_still_works() -> TestResult {
    let governor = NativeDemoGovernor;
    if governor.select_state(10) != 0
        || governor.select_state(2_000_000) != 2
        || governor.init() != 0
    {
        return TestResult::Fail("native impl of a struct_ops trait misbehaved");
    }
    TestResult::Pass
}
kernel_test_in!("bpf/structops", smoke_bpf_structops_native_impl_still_works);

fn smoke_bpf_structops_descriptor_is_complete() -> TestResult {
    let Some(desc) = crate::structops::descriptors()
        .iter()
        .find(|desc| desc.target == "narf.test.DemoGovernor")
    else {
        return TestResult::Fail("descriptor was not linked");
    };
    if desc.version != 1
        || desc.cap != CapKind::IdleGovernor
        || desc.context != crate::StructOpsContext::Atomic
        || desc.methods.len() != 2
    {
        return TestResult::Fail("target metadata is incomplete");
    }
    let method = &desc.methods[0];
    if method.ctx.len() != 1
        || !method.allowed_kfuncs.is_empty()
        || method.context != Context::Atomic
        || method.fuel != 32
        || method.fallback != "fallback_select"
        || method.optional
        || !desc.methods[1].optional
    {
        return TestResult::Fail("method contract metadata is incomplete");
    }
    TestResult::Pass
}
kernel_test_in!("bpf/structops", smoke_bpf_structops_descriptor_is_complete);

fn smoke_bpf_structops_rejects_inconsistent_target_context() -> TestResult {
    let cap = Cap::<IdleGovInstall, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let empty = crate::structops::ProgSet::default();

    let mut false_mixed = DEMO_GOVERNOR_OPS;
    false_mixed.context = crate::StructOpsContext::Mixed;
    if !matches!(
        crate::structops::validate(&false_mixed, &cap, &empty),
        Err(crate::structops::StructOpsError::MalformedDescriptor(
            "DemoGovernor"
        ))
    ) {
        return TestResult::Fail("mixed target without both contexts was accepted");
    }

    let mut false_atomic = MIXED_DEMO_OPS;
    false_atomic.context = crate::StructOpsContext::Atomic;
    if !matches!(
        crate::structops::validate(&false_atomic, &cap, &empty),
        Err(crate::structops::StructOpsError::MalformedDescriptor(
            "deferred"
        ))
    ) {
        return TestResult::Fail("atomic target containing a sleepable method was accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bpf/structops",
    smoke_bpf_structops_rejects_inconsistent_target_context
);

fn smoke_bpf_structops_builder_and_link_lifetime() -> TestResult {
    let cap = Cap::<IdleGovInstall, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let programs = match BpfDemoGovernorPrograms::new().select_state(
        load_cap(),
        request(
            "demo_double",
            asm(&[ldx(0, 1, 0), alu_reg(AluOp::Add, 0, 0), EXIT]),
            Context::Atomic,
        ),
    ) {
        Ok(programs) => programs,
        Err(_) => return TestResult::Fail("method-specific load was rejected"),
    };
    let link = match install_bpf_demo_governor(&cap, programs) {
        Ok(link) => link,
        Err(_) => return TestResult::Fail("complete typed builder was rejected"),
    };
    if live_select(21) != Some(42) || !crate::structops::is_installed("DemoGovernor") {
        return TestResult::Fail("installed program did not reach the live slot");
    }
    link.close();
    if live_select(21).is_some() || crate::structops::is_installed("DemoGovernor") {
        return TestResult::Fail("dropping the owning link did not detach");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bpf/structops",
    smoke_bpf_structops_builder_and_link_lifetime
);

fn smoke_bpf_structops_generation_prevents_stale_detach() -> TestResult {
    let cap = Cap::<IdleGovInstall, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let first = BpfDemoGovernorPrograms::new()
        .select_state(
            load_cap(),
            request("demo_one", asm(&[mov_imm(0, 1), EXIT]), Context::Atomic),
        )
        .and_then(|programs| {
            install_bpf_demo_governor(&cap, programs).map_err(|_| LoadError::BadStructOpsContract)
        });
    let Ok(first) = first else {
        return TestResult::Fail("first generation failed to install");
    };
    let stale = LIVE_GOVERNOR
        .lock()
        .as_ref()
        .map(|entry| entry.governor.clone())
        .expect("first generation was published");
    let second_programs = match BpfDemoGovernorPrograms::new().select_state(
        load_cap(),
        request("demo_two", asm(&[mov_imm(0, 2), EXIT]), Context::Atomic),
    ) {
        Ok(programs) => programs,
        Err(_) => return TestResult::Fail("second generation failed to load"),
    };
    let second = match install_bpf_demo_governor(&cap, second_programs) {
        Ok(link) => link,
        Err(_) => return TestResult::Fail("second generation failed to install"),
    };
    if stale.select_state(0) != 11 {
        return TestResult::Fail("replaced adapter admitted new BPF work");
    }
    drop(first);
    if live_select(0) != Some(2) {
        return TestResult::Fail("stale link detached its replacement");
    }
    drop(second);
    TestResult::Pass
}
kernel_test_in!(
    "bpf/structops",
    smoke_bpf_structops_generation_prevents_stale_detach
);

fn smoke_bpf_structops_live_slot_releases_lock() -> TestResult {
    let dropped_outside_lock = Arc::new(AtomicBool::new(false));
    let entry = LiveEntry {
        generation: u64::MAX,
        governor: Arc::new(LockObservingGovernor {
            dropped_outside_lock: dropped_outside_lock.clone(),
        }),
    };
    let previous = LIVE_GOVERNOR.lock().replace(entry);
    drop(previous);
    if live_select(0) != Some(77) {
        return TestResult::Fail("callback ran while the live-slot lock was held");
    }
    let removed = LIVE_GOVERNOR.lock().take();
    drop(removed);
    if !dropped_outside_lock.load(Ordering::Acquire) {
        return TestResult::Fail("displaced adapter was destroyed under the live-slot lock");
    }
    TestResult::Pass
}
kernel_test_in!("bpf/structops", smoke_bpf_structops_live_slot_releases_lock);

fn smoke_bpf_structops_rejects_wrong_cap_and_missing_method() -> TestResult {
    let right = Cap::<IdleGovInstall, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    match install_bpf_demo_governor(&right, BpfDemoGovernorPrograms::new()) {
        Err(crate::structops::StructOpsError::MissingMethod("select_state")) => {}
        _ => return TestResult::Fail("missing required method was accepted"),
    }

    let programs = match BpfDemoGovernorPrograms::new().select_state(
        load_cap(),
        request("demo_cap", asm(&[mov_imm(0, 1), EXIT]), Context::Atomic),
    ) {
        Ok(programs) => programs,
        Err(_) => return TestResult::Fail("valid program failed to load"),
    };
    let wrong = Cap::<BpfProgLoad, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    match install_bpf_demo_governor(&wrong, programs) {
        Err(crate::structops::StructOpsError::WrongCapability { .. }) => {}
        _ => return TestResult::Fail("wrong capability kind was accepted"),
    }
    if live_select(0).is_some() {
        return TestResult::Fail("rejected install touched the live slot");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bpf/structops",
    smoke_bpf_structops_rejects_wrong_cap_and_missing_method
);

fn smoke_bpf_structops_rejects_generic_and_sleepable_programs() -> TestResult {
    let generic = match BpfProg::load(
        load_cap(),
        request("generic", asm(&[mov_imm(0, 1), EXIT]), Context::Atomic),
    ) {
        Ok(program) => program,
        Err(_) => return TestResult::Fail("generic control program failed to load"),
    };
    let method = &DEMO_GOVERNOR_OPS.methods[0];
    let mut set = crate::structops::ProgSet::default();
    set.bind(method.id, generic);
    let cap = Cap::<IdleGovInstall, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    match crate::structops::validate(&DEMO_GOVERNOR_OPS, &cap, &set) {
        Err(crate::structops::StructOpsError::WrongProgram("select_state")) => {}
        _ => return TestResult::Fail("generic program matched a method contract"),
    }

    let xdp = match BpfProg::load_for_xdp(
        load_cap(),
        request("xdp", asm(&[mov_imm(0, 1), EXIT]), Context::Atomic),
    ) {
        Ok(program) => program,
        Err(_) => return TestResult::Fail("XDP control program failed to load"),
    };
    let mut set = crate::structops::ProgSet::default();
    set.bind(method.id, xdp);
    if !matches!(
        crate::structops::validate(&DEMO_GOVERNOR_OPS, &cap, &set),
        Err(crate::structops::StructOpsError::WrongProgram(
            "select_state"
        ))
    ) {
        return TestResult::Fail("XDP program matched a method contract");
    }

    let tracing = match BpfProg::load_with_metadata(
        load_cap(),
        request("tracing", asm(&[mov_imm(0, 1), EXIT]), Context::Atomic),
        LoadMetadata {
            linux_prog_type: Some(17),
            ..LoadMetadata::default()
        },
    ) {
        Ok(program) => program,
        Err(_) => return TestResult::Fail("tracing control program failed to load"),
    };
    let mut set = crate::structops::ProgSet::default();
    set.bind(method.id, tracing);
    if !matches!(
        crate::structops::validate(&DEMO_GOVERNOR_OPS, &cap, &set),
        Err(crate::structops::StructOpsError::WrongProgram(
            "select_state"
        ))
    ) {
        return TestResult::Fail("tracing program matched a method contract");
    }

    let init = &DEMO_GOVERNOR_OPS.methods[1];
    let wrong_method = match BpfProg::load_for_struct_ops(
        load_cap(),
        request("wrong_method", asm(&[mov_imm(0, 1), EXIT]), Context::Atomic),
        init.contract(DEMO_GOVERNOR_OPS.target_id),
    ) {
        Ok(program) => program,
        Err(_) => return TestResult::Fail("second method contract failed to load"),
    };
    let mut set = crate::structops::ProgSet::default();
    set.bind(method.id, wrong_method);
    if !matches!(
        crate::structops::validate(&DEMO_GOVERNOR_OPS, &cap, &set),
        Err(crate::structops::StructOpsError::WrongProgram(
            "select_state"
        ))
    ) {
        return TestResult::Fail("program loaded for another method was accepted");
    }

    match BpfDemoGovernorPrograms::new().select_state(
        load_cap(),
        request("sleepable", asm(&[mov_imm(0, 1), EXIT]), Context::Sleepable),
    ) {
        Err(LoadError::StructOpsContextMismatch) => {}
        _ => return TestResult::Fail("sleepable program loaded for an atomic target"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "bpf/structops",
    smoke_bpf_structops_rejects_generic_and_sleepable_programs
);

fn smoke_bpf_structops_kfunc_allowlist_is_closed() -> TestResult {
    let call = Decoded::Call(CallTarget::Kfunc(narf_bpf::kfunc::id_for(
        "narf_counter_add",
    )));
    if BpfDemoGovernorPrograms::new()
        .select_state(
            load_cap(),
            request("forbidden_call", asm(&[call, EXIT]), Context::Atomic),
        )
        .is_ok()
    {
        return TestResult::Fail("method loaded a kfunc outside its allowlist");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bpf/structops",
    smoke_bpf_structops_kfunc_allowlist_is_closed
);

fn smoke_bpf_structops_invalid_result_and_fuel_use_fallback() -> TestResult {
    let cap = Cap::<IdleGovInstall, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let invalid = match BpfDemoGovernorPrograms::new().select_state(
        load_cap(),
        request(
            "invalid_result",
            asm(&[mov_imm(0, -1), EXIT]),
            Context::Atomic,
        ),
    ) {
        Ok(programs) => programs,
        Err(_) => return TestResult::Fail("invalid-result program failed to load"),
    };
    let invalid_link = match install_bpf_demo_governor(&cap, invalid) {
        Ok(link) => link,
        Err(_) => return TestResult::Fail("invalid-result program failed to install"),
    };
    if live_select(1) != Some(11) {
        return TestResult::Fail("invalid raw result did not use the fallback");
    }
    drop(invalid_link);

    let mut long = Vec::new();
    for value in 0..40 {
        long.push(mov_imm(0, value));
    }
    long.push(EXIT);
    let fuel = match BpfDemoGovernorPrograms::new()
        .select_state(load_cap(), request("fuel", asm(&long), Context::Atomic))
    {
        Ok(programs) => programs,
        Err(_) => return TestResult::Fail("fuel test program failed to load"),
    };
    let fuel_link = match install_bpf_demo_governor(&cap, fuel) {
        Ok(link) => link,
        Err(_) => return TestResult::Fail("fuel test program failed to install"),
    };
    if live_select(1) != Some(11) {
        return TestResult::Fail("fuel exhaustion did not use the fallback");
    }
    drop(fuel_link);
    TestResult::Pass
}
kernel_test_in!(
    "bpf/structops",
    smoke_bpf_structops_invalid_result_and_fuel_use_fallback
);

fn smoke_bpf_structops_optional_method_uses_declared_fallback() -> TestResult {
    let cap = Cap::<IdleGovInstall, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let programs = match BpfDemoGovernorPrograms::new().select_state(
        load_cap(),
        request("optional", asm(&[mov_imm(0, 3), EXIT]), Context::Atomic),
    ) {
        Ok(programs) => programs,
        Err(_) => return TestResult::Fail("program failed to load"),
    };
    let link = match install_bpf_demo_governor(&cap, programs) {
        Ok(link) => link,
        Err(_) => return TestResult::Fail("program failed to install"),
    };
    let governor = LIVE_GOVERNOR
        .lock()
        .as_ref()
        .map(|entry| entry.governor.clone());
    if governor.as_ref().map(|governor| governor.init()) != Some(-7) {
        return TestResult::Fail("optional method did not use its declared fallback");
    }
    drop(link);
    TestResult::Pass
}
kernel_test_in!(
    "bpf/structops",
    smoke_bpf_structops_optional_method_uses_declared_fallback
);

fn sleepable_program(name: &str, value: i32) -> LoadRequest {
    request(
        name,
        asm(&[
            mov_imm(1, value),
            Decoded::Call(CallTarget::Kfunc(narf_bpf::kfunc::id_for(
                "narf_structops_test_suspend",
            ))),
            EXIT,
        ]),
        Context::Sleepable,
    )
}

fn assert_send<T: Send>(_: &T) {}

fn smoke_bpf_sleepable_structops_detach_preserves_inflight() -> TestResult {
    SLEEPABLE_ENTERED_BPF.store(false, Ordering::Release);
    SLEEPABLE_RESUMED_BPF.store(false, Ordering::Release);
    let cap = Cap::<IdleGovInstall, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let programs = match BpfSleepableDemoPrograms::new()
        .compute(load_cap(), sleepable_program("sleepable_detach", 2))
    {
        Ok(programs) => programs,
        Err(_) => return TestResult::Fail("sleepable method-specific load was rejected"),
    };
    let link = match install_bpf_sleepable_demo(&cap, programs) {
        Ok(link) => link,
        Err(_) => return TestResult::Fail("sleepable target failed to install"),
    };
    if SLEEPABLE_DEMO_OPS.context != crate::StructOpsContext::Sleepable
        || SLEEPABLE_DEMO_OPS
            .methods
            .iter()
            .any(|method| method.context != Context::Sleepable)
    {
        return TestResult::Fail("sleepable target descriptor lost its context");
    }

    let Some(ops) = live_sleepable() else {
        return TestResult::Fail("sleepable adapter was not published");
    };
    if narf_bpf::interp::drive(ops.optional_value()) != 55 {
        return TestResult::Fail("sleepable optional fallback was not awaited");
    }

    let mut future: crate::StructOpsFuture<'_, u32> = ops.compute(99);
    assert_send(&future);
    let neutral = narf_lib::assert::current_domain();
    let mut cx = TaskContext::from_waker(Waker::noop());
    if future.as_mut().poll(&mut cx) != Poll::Pending {
        return TestResult::Fail("multi-poll struct op completed on its first poll");
    }
    if narf_lib::assert::current_domain() != neutral
        || !SLEEPABLE_ENTERED_BPF.load(Ordering::Acquire)
    {
        return TestResult::Fail("first pending leaked or skipped BPF confinement");
    }

    link.close();
    if live_sleepable().is_some() || crate::structops::is_installed("SleepableDemo") {
        return TestResult::Fail("closed sleepable link still admitted new live calls");
    }
    if narf_bpf::interp::drive(ops.compute(99)) != 139 {
        return TestResult::Fail("retained adapter admitted a new call after link close");
    }
    if future.as_mut().poll(&mut cx) != Poll::Pending {
        return TestResult::Fail("in-flight invocation did not reach its second suspension");
    }
    if narf_lib::assert::current_domain() != neutral
        || !SLEEPABLE_RESUMED_BPF.load(Ordering::Acquire)
    {
        return TestResult::Fail("resume leaked or skipped BPF confinement");
    }
    if future.as_mut().poll(&mut cx) != Poll::Ready(2) {
        return TestResult::Fail("detached in-flight invocation did not finish normally");
    }
    if narf_lib::assert::current_domain() != neutral {
        return TestResult::Fail("completed invocation leaked BPF confinement");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bpf/structops",
    smoke_bpf_sleepable_structops_detach_preserves_inflight
);

fn smoke_bpf_sleepable_structops_drop_cancels_invocation() -> TestResult {
    let cap = Cap::<IdleGovInstall, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let programs = match BpfSleepableDemoPrograms::new()
        .compute(load_cap(), sleepable_program("sleepable_cancel", 7))
    {
        Ok(programs) => programs,
        Err(_) => return TestResult::Fail("cancellation program failed to load"),
    };
    let link = match install_bpf_sleepable_demo(&cap, programs) {
        Ok(link) => link,
        Err(_) => return TestResult::Fail("cancellation program failed to install"),
    };
    let Some(ops) = live_sleepable() else {
        return TestResult::Fail("cancellation adapter was not published");
    };
    let before = SLEEPABLE_GUARDS_DROPPED.load(Ordering::Acquire);
    let mut future = ops.compute(0);
    let mut cx = TaskContext::from_waker(Waker::noop());
    if future.as_mut().poll(&mut cx) != Poll::Pending {
        return TestResult::Fail("cancellation target did not suspend");
    }
    drop(future);
    if SLEEPABLE_GUARDS_DROPPED.load(Ordering::Acquire) != before + 1 {
        return TestResult::Fail("dropping the invocation did not cancel its kfunc future");
    }
    drop(link);
    TestResult::Pass
}
kernel_test_in!(
    "bpf/structops",
    smoke_bpf_sleepable_structops_drop_cancels_invocation
);

fn smoke_bpf_sleepable_structops_validates_before_return() -> TestResult {
    let cap = Cap::<IdleGovInstall, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let programs = match BpfSleepableDemoPrograms::new()
        .compute(load_cap(), sleepable_program("sleepable_invalid", 12))
    {
        Ok(programs) => programs,
        Err(_) => return TestResult::Fail("invalid-result program failed to load"),
    };
    let link = match install_bpf_sleepable_demo(&cap, programs) {
        Ok(link) => link,
        Err(_) => return TestResult::Fail("invalid-result program failed to install"),
    };
    let Some(ops) = live_sleepable() else {
        return TestResult::Fail("invalid-result adapter was not published");
    };
    if narf_bpf::interp::drive(ops.compute(3)) != 43 {
        return TestResult::Fail("invalid sleepable result bypassed its async fallback");
    }
    drop(link);
    TestResult::Pass
}
kernel_test_in!(
    "bpf/structops",
    smoke_bpf_sleepable_structops_validates_before_return
);

fn smoke_bpf_mixed_structops_dispatches_each_context() -> TestResult {
    let atomic = MIXED_DEMO_OPS
        .methods
        .iter()
        .find(|method| method.name == "immediate");
    let sleepable = MIXED_DEMO_OPS
        .methods
        .iter()
        .find(|method| method.name == "deferred");
    if MIXED_DEMO_OPS.context != crate::StructOpsContext::Mixed
        || atomic.map(|method| method.context) != Some(Context::Atomic)
        || sleepable.map(|method| method.context) != Some(Context::Sleepable)
    {
        return TestResult::Fail("mixed descriptor lost a method execution context");
    }

    if !matches!(
        BpfMixedDemoPrograms::new().immediate(
            load_cap(),
            request(
                "mixed_atomic_wrong_context",
                asm(&[mov_imm(0, 1), EXIT]),
                Context::Sleepable,
            ),
        ),
        Err(LoadError::StructOpsContextMismatch)
    ) {
        return TestResult::Fail("mixed atomic method accepted a sleepable program");
    }
    if !matches!(
        BpfMixedDemoPrograms::new().deferred(
            load_cap(),
            request(
                "mixed_sleepable_wrong_context",
                asm(&[mov_imm(0, 1), EXIT]),
                Context::Atomic,
            ),
        ),
        Err(LoadError::StructOpsContextMismatch)
    ) {
        return TestResult::Fail("mixed sleepable method accepted an atomic program");
    }

    let programs = match BpfMixedDemoPrograms::new().immediate(
        load_cap(),
        request(
            "mixed_immediate",
            asm(&[ldx(0, 1, 0), alu_reg(AluOp::Add, 0, 0), EXIT]),
            Context::Atomic,
        ),
    ) {
        Ok(programs) => programs,
        Err(_) => return TestResult::Fail("mixed atomic method-specific load was rejected"),
    };
    let programs = match programs.deferred(load_cap(), sleepable_program("mixed_deferred", 7)) {
        Ok(programs) => programs,
        Err(_) => return TestResult::Fail("mixed sleepable method-specific load was rejected"),
    };
    let cap = Cap::<IdleGovInstall, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let link = match install_bpf_mixed_demo(&cap, programs) {
        Ok(link) => link,
        Err(_) => return TestResult::Fail("mixed target failed to install"),
    };
    let Some(ops) = live_mixed() else {
        return TestResult::Fail("mixed adapter was not published");
    };
    if ops.immediate(21) != 42 {
        return TestResult::Fail("mixed atomic method did not use atomic dispatch");
    }
    let future: crate::StructOpsFuture<'_, u32> = ops.deferred(99);
    assert_send(&future);
    if narf_bpf::interp::drive(future) != 7 {
        return TestResult::Fail("mixed sleepable method did not use async dispatch");
    }

    link.close();
    if live_mixed().is_some() || crate::structops::is_installed("MixedDemo") {
        return TestResult::Fail("mixed link close did not detach the live adapter");
    }
    if ops.immediate(1) != 11 || narf_bpf::interp::drive(ops.deferred(3)) != 43 {
        return TestResult::Fail("mixed retained adapter bypassed fallback after detach");
    }
    TestResult::Pass
}
kernel_test_in!(
    "bpf/structops",
    smoke_bpf_mixed_structops_dispatches_each_context
);

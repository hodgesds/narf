// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-crate smoke tests for `narf-capabilities`.

use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_cap_slot_layout() -> TestResult {
    // The cap-slot wire format is 16 bytes, 16-byte aligned. The ipc/
    // ring-slot layout assumes this; a size/align drift here is an ABI
    // break that would silently misalign every submission.
    use crate::CapSlot;
    if core::mem::size_of::<CapSlot>() != 16 {
        return TestResult::Fail("CapSlot size != 16");
    }
    if core::mem::align_of::<CapSlot>() != 16 {
        return TestResult::Fail("CapSlot align != 16");
    }
    let s = CapSlot::new(1, 2, 3, 4);
    if s.generation != 1 || s.index != 2 || s.rights != 3 || s.type_tag != 4 {
        return TestResult::Fail("CapSlot::new field order wrong");
    }
    if !CapSlot::EMPTY.is_empty() {
        return TestResult::Fail("EMPTY not empty");
    }
    if s.is_empty() {
        return TestResult::Fail("non-zero slot reported empty");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_slot_layout);

fn smoke_cap_kind_registry() -> TestResult {
    // The CapKind integer values are permanent per spec §3.1 — adding
    // kinds is allowed, renumbering is an ABI break.
    use crate::{kind_name, parse_kind, CapKind};
    let pinned: &[(&str, CapKind, u32)] = &[
        ("BusDevice", CapKind::BusDevice, 0x0001),
        ("BlockDevice", CapKind::BlockDevice, 0x0010),
        ("NetIface", CapKind::NetIface, 0x0020),
        ("NetfilterAdmin", CapKind::NetfilterAdmin, 0x0022),
        ("FileNode", CapKind::FileNode, 0x0030),
        ("Ring", CapKind::Ring, 0x0040),
        ("Domain", CapKind::Domain, 0x0050),
        ("Probe", CapKind::Probe, 0x0060),
        ("Key", CapKind::Key, 0x0070),
        ("Task", CapKind::Task, 0x0080),
        ("SleepableReader", CapKind::SleepableReader, 0x0090),
        ("Process", CapKind::Process, 0x00A0),
    ];
    for &(name, kind, wire) in pinned {
        if kind as u32 != wire {
            return TestResult::Fail("CapKind wire value drifted — ABI break");
        }
        match parse_kind(name) {
            Ok(k) if k as u32 == wire => {}
            _ => return TestResult::Fail("parse_kind round-trip broken"),
        }
        if kind_name(kind) != name {
            return TestResult::Fail("kind_name round-trip broken");
        }
    }
    if parse_kind("DefinitelyNotAKind").is_ok() {
        return TestResult::Fail("parse_kind accepted garbage");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_kind_registry);

fn smoke_cap_derive_narrows_rights() -> TestResult {
    // Stage 3 Wave 2: derive checks if the cap is live, so the slot
    // must point to a real entry in the object table.
    use crate::{Cap, CapKind, CapType, Grant, Rights, Write};

    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Domain;
    }

    let parent: Cap<TestObj, Grant> =
        Cap::<TestObj, Grant>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
    let derived: Cap<TestObj, Write> = parent.derive::<Write>().unwrap();

    let p = parent.slot();
    let d = derived.slot();
    if p.index != d.index || p.type_tag != d.type_tag {
        return TestResult::Fail("derive dropped non-rights metadata");
    }
    if d.rights != Write::BITS {
        return TestResult::Fail("derive did not tag rights bits");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_derive_narrows_rights);

fn smoke_cap_bootstrap_and_invoke() -> TestResult {
    // A freshly-bootstrapped cap is live: check_live / is_live / invoke
    // with NoopOp all succeed. Epoch starts at 1.
    use crate::{object_table, Cap, CapKind, CapType, NoopOp, Write};

    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }

    let cap: Cap<TestObj, Write> =
        Cap::<TestObj, Write>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
    if !cap.is_live() {
        return TestResult::Fail("fresh cap not live");
    }
    if cap.check_live().is_err() {
        return TestResult::Fail("check_live on fresh cap failed");
    }
    if cap.invoke(NoopOp).is_err() {
        return TestResult::Fail("NoopOp invoke failed on fresh cap");
    }
    if object_table::kind_at(cap.slot().index) != Some(CapKind::Endpoint) {
        return TestResult::Fail("object_table lost the registered kind");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_bootstrap_and_invoke);

fn smoke_cap_revoke_invalidates() -> TestResult {
    // Bootstrap cap, keep a clone, revoke the original → clone sees
    // Revoked on its next check_live / invoke. O(1) mass invalidation.
    use crate::{Cap, CapError, CapKind, CapType, NoopOp, Write};

    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }

    let parent: Cap<TestObj, Write> =
        Cap::<TestObj, Write>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
    let clone = parent; // Cap is Copy
    let derived: Cap<TestObj, Write> = parent.derive::<Write>().unwrap();
    parent.revoke();

    match clone.check_live() {
        Err(CapError::Revoked) => {}
        Ok(_) => return TestResult::Fail("clone still live after revoke"),
        Err(_) => return TestResult::Fail("clone reported wrong error"),
    }
    if derived.is_live() {
        return TestResult::Fail("derived cap survived parent revoke");
    }
    if clone.invoke(NoopOp) != Err(CapError::Revoked) {
        return TestResult::Fail("invoke didn't gate on epoch");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_revoke_invalidates);

fn smoke_cap_revoke_subtree_enumerates_derivations() -> TestResult {
    // SEC-B6 #1294, spec §9.6: `revoke_subtree` walks the CDT from
    // the revoked cap's rights and bumps the per-object epoch once.
    // The count enumerates the derived rights-subsets covered; the
    // kill itself is object-wide (siblings die too — asserted here
    // so no caller mistakes the count for selective sparing).
    use crate::{Cap, CapKind, CapType, Grant, Invoke, Read, Write};

    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }

    // Edges: Grant -> Write, Grant -> Invoke, Write -> Read,
    // Invoke -> Read. Invoke is orthogonal to Write (spec §3
    // lattice: Read | Write | Invoke is the observe / mutate /
    // trigger triple), so only the Grant mint derives Invoke — a
    // Write cap weakens to Read, never to Invoke.
    // Rooted at Read: only Read itself.
    let g: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let w: Cap<TestObj, Write> = g.derive().unwrap();
    let r1: Cap<TestObj, Read> = w.derive().unwrap();
    let i1: Cap<TestObj, Invoke> = g.derive().unwrap();
    let _r2: Cap<TestObj, Read> = i1.derive().unwrap();
    if r1.revoke_subtree() != 1 {
        return TestResult::Fail("revoke_subtree(Read) covered more than the Read node");
    }
    if w.is_live() || i1.is_live() {
        return TestResult::Fail("revoke_subtree(Read) left a sibling live");
    }
    // Rooted at Invoke: Invoke + Read.
    let g: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let w: Cap<TestObj, Write> = g.derive().unwrap();
    let _r1: Cap<TestObj, Read> = w.derive().unwrap();
    let i1: Cap<TestObj, Invoke> = g.derive().unwrap();
    let _r2: Cap<TestObj, Read> = i1.derive().unwrap();
    if i1.revoke_subtree() != 2 {
        return TestResult::Fail("revoke_subtree(Invoke) did not cover Invoke + Read");
    }
    if w.is_live() {
        return TestResult::Fail("revoke_subtree(Invoke) left the parent live");
    }
    // Rooted at the mint (Grant): the whole tree.
    let g: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let w: Cap<TestObj, Write> = g.derive().unwrap();
    let _r1: Cap<TestObj, Read> = w.derive().unwrap();
    let _i1: Cap<TestObj, Invoke> = g.derive().unwrap();
    let _r2: Cap<TestObj, Read> = _i1.derive().unwrap();
    if g.revoke_subtree() != 4 {
        return TestResult::Fail("revoke_subtree(Grant) did not cover the whole tree");
    }
    // An already-dead cap revokes nothing.
    let w: Cap<TestObj, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let dead = w;
    dead.revoke();
    if dead.revoke_subtree() != 0 {
        return TestResult::Fail("revoke_subtree on a dead cap reported coverage");
    }
    TestResult::Pass
}
kernel_test_in!(
    "capabilities",
    smoke_cap_revoke_subtree_enumerates_derivations
);

fn smoke_cap_derive_from_revoked_parent_fails() -> TestResult {
    // A revoked parent mints nothing: the epoch check runs before
    // any CDT edge is recorded, so no derivation is registered
    // against a dead object.
    use crate::{Cap, CapError, CapKind, CapType, Read, Write};

    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }

    let w: Cap<TestObj, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    w.revoke();
    match w.derive::<Read>() {
        Err(CapError::Revoked) => TestResult::Pass,
        _ => TestResult::Fail("derive from a revoked parent succeeded"),
    }
}
kernel_test_in!("capabilities", smoke_cap_derive_from_revoked_parent_fails);

fn smoke_cap_independent_objects() -> TestResult {
    // Revoking one object does not invalidate caps to another object
    // of the same kind — epochs are per-index, not global.
    use crate::{Cap, CapKind, CapType, Write};

    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }

    let a: Cap<TestObj, Write> = Cap::<TestObj, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let b: Cap<TestObj, Write> = Cap::<TestObj, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    if a.slot().index == b.slot().index {
        return TestResult::Fail("distinct bootstraps produced the same index");
    }
    a.revoke();
    if !b.is_live() {
        return TestResult::Fail("revoking a killed unrelated b");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_independent_objects);

fn smoke_rights_lattice_derive() -> TestResult {
    // Allowed derivations under the rights lattice:
    //   Read ⊂ Write   → Cap<_, Write>.derive::<Read>()
    //   Read ⊂ Invoke  → Cap<_, Invoke>.derive::<Read>()
    //   Read ⊂ Spend   → Cap<_, Spend>.derive::<Read>()
    //
    // The original verification-side test wired this against
    // `narf_drivers::DriverHandle`. To stay inside `narf-capabilities`
    // (no upward dep on `narf-drivers`) we use a local `CapType`.
    use crate::{Cap, CapKind, CapType, Invoke, Read, Spend, Write};

    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }

    let w: Cap<TestObj, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let r: Cap<TestObj, Read> = match w.derive() {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("Read ⊂ Write derive failed"),
    };
    if r.check_live().is_err() {
        return TestResult::Fail("derived Read cap not live");
    }

    let i: Cap<TestObj, Invoke> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let _ir: Cap<TestObj, Read> = match i.derive() {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("Read ⊂ Invoke derive failed"),
    };

    let s: Cap<TestObj, Spend> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let _sr: Cap<TestObj, Read> = match s.derive() {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("Read ⊂ Spend derive failed"),
    };
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_rights_lattice_derive);

// ── deep capabilities coverage ─────────────────────────────────────
//
// Closes the remaining invariants on the rights lattice + CapSlot
// atomic round-trip + CapKind registry + CapError variants.

fn smoke_cap_rights_bits_are_distinct_singletons() -> TestResult {
    // Each Rights marker carries a single distinct bit. Catches a
    // refactor that collapses two markers onto the same wire bit.
    // `Create` (the SEC-B1 mint authority, #1281) included: its bit
    // must stay a singleton distinct from the other five.
    use crate::{Create, Grant, Invoke, Read, Rights, Spend, Write};
    let bits = [
        ("Read", Read::BITS),
        ("Write", Write::BITS),
        ("Grant", Grant::BITS),
        ("Spend", Spend::BITS),
        ("Invoke", Invoke::BITS),
        ("Create", Create::BITS),
    ];
    for &(_, b) in bits.iter() {
        if b == 0 {
            return TestResult::Fail("a Rights marker bit is zero");
        }
        if b.count_ones() != 1 {
            return TestResult::Fail("a Rights bit is not a singleton");
        }
    }
    for (i, &(_, a)) in bits.iter().enumerate() {
        for (j, &(_, b)) in bits.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("two Rights markers share a bit");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "capabilities",
    smoke_cap_rights_bits_are_distinct_singletons
);

fn smoke_cap_grant_derives_every_lesser_right() -> TestResult {
    // Grant is the lattice top — must derive Read, Write, Spend,
    // and Invoke without complaint.
    use crate::{Cap, CapKind, CapType, Grant, Invoke, Read, Spend, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Domain;
    }

    let g: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if g.derive::<Read>().is_err() {
        return TestResult::Fail("Read ⊂ Grant failed");
    }
    if g.derive::<Write>().is_err() {
        return TestResult::Fail("Write ⊂ Grant failed");
    }
    if g.derive::<Spend>().is_err() {
        return TestResult::Fail("Spend ⊂ Grant failed");
    }
    if g.derive::<Invoke>().is_err() {
        return TestResult::Fail("Invoke ⊂ Grant failed");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_grant_derives_every_lesser_right);

fn smoke_cap_slot_u128_round_trip() -> TestResult {
    // as_u128 + from_u128 must round-trip the 16-byte slot bit-for-bit.
    // The atomic CAS path depends on this.
    use crate::CapSlot;
    let cases = [
        CapSlot::EMPTY,
        CapSlot::new(1, 2, 3, 4),
        CapSlot::new(u32::MAX, u32::MAX, u32::MAX, u32::MAX),
        CapSlot::new(0xDEAD_BEEF, 0xCAFE_F00D, 0x1234_5678, 0xABCD_EF01),
    ];
    for &c in cases.iter() {
        let raw = c.as_u128();
        let back = CapSlot::from_u128(raw);
        if back != c {
            return TestResult::Fail("CapSlot u128 round-trip lost data");
        }
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_slot_u128_round_trip);

fn smoke_cap_error_variants_distinct() -> TestResult {
    use crate::CapError;
    let all = [
        CapError::Revoked,
        CapError::DomainMismatch,
        CapError::TypeMismatch,
        CapError::RightsTooWeak,
        CapError::CapTableFull,
        CapError::ObjectMismatch,
    ];
    for (i, a) in all.iter().enumerate() {
        for (j, b) in all.iter().enumerate() {
            if i != j && a == b {
                return TestResult::Fail("CapError variants collapsed");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_error_variants_distinct);

fn smoke_cap_kind_full_registry_round_trip() -> TestResult {
    // Every CapKind in KIND_NAMES must round-trip via parse_kind +
    // kind_name. Catches an entry missing from one side of the
    // table.
    use crate::{kind_name, parse_kind, CapKind};
    let all: &[CapKind] = &[
        CapKind::BusDevice,
        CapKind::BusDeviceP2pDma,
        CapKind::BusReconfigureAcs,
        CapKind::BusRegistry,
        CapKind::BlockDevice,
        CapKind::BlockDeviceBackend,
        CapKind::BlockIoQueueOwn,
        CapKind::Namespace,
        CapKind::NetIface,
        CapKind::StackInstall,
        CapKind::FileNode,
        CapKind::DirNode,
        CapKind::MountPoint,
        CapKind::FsInstance,
        CapKind::Ring,
        CapKind::RingPair,
        CapKind::Endpoint,
        CapKind::Domain,
        CapKind::DmaBuffer,
        CapKind::SharedRegion,
        CapKind::Probe,
        CapKind::TraceRing,
        CapKind::Recorder,
        CapKind::Pmu,
        CapKind::HwCrypto,
        CapKind::HwTrace,
        CapKind::Debugger,
        CapKind::Diagnostics,
        CapKind::Watchpoint,
        CapKind::Key,
        CapKind::KeyMgr,
        CapKind::Rng,
        CapKind::Tpm,
        CapKind::Spdm,
        CapKind::Task,
        CapKind::CpuAffinity,
        CapKind::CpuLifecycle,
        CapKind::CpuBudget,
        CapKind::FreqHint,
        CapKind::Power,
        CapKind::Timer,
        CapKind::DevicePm,
        CapKind::Governor,
        CapKind::PmBus,
        CapKind::SleepableReader,
        CapKind::Scmi,
        CapKind::Process,
        CapKind::Driver,
        CapKind::FbScanout,
        CapKind::AudioStream,
        CapKind::I3cBus,
        CapKind::Pwm,
        CapKind::Clock,
        CapKind::Regulator,
        CapKind::Firmware,
        CapKind::FirmwareRegistry,
        CapKind::Bluetooth,
        CapKind::UsbPd,
        CapKind::CpuTelemetry,
    ];
    for &k in all {
        let name = kind_name(k);
        if name == "Unknown" {
            return TestResult::Fail("a CapKind has no name entry");
        }
        match parse_kind(name) {
            Ok(parsed) if parsed == k => {}
            _ => return TestResult::Fail("parse_kind didn't round-trip a registered kind"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_kind_full_registry_round_trip);

fn smoke_cap_kind_wire_values_pairwise_distinct() -> TestResult {
    // Any two CapKind values must have distinct wire u32s. A
    // refactor that accidentally aliases two kinds breaks
    // type-tag dispatch across the cap-table runtime.
    use crate::CapKind;
    let all: [CapKind; 8] = [
        CapKind::BusDevice,
        CapKind::BlockDevice,
        CapKind::NetIface,
        CapKind::FileNode,
        CapKind::Ring,
        CapKind::Domain,
        CapKind::Probe,
        CapKind::Key,
    ];
    for (i, &a) in all.iter().enumerate() {
        for (j, &b) in all.iter().enumerate() {
            if i != j && (a as u32) == (b as u32) {
                return TestResult::Fail("two CapKind values share a wire u32");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_kind_wire_values_pairwise_distinct);

fn smoke_cap_badge_default_zero() -> TestResult {
    use crate::Badge;
    if Badge::default().0 != 0 {
        return TestResult::Fail("Badge::default != 0");
    }
    if Badge(0xDEAD) == Badge(0xBEEF) {
        return TestResult::Fail("distinct Badges compared equal");
    }
    if Badge(42) != Badge(42) {
        return TestResult::Fail("identical Badges compared unequal");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_badge_default_zero);

fn smoke_cap_clone_preserves_slot() -> TestResult {
    // Cap is Copy + Clone; both produce a structurally-identical
    // sibling that shares the underlying object table slot.
    use crate::{Cap, CapKind, CapType, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }

    let a: Cap<TestObj, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let b = a; // Copy
    let c = a; // Copy again from the same source
    if a.slot() != b.slot() || a.slot() != c.slot() {
        return TestResult::Fail("clone/copy didn't preserve the slot");
    }
    // Revoking through one handle must invalidate the rest.
    a.revoke();
    if b.is_live() || c.is_live() {
        return TestResult::Fail("clone/copy survived revoke");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_clone_preserves_slot);

fn smoke_cap_empty_slot_helper() -> TestResult {
    // CapSlot::EMPTY round-trip + is_empty contract.
    use crate::CapSlot;
    if !CapSlot::EMPTY.is_empty() {
        return TestResult::Fail("EMPTY not empty");
    }
    if !CapSlot::new(0, 0, 0, 0).is_empty() {
        return TestResult::Fail("all-zero new() not empty");
    }
    let mut s = CapSlot::EMPTY;
    s.generation = 1;
    if s.is_empty() {
        return TestResult::Fail("partial-fill slot reported empty");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_empty_slot_helper);

// ── per-task cap tables (#1283) ─────────────────────────────────────

fn smoke_cap_table_new_sentinel() -> TestResult {
    // A fresh table has INITIAL_SLOTS empty slots; position 0 is the
    // null-cap sentinel and out-of-range positions are Revoked.
    use crate::{CapSlot, CapTable};
    let t = CapTable::new();
    if t.capacity() != CapTable::INITIAL_SLOTS {
        return TestResult::Fail("new table capacity != INITIAL_SLOTS");
    }
    if t.capacity() != 256 {
        return TestResult::Fail("INITIAL_SLOTS != 256 (spec §9.7)");
    }
    if CapTable::MAX_SLOTS != 131_072 {
        return TestResult::Fail("MAX_SLOTS != 131072 (spec §9.7)");
    }
    if CapTable::RESERVED_SLOTS != 16 {
        return TestResult::Fail("RESERVED_SLOTS != 16 (spec §9.7)");
    }
    // Position 0, empty sentinel: any presentation is Revoked.
    let probe = CapSlot::new(1, 0, 1, 0x0042);
    if t.lookup(probe).is_ok() {
        return TestResult::Fail("null-cap sentinel resolved");
    }
    // Slot storage is arena-backed once the provider is
    // installed: a table born in a domain must not key its
    // slots to that domain (dynamic TCB arena).
    if narf_lib::tcb_arena::tcb_arena_installed() && !t.slots_arena_backed() {
        return TestResult::Fail("cap table slots not arena-backed");
    }
    // Out of range.
    let oob = CapSlot::new(1, 256, 1, 0x0042);
    if t.lookup(oob).is_ok() {
        return TestResult::Fail("out-of-range lookup resolved");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_table_new_sentinel);

fn smoke_cap_table_bootstrap_region() -> TestResult {
    // Bootstrap installs land in 0..16 in order; the 17th is
    // CapTableFull. Each installed slot resolves through lookup.
    use crate::{Cap, CapError, CapKind, CapSlot, CapTable, CapType, Read};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let mut t = CapTable::new();
    for expect in 0..16u32 {
        let cap: Cap<TestObj, Read> =
            Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
        match t.install_bootstrap(&cap) {
            Ok(at) if at == expect => {}
            Ok(_) => return TestResult::Fail("bootstrap slot out of order"),
            Err(_) => return TestResult::Fail("bootstrap install failed early"),
        }
        let s = cap.slot();
        let presented = CapSlot::new(s.generation, expect, s.rights, s.type_tag);
        match t.lookup(presented) {
            Ok(entry) if entry.index == s.index => {}
            Ok(_) => return TestResult::Fail("lookup resolved wrong object"),
            Err(_) => return TestResult::Fail("installed bootstrap slot did not resolve"),
        }
    }
    let extra: Cap<TestObj, Read> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if t.install_bootstrap(&extra) != Err(CapError::CapTableFull) {
        return TestResult::Fail("17th bootstrap install did not report CapTableFull");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_table_bootstrap_region);

fn smoke_cap_table_transfer() -> TestResult {
    // Grant-gated transfer: receiver slot >= 16, sender retains its
    // slot (sharing), receiver lookup resolves to the same object.
    // Mismatched objects, revoked caps, and revoked grants refuse.
    use crate::{Cap, CapError, CapKind, CapSlot, CapTable, CapType, Grant, Read};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let grant: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read: Cap<TestObj, Read> = grant.derive().unwrap();
    let mut target = CapTable::new();
    let at = match grant.transfer(&read, &mut target) {
        Ok(at) => at,
        Err(_) => return TestResult::Fail("Grant transfer failed"),
    };
    if at < 16 {
        return TestResult::Fail("transfer landed in the bootstrap region");
    }
    // Sender retains: sharing semantics, both still live.
    if !grant.is_live() || !read.is_live() {
        return TestResult::Fail("transfer revoked the sender");
    }
    // Receiver lookup resolves to the same object.
    let s = read.slot();
    let presented = CapSlot::new(s.generation, at, s.rights, s.type_tag);
    match target.lookup(presented) {
        Ok(entry) if entry.index == s.index && entry.generation == s.generation => {}
        Ok(_) => return TestResult::Fail("transfer lookup resolved wrong object"),
        Err(_) => return TestResult::Fail("transferred slot did not resolve"),
    }
    // Mismatched objects: a Grant for A cannot hand out B's cap.
    let other_grant: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let other_read: Cap<TestObj, Read> = other_grant.derive().unwrap();
    let mut target2 = CapTable::new();
    if grant.transfer(&other_read, &mut target2) != Err(CapError::ObjectMismatch) {
        return TestResult::Fail("cross-object transfer did not report ObjectMismatch");
    }
    // Revoked transferred cap refuses (grant still live, cap dead).
    let grant3: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read3: Cap<TestObj, Read> = grant3.derive().unwrap();
    let dead = read3;
    dead.revoke();
    let mut target3 = CapTable::new();
    if grant3.transfer(&read3, &mut target3) != Err(CapError::Revoked) {
        return TestResult::Fail("revoked-cap transfer did not report Revoked");
    }
    // Revoked grant refuses.
    let grant4: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read4: Cap<TestObj, Read> = grant4.derive().unwrap();
    let dead_grant = grant4;
    dead_grant.revoke();
    let mut target4 = CapTable::new();
    if grant4.transfer(&read4, &mut target4) != Err(CapError::Revoked) {
        return TestResult::Fail("revoked-grant transfer did not report Revoked");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_table_transfer);

fn smoke_cap_table_cross_task_isolation() -> TestResult {
    // The #1283 core property: a slot installed in table A is not
    // usable from table B. Presenting A's bytes to B either hits an
    // empty entry (Revoked) or resolves to B's OWN entry at that
    // position — never to A's object.
    use crate::{Cap, CapKind, CapSlot, CapTable, CapType, Grant, Read};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let grant_a: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read_a: Cap<TestObj, Read> = grant_a.derive().unwrap();
    let mut table_a = CapTable::new();
    let at_a = grant_a.transfer(&read_a, &mut table_a).unwrap();
    let s_a = read_a.slot();
    let presented_a = CapSlot::new(s_a.generation, at_a, s_a.rights, s_a.type_tag);
    // B empty at that position: Revoked.
    let table_b_empty = CapTable::new();
    if table_b_empty.lookup(presented_a).is_ok() {
        return TestResult::Fail("A's slot resolved in an empty B table");
    }
    // B with its own entry at the same position: resolves to B's
    // object, never A's.
    let grant_b: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read_b: Cap<TestObj, Read> = grant_b.derive().unwrap();
    let mut table_b = CapTable::new();
    let at_b = grant_b.transfer(&read_b, &mut table_b).unwrap();
    if at_b != at_a {
        return TestResult::Fail("transfer slot numbering diverged between tables");
    }
    match table_b.lookup(presented_a) {
        Ok(entry) if entry.index == read_b.slot().index => {}
        Ok(_) => return TestResult::Fail("A's bytes resolved to A's object in B's table"),
        Err(_) => return TestResult::Fail("B's own entry did not resolve"),
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_table_cross_task_isolation);

fn smoke_cap_table_lookup_validation() -> TestResult {
    // Dispatch validation order and errors: wrong generation →
    // Revoked, wrong type → TypeMismatch, superset rights →
    // RightsTooWeak, subset rights (downgrade) → Ok, revoked object
    // → Revoked.
    use crate::{Cap, CapError, CapKind, CapSlot, CapTable, CapType, Grant, Read, Rights, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let grant: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read: Cap<TestObj, Read> = grant.derive().unwrap();
    let mut t = CapTable::new();
    let at = grant.transfer(&read, &mut t).unwrap();
    let s = read.slot();
    // Wrong generation.
    let bad_gen = CapSlot::new(s.generation + 1, at, s.rights, s.type_tag);
    if t.lookup(bad_gen) != Err(CapError::Revoked) {
        return TestResult::Fail("wrong generation did not report Revoked");
    }
    // Wrong type tag.
    let bad_type = CapSlot::new(s.generation, at, s.rights, CapKind::Domain as u32);
    if t.lookup(bad_type) != Err(CapError::TypeMismatch) {
        return TestResult::Fail("wrong type tag did not report TypeMismatch");
    }
    // Superset rights (claiming Write on a Read entry).
    let wide = CapSlot::new(s.generation, at, Write::BITS, s.type_tag);
    if t.lookup(wide) != Err(CapError::RightsTooWeak) {
        return TestResult::Fail("superset rights did not report RightsTooWeak");
    }
    // Subset rights (downgrade to nothing held... rights=0 is a
    // subset of any entry) resolves.
    let narrow = CapSlot::new(s.generation, at, 0, s.type_tag);
    if t.lookup(narrow).is_err() {
        return TestResult::Fail("subset-rights presentation refused");
    }
    // Revoked object: lookup fails even with correct presentation.
    let grant2: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read2: Cap<TestObj, Read> = grant2.derive().unwrap();
    let mut t2 = CapTable::new();
    let at2 = grant2.transfer(&read2, &mut t2).unwrap();
    let killer = read2;
    killer.revoke();
    let s2 = read2.slot();
    let presented2 = CapSlot::new(s2.generation, at2, s2.rights, s2.type_tag);
    if t2.lookup(presented2) != Err(CapError::Revoked) {
        return TestResult::Fail("revoked object's table entry still resolved");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_table_lookup_validation);

fn smoke_cap_table_revoke_slot() -> TestResult {
    // SEC-B6 #1294: per-holder revocation. Clearing one task's table
    // entry revokes that holder only — the object and every other
    // holder stay live — and the cleared position is never reused.
    use crate::{Cap, CapKind, CapSlot, CapTable, CapType, Write};

    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }

    let a: Cap<TestObj, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let b: Cap<TestObj, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let mut t = CapTable::new();
    let at_a = t.install_bootstrap(&a).unwrap();
    let at_b = t.install_bootstrap(&b).unwrap();
    if !t.revoke_slot(at_a) {
        return TestResult::Fail("revoke_slot refused a live entry");
    }
    let s = a.slot();
    if t.lookup(CapSlot::new(s.generation, at_a, s.rights, s.type_tag))
        .is_ok()
    {
        return TestResult::Fail("revoked holder's slot still resolved");
    }
    if !a.is_live() {
        return TestResult::Fail("revoke_slot killed the object for other holders");
    }
    let s = b.slot();
    if t.lookup(CapSlot::new(s.generation, at_b, s.rights, s.type_tag))
        .is_err()
    {
        return TestResult::Fail("revoke_slot killed a neighbouring holder");
    }
    // Empty / out-of-range positions revoke nothing.
    if t.revoke_slot(at_a) || t.revoke_slot(CapTable::MAX_SLOTS as u32) {
        return TestResult::Fail("revoke_slot reported a dead position as revoked");
    }
    // The cleared position is never reused: the next bootstrap
    // install lands at the next fresh position, so a stale presented
    // slot can never alias a new grant.
    let c: Cap<TestObj, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let at_c = t.install_bootstrap(&c).unwrap();
    if at_c == at_a {
        return TestResult::Fail("revoke_slot freed its position for reuse");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_table_revoke_slot);

fn smoke_cap_table_growth_and_cap() -> TestResult {
    // Growth doubles capacity (256 → 512 → …) and installing past
    // MAX_SLOTS reports CapTableFull. Transfers are O(1) via the
    // install cursor, so filling the table is a loop, not a scan.
    use crate::{Cap, CapError, CapKind, CapTable, CapType, Grant, Read};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let grant: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read: Cap<TestObj, Read> = grant.derive().unwrap();
    let mut t = CapTable::new();
    // Fill the general region to the first growth boundary: 240
    // installs (16..256), then the next install grows to 512.
    for _ in 0..240 {
        if grant.transfer(&read, &mut t).is_err() {
            return TestResult::Fail("transfer failed before first growth");
        }
    }
    if t.capacity() != 256 {
        return TestResult::Fail("capacity moved before growth boundary");
    }
    if grant.transfer(&read, &mut t).is_err() {
        return TestResult::Fail("transfer at growth boundary failed");
    }
    if t.capacity() != 512 {
        return TestResult::Fail("capacity did not double at growth boundary");
    }
    // Fill to the hard cap: 131072 - 16 general slots total, 241
    // already installed.
    let remaining = (CapTable::MAX_SLOTS - 16) - 241;
    for _ in 0..remaining {
        if grant.transfer(&read, &mut t).is_err() {
            return TestResult::Fail("transfer failed before hard cap");
        }
    }
    if t.capacity() != CapTable::MAX_SLOTS {
        return TestResult::Fail("capacity did not reach MAX_SLOTS");
    }
    if grant.transfer(&read, &mut t) != Err(CapError::CapTableFull) {
        return TestResult::Fail("install past MAX_SLOTS did not report CapTableFull");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_table_growth_and_cap);

// ── raw ABI transfer install (#1363 wiring) ─────────────────────────

fn smoke_cap_table_install_transfer() -> TestResult {
    // `install_transfer` is the raw-slot twin of `Cap<T, Grant>::transfer`
    // for ABI dispatch, which only ever sees wire `CapSlot`s. It takes
    // RESOLVED entries (sender-table `lookup` results), never presented
    // bytes. Pins the §9.1 reading this wiring confirms: the receiver's
    // slot NUMBER is fresh (>= 16, general region) while the stored
    // entry's index/generation are the shared global object identity.
    use crate::{Cap, CapError, CapKind, CapSlot, CapTable, CapType, Grant, Read};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let grant: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read: Cap<TestObj, Read> = grant.derive().unwrap();
    let mut sender = CapTable::new();
    let grant_at = sender.install_bootstrap(&grant).unwrap();
    let read_at = sender.install_bootstrap(&read).unwrap();
    if grant_at != 0 || read_at != 1 {
        return TestResult::Fail("bootstrap installs did not land at slots 0, 1");
    }
    // Presented slots: task-local position in `index`, the cap's own
    // generation/rights/type_tag otherwise (capabilities/ §8 step 2).
    let g = grant.slot();
    let r = read.slot();
    let grant_presented = CapSlot::new(g.generation, grant_at, g.rights, g.type_tag);
    let read_presented = CapSlot::new(r.generation, read_at, r.rights, r.type_tag);
    let grant_entry = match sender.lookup(grant_presented) {
        Ok(e) => e,
        Err(_) => return TestResult::Fail("sender grant did not resolve"),
    };
    let read_entry = match sender.lookup(read_presented) {
        Ok(e) => e,
        Err(_) => return TestResult::Fail("sender cap did not resolve"),
    };
    let mut receiver = CapTable::new();
    let at = match receiver.install_transfer(grant_entry, read_entry) {
        Ok(at) => at,
        Err(_) => return TestResult::Fail("install_transfer failed"),
    };
    if at < CapTable::RESERVED_SLOTS as u32 {
        return TestResult::Fail("raw transfer landed in the bootstrap region");
    }
    // The stored entry still names the global object: same index and
    // generation as the sender's cap — only the slot NUMBER is fresh.
    let presented = CapSlot::new(r.generation, at, r.rights, r.type_tag);
    match receiver.lookup(presented) {
        Ok(entry) if entry.index == r.index && entry.generation == r.generation => {}
        Ok(_) => return TestResult::Fail("transferred entry lost the global object identity"),
        Err(_) => return TestResult::Fail("transferred slot did not resolve"),
    }
    // A non-Grant entry presented as the grant refuses: RightsTooWeak.
    let mut receiver2 = CapTable::new();
    if receiver2.install_transfer(read_entry, read_entry) != Err(CapError::RightsTooWeak) {
        return TestResult::Fail("non-Grant install_transfer did not report RightsTooWeak");
    }
    // Different objects refuse: ObjectMismatch.
    let other_grant: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let other_read: Cap<TestObj, Read> = other_grant.derive().unwrap();
    let mut sender2 = CapTable::new();
    sender2.install_bootstrap(&other_grant).unwrap();
    sender2.install_bootstrap(&other_read).unwrap();
    let og = other_grant.slot();
    let other_grant_entry = sender2
        .lookup(CapSlot::new(og.generation, 0, og.rights, og.type_tag))
        .unwrap();
    let mut receiver3 = CapTable::new();
    if receiver3.install_transfer(other_grant_entry, read_entry) != Err(CapError::ObjectMismatch) {
        return TestResult::Fail("cross-object install_transfer did not report ObjectMismatch");
    }
    // Type-tag mismatch between the two resolved entries refuses.
    let mut forged = read_entry;
    forged.type_tag = CapKind::Domain as u32;
    let mut receiver4 = CapTable::new();
    if receiver4.install_transfer(grant_entry, forged) != Err(CapError::TypeMismatch) {
        return TestResult::Fail("type-mismatched install_transfer did not report TypeMismatch");
    }
    // Revoke between resolve and install: the install still lands (the
    // §9.5 check-then-install race, shared with the typed transfer),
    // but the installed entry is dead — a later lookup fails Revoked.
    let grant2: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read2: Cap<TestObj, Read> = grant2.derive().unwrap();
    let mut sender3 = CapTable::new();
    sender3.install_bootstrap(&grant2).unwrap();
    sender3.install_bootstrap(&read2).unwrap();
    let g2 = grant2.slot();
    let r2 = read2.slot();
    let grant_entry2 = sender3
        .lookup(CapSlot::new(g2.generation, 0, g2.rights, g2.type_tag))
        .unwrap();
    let read_entry2 = sender3
        .lookup(CapSlot::new(r2.generation, 1, r2.rights, r2.type_tag))
        .unwrap();
    read2.revoke();
    let mut receiver5 = CapTable::new();
    let at2 = match receiver5.install_transfer(grant_entry2, read_entry2) {
        Ok(at) => at,
        Err(_) => return TestResult::Fail("post-revoke install_transfer refused the install"),
    };
    let dead_presented = CapSlot::new(r2.generation, at2, r2.rights, r2.type_tag);
    if receiver5.lookup(dead_presented) != Err(CapError::Revoked) {
        return TestResult::Fail("entry installed after revoke still resolved live");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_table_install_transfer);

// ── creator-gated mint (#1281, SEC-B1) ─────────────────────────────
//
// The Stage 4 deferred item: minting through `Cap::bootstrap_with`
// requires a live `Cap<C, Create>` naming a Task-kind object.
// `CreatorObj` below models `scheduler::Task` (`KIND == CapKind::Task`)
// — capabilities/ cannot name that type (no scheduler dependency),
// so the gate is generic over `C: CapType` with a runtime Task check.
// The creator caps in these fixtures are minted through this
// crate's scoped creator (#1538); the root creator's one-shot
// claim lives in the scheduler and is not exercised here, since
// claiming it in a fixture would steal it from task creation.

fn smoke_cap_create_bit_value() -> TestResult {
    // The Create bit is the next free singleton (0b10_0000) per spec
    // §3 — pinned here, not derived from the implementation, so a
    // renumber is a visible failure, not a silent drift.
    use crate::{Create, Rights};
    if Create::BITS != 0b10_0000 {
        return TestResult::Fail("Create::BITS != 0b10_0000 (spec §3)");
    }
    if Create::BITS.count_ones() != 1 {
        return TestResult::Fail("Create::BITS is not a singleton");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_create_bit_value);

fn smoke_cap_bootstrap_with_mints_live_cap() -> TestResult {
    // Positive path: a live creator mints a live cap of the requested
    // type/rights; distinct mints are distinct objects; the creator
    // is unaffected; and the minted cap does not depend on the
    // creator — revoking the creator leaves it live (the creator
    // authorises the mint, it does not own the minted object).
    use crate::{object_table, Cap, CapKind, CapType, Create, Rights, Write};
    struct CreatorObj;
    impl CapType for CreatorObj {
        const KIND: CapKind = CapKind::Task;
    }
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let creator: Cap<CreatorObj, Create> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let minted: Cap<TestObj, Write> = match Cap::bootstrap_with(&creator) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("bootstrap_with refused a live creator"),
    };
    if !minted.is_live() {
        return TestResult::Fail("gated mint produced a dead cap");
    }
    let s = minted.slot();
    if s.rights != Write::BITS || s.type_tag != CapKind::Endpoint as u32 {
        return TestResult::Fail("gated mint tagged wrong rights/kind");
    }
    if object_table::kind_at(s.index) != Some(CapKind::Endpoint) {
        return TestResult::Fail("object_table lost the gated-minted kind");
    }
    let second: Cap<TestObj, Write> = match Cap::bootstrap_with(&creator) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("second gated mint failed"),
    };
    if second.slot().index == s.index {
        return TestResult::Fail("two gated mints shared an object index");
    }
    if !creator.is_live() {
        return TestResult::Fail("creator died from minting");
    }
    let killer = creator;
    killer.revoke();
    if !minted.is_live() {
        return TestResult::Fail("minted cap died with its creator");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_bootstrap_with_mints_live_cap);

fn smoke_cap_bootstrap_with_refuses_revoked_creator() -> TestResult {
    // A revoked creator mints nothing: the epoch check runs before
    // any registration, so no object-table entry is consumed either.
    use crate::{Cap, CapError, CapKind, CapType, Create, Write};
    struct CreatorObj;
    impl CapType for CreatorObj {
        const KIND: CapKind = CapKind::Task;
    }
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let creator: Cap<CreatorObj, Create> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let dead = creator;
    dead.revoke();
    match Cap::<TestObj, Write>::bootstrap_with(&creator) {
        Err(CapError::Revoked) => {}
        _ => return TestResult::Fail("revoked creator still minted"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "capabilities",
    smoke_cap_bootstrap_with_refuses_revoked_creator
);

fn smoke_cap_bootstrap_with_refuses_wrong_type_creator() -> TestResult {
    // A live Create cap over a NON-Task object (here Endpoint) must
    // not mint: the gate is "creator names a Task-kind object", not
    // merely "creator carries the Create bit".
    use crate::{Cap, CapError, CapKind, CapType, Create, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let wrong_kind: Cap<TestObj, Create> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    match Cap::<TestObj, Write>::bootstrap_with(&wrong_kind) {
        Err(CapError::TypeMismatch) => {}
        _ => return TestResult::Fail("non-Task creator minted"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "capabilities",
    smoke_cap_bootstrap_with_refuses_wrong_type_creator
);

fn smoke_cap_bootstrap_with_refuses_forged_rights() -> TestResult {
    // A hand-forged creator slot: live, Task-kind, but the Create bit
    // cleared (rights downgraded to Read). Reachable only via unsafe
    // `Cap::mint`, so this pins the runtime rights check rather than
    // the type system (which already pins R = Create).
    use crate::{Cap, CapError, CapKind, CapType, Create, Read, Rights, Write};
    struct CreatorObj;
    impl CapType for CreatorObj {
        const KIND: CapKind = CapKind::Task;
    }
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let real: Cap<CreatorObj, Create> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let mut slot = real.slot();
    slot.rights = Read::BITS;
    // SAFETY: the slot names a live registered object of Task kind;
    // only the rights field is altered, which is exactly the forgery
    // under test.
    let forged: Cap<CreatorObj, Create> = unsafe { Cap::mint(slot) };
    match Cap::<TestObj, Write>::bootstrap_with(&forged) {
        Err(CapError::RightsTooWeak) => {}
        _ => return TestResult::Fail("creator without the Create bit minted"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "capabilities",
    smoke_cap_bootstrap_with_refuses_forged_rights
);

fn smoke_cap_creator_derive_reflexive() -> TestResult {
    // The reflexive lattice edge: a creator can share its own
    // authority (same object, same rights) via derive::<Create>().
    // This is sharing, not escalation — and it is the ONLY derive
    // edge Create has: no SubsetOf impl lets Grant (or any other
    // right) derive Create, nor Create derive any other right.
    // Those are compile-time properties (no impl exists), so they
    // are stated in spec §9.8 rather than exercised here.
    use crate::{Cap, CapKind, CapType, Create, Write};
    struct CreatorObj;
    impl CapType for CreatorObj {
        const KIND: CapKind = CapKind::Task;
    }
    let creator: Cap<CreatorObj, Create> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let shared: Cap<CreatorObj, Create> = match creator.derive::<Create>() {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("creator could not derive Create reflexively"),
    };
    if shared.slot() != creator.slot() {
        return TestResult::Fail("reflexive creator derive changed the slot");
    }
    // The shared creator mints too (same object, same authority).
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    match Cap::<TestObj, Write>::bootstrap_with(&shared) {
        Ok(_) => {}
        Err(_) => return TestResult::Fail("shared creator could not mint"),
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_creator_derive_reflexive);

// ── invoke-time kind/rights checks (#1282, SEC-B2) ──────────────────
//
// Before this fix `Cap::invoke` checked only the epoch: a hand-forged
// slot (via unsafe `Cap::mint` — the only way to build a `Cap`
// outside mint/derive/transfer) naming a live object of the wrong
// kind, or claiming rights it was never granted, still ran `execute`.
// The fixtures forge exactly those slots and pin the error each
// check produces. Forged slots are built from a live bootstrap cap
// so the epoch is current and only the field under test is wrong;
// the object-table kind cross-check is what distinguishes the
// wrong-kind-object case (slot type_tag right, index wrong) from the
// wrong-type-tag case (index right, type_tag wrong).

fn smoke_cap_invoke_refuses_wrong_type_tag() -> TestResult {
    // Live Endpoint object, correct rights, but the slot's type_tag
    // claims Domain: the slot-local check reports TypeMismatch.
    // The object-table kind still matches (the index is honest), so
    // this pins the type_tag leg, not the kind leg.
    use crate::{Cap, CapError, CapKind, CapType, NoopOp, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let real: Cap<TestObj, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let mut slot = real.slot();
    slot.type_tag = CapKind::Domain as u32;
    // SAFETY: the slot names a live registered Endpoint object; only
    // the type_tag field is altered, which is exactly the forgery
    // under test.
    let forged: Cap<TestObj, Write> = unsafe { Cap::mint(slot) };
    match forged.invoke(NoopOp) {
        Err(CapError::TypeMismatch) => {}
        _ => return TestResult::Fail("invoke accepted a wrong-type-tag cap"),
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_invoke_refuses_wrong_type_tag);

fn smoke_cap_invoke_refuses_wrong_object_kind() -> TestResult {
    // The aliasing forgery: slot.type_tag says Endpoint and the
    // rights are right, but the index names a live Domain-kind
    // object. Only the object-table kind cross-check catches this —
    // a slot-local type_tag compare would pass. Must report
    // TypeMismatch, and must not run the op (NoopOp cannot observe
    // execution, so the error itself is the pin: an epoch-only
    // invoke would have returned Ok).
    use crate::{Cap, CapError, CapKind, CapSlot, CapType, NoopOp, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    struct OtherObj;
    impl CapType for OtherObj {
        const KIND: CapKind = CapKind::Domain;
    }
    let other: Cap<OtherObj, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let o = other.slot();
    let aliased = CapSlot::new(o.generation, o.index, o.rights, CapKind::Endpoint as u32);
    // SAFETY: the slot names a live registered object (of Domain
    // kind); the type_tag/index mismatch is exactly the forgery
    // under test.
    let forged: Cap<TestObj, Write> = unsafe { Cap::mint(aliased) };
    match forged.invoke(NoopOp) {
        Err(CapError::TypeMismatch) => {}
        _ => return TestResult::Fail("invoke accepted a cap aliasing a wrong-kind object"),
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_invoke_refuses_wrong_object_kind);

fn smoke_cap_invoke_refuses_insufficient_rights() -> TestResult {
    // Live Endpoint object, correct type tag, but the slot carries
    // only the Read bit while the cap type demands Write: the
    // rights leg reports RightsTooWeak. Reachable only via a
    // hand-forged slot, since the type system pins R = Write.
    use crate::{Cap, CapError, CapKind, CapType, NoopOp, Read, Rights, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let real: Cap<TestObj, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let mut slot = real.slot();
    slot.rights = Read::BITS;
    // SAFETY: the slot names a live registered Endpoint object; only
    // the rights field is altered, which is exactly the forgery
    // under test.
    let forged: Cap<TestObj, Write> = unsafe { Cap::mint(slot) };
    match forged.invoke(NoopOp) {
        Err(CapError::RightsTooWeak) => {}
        _ => return TestResult::Fail("invoke accepted a cap without the required right"),
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_invoke_refuses_insufficient_rights);

fn smoke_cap_invoke_accepts_derived_cap() -> TestResult {
    // Positive path for the narrowed case: a Grant cap derives a
    // Read cap over the same object, and the derived cap invokes.
    // The derived slot's rights are exactly Read::BITS and its
    // type_tag/kind are the parent's, so every new leg passes; this
    // guards against the checks rejecting legitimate derived caps.
    use crate::{Cap, CapKind, CapType, Grant, NoopOp, Read};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let parent: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let derived: Cap<TestObj, Read> = match parent.derive::<Read>() {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("derive of a live cap failed"),
    };
    if derived.invoke(NoopOp).is_err() {
        return TestResult::Fail("invoke refused a legitimately derived cap");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_invoke_accepts_derived_cap);

fn smoke_cap_epoch_and_kind_single_read() -> TestResult {
    // Pins the `invoke` helper directly: a fresh registration reads
    // back epoch 1 with its registered kind, and an unknown index
    // reads back None. The single-lock-acquisition property itself
    // is structural (one lock hold in the implementation, same as
    // the old `check_live`-only path) and is stated in spec §9.9
    // rather than exercised here — no fixture can count lock holds.
    use crate::{object_table, Cap, CapKind, CapType, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let cap: Cap<TestObj, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    match object_table::epoch_and_kind(cap.slot().index) {
        Some((1, CapKind::Endpoint)) => {}
        _ => return TestResult::Fail("epoch_and_kind did not return (1, Endpoint)"),
    }
    if object_table::epoch_and_kind(u32::MAX).is_some() {
        return TestResult::Fail("epoch_and_kind resolved an unknown index");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_epoch_and_kind_single_read);

// ── derive-time source verification + Grant-gated delegate (#1292, SEC-B4) ──
//
// Before this fix `Cap::derive` checked only liveness, then
// overwrote `slot.rights` — so a hand-forged slot whose type said
// `Write` but whose slot carried `Read` (or nothing) derived a
// fully valid `Read` cap out of thin air: the laundering hole.
// The fixtures forge exactly those slots (via unsafe `Cap::mint`,
// the only way to build a `Cap` outside mint/derive/transfer)
// and pin the error each new leg produces. Forged slots are built
// from a live bootstrap cap so the epoch is current and only the
// field under test is wrong.

fn smoke_cap_derive_refuses_forged_rights() -> TestResult {
    // The laundering case: live Endpoint object, correct type tag,
    // but the slot carries only the Read bit while the cap type
    // demands Write. Pre-fix, `derive::<Read>()` succeeded and
    // minted a Read cap indistinguishable from a legitimate one.
    // Must report RightsTooWeak and mint nothing.
    use crate::{Cap, CapError, CapKind, CapType, Read, Rights, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let real: Cap<TestObj, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let mut slot = real.slot();
    slot.rights = Read::BITS;
    // SAFETY: the slot names a live registered Endpoint object; only
    // the rights field is altered, which is exactly the forgery
    // under test.
    let forged: Cap<TestObj, Write> = unsafe { Cap::mint(slot) };
    match forged.derive::<Read>() {
        Err(CapError::RightsTooWeak) => {}
        _ => return TestResult::Fail("derive laundered a forged-rights cap"),
    }
    // Exact equality, not coverage: a slot carrying MORE bits than
    // its type claims (Write | Read) is equally forged.
    let mut wide = real.slot();
    wide.rights = Write::BITS | Read::BITS;
    // SAFETY: same live Endpoint object; only the rights field is
    // altered, which is exactly the forgery under test.
    let forged_wide: Cap<TestObj, Write> = unsafe { Cap::mint(wide) };
    match forged_wide.derive::<Read>() {
        Err(CapError::RightsTooWeak) => {}
        _ => return TestResult::Fail("derive accepted a superset-rights slot"),
    }
    // A slot carrying NO rights at all must refuse the same way.
    let mut bare = real.slot();
    bare.rights = 0;
    // SAFETY: same live Endpoint object; only the rights field is
    // altered, which is exactly the forgery under test.
    let forged_bare: Cap<TestObj, Write> = unsafe { Cap::mint(bare) };
    match forged_bare.derive::<Read>() {
        Err(CapError::RightsTooWeak) => {}
        _ => return TestResult::Fail("derive accepted a zero-rights slot"),
    }
    // Positive control: the un-forged cap still derives.
    if real.derive::<Read>().is_err() {
        return TestResult::Fail("derive refused a legitimate Write cap");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_derive_refuses_forged_rights);

fn smoke_cap_derive_refuses_wrong_type_tag() -> TestResult {
    // Live Endpoint object, correct rights, but the slot's type_tag
    // claims Domain: the slot-local leg reports TypeMismatch.
    use crate::{Cap, CapError, CapKind, CapType, Read, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let real: Cap<TestObj, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let mut slot = real.slot();
    slot.type_tag = CapKind::Domain as u32;
    // SAFETY: the slot names a live registered Endpoint object; only
    // the type_tag field is altered, which is exactly the forgery
    // under test.
    let forged: Cap<TestObj, Write> = unsafe { Cap::mint(slot) };
    match forged.derive::<Read>() {
        Err(CapError::TypeMismatch) => {}
        _ => return TestResult::Fail("derive accepted a wrong-type-tag cap"),
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_derive_refuses_wrong_type_tag);

fn smoke_cap_delegate_grant_gated_derivation() -> TestResult {
    // Positive path: a Grant holder derives a Read cap from another
    // holder's live Write cap for the SAME object. The derived slot
    // keeps the source's index/generation/type_tag and narrows
    // rights to Read::BITS; the derived cap invokes, and neither
    // the grant nor the source is consumed.
    use crate::{Cap, CapKind, CapType, Grant, NoopOp, Read, Rights, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let grant: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let write: Cap<TestObj, Write> = grant.derive().unwrap();
    let read: Cap<TestObj, Read> = match grant.delegate(&write) {
        Ok(c) => c,
        Err(_) => return TestResult::Fail("Grant delegate failed"),
    };
    let s = read.slot();
    if s.index != write.slot().index
        || s.generation != write.slot().generation
        || s.type_tag != write.slot().type_tag
        || s.rights != Read::BITS
    {
        return TestResult::Fail("delegated cap slot did not match the source");
    }
    if read.invoke(NoopOp).is_err() {
        return TestResult::Fail("invoke refused a legitimately delegated cap");
    }
    if !grant.is_live() || !write.is_live() {
        return TestResult::Fail("delegate consumed the grant or the source");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_delegate_grant_gated_derivation);

fn smoke_cap_delegate_refuses_wrong_object() -> TestResult {
    // A Grant cap for A cannot authorise deriving from B's cap.
    use crate::{Cap, CapError, CapKind, CapType, Grant, Read, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let grant: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let other_write: Cap<TestObj, Write> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    match grant.delegate::<Write, Read>(&other_write) {
        Err(CapError::ObjectMismatch) => {}
        _ => return TestResult::Fail("cross-object delegate did not report ObjectMismatch"),
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_delegate_refuses_wrong_object);

fn smoke_cap_delegate_refuses_forged_grant() -> TestResult {
    // A hand-forged Grant cap (live, right object, but the Grant
    // bit cleared — rights downgraded to Read) cannot delegate.
    // Reachable only via unsafe `Cap::mint`, so this pins the
    // runtime Grant-bit check rather than the type system (which
    // already pins R = Grant).
    use crate::{Cap, CapError, CapKind, CapType, Grant, Read, Rights, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let real: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let write: Cap<TestObj, Write> = real.derive().unwrap();
    let mut slot = real.slot();
    slot.rights = Read::BITS;
    // SAFETY: the slot names a live registered Endpoint object; only
    // the rights field is altered, which is exactly the forgery
    // under test.
    let forged: Cap<TestObj, Grant> = unsafe { Cap::mint(slot) };
    match forged.delegate::<Write, Read>(&write) {
        Err(CapError::RightsTooWeak) => {}
        _ => return TestResult::Fail("delegate accepted a forged Grant cap"),
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_delegate_refuses_forged_grant);

fn smoke_cap_delegate_refuses_forged_source_rights() -> TestResult {
    // The laundering case, broker-side: the source Write cap's
    // slot carries only Read, so delegating a Read cap from it
    // must refuse RightsTooWeak even though the grant is genuine.
    use crate::{Cap, CapError, CapKind, CapType, Grant, Read, Rights, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let grant: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let real_write: Cap<TestObj, Write> = grant.derive().unwrap();
    let mut slot = real_write.slot();
    slot.rights = Read::BITS;
    // SAFETY: the slot names a live registered Endpoint object; only
    // the rights field is altered, which is exactly the forgery
    // under test.
    let forged_write: Cap<TestObj, Write> = unsafe { Cap::mint(slot) };
    match grant.delegate::<Write, Read>(&forged_write) {
        Err(CapError::RightsTooWeak) => {}
        _ => return TestResult::Fail("delegate laundered a forged-rights source cap"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "capabilities",
    smoke_cap_delegate_refuses_forged_source_rights
);

fn smoke_cap_transfer_refuses_forged_rights() -> TestResult {
    // Same-class hardening on the Grant-gated transfer path: a
    // forged Grant cap (Grant bit cleared) cannot transfer, and a
    // transferred cap whose slot does not carry exactly R::BITS
    // cannot be installed into the receiver's table.
    use crate::{Cap, CapError, CapKind, CapTable, CapType, Grant, Read, Rights};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    // Forged grant.
    let real_grant: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let read: Cap<TestObj, Read> = real_grant.derive().unwrap();
    let mut slot = real_grant.slot();
    slot.rights = Read::BITS;
    // SAFETY: the slot names a live registered Endpoint object; only
    // the rights field is altered, which is exactly the forgery
    // under test.
    let forged_grant: Cap<TestObj, Grant> = unsafe { Cap::mint(slot) };
    let mut target = CapTable::new();
    match forged_grant.transfer(&read, &mut target) {
        Err(CapError::RightsTooWeak) => {}
        _ => return TestResult::Fail("transfer accepted a forged Grant cap"),
    }
    // Forged transferred cap: live Read cap for the same object,
    // but the slot's rights downgraded to zero.
    let grant2: Cap<TestObj, Grant> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    let real_read: Cap<TestObj, Read> = grant2.derive().unwrap();
    let mut slot2 = real_read.slot();
    slot2.rights = 0;
    // SAFETY: the slot names a live registered Endpoint object; only
    // the rights field is altered, which is exactly the forgery
    // under test.
    let forged_read: Cap<TestObj, Read> = unsafe { Cap::mint(slot2) };
    let mut target2 = CapTable::new();
    match grant2.transfer(&forged_read, &mut target2) {
        Err(CapError::RightsTooWeak) => {}
        _ => return TestResult::Fail("transfer installed a forged-rights cap"),
    }
    // Positive control: the un-forged pair still transfers.
    let mut target3 = CapTable::new();
    if grant2.transfer(&real_read, &mut target3).is_err() {
        return TestResult::Fail("transfer refused a legitimate cap pair");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_transfer_refuses_forged_rights);

fn smoke_cap_bootstrap_census() -> TestResult {
    // Census (#2543): empty table reports unpopulated; each
    // bootstrap install increments; a refused install does not.
    use crate::{Cap, CapKind, CapTable, CapType, Read};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let mut t = CapTable::new();
    if t.bootstrap_count() != 0 || t.bootstrap_populated() {
        return TestResult::Fail("empty table must report unpopulated");
    }
    let cap: Cap<TestObj, Read> =
        Cap::bootstrap_with(&crate::creator::creator()).expect("creator-gated mint (#1538)");
    if t.install_bootstrap(&cap).is_err() {
        return TestResult::Fail("bootstrap install failed");
    }
    if t.bootstrap_count() != 1 || !t.bootstrap_populated() {
        return TestResult::Fail("census must count installed bootstrap caps");
    }
    TestResult::Pass
}
kernel_test_in!("capabilities", smoke_cap_bootstrap_census);

fn smoke_cap_creator_cell_claims_once() -> TestResult {
    // #1538: this crate's scoped creator is claimed exactly once
    // and every call returns the same live cap; it mints through
    // bootstrap_with. (A second cell for the same scope panics by
    // design and is not exercised here.)
    use crate::{Cap, CapKind, CapType, Write};
    struct TestObj;
    impl CapType for TestObj {
        const KIND: CapKind = CapKind::Endpoint;
    }
    let first = crate::creator::creator();
    let second = crate::creator::creator();
    if first.slot() != second.slot() {
        return TestResult::Fail("creator cell returned two creators");
    }
    if !first.is_live() {
        return TestResult::Fail("scoped creator is not live");
    }
    if first.slot().type_tag != CapKind::Task as u32 {
        return TestResult::Fail("scoped creator is not Task-kind");
    }
    match Cap::<TestObj, Write>::bootstrap_with(&first) {
        Ok(cap) if cap.is_live() => TestResult::Pass,
        _ => TestResult::Fail("scoped creator could not mint"),
    }
}
kernel_test_in!("capabilities", smoke_cap_creator_cell_claims_once);

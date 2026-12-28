// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3): kernel/bpf/stackmap.c, kernel/bpf/arraymap.c,
// kernel/trace/bpf_trace.c.
// Linux kernel credits: see LICENSES.md.

//! Kernel tests of perf event programs, stack maps and perf event arrays as far
//! as this crate goes (group `bpf/perf`). The events themselves are
//! `narf-userspace`'s, and so are the tests with one.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_bpf_isa::{AluOp, Insn, Size};
use narf_bpf_verifier::kfunc::Context;
use narf_bpf_verifier::VerifyError;
use narf_filesystem::FileOps;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::{
    alu_imm, alu_reg, asm, call, checked, ld_map_fd, ldx_size, load_cap, map_cap, mk, mov_imm,
    mov_reg, st_imm, stx_size, MapKind, EXIT, SMOKE_MAP_FD,
};
use crate::map::{BpfMap, MapAttr, MapError, BPF_F_PRESERVE_ELEMS, BPF_F_STACK_BUILD_ID};
use crate::perf::{Chain, Raw, Site};
use crate::prog::{
    BpfProg, LoadError, LoadMetadata, LoadRequest, BPF_PROG_TYPE_CGROUP_DEVICE,
    BPF_PROG_TYPE_PERF_EVENT, BPF_PROG_TYPE_SOCKET_FILTER, BPF_PROG_TYPE_TRACEPOINT,
    BPF_PROG_TYPE_XDP, PERF_EVENT_CTX_WORDS, PERF_REGS_WORDS,
};

/// `BPF_F_USER_STACK`, `BPF_F_FAST_STACK_CMP`, `BPF_F_REUSE_STACKID` and
/// `BPF_F_USER_BUILD_ID`.
const USER_STACK: i32 = 1 << 8;
const FAST_STACK_CMP: i32 = 1 << 9;
const REUSE_STACKID: i32 = 1 << 10;
const USER_BUILD_ID: i32 = 1 << 11;

const CONTEXT_KERNEL: u64 = (-128i64) as u64;
const CONTEXT_USER: u64 = (-512i64) as u64;

/// A place with these stacks.
struct Place {
    kernel: Vec<u64>,
    user: Vec<u64>,
    sampled: Option<Vec<u64>>,
    knows_user: bool,
}

impl Place {
    fn new(kernel: &[u64], user: &[u64]) -> Self {
        Self {
            kernel: kernel.to_vec(),
            user: user.to_vec(),
            sampled: None,
            knows_user: true,
        }
    }
}

impl Site for Place {
    fn stack(&self, chain: Chain, max: u32, each: &mut dyn FnMut(u32, u64)) -> u32 {
        let addresses = match chain {
            Chain::Kernel => &self.kernel,
            Chain::User => &self.user,
            Chain::Sample => match &self.sampled {
                Some(sampled) => sampled,
                None => return 0,
            },
        };
        let mut count = 0;
        for &address in addresses.iter().take(max as usize) {
            each(count, address);
            count += 1;
        }
        count
    }

    fn knows_user(&self) -> bool {
        self.knows_user
    }

    fn samples_chain(&self) -> bool {
        self.sampled.is_some()
    }

    fn output(&self, _event: &dyn FileOps, _raw: &mut Raw<'_>) -> Result<(), i64> {
        Err(22)
    }

    fn own_value(&self) -> Result<[u64; 3], i64> {
        Ok([5, 7, 6])
    }

    fn cookie(&self) -> u64 {
        0x1234_5678_9abc
    }
}

fn load_as(
    prog_type: u32,
    gpl_compatible: bool,
    insns: Vec<Insn>,
    map: Option<&Arc<BpfMap>>,
) -> Result<Arc<BpfProg>, LoadError> {
    let metadata = LoadMetadata {
        gpl_compatible,
        linux_prog_type: Some(prog_type),
        ..LoadMetadata::default()
    };
    load_with(metadata, insns, map)
}

fn load_with(
    metadata: LoadMetadata,
    insns: Vec<Insn>,
    map: Option<&Arc<BpfMap>>,
) -> Result<Arc<BpfProg>, LoadError> {
    BpfProg::load_with_metadata(
        load_cap(),
        LoadRequest {
            name: String::from("perf"),
            insns,
            context: Context::Atomic,
            maps: map.map_or_else(Vec::new, |map| alloc::vec![(SMOKE_MAP_FD, Arc::clone(map))]),
            map_indices: Vec::new(),
            load_references: Vec::new(),
        },
        metadata,
    )
}

/// Run `prog` at `place` both ways, natively if it can be, and return what both
/// return.
fn run(prog: &BpfProg, place: &Place) -> Result<i64, &'static str> {
    let mut ctx = [0u64; PERF_EVENT_CTX_WORDS];
    for (at, word) in ctx.iter_mut().enumerate() {
        *word = 0x0101_0101_0101_0101 * at as u64;
    }
    let first = prog
        .run_perf_event(&ctx, place)
        .ok_or("the program did not run")?;
    let second = {
        let _confined = crate::domain::enter();
        crate::perf::at(place, prog.stack_depth(), || {
            prog.run_perf_event_interpreted(&ctx)
        })
        .ok_or("the interpreter did not run")?
    };
    if !first.is_ok() || first != second {
        return Err("the two ways to run a perf event program differ");
    }
    Ok(first.value() as i64)
}

/// `r0 = *(size *)(r1 + off); exit`.
fn ctx_load(size: Size, off: usize) -> Vec<Insn> {
    asm(&[ldx_size(size, 0, 1, off as i16), EXIT])
}

/// `pe_prog_is_valid_access`: a register whole, a part of the last two words,
/// nothing past them.
fn smoke_perf_prog_context() -> TestResult {
    checked(|| {
        let place = Place::new(&[], &[]);
        let load = |insns| load_as(BPF_PROG_TYPE_PERF_EVENT, false, insns, None);
        let period = PERF_REGS_WORDS * 8;
        for (size, off, want) in [
            (Size::Dw, 0, 0),
            (Size::Dw, 8, 0x0101_0101_0101_0101),
            (
                Size::Dw,
                period,
                0x0101_0101_0101_0101 * PERF_REGS_WORDS as i64,
            ),
            (Size::W, period, 0x0101_0101 * PERF_REGS_WORDS as i64),
            (Size::B, period + 9, PERF_REGS_WORDS as i64 + 1),
        ] {
            let prog = load(ctx_load(size, off)).map_err(|_| "a valid access was refused")?;
            if run(&prog, &place)? != want {
                return Err("a context word has another value");
            }
        }
        for (size, off) in [
            (Size::W, 0),
            (Size::B, 8),
            (Size::Dw, 4),
            (Size::W, period + 2),
            (Size::Dw, period + 16),
        ] {
            if load(ctx_load(size, off)).is_ok() {
                return Err("an invalid access was taken");
            }
        }
        let prog = load(asm(&[mov_imm(0, 1), EXIT])).map_err(|_| "a program was refused")?;
        if prog.run_atomic([0; 4], 4).is_some() || prog.run_tracepoint(&[]).is_some() {
            return Err("a perf event program ran as one of another type");
        }
        Ok(())
    })
}
kernel_test_in!("bpf/perf", smoke_perf_prog_context);

/// `r0 = helper(ctx, map, flags, r10 - 8, 8)`.
fn with_map(helper: &str, flags: i32) -> Vec<Insn> {
    asm(&[
        st_imm(10, -8, 1),
        ld_map_fd(2, SMOKE_MAP_FD),
        mov_imm(3, flags),
        mov_reg(4, 10),
        alu_imm(AluOp::Add, 4, -8),
        mov_imm(5, 8),
        call(helper),
        mov_imm(0, 0),
        EXIT,
    ])
}

/// `bpf_get_stackid(ctx, map, flags)`.
fn stackid(flags: i32) -> Vec<Insn> {
    asm(&[
        ld_map_fd(2, SMOKE_MAP_FD),
        mov_imm(3, flags),
        call("bpf_get_stackid"),
        EXIT,
    ])
}

/// Which program type, license and map a helper takes.
fn smoke_perf_helpers_by_type() -> TestResult {
    checked(|| {
        let events = mk(MapKind::PerfEventArray, 4, 4, 2).map_err(|_| "no perf event array")?;
        let stacks = mk(MapKind::StackTrace, 4, 64, 4).map_err(|_| "no stack map")?;
        let array = mk(MapKind::Array, 4, 8, 2).map_err(|_| "no array")?;
        let output = || with_map("bpf_perf_event_output", 0);
        for prog_type in [
            BPF_PROG_TYPE_PERF_EVENT,
            BPF_PROG_TYPE_TRACEPOINT,
            BPF_PROG_TYPE_XDP,
            BPF_PROG_TYPE_SOCKET_FILTER,
            BPF_PROG_TYPE_CGROUP_DEVICE,
        ] {
            if load_as(prog_type, true, output(), Some(&events)).is_err() {
                return Err("a program type lost bpf_perf_event_output");
            }
            if load_as(prog_type, false, output(), Some(&events)).is_ok() {
                return Err("a program without a GPL license got a GPL helper");
            }
            if load_as(prog_type, true, output(), Some(&array)).is_ok()
                || load_as(prog_type, true, output(), Some(&stacks)).is_ok()
            {
                return Err("bpf_perf_event_output took another map");
            }
            let traces = matches!(
                prog_type,
                BPF_PROG_TYPE_PERF_EVENT | BPF_PROG_TYPE_TRACEPOINT
            );
            if load_as(prog_type, true, stackid(0), Some(&stacks)).is_ok() != traces {
                return Err("bpf_get_stackid is for tracing programs");
            }
        }
        if load_as(BPF_PROG_TYPE_PERF_EVENT, true, stackid(0), Some(&events)).is_ok() {
            return Err("bpf_get_stackid took a perf event array");
        }
        // bpf_get_stackid_proto_pe and bpf_get_stackid_proto_tp.
        if load_as(BPF_PROG_TYPE_PERF_EVENT, false, stackid(0), Some(&stacks)).is_err()
            || load_as(BPF_PROG_TYPE_TRACEPOINT, false, stackid(0), Some(&stacks)).is_ok()
        {
            return Err("bpf_get_stackid needs another license");
        }
        // narf_map_lookup(map, 0, r10 - 8, 8), where the map is one that no
        // program can look into.
        let lookup = asm(&[
            ld_map_fd(1, SMOKE_MAP_FD),
            mov_imm(2, 0),
            mov_reg(3, 10),
            alu_imm(AluOp::Add, 3, -8),
            mov_imm(4, 8),
            call("narf_map_lookup"),
            mov_imm(0, 0),
            EXIT,
        ]);
        if load_as(
            BPF_PROG_TYPE_PERF_EVENT,
            true,
            lookup.clone(),
            Some(&events),
        )
        .is_ok()
            || load_as(
                BPF_PROG_TYPE_PERF_EVENT,
                true,
                lookup.clone(),
                Some(&stacks),
            )
            .is_ok()
            || load_as(BPF_PROG_TYPE_PERF_EVENT, true, lookup, Some(&array)).is_err()
        {
            return Err("a lookup takes the wrong maps");
        }
        let own = asm(&[
            mov_reg(2, 10),
            alu_imm(AluOp::Add, 2, -24),
            mov_imm(3, 24),
            call("bpf_perf_prog_read_value"),
            ldx_size(Size::Dw, 1, 10, -16),
            alu_reg(AluOp::Add, 0, 1),
            EXIT,
        ]);
        if load_as(BPF_PROG_TYPE_TRACEPOINT, true, own.clone(), None).is_ok() {
            return Err("a tracepoint program got bpf_perf_prog_read_value");
        }
        let prog = load_as(BPF_PROG_TYPE_PERF_EVENT, true, own, None)
            .map_err(|_| "bpf_perf_prog_read_value was refused")?;
        if run(&prog, &Place::new(&[], &[]))? != 7 {
            return Err("bpf_perf_prog_read_value has another value");
        }
        let cookie = asm(&[call("bpf_get_attach_cookie"), EXIT]);
        let prog = load_as(BPF_PROG_TYPE_PERF_EVENT, false, cookie, None)
            .map_err(|_| "bpf_get_attach_cookie was refused")?;
        if run(&prog, &Place::new(&[], &[]))? != 0x1234_5678_9abc {
            return Err("bpf_get_attach_cookie has another value");
        }
        Ok(())
    })
}
kernel_test_in!("bpf/perf", smoke_perf_helpers_by_type);

/// `allow_ptr_leaks`: a pointer that a program keeps on its stack goes neither to an
/// event nor to a map, unless the loader may see pointers.
fn smoke_perf_output_leaks_no_pointer() -> TestResult {
    checked(|| {
        let events = mk(MapKind::PerfEventArray, 4, 4, 2).map_err(|_| "no perf event array")?;
        let array = mk(MapKind::Array, 4, 8, 2).map_err(|_| "no array")?;
        // What is at r10 - 8: the frame pointer, or a number.
        let output = |slot| {
            asm(&[
                slot,
                ld_map_fd(2, SMOKE_MAP_FD),
                mov_imm(3, 0),
                mov_reg(4, 10),
                alu_imm(AluOp::Add, 4, -8),
                mov_imm(5, 8),
                call("bpf_perf_event_output"),
                mov_imm(0, 0),
                EXIT,
            ])
        };
        let update = |slot| {
            asm(&[
                slot,
                ld_map_fd(1, SMOKE_MAP_FD),
                mov_imm(2, 0),
                mov_reg(3, 10),
                alu_imm(AluOp::Add, 3, -8),
                mov_imm(4, 8),
                mov_imm(5, 0),
                call("narf_map_update"),
                mov_imm(0, 0),
                EXIT,
            ])
        };
        let load = |insns, map, hides_pointers| {
            let metadata = LoadMetadata {
                gpl_compatible: true,
                linux_prog_type: Some(BPF_PROG_TYPE_SOCKET_FILTER),
                hides_pointers,
                ..LoadMetadata::default()
            };
            load_with(metadata, insns, Some(map)).map(|_| ())
        };
        for (pointer, number, map) in [
            (
                output(stx_size(Size::Dw, 10, -8, 10)),
                output(st_imm(10, -8, 1)),
                &events,
            ),
            (
                update(stx_size(Size::Dw, 10, -8, 10)),
                update(st_imm(10, -8, 1)),
                &array,
            ),
        ] {
            if load(number.clone(), map, true).is_err() || load(number, map, false).is_err() {
                return Err("a number on the stack is no data");
            }
            if load(pointer.clone(), map, false).is_err() {
                return Err("a loader that may see pointers was refused");
            }
            if !matches!(
                load(pointer, map, true),
                Err(LoadError::Rejected(VerifyError::PointerLeak { .. }))
            ) {
                return Err("a pointer on the stack is data");
            }
        }
        Ok(())
    })
}
kernel_test_in!("bpf/perf", smoke_perf_output_leaks_no_pointer);

/// A CPU's room for the interpreter's state is for one program at a time.
fn smoke_perf_interpreter_slot() -> TestResult {
    if !crate::vmslot::ensure() {
        return TestResult::Fail("no memory for the interpreter's state");
    }
    let asked = core::cell::Cell::new(0);
    let nested = narf_lib::sync::without_interrupts(|| {
        crate::vmslot::run(|| {
            asked.set(asked.get() + 1);
            crate::vmslot::run(|| {
                asked.set(asked.get() + 10);
                None
            });
            None
        });
        let nested = asked.get();
        crate::vmslot::run(|| {
            asked.set(asked.get() + 100);
            None
        });
        nested
    });
    if nested != 1 {
        return TestResult::Fail("two programs had one state");
    }
    if asked.get() != 101 {
        return TestResult::Fail("the state was not given back");
    }
    TestResult::Pass
}
kernel_test_in!("bpf/perf", smoke_perf_interpreter_slot);

/// `check_map_func_compatibility` for a program that names maps of several kinds:
/// it deletes from the hash, but no event, stack or socket.
fn smoke_perf_prog_deletes_no_objects() -> TestResult {
    checked(|| {
        let hash = mk(MapKind::Hash, 4, 8, 2).map_err(|_| "no hash")?;
        for (kind, value_size, want) in [
            (MapKind::Hash, 8, -2),
            (MapKind::PerfEventArray, 4, -22),
            (MapKind::StackTrace, 64, -22),
            (MapKind::SockMap, 8, -22),
        ] {
            let other = mk(kind, 4, value_size, 2).map_err(|_| "a map was not made")?;
            let prog = BpfProg::load_with_metadata(
                load_cap(),
                LoadRequest {
                    name: String::from("delete"),
                    insns: asm(&[
                        ld_map_fd(1, SMOKE_MAP_FD + 1),
                        mov_imm(2, 0),
                        call("narf_map_delete"),
                        EXIT,
                    ]),
                    context: Context::Atomic,
                    maps: alloc::vec![(SMOKE_MAP_FD, Arc::clone(&hash)), (SMOKE_MAP_FD + 1, other)],
                    map_indices: Vec::new(),
                    load_references: Vec::new(),
                },
                LoadMetadata {
                    linux_prog_type: Some(BPF_PROG_TYPE_PERF_EVENT),
                    ..LoadMetadata::default()
                },
            )
            .map_err(|_| "a program with two maps was refused")?;
            if run(&prog, &Place::new(&[], &[]))? != want {
                return Err("a delete from a program has another errno");
            }
        }
        Ok(())
    })
}
kernel_test_in!("bpf/perf", smoke_perf_prog_deletes_no_objects);

/// Where a program cannot wait, a lock that is taken is given up.
fn smoke_perf_prog_gives_up_a_lock() -> TestResult {
    let lock = narf_lib::sync::IrqSafeSpinLock::new(());
    let (taken, free) = narf_lib::sync::without_interrupts(|| {
        crate::nmi::without_waiting(|| {
            let held = lock.lock();
            let taken = crate::nmi::lock(&lock).is_some();
            drop(held);
            (taken, crate::nmi::lock(&lock).is_some())
        })
    });
    if taken {
        return TestResult::Fail("a lock was had twice");
    }
    if !free {
        return TestResult::Fail("a free lock was not had");
    }
    if !crate::nmi::may_wait() {
        return TestResult::Fail("a program outside of an NMI cannot wait");
    }
    TestResult::Pass
}
kernel_test_in!("bpf/perf", smoke_perf_prog_gives_up_a_lock);

/// `jhash2`, whose values for these words are the C macros' own.
fn smoke_stack_hash() -> TestResult {
    let hashes: [(&[u32], u32); 5] = [
        (&[], 0xdead_beef),
        (&[1, 2], 0x8b4c_7979),
        (&[1, 2, 3, 4], 0x6649_1246),
        (&[1, 2, 3, 4, 5, 6], 0xe3e3_6b25),
        (&[u32::MAX, 0x8123_4567, 7, 0], 0x0f98_18d2),
    ];
    for (words, want) in hashes {
        if crate::stackmap::jhash2(words.iter().copied(), words.len() as u32) != want {
            return TestResult::Fail("jhash2 differs");
        }
    }
    TestResult::Pass
}
kernel_test_in!("bpf/perf", smoke_stack_hash);

/// `__bpf_get_stackid` and what user space sees of the map.
fn smoke_stack_map() -> TestResult {
    const EFAULT: i64 = -14;
    const EEXIST: i64 = -17;
    const ENOMEM: i64 = -12;
    checked(|| {
        for (key, value, entries) in [(8, 8, 1), (4, 4, 1), (4, 12, 1), (4, 8, 0), (4, 1024, 1)] {
            if mk(MapKind::StackTrace, key, value, entries).is_ok() {
                return Err("a stack map of a wrong shape was made");
            }
        }
        // Three addresses for each of up to three stacks, in four buckets.
        let map = mk(MapKind::StackTrace, 4, 24, 3).map_err(|_| "no stack map")?;
        let load = |flags| {
            load_as(BPF_PROG_TYPE_PERF_EVENT, true, stackid(flags), Some(&map))
                .map_err(|_| "a program was refused")
        };
        let plain = load(0)?;
        let fast = load(FAST_STACK_CMP)?;
        let reuse = load(REUSE_STACKID)?;
        let skip_two = load(2)?;
        let user = load(USER_STACK)?;
        let place = |kernel: &[u64]| Place::new(kernel, &[10, 20, 30]);
        // The keys are the hashes' last two bits. `run` keeps each stack twice,
        // the second time as the one that is there.
        if run(&plain, &place(&[1, 2]))? != 0 || run(&fast, &place(&[1, 2]))? != 0 {
            return Err("a stack has another key");
        }
        if run(&user, &place(&[1, 2]))? != EEXIST || run(&user, &place(&[]))? != EEXIST {
            return Err("a stack took the bucket of another one");
        }
        if run(&skip_two, &place(&[8, 9]))? != EFAULT || run(&plain, &place(&[]))? != EFAULT {
            return Err("an empty stack was kept");
        }
        // The one of 1, 2 and 3, though there is more of it.
        if run(&plain, &place(&[1, 2, 3, 4, 5]))? != 3 {
            return Err("a stack longer than an element has another key");
        }
        // The one of 5 alone.
        if run(&skip_two, &place(&[1, 2, 5]))? != 2 {
            return Err("the addresses to leave out were not");
        }
        // Three are there. The one of 10 goes to the third bucket's.
        if run(&plain, &place(&[10]))? != EEXIST || run(&reuse, &place(&[10]))? != ENOMEM {
            return Err("a full map took a stack");
        }
        let mut key = [0u8; 4];
        let mut keys = Vec::new();
        let mut before = None;
        while map
            .next_key(before.as_ref().map(|key: &[u8; 4]| &key[..]), &mut key)
            .is_ok()
        {
            keys.push(u32::from_ne_bytes(key));
            before = Some(key);
        }
        if keys != [0, 2, 3] {
            return Err("the map has other keys");
        }
        let mut value = [0xffu8; 24];
        let words = |value: &[u8; 24]| {
            let mut words = [0u64; 3];
            for (word, bytes) in words.iter_mut().zip(value.chunks_exact(8)) {
                *word = bytes
                    .iter()
                    .rev()
                    .fold(0, |all, &byte| (all << 8) | u64::from(byte));
            }
            words
        };
        for _ in 0..2 {
            map.lookup(&0u32.to_ne_bytes(), &mut value)
                .map_err(|_| "a stack cannot be read")?;
            if words(&value) != [1, 2, 0] {
                return Err("a stack has other addresses");
            }
        }
        map.lookup(&3u32.to_ne_bytes(), &mut value)
            .map_err(|_| "a stack cannot be read")?;
        if words(&value) != [1, 2, 3] {
            return Err("a long stack has other addresses");
        }
        for missing in [1u32, 4, 100] {
            if map.lookup(&missing.to_ne_bytes(), &mut value) != Err(MapError::NotFound) {
                return Err("a stack is where none is");
            }
        }
        let write = map.begin_sys_write().map_err(|_| "no write")?;
        if write.update(0, &0u32.to_ne_bytes(), &value, 0) != Err(MapError::Invalid)
            || write.delete(&1u32.to_ne_bytes()) != Err(MapError::NotFound)
            || write.delete(&4u32.to_ne_bytes()) != Err(MapError::TooBig)
            || write.delete(&2u32.to_ne_bytes()).is_err()
            || write
                .lookup_and_delete(&0u32.to_ne_bytes(), &mut value)
                .is_err()
            || map.lookup(&0u32.to_ne_bytes(), &mut value) != Err(MapError::NotFound)
        {
            return Err("the map's commands differ");
        }
        drop(write);
        // There is room again.
        if run(&reuse, &place(&[10]))? != 3 {
            return Err("a stack did not replace another one");
        }
        map.lookup(&3u32.to_ne_bytes(), &mut value)
            .map_err(|_| "a stack cannot be read")?;
        if words(&value) != [10, 0, 0] {
            return Err("a replaced stack is still there");
        }
        Ok(())
    })
}
kernel_test_in!("bpf/perf", smoke_stack_map);

/// `r0 = bpf_get_stack(ctx, r10 - 64, size, flags)`, then 1000 times the first
/// word of the buffer and 1000000 times the last whole one that it asked for.
fn stack(size: i32, flags: i32) -> Vec<Insn> {
    let mut insns = Vec::new();
    for at in 1..=8 {
        insns.push(st_imm(10, -8 * at, 9));
    }
    insns.extend([
        mov_reg(2, 10),
        alu_imm(AluOp::Add, 2, -64),
        mov_imm(3, size),
        mov_imm(4, flags),
        call("bpf_get_stack"),
        ldx_size(Size::Dw, 1, 10, -64),
        alu_imm(AluOp::Mul, 1, 1000),
        alu_reg(AluOp::Add, 0, 1),
        ldx_size(Size::Dw, 1, 10, (size / 8 * 8 - 72) as i16),
        alu_imm(AluOp::Mul, 1, 1_000_000),
        alu_reg(AluOp::Add, 0, 1),
        EXIT,
    ]);
    asm(&insns)
}

/// `bpf_get_stack` and `bpf_get_stack_pe`.
fn smoke_get_stack() -> TestResult {
    checked(|| {
        let plain = Place::new(&[1, 2, 3], &[4, 5]);
        let sampled = Place {
            sampled: Some(alloc::vec![CONTEXT_KERNEL, 1, 2, CONTEXT_USER, 4, 5]),
            ..Place::new(&[], &[])
        };
        let kernel_only = Place {
            knows_user: false,
            ..Place::new(&[1, 2, 3], &[])
        };
        let sampled_kernel = Place {
            sampled: Some(alloc::vec![CONTEXT_KERNEL, 1, 2]),
            knows_user: false,
            ..Place::new(&[], &[])
        };
        for (what, place, size, flags, want) in [
            ("kernel stack", &plain, 32, 0, 24 + 1000),
            ("its first part", &plain, 16, 0, 16 + 1000 + 2_000_000),
            ("without two", &plain, 16, 2, 8 + 3000),
            ("without all", &plain, 16, 3, 0),
            ("without more", &plain, 16, 4, -14),
            ("user stack", &plain, 16, USER_STACK, 16 + 4000 + 5_000_000),
            ("odd size", &plain, 12 + 8, 0, -22),
            ("unknown flag", &plain, 16, REUSE_STACKID, -22),
            ("kernel build ids", &plain, 32, USER_BUILD_ID, -22),
            // Of each the status first and the address last.
            (
                "user build ids",
                &plain,
                64,
                USER_STACK | USER_BUILD_ID,
                64 + 2000 + 5_000_000,
            ),
            ("sampled kernel", &sampled, 24, 1, 16 + 1000),
            ("sampled user", &sampled, 24, USER_STACK | 1, 16 + 4000),
            ("kernel stack alone", &kernel_only, 32, 0, 24 + 1000),
            ("unknown user stack", &kernel_only, 16, USER_STACK, -14),
            ("sampled kernel alone", &sampled_kernel, 24, 1, 16 + 1000),
            ("no sampled user", &sampled_kernel, 24, USER_STACK, -14),
        ] {
            let prog = load_as(BPF_PROG_TYPE_PERF_EVENT, true, stack(size, flags), None)
                .map_err(|_| "a program was refused")?;
            if run(&prog, place)? != want {
                return Err(what);
            }
        }
        Ok(())
    })
}
kernel_test_in!("bpf/perf", smoke_get_stack);

/// The shape of a perf event array, and what can be done without an event.
fn smoke_perf_event_array_shape() -> TestResult {
    checked(|| {
        for (key, value, entries) in [(8, 4, 1), (4, 8, 1), (4, 4, 0)] {
            if mk(MapKind::PerfEventArray, key, value, entries).is_ok() {
                return Err("a perf event array of a wrong shape was made");
            }
        }
        let map = mk(MapKind::PerfEventArray, 4, 4, 2).map_err(|_| "no perf event array")?;
        let mut value = [0u8; 4];
        if map.lookup(&0u32.to_ne_bytes(), &mut value) != Err(MapError::NotSupported) {
            return Err("an event can be looked up");
        }
        let write = map.begin_sys_write().map_err(|_| "no write")?;
        if write.delete(&0u32.to_ne_bytes()) != Err(MapError::NotFound)
            || write.delete(&2u32.to_ne_bytes()) != Err(MapError::TooBig)
        {
            return Err("deletes of nothing differ");
        }
        let events = map.perf_events().ok_or("not a perf event array")?;
        for (flags, key, want) in [(1, 0u32, 22), (0, 2, 7), (0, 1, 9)] {
            if events.set(&key.to_ne_bytes(), flags, || Err(9), 1) != Err(want) {
                return Err("the checks of an update come in another order");
            }
        }
        if map.next_key(None, &mut value).is_err()
            || value != 0u32.to_ne_bytes()
            || map.next_key(Some(&9u32.to_ne_bytes()), &mut value).is_err()
            || value != 0u32.to_ne_bytes()
            || map.next_key(Some(&0u32.to_ne_bytes()), &mut value).is_err()
            || value != 1u32.to_ne_bytes()
            || map.next_key(Some(&1u32.to_ne_bytes()), &mut value) != Err(MapError::NotFound)
        {
            return Err("the keys differ");
        }
        drop(write);
        for (kind, value_size, flags) in [
            (MapKind::PerfEventArray, 4, BPF_F_PRESERVE_ELEMS),
            (MapKind::StackTrace, 64, BPF_F_STACK_BUILD_ID),
        ] {
            let attr = MapAttr {
                kind,
                key_size: 4,
                value_size,
                max_entries: 1,
            };
            let map = BpfMap::create_with_flags(map_cap(), attr, flags, String::from("flags"))
                .map_err(|_| "a flag was refused")?;
            if map.flags() != flags {
                return Err("a map forgot its flag");
            }
        }
        if map.flags() != 0 {
            return Err("a map has a flag that it was not made with");
        }
        Ok(())
    })
}
kernel_test_in!("bpf/perf", smoke_perf_event_array_shape);

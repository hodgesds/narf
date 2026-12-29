// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `elf_loader` test group (mechanically split from the original flat `tests` module).

#![allow(unused_imports)]
use super::*;
use narf_lib::tcb_arena::TcbArc;

// execve's /proc/self/fd/N magic-symlink parse: glibc fexecve and systemd
// 257's sd-executor spawn execve("/proc/self/fd/<N>") after opening the
// binary O_PATH; execve must recognize that path and resolve the fd. Only a
// bare fd (no trailing sub-path) under /proc/self/fd or /proc/<pid>/fd counts.
#[cfg(target_arch = "x86_64")]
fn smoke_userspace_parse_proc_self_fd() -> TestResult {
    use crate::handlers::parse_proc_self_fd as p;
    if p("/proc/self/fd/3") != Some(3) {
        return TestResult::Fail("/proc/self/fd/3 should parse to 3");
    }
    if p("/proc/1234/fd/7") != Some(7) {
        return TestResult::Fail("/proc/<pid>/fd/7 should parse to 7");
    }
    if p("/proc/1234/task/1235/fd/7") != Some(7) || p("/proc/thread-self/fd/7") != Some(7) {
        return TestResult::Fail("a thread's fd link should parse");
    }
    if p("/proc/1234/cwd/fd/7").is_some() {
        return TestResult::Fail("a directory below cwd must not parse as a thread's");
    }
    if p("/proc/self/fd/3/foo").is_some() {
        return TestResult::Fail("a trailing sub-path must not parse");
    }
    if p("/proc/self/fd/").is_some() || p("/proc/self/fd/x").is_some() {
        return TestResult::Fail("empty/non-numeric fd must not parse");
    }
    if p("/usr/lib/systemd/systemd-executor").is_some() {
        return TestResult::Fail("an ordinary path must not parse as a proc-fd");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_parse_proc_self_fd);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_load_user_process_builds_runnable_image() -> TestResult {
    // Build a minimal ELF64 with a 1-page R|X PT_LOAD, hand it to
    // `load_user_process`, confirm the returned UserProcess has a
    // fresh pid, a materialised AS with both the code segment and
    // a mapped user stack at DEFAULT_USER_STACK_BASE.
    use crate::{load_user_process, DEFAULT_USER_STACK_TOP};
    use narf_memory::x86_64::paging;
    use narf_memory::VirtAddr;

    // This test asserts the exact entry and stack top, which the loader now
    // randomises per exec. Pin the canonical layout: what varies is covered
    // by `smoke_userspace_aslr_randomises_program_base_and_stack_top`.
    let _aslr = UserAslrGuard::off();

    let mut bytes: alloc::vec::Vec<u8> = alloc::vec::Vec::with_capacity(64 + 56 + 0x1000);
    bytes.extend_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&0x3Eu16.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&0x0000_0080_0000_1111u64.to_le_bytes());
    bytes.extend_from_slice(&64u64.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&64u16.to_le_bytes());
    bytes.extend_from_slice(&56u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&5u32.to_le_bytes());
    bytes.extend_from_slice(&(64u64 + 56).to_le_bytes());
    bytes.extend_from_slice(&0x0000_0080_0000_1000u64.to_le_bytes());
    bytes.extend_from_slice(&0x0000_0080_0000_1000u64.to_le_bytes());
    bytes.extend_from_slice(&0x1000u64.to_le_bytes());
    bytes.extend_from_slice(&0x1000u64.to_le_bytes());
    bytes.extend_from_slice(&0x1000u64.to_le_bytes());
    bytes.resize(64 + 56 + 0x1000, 0);

    // SAFETY: the test harness keeps the low 4 GiB identity-mapped and the
    // frame allocator initialised, satisfying the loader's `# Safety` contract;
    // `bytes` lives for the whole call.
    // SAFETY: Valid memory or trusted environment
    let proc = match unsafe { load_user_process(&bytes) } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("load_user_process failed"),
    };

    if proc.pid.raw() == 0 {
        return TestResult::Fail("pid should be non-zero");
    }
    if proc.entry.0 != VirtAddr::new(0x0000_0080_0000_1111) {
        return TestResult::Fail("entry mis-decoded");
    }
    if proc.stack_top.as_u64() != DEFAULT_USER_STACK_TOP {
        return TestResult::Fail("stack_top mis-computed");
    }

    // AS should have the code segment + stack + stack-guard. On
    // x86_64 the loader also stages a synthetic TLS region (one
    // page) for every binary that lacks PT_TLS, so the count is 4
    // there. The stack-guard (1-page PROT_NONE region one page
    // below the stack base) was added after the original test was
    // written and bumped the count from 3 → 4.
    let expected_regions: usize = if cfg!(target_arch = "x86_64") { 4 } else { 3 };
    if proc.address_space.region_count() != expected_regions {
        return TestResult::Fail("address space carried unexpected region count");
    }

    // Code segment PTE installed.
    // SAFETY: `proc.address_space.root` is the live root the loader just built,
    // identity-reachable as `translate` requires; this only walks its tables for
    // the code segment vaddr.
    // SAFETY: Valid memory or trusted environment
    let code_phys = unsafe {
        paging::translate(
            proc.address_space.root,
            VirtAddr::new(0x0000_0080_0000_1000),
        )
    };
    if code_phys.is_none() {
        return TestResult::Fail("code segment not materialized");
    }

    // Stack PTE installed — check the top committed page. Only the top
    // DEFAULT_USER_STACK_BYTES of the reserved region are eagerly backed;
    // the low pages (including DEFAULT_USER_STACK_BASE) are lazy/demand-
    // zero and have no PTE until first access.
    // SAFETY: same live loader-built root as above; only walks its tables for the
    // top committed stack vaddr.
    // SAFETY: Valid memory or trusted environment
    let stack_phys = unsafe {
        paging::translate(
            proc.address_space.root,
            VirtAddr::new(DEFAULT_USER_STACK_TOP - 0x1000),
        )
    };
    if stack_phys.is_none() {
        return TestResult::Fail("stack region not materialized");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace",
    smoke_userspace_load_user_process_builds_runnable_image
);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_load_user_process_with_argv() -> TestResult {
    // Same shape as the no-args runnable-image test, but exercises
    // `load_user_process_with`: pass argv/envp/aux, then verify
    // the new RSP is inside the stack region and that walking the
    // argv pointer-array yields the right strings.
    use crate::{
        load_user_process_with, AuxEntry, DEFAULT_USER_STACK_BASE, DEFAULT_USER_STACK_TOP,
    };
    use narf_memory::x86_64::paging;
    use narf_memory::VirtAddr;

    let mut bytes: alloc::vec::Vec<u8> = alloc::vec::Vec::with_capacity(64 + 56 + 0x1000);
    bytes.extend_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&0x3Eu16.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&0x0000_0080_0000_1111u64.to_le_bytes());
    bytes.extend_from_slice(&64u64.to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&64u16.to_le_bytes());
    bytes.extend_from_slice(&56u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&5u32.to_le_bytes());
    bytes.extend_from_slice(&(64u64 + 56).to_le_bytes());
    bytes.extend_from_slice(&0x0000_0080_0000_1000u64.to_le_bytes());
    bytes.extend_from_slice(&0x0000_0080_0000_1000u64.to_le_bytes());
    bytes.extend_from_slice(&0x1000u64.to_le_bytes());
    bytes.extend_from_slice(&0x1000u64.to_le_bytes());
    bytes.extend_from_slice(&0x1000u64.to_le_bytes());
    bytes.resize(64 + 56 + 0x1000, 0);

    let argv = ["one", "two"];
    let envp = ["A=1"];
    let aux = [AuxEntry::Pagesz(4096)];

    // SAFETY: the test harness keeps the low 4 GiB identity-mapped and the
    // frame allocator initialised, satisfying the loader's `# Safety` contract;
    // `bytes` lives for the whole call.
    // SAFETY: Valid memory or trusted environment
    let proc = match unsafe { load_user_process_with(&bytes, &argv, &envp, &aux) } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("load_user_process_with failed"),
    };

    let stack_top = DEFAULT_USER_STACK_TOP;
    let new_rsp = proc.stack_top.as_u64();
    if new_rsp >= stack_top || new_rsp < DEFAULT_USER_STACK_BASE {
        return TestResult::Fail("rsp not inside stack region");
    }
    if (new_rsp & 0xF) != 0 {
        return TestResult::Fail("rsp not 16-byte aligned");
    }

    // Per-byte read goes through translate again so we honour the
    // user-vaddr offset within the page (translate itself returns
    // page-aligned phys).
    let read_u64 = |vaddr: u64| -> Option<u64> {
        let p =
            // SAFETY: `proc.address_space.root` is this test process's live page-table
            // root, identity-reachable as `translate` requires; the walk only reads
            // table entries for the page-aligned `vaddr`.
            // SAFETY: `proc.address_space.root` is this test process's live page-table
            // root, identity-reachable as `translate` requires; the walk only reads
            // table entries for the page-aligned `vaddr`.
            // SAFETY: Valid memory or trusted environment
            unsafe { paging::translate(proc.address_space.root, VirtAddr::new(vaddr & !0xFFF)) }?;
        // SAFETY: `p` is the phys frame `translate` just resolved for this page;
        // OR-ing the in-page offset stays within that identity-mapped frame, and the
        // `u64` read is aligned because callers pass 8-byte-aligned `vaddr`s.
        // SAFETY: Valid memory or trusted environment
        Some(unsafe {
            *narf_memory::PhysAddr::new(p.as_u64() | (vaddr & 0xFFF)).kernel_ptr::<u64>()
        })
    };
    let argc = match read_u64(new_rsp) {
        Some(v) => v,
        None => return TestResult::Fail("rsp not materialised"),
    };
    if argc != 2 {
        if argc == 0 {
            return TestResult::Fail("argc reads back as 0");
        }
        return TestResult::Fail("argc not 2 (non-zero)");
    }
    let argv0 = read_u64(new_rsp + 8).unwrap();
    let argv1 = read_u64(new_rsp + 16).unwrap();
    let argv_term = read_u64(new_rsp + 24).unwrap();
    if argv_term != 0 {
        return TestResult::Fail("argv NULL terminator missing");
    }
    // Resolve argv[0] / argv[1] via the same translate path.
    let resolve = |v: u64, want: &str| -> bool {
        // SAFETY: `proc.address_space.root` is the live top-level page-table frame
        // for this test process; `translate` only reads that hierarchy and the
        // page-aligned `VirtAddr` is a plain table walk with no aliasing.
        // SAFETY: Valid memory or trusted environment
        let p = match unsafe {
            paging::translate(proc.address_space.root, VirtAddr::new(v & !0xFFF))
        } {
            Some(p) => {
                narf_memory::PhysAddr::new(p.as_u64() | (v & 0xFFF)).kernel_ptr::<u8>() as u64
            }
            None => return false,
        };
        let want_b = want.as_bytes();
        for (i, &b) in want_b.iter().enumerate() {
            // SAFETY: `p` is the direct-map address for the frame `translate`
            // returned for this user `VirtAddr`, so it points at the mapped page;
            // `i < want_b.len()` keeps the read within the resolved string buffer.
            // SAFETY: Valid memory or trusted environment
            if unsafe { *((p + i as u64) as *const u8) } != b {
                return false;
            }
        }
        // SAFETY: same mapped page as above; `want_b.len()` is the byte just past
        // the compared bytes, still within the page checked by `translate`.
        // SAFETY: Valid memory or trusted environment
        unsafe { *((p + want_b.len() as u64) as *const u8) == 0 }
    };
    if !resolve(argv0, "one") {
        return TestResult::Fail("argv[0] != \"one\"");
    }
    if !resolve(argv1, "two") {
        return TestResult::Fail("argv[1] != \"two\"");
    }

    // `/proc/<pid>/auxv` must mirror the *final* vector laid out on the
    // startup stack. Crash handlers inspect this file rather than the stack
    // directly to find the program-header table, and an empty proc entry
    // makes them abort before they can inspect a crashing process.
    let proc_auxv = crate::handlers::proc_auxv_of(proc.pid.raw());
    if proc_auxv.len() % 16 != 0 || proc_auxv.len() < 16 {
        return TestResult::Fail("/proc auxv is not a sequence of Elf64_auxv_t entries");
    }
    let pair_at = |index: usize| -> (u64, u64) {
        let entry = &proc_auxv[index * 16..index * 16 + 16];
        (
            u64::from_le_bytes(entry[..8].try_into().unwrap()),
            u64::from_le_bytes(entry[8..].try_into().unwrap()),
        )
    };
    let pairs = proc_auxv.len() / 16;
    if pair_at(pairs - 1) != (0, 0) {
        return TestResult::Fail("/proc auxv is missing its AT_NULL terminator");
    }
    let find_aux = |tag: u64| -> Option<u64> {
        (0..pairs)
            .map(pair_at)
            .find_map(|(entry_tag, value)| (entry_tag == tag).then_some(value))
    };
    if !matches!(find_aux(3), Some(value) if value != 0) {
        return TestResult::Fail("/proc auxv is missing AT_PHDR");
    }
    if find_aux(4) != Some(56) || find_aux(5) != Some(1) || find_aux(6) != Some(4096) {
        return TestResult::Fail("/proc auxv does not mirror the loader's program-header entries");
    }
    if crate::handlers::proc_environ_of(proc.pid.raw()) != b"A=1\0" {
        return TestResult::Fail("/proc environ does not mirror the loaded image");
    }

    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_load_user_process_with_argv);
#[cfg(target_arch = "x86_64")]
fn smoke_userspace_parse_pt_phdr() -> TestResult {
    // PT_PHDR parsing. A self-relocating ET_DYN computes its load bias
    // from AT_PHDR, which the loader must publish as `PT_PHDR.p_vaddr +
    // bias`. Assert `parse_elf` captures the PT_PHDR p_vaddr into
    // `image.phdr_vaddr`, and that its absence leaves the field `None`
    // (so the loader's first-PT_LOAD fallback still applies).
    use crate::parse_elf;

    // p_vaddr for the PT_PHDR header — deliberately NOT equal to
    // `e_phoff` so a regression that silently keeps the old
    // first-PT_LOAD derivation would produce a different value.
    const PHDR_VADDR: u64 = 0x40;

    fn write_with_pt_phdr() -> alloc::vec::Vec<u8> {
        const FSIZE: usize = 0x2000;
        let mut b = alloc::vec![0u8; FSIZE];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        b[0x12..0x14].copy_from_slice(&0x3Eu16.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&0x1111u64.to_le_bytes()); // e_entry
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&2u16.to_le_bytes()); // 2 phdrs
                                                            // Phdr 0 — PT_PHDR.
        let mut ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&6u32.to_le_bytes()); // PT_PHDR
        b[ph + 0x04..ph + 0x08].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        b[ph + 0x08..ph + 0x10].copy_from_slice(&64u64.to_le_bytes()); // p_offset
        b[ph + 0x10..ph + 0x18].copy_from_slice(&PHDR_VADDR.to_le_bytes()); // p_vaddr
        b[ph + 0x18..ph + 0x20].copy_from_slice(&PHDR_VADDR.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x70u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x70u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&8u64.to_le_bytes());
        // Phdr 1 — PT_LOAD (so the image has a loadable segment).
        ph = 64 + 56;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
        b[ph + 0x08..ph + 0x10].copy_from_slice(&0u64.to_le_bytes()); // p_offset
        b[ph + 0x10..ph + 0x18].copy_from_slice(&0u64.to_le_bytes()); // p_vaddr
        b[ph + 0x18..ph + 0x20].copy_from_slice(&0u64.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
        b
    }

    let image = match parse_elf(&write_with_pt_phdr()) {
        Ok(i) => i,
        Err(_) => return TestResult::Fail("parse_elf failed on PT_PHDR image"),
    };
    if image.phdr_vaddr != Some(PHDR_VADDR) {
        return TestResult::Fail("image.phdr_vaddr should capture PT_PHDR.p_vaddr");
    }

    // Absence path: this image carries no PT_PHDR, so the field must
    // stay None (the loader then uses its first-PT_LOAD fallback).
    let mut b = alloc::vec![0u8; 0x1000];
    b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[0x12..0x14].copy_from_slice(&0x3Eu16.to_le_bytes());
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&0x1111u64.to_le_bytes());
    b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
    b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes()); // 1 phdr (PT_LOAD)
    let ph = 64usize;
    b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes());
    b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
    match parse_elf(&b) {
        Ok(i) if i.phdr_vaddr.is_none() => TestResult::Pass,
        Ok(_) => TestResult::Fail("no-PT_PHDR image should leave phdr_vaddr None"),
        Err(_) => TestResult::Fail("parse_elf failed on no-PT_PHDR image"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_parse_pt_phdr);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_at_phdr_matches_pt_phdr() -> TestResult {
    // Regression test for the AT_PHDR derivation itself — it reads the
    // tag back out of the auxv block the loader wrote onto the user
    // stack, which is the value a static-PIE ET_DYN actually consumes.
    //
    // The image is laid out so the two candidate derivations disagree:
    // the phdr table sits at file offset 0x1000, which the *second*
    // PT_LOAD maps (at link vaddr 0x1_0000) — the first PT_LOAD covers
    // only the ELF header page (file 0..0x1000 at vaddr 0). Nothing in
    // the ABI requires the phdr-bearing PT_LOAD to be `segments[0]` with
    // `file_off == 0`; `-z separate-code` / RELRO layouts can and do
    // place it elsewhere.
    //
    //   correct (PT_PHDR.p_vaddr + bias) : 0x1_0000 + bias
    //   old    (first PT_LOAD heuristic) : (0 - 0 + e_phoff) + bias
    //                                    = 0x1000 + bias
    //
    // So deriving AT_PHDR from `segments.first()` publishes an address
    // 0xF000 below the real phdr table; the self-relocator then computes
    // `l_addr = AT_PHDR - PT_PHDR.p_vaddr` short by that much and skews
    // every R_X86_64_RELATIVE / _IRELATIVE it applies.
    use crate::{load_user_process_with, DEFAULT_USER_STACK_BASE, DEFAULT_USER_STACK_TOP};
    use narf_memory::x86_64::paging;
    use narf_memory::VirtAddr;

    const PHDR_OFF: u64 = 0x1000; // e_phoff: phdrs in the second file page
    const PHDR_VA: u64 = 0x1_0000; // PT_PHDR.p_vaddr (link-time)
    const PHNUM: u16 = 3;
    const PHENTSIZE: u16 = 56;

    let mut b = alloc::vec![0u8; 0x2000];
    b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[0x12..0x14].copy_from_slice(&0x3Eu16.to_le_bytes()); // EM_X86_64
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&(PHDR_VA + 0x100).to_le_bytes()); // e_entry, in PT_LOAD #1
    b[0x20..0x28].copy_from_slice(&PHDR_OFF.to_le_bytes()); // e_phoff
    b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    b[0x36..0x38].copy_from_slice(&PHENTSIZE.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&PHNUM.to_le_bytes());

    let mut put = |idx: usize, ty: u32, flags: u32, off: u64, va: u64, sz: u64, align: u64| {
        let ph = PHDR_OFF as usize + idx * PHENTSIZE as usize;
        b[ph..ph + 0x04].copy_from_slice(&ty.to_le_bytes());
        b[ph + 0x04..ph + 0x08].copy_from_slice(&flags.to_le_bytes());
        b[ph + 0x08..ph + 0x10].copy_from_slice(&off.to_le_bytes()); // p_offset
        b[ph + 0x10..ph + 0x18].copy_from_slice(&va.to_le_bytes()); // p_vaddr
        b[ph + 0x18..ph + 0x20].copy_from_slice(&va.to_le_bytes()); // p_paddr
        b[ph + 0x20..ph + 0x28].copy_from_slice(&sz.to_le_bytes()); // p_filesz
        b[ph + 0x28..ph + 0x30].copy_from_slice(&sz.to_le_bytes()); // p_memsz
        b[ph + 0x30..ph + 0x38].copy_from_slice(&align.to_le_bytes());
    };
    // PT_PHDR first (the ABI requires it to precede the loadable entries),
    // describing the table at file 0x1000 / vaddr PHDR_VA.
    put(
        0,
        6,
        4,
        PHDR_OFF,
        PHDR_VA,
        PHNUM as u64 * PHENTSIZE as u64,
        8,
    );
    // PT_LOAD #0 — the ELF-header page only. Deliberately does NOT cover
    // `e_phoff`, which is what breaks the first-PT_LOAD heuristic.
    put(1, 1, 4, 0, 0, 0x1000, 0x1000);
    // PT_LOAD #1 — R|X, maps the phdr table page at PHDR_VA.
    put(2, 1, 5, PHDR_OFF, PHDR_VA, 0x1000, 0x1000);

    // SAFETY: the test harness keeps the low 4 GiB identity-mapped and the
    // frame allocator initialised, satisfying the loader's `# Safety` contract;
    // `b` lives for the whole call. A non-empty argv is what makes the loader
    // emit the auxv block this test reads back.
    let proc = match unsafe { load_user_process_with(&b, &["x"], &[], &[]) } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("load_user_process_with failed"),
    };

    // The ET_DYN load base is randomised per exec, so the expectation has
    // to come from the bias the loader actually used, not a constant.
    let bias = proc.program_bias;
    let want = PHDR_VA + bias;
    // The value the old `segments.first()` derivation would produce.
    let stale = PHDR_OFF + bias;
    if want == stale {
        return TestResult::Fail("test image does not distinguish the two derivations");
    }

    let rsp = proc.stack_top.as_u64();
    if !(DEFAULT_USER_STACK_BASE..DEFAULT_USER_STACK_TOP).contains(&rsp) {
        return TestResult::Fail("rsp not inside stack region");
    }
    let read_u64 = |vaddr: u64| -> Option<u64> {
        let p =
            // SAFETY: `proc.address_space.root` is this test process's live page-table
            // root, identity-reachable as `translate` requires; the walk only reads
            // table entries for the page-aligned `vaddr`.
            unsafe { paging::translate(proc.address_space.root, VirtAddr::new(vaddr & !0xFFF)) }?;
        // SAFETY: `p` is the phys frame `translate` just resolved for this page;
        // OR-ing the in-page offset stays within that identity-mapped frame, and the
        // `u64` read is aligned because every `vaddr` below is 8-byte aligned.
        Some(unsafe {
            *narf_memory::PhysAddr::new(p.as_u64() | (vaddr & 0xFFF)).kernel_ptr::<u64>()
        })
    };

    // Walk the SysV initial process stack to the auxv block:
    // argc, argv[argc], NULL, envp[..], NULL, then (tag, val) pairs.
    let argc = match read_u64(rsp) {
        Some(v) => v,
        None => return TestResult::Fail("rsp not materialised"),
    };
    if argc != 1 {
        return TestResult::Fail("argc should be 1");
    }
    let mut at = rsp + 8 + argc * 8; // → argv NULL terminator
    if read_u64(at) != Some(0) {
        return TestResult::Fail("argv NULL terminator missing");
    }
    at += 8;
    // Skip envp (empty here, but walk it rather than assume).
    let mut guard = 0;
    while read_u64(at) != Some(0) {
        at += 8;
        guard += 1;
        if guard > 64 {
            return TestResult::Fail("envp NULL terminator missing");
        }
    }
    at += 8; // → first auxv tag

    // Scan the auxv pairs for AT_PHDR (3), AT_PHENT (4), AT_PHNUM (5).
    let mut at_phdr: Option<u64> = None;
    let mut at_phent: Option<u64> = None;
    let mut at_phnum: Option<u64> = None;
    for _ in 0..64 {
        let tag = match read_u64(at) {
            Some(t) => t,
            None => return TestResult::Fail("auxv not materialised"),
        };
        if tag == 0 {
            break;
        }
        let val = match read_u64(at + 8) {
            Some(v) => v,
            None => return TestResult::Fail("auxv value not materialised"),
        };
        match tag {
            3 => at_phdr = Some(val),
            4 => at_phent = Some(val),
            5 => at_phnum = Some(val),
            _ => {}
        }
        at += 16;
    }

    match at_phdr {
        None => return TestResult::Fail("auxv carries no AT_PHDR"),
        // The specific wrong value the first-PT_LOAD derivation yields.
        Some(v) if v == stale => {
            return TestResult::Fail("AT_PHDR derived from first PT_LOAD, not PT_PHDR")
        }
        Some(v) if v != want => return TestResult::Fail("AT_PHDR != PT_PHDR.p_vaddr + load bias"),
        Some(_) => {}
    }
    // A correct AT_PHDR with a wrong table description still breaks the
    // self-relocator's phdr walk, so pin both alongside it.
    if at_phent != Some(PHENTSIZE as u64) {
        return TestResult::Fail("AT_PHENT != e_phentsize");
    }
    if at_phnum != Some(PHNUM as u64) {
        return TestResult::Fail("AT_PHNUM != e_phnum");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_at_phdr_matches_pt_phdr);

/// Minimal ET_DYN image used by the ASLR tests: one R|X PT_LOAD at link
/// vaddr 0, plus the PT_PHDR the loader reads for AT_PHDR.
#[cfg(target_arch = "x86_64")]
fn aslr_test_dyn_image() -> alloc::vec::Vec<u8> {
    let mut b = alloc::vec![0u8; 0x2000];
    b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[0x12..0x14].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&0x111u64.to_le_bytes()); // e_entry
    b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&2u16.to_le_bytes());
    // PT_PHDR.
    let ph = 64usize;
    b[ph..ph + 0x04].copy_from_slice(&6u32.to_le_bytes());
    b[ph + 0x04..ph + 0x08].copy_from_slice(&4u32.to_le_bytes());
    b[ph + 0x08..ph + 0x10].copy_from_slice(&64u64.to_le_bytes());
    b[ph + 0x10..ph + 0x18].copy_from_slice(&64u64.to_le_bytes());
    b[ph + 0x20..ph + 0x28].copy_from_slice(&112u64.to_le_bytes());
    b[ph + 0x28..ph + 0x30].copy_from_slice(&112u64.to_le_bytes());
    b[ph + 0x30..ph + 0x38].copy_from_slice(&8u64.to_le_bytes());
    // PT_LOAD, R|X, whole first page.
    let ph = 64 + 56;
    b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes());
    b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes());
    b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
    b
}

/// `personality(ADDR_NO_RANDOMIZE)` pins this task's layout with the system
/// ASLR switch left ON — the per-task half of
///
/// ```text
/// if (!(current->personality & ADDR_NO_RANDOMIZE) && randomize_va_space)
///         current->flags |= PF_RANDOMIZE;
/// ```
///
/// which is what `setarch -R prog` relies on. NARF had only the global half,
/// so the flag was stored (and, before that, not even stored) and the image
/// was randomised anyway.
#[cfg(target_arch = "x86_64")]
fn smoke_userspace_addr_no_randomize_pins_layout() -> TestResult {
    use crate::loader::PROGRAM_DYN_BASE;
    use crate::{load_user_process_with, DEFAULT_USER_STACK_TOP};

    // The global switch stays ON: this test is about the per-task opt-out, and
    // pinning it off here would prove nothing.
    if !narf_memory::kaslr::user_aslr_enabled() {
        return TestResult::Fail("user ASLR should be on by default");
    }
    let task = crate::handlers::current_task_id();
    let saved = crate::handlers::read_personality(task);
    crate::handlers::write_personality(task, crate::handlers::ADDR_NO_RANDOMIZE);
    let bytes = aslr_test_dyn_image();

    let mut verdict = TestResult::Pass;
    for _ in 0..3 {
        // SAFETY: harness keeps the low 4 GiB identity-mapped and the frame
        // allocator initialised, satisfying the loader's `# Safety` contract.
        let proc = match unsafe { load_user_process_with(&bytes, &["x"], &[], &[]) } {
            Ok(p) => p,
            Err(_) => {
                verdict = TestResult::Fail("load_user_process_with failed");
                break;
            }
        };
        if proc.program_bias != PROGRAM_DYN_BASE {
            verdict = TestResult::Fail("ADDR_NO_RANDOMIZE: ET_DYN base should be the nominal base");
            break;
        }
        if proc.address_space.stack_top() != DEFAULT_USER_STACK_TOP {
            verdict = TestResult::Fail("ADDR_NO_RANDOMIZE: stack top should be the nominal top");
            break;
        }
    }
    crate::handlers::write_personality(task, saved);
    verdict
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_addr_no_randomize_pins_layout);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_aslr_pinned_off_is_canonical() -> TestResult {
    // The control for the randomisation test below: with user ASLR pinned
    // off, the ET_DYN program base and the stack top are exactly the
    // nominal constants. This is what makes the "they vary" assertions
    // meaningful — it pins down what is being perturbed.
    use crate::{load_user_process_with, DEFAULT_USER_STACK_TOP};

    use crate::loader::PROGRAM_DYN_BASE;
    let _guard = UserAslrGuard::off();
    let bytes = aslr_test_dyn_image();

    for _ in 0..3 {
        // SAFETY: harness keeps the low 4 GiB identity-mapped and the frame
        // allocator initialised, satisfying the loader's `# Safety` contract.
        let proc = match unsafe { load_user_process_with(&bytes, &["x"], &[], &[]) } {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("load_user_process_with failed"),
        };
        if proc.program_bias != PROGRAM_DYN_BASE {
            return TestResult::Fail("ASLR off: ET_DYN base should be PROGRAM_DYN_BASE");
        }
        if proc.address_space.stack_top() != DEFAULT_USER_STACK_TOP {
            return TestResult::Fail("ASLR off: stack top should be the nominal top");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_aslr_pinned_off_is_canonical);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_aslr_randomises_program_base_and_stack_top() -> TestResult {
    // PIE and stack randomisation. `PROGRAM_DYN_BASE`, the PT_INTERP base
    // and the stack top used to be fixed constants — only the mmap/brk
    // arenas were randomised — while `kaslr.rs` documented userspace ASLR
    // over "stack / mmap / brk". A fixed PIE base is the most useful thing
    // an attacker can be handed, so the program base and stack top are now
    // drawn per exec.
    //
    // Two things get asserted, because either alone is passable by a stub:
    // that the values VARY across loads (a wired-but-constant
    // implementation fails this), and that every draw stays inside its
    // window and alignment (a randomisation that wanders fails this).
    use crate::{load_user_process_with, DEFAULT_USER_STACK_BASE, DEFAULT_USER_STACK_TOP};
    use narf_memory::kaslr::{USER_ELF_RANDOM_BITS, USER_STACK_RANDOM_BITS};

    use crate::loader::PROGRAM_DYN_BASE;
    // The window `user_elf_slot` may pick within, and the jitter window
    // `user_stack_top` may subtract.
    let elf_window = 1u64 << USER_ELF_RANDOM_BITS;
    let stack_window = 1u64 << USER_STACK_RANDOM_BITS;

    // ASLR is on by default; assert that rather than forcing it, so a
    // regression that leaves it off is caught here.
    if !narf_memory::kaslr::user_aslr_enabled() {
        return TestResult::Fail("user ASLR should be on by default");
    }

    let bytes = aslr_test_dyn_image();
    // 8 samples: with ~12 bits of effective entropy (24-bit window, 4 KiB
    // granularity) the chance of 8 identical draws is ~(1/4096)^7, so this
    // does not flake, while a constant implementation fails every time.
    let mut bases = alloc::vec::Vec::new();
    let mut tops = alloc::vec::Vec::new();
    for _ in 0..8 {
        // SAFETY: as above — harness satisfies the loader's contract.
        let proc = match unsafe { load_user_process_with(&bytes, &["x"], &[], &[]) } {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("load_user_process_with failed"),
        };
        let base = proc.program_bias;
        let top = proc.address_space.stack_top();

        // The nominal base must stay unmapped: `user_elf_slot` never
        // returns the base itself, because several ABI tests use
        // 0x80_0000_0000 as a known-bad user pointer.
        if base <= PROGRAM_DYN_BASE {
            return TestResult::Fail("ET_DYN base must be strictly above the nominal base");
        }
        if base >= PROGRAM_DYN_BASE + elf_window {
            return TestResult::Fail("ET_DYN base outside its randomisation window");
        }
        if base & 0xFFF != 0 {
            return TestResult::Fail("ET_DYN base not page-aligned");
        }
        // The stack top only ever moves DOWN, so existing bounds checks
        // against the nominal top keep holding.
        if top > DEFAULT_USER_STACK_TOP {
            return TestResult::Fail("stack top must never exceed the nominal top");
        }
        if top <= DEFAULT_USER_STACK_TOP - stack_window {
            return TestResult::Fail("stack top below its jitter window");
        }
        if top & 0xFFF != 0 {
            return TestResult::Fail("stack top not page-aligned");
        }
        // And the entry RSP still lands inside the reserved stack region.
        let rsp = proc.stack_top.as_u64();
        if !(DEFAULT_USER_STACK_BASE..DEFAULT_USER_STACK_TOP).contains(&rsp) {
            return TestResult::Fail("rsp outside the stack region");
        }
        bases.push(base);
        tops.push(top);
    }

    if bases.iter().all(|b| *b == bases[0]) {
        return TestResult::Fail("ET_DYN base identical across 8 loads — not randomised");
    }
    if tops.iter().all(|t| *t == tops[0]) {
        return TestResult::Fail("stack top identical across 8 loads — not randomised");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace",
    smoke_userspace_aslr_randomises_program_base_and_stack_top
);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_load_user_process_with_interp() -> TestResult {
    // PT_INTERP follow-through. Build two minimal ELFs:
    //
    //   - program: 2 PT_LOAD segments (RX code + RW data) + 1
    //     PT_INTERP pointing at the literal "ld-narf\0".
    //   - interp:  1 PT_LOAD segment (RX code).
    //
    // Register the interpreter under "ld-narf", call
    // load_user_process_with, and verify:
    //   - proc.entry resolves to the *interpreter's* entry +
    //     INTERP_BIAS (the program's entry is forwarded via
    //     AT_ENTRY).
    //   - Both bias=0 (program) and bias=INTERP_BIAS (interp)
    //     vaddr ranges materialise.
    //   - region_count() == 4 (program code + program data +
    //     interp code + stack).
    //   - The aux vector on the stack carries AT_PAGESZ, AT_ENTRY,
    //     AT_BASE with the expected values.
    use crate::{interp::__test_clear_interpreters, load_user_process_with, register_interpreter};

    // The PT_INTERP base is randomised per exec; this test asserts exact
    // interp-relative addresses, so pin the canonical layout. That the base
    // actually moves is covered by the ASLR tests above.
    let _aslr = UserAslrGuard::off();
    use narf_memory::x86_64::paging;
    use narf_memory::VirtAddr;

    const INTERP_BIAS: u64 = 0x0000_4000_0000_0000;
    const PROG_CODE_VA: u64 = 0x0000_0080_0000_1000;
    const PROG_DATA_VA: u64 = 0x0000_0080_0000_2000;
    const PROG_ENTRY: u64 = 0x0000_0080_0000_1111;
    const INTERP_CODE_VA: u64 = 0x0000_0000_0000_1000;
    const INTERP_ENTRY: u64 = 0x0000_0000_0000_1234;

    // Build a 3-phdr program ELF. Phdr 0 = PT_INTERP naming the
    // string at offset 64+3*56=232; phdrs 1 & 2 = PT_LOAD code/data
    // backed by file pages at offset 0x1000 / 0x2000.
    fn write_program() -> alloc::vec::Vec<u8> {
        const FSIZE: usize = 0x3000;
        let mut b = alloc::vec![0u8; FSIZE];
        // ELF ident + e_type/e_machine/e_version.
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        b[0x12..0x14].copy_from_slice(&0x3Eu16.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&PROG_ENTRY.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[0x28..0x30].copy_from_slice(&0u64.to_le_bytes()); // e_shoff
        b[0x30..0x34].copy_from_slice(&0u32.to_le_bytes()); // e_flags
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[0x38..0x3A].copy_from_slice(&3u16.to_le_bytes()); // e_phnum
                                                            // Phdr 0 — PT_INTERP pointing at the "ld-narf\0" string.
        let interp_str = b"ld-narf\0";
        let interp_off = 64 + 3 * 56;
        b[interp_off..interp_off + interp_str.len()].copy_from_slice(interp_str);
        let mut ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
        b[ph + 0x04..ph + 0x08].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        b[ph + 0x08..ph + 0x10].copy_from_slice(&(interp_off as u64).to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&0u64.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&0u64.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&(interp_str.len() as u64).to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&(interp_str.len() as u64).to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&1u64.to_le_bytes());
        // Phdr 1 — PT_LOAD code (RX) at PROG_CODE_VA, file off 0x1000.
        ph = 64 + 56;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
        b[ph + 0x08..ph + 0x10].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&PROG_CODE_VA.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&PROG_CODE_VA.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
        // Phdr 2 — PT_LOAD data (RW) at PROG_DATA_VA, file off 0x2000.
        ph = 64 + 2 * 56;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 0x04..ph + 0x08].copy_from_slice(&6u32.to_le_bytes()); // PF_R|PF_W
        b[ph + 0x08..ph + 0x10].copy_from_slice(&0x2000u64.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&PROG_DATA_VA.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&PROG_DATA_VA.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
        b
    }

    // Single PT_LOAD interpreter ELF. ET_EXEC keeps the parser
    // happy; entry sits inside the loaded page.
    fn write_interp() -> alloc::vec::Vec<u8> {
        const FSIZE: usize = 0x2000;
        let mut b = alloc::vec![0u8; FSIZE];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        b[0x12..0x14].copy_from_slice(&0x3Eu16.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&INTERP_ENTRY.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x28..0x30].copy_from_slice(&0u64.to_le_bytes());
        b[0x30..0x34].copy_from_slice(&0u32.to_le_bytes());
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
        let ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
        b[ph + 0x08..ph + 0x10].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&INTERP_CODE_VA.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&INTERP_CODE_VA.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
        b
    }

    __test_clear_interpreters();

    let prog_bytes = write_program();
    // Leak the interp bytes — the registry stores `&'static [u8]`
    // for the lifetime of the kernel. Tests run once per boot so a
    // small leak is fine; production code's interpreter bytes come
    // from `.rodata` of an init image.
    let interp_bytes = alloc::boxed::Box::leak(write_interp().into_boxed_slice());
    register_interpreter("ld-narf", interp_bytes);

    // SAFETY: the test harness keeps the low 4 GiB identity-mapped and the
    // frame allocator initialised, satisfying the loader's `# Safety` contract;
    // `prog_bytes` lives for the whole call.
    // SAFETY: Valid memory or trusted environment
    let proc = match unsafe { load_user_process_with(&prog_bytes, &[], &[], &[]) } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("load_user_process_with failed"),
    };

    // Entry must point at the interpreter (program entry + INTERP_BIAS
    // for the interp's vaddr — its INTERP_ENTRY plus the bias).
    if proc.entry.0 != VirtAddr::new(INTERP_ENTRY + INTERP_BIAS) {
        return TestResult::Fail("entry should be interpreter entry + bias");
    }

    // Program code + program data + interp + stack + stack-guard
    // (+ TLS region on x86_64). The stack-guard PROT_NONE region
    // was added after this test was written and bumps the expected
    // count by 1.
    let expected_regions: usize = if cfg!(target_arch = "x86_64") { 6 } else { 5 };
    if proc.address_space.region_count() != expected_regions {
        return TestResult::Fail("unexpected region count after PT_INTERP load");
    }
    if proc.loaded_mappings.len() != 4 {
        return TestResult::Fail("loader did not retain every perf-visible VMA");
    }
    let code = &proc.loaded_mappings[0];
    let data = &proc.loaded_mappings[1];
    let interp = &proc.loaded_mappings[2];
    let stack = &proc.loaded_mappings[3];
    if (code.addr, code.len, code.pgoff, code.prot, &code.filename)
        != (PROG_CODE_VA, 0x1000, 0x1000, 5, &None)
        || (data.addr, data.len, data.pgoff, data.prot, &data.filename)
            != (PROG_DATA_VA, 0x1000, 0x2000, 3, &None)
        || (interp.addr, interp.len, interp.pgoff, interp.prot)
            != (INTERP_CODE_VA + INTERP_BIAS, 0x1000, 0x1000, 5)
        || interp.filename.as_deref() != Some("ld-narf")
        || stack.addr != crate::process::DEFAULT_USER_STACK_BASE
        || stack.len != crate::process::DEFAULT_USER_STACK_RESERVED
        || stack.filename.as_deref() != Some("[stack]")
    {
        return TestResult::Fail("retained loader VMA metadata is not exact");
    }

    // Both program and interpreter pages must be materialised.
    // SAFETY: `proc.address_space.root` is the live loader-built root, identity-
    // reachable as `translate` requires; only walks its tables for `PROG_CODE_VA`.
    // SAFETY: Valid memory or trusted environment
    if unsafe { paging::translate(proc.address_space.root, VirtAddr::new(PROG_CODE_VA)) }.is_none()
    {
        return TestResult::Fail("program code not materialised");
    }
    // SAFETY: same live loader-built root; only walks its tables for `PROG_DATA_VA`.
    if unsafe { paging::translate(proc.address_space.root, VirtAddr::new(PROG_DATA_VA)) }.is_none()
    {
        return TestResult::Fail("program data not materialised");
    }
    // SAFETY: same live loader-built root; only walks its tables for the
    // bias-relocated interpreter code vaddr.
    // SAFETY: Valid memory or trusted environment
    if unsafe {
        paging::translate(
            proc.address_space.root,
            VirtAddr::new(INTERP_CODE_VA + INTERP_BIAS),
        )
    }
    .is_none()
    {
        return TestResult::Fail("interpreter code not materialised at bias");
    }

    // Walk the aux vector on the stack: argc=0, argv NULL, envp
    // NULL, then aux pairs. Match by AT_* tag.
    let read_u64 = |vaddr: u64| -> Option<u64> {
        let p =
            // SAFETY: `proc.address_space.root` is this test process's live page-table
            // root, identity-reachable as `translate` requires; the walk only reads
            // table entries for the page-aligned `vaddr`.
            // SAFETY: `proc.address_space.root` is this test process's live page-table
            // root, identity-reachable as `translate` requires; the walk only reads
            // table entries for the page-aligned `vaddr`.
            // SAFETY: Valid memory or trusted environment
            unsafe { paging::translate(proc.address_space.root, VirtAddr::new(vaddr & !0xFFF)) }?;
        // SAFETY: `p` is the phys frame `translate` just resolved for this page;
        // OR-ing the in-page offset stays within that identity-mapped frame, and the
        // `u64` read is aligned because callers pass 8-byte-aligned `vaddr`s.
        // SAFETY: Valid memory or trusted environment
        Some(unsafe {
            *narf_memory::PhysAddr::new(p.as_u64() | (vaddr & 0xFFF)).kernel_ptr::<u64>()
        })
    };
    let rsp = proc.stack_top.as_u64();
    let argc = read_u64(rsp).unwrap_or(0xDEAD);
    if argc != 0 {
        return TestResult::Fail("argc should be 0 in this test");
    }
    let argv_null = read_u64(rsp + 8).unwrap_or(0xDEAD);
    if argv_null != 0 {
        return TestResult::Fail("argv NULL terminator missing");
    }
    let envp_null = read_u64(rsp + 16).unwrap_or(0xDEAD);
    if envp_null != 0 {
        return TestResult::Fail("envp NULL terminator missing");
    }

    // Aux pairs start at rsp+24. Walk until AT_NULL (key=0); we
    // expect to find AT_PAGESZ(6), AT_ENTRY(9), AT_BASE(7).
    let mut at_pagesz: Option<u64> = None;
    let mut at_entry: Option<u64> = None;
    let mut at_base: Option<u64> = None;
    let mut p = rsp + 24;
    for _ in 0..16 {
        let key = read_u64(p).unwrap_or(0xDEAD);
        let val = read_u64(p + 8).unwrap_or(0xDEAD);
        match key {
            0 => break,
            6 => at_pagesz = Some(val),
            9 => at_entry = Some(val),
            7 => at_base = Some(val),
            _ => {}
        }
        p += 16;
    }
    if at_pagesz != Some(4096) {
        return TestResult::Fail("AT_PAGESZ missing or wrong");
    }
    if at_entry != Some(PROG_ENTRY) {
        return TestResult::Fail("AT_ENTRY should be the program entry");
    }
    if at_base != Some(INTERP_BIAS) {
        return TestResult::Fail("AT_BASE should be the interp bias");
    }

    __test_clear_interpreters();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_load_user_process_with_interp);

// Regression: a PT_INTERP binary whose interpreter cannot be resolved
// (not registered in-memory, not readable through the VFS) must FAIL to
// load with `ProcessLoadError::InterpUnavailable`. The old behaviour
// silently fell through to the program's own entry — starting glibc's
// `_start` against an unrelocated GOT, whose first indirect call lands
// on a zeroed slot (#PF faultva=0 rip=0, pf-errcode 0x15). That silent
// fallback intermittently killed freshly fork+exec'd processes whenever
// the interp read transiently failed under contended block I/O.
#[cfg(target_arch = "x86_64")]
fn smoke_userspace_load_pt_interp_unresolvable_fails() -> TestResult {
    use crate::{interp::__test_clear_interpreters, load_user_process_with, ProcessLoadError};

    __test_clear_interpreters();
    // Absolute path so the VFS fallback is exercised too — nothing is
    // mounted there, so both resolution sources miss.
    let prog = build_pt_interp_elf("/nonexistent/ld-narf-missing.so");

    // SAFETY: test harness runs with the low 4 GiB identity-mapped and
    // the frame allocator initialised (loader `# Safety` contract);
    // `prog` outlives the call.
    match unsafe { load_user_process_with(&prog, &[], &[], &[]) } {
        Err(ProcessLoadError::InterpUnavailable) => TestResult::Pass,
        Err(_) => TestResult::Fail("wrong error; expected InterpUnavailable"),
        Ok(_) => TestResult::Fail("PT_INTERP binary must not load without its interpreter"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace",
    smoke_userspace_load_pt_interp_unresolvable_fails
);

fn smoke_userspace_parse_pt_tls() -> TestResult {
    // NB: this test is NOT arch-gated, so its synthetic images must name the
    // running machine — `parse_elf` enforces `e_machine == EM_NATIVE`
    // (elf_check_arch parity). A hardcoded EM_X86_64 made it fail on aarch64
    // with `WrongMachine` before reaching any PT_TLS assertion.
    // PT_TLS parsing. Hand-build a minimal ELF with one PT_LOAD (so the
    // parser sees a "loadable" image) and one PT_TLS pointing at known
    // bytes, then assert `parse_elf` populates `image.tls` with those
    // exact field values. Parse-only — load/staging is a follow-up.
    use crate::{parse_elf, ElfError};

    const TLS_FILE_OFF: u64 = 0x2000;
    const TLS_FILE_SIZE: u64 = 0x40;
    const TLS_MEM_SIZE: u64 = 0x80; // 0x40 BSS-zero past file image
    const TLS_ALIGN: u64 = 16;
    const TLS_VADDR: u64 = 0x0000_0080_0000_3000;

    fn write_one_tls() -> alloc::vec::Vec<u8> {
        const FSIZE: usize = 0x3000;
        let mut b = alloc::vec![0u8; FSIZE];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&0x0000_0080_0000_1111u64.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[0x28..0x30].copy_from_slice(&0u64.to_le_bytes());
        b[0x30..0x34].copy_from_slice(&0u32.to_le_bytes());
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&2u16.to_le_bytes()); // 2 phdrs
                                                            // Phdr 0 — PT_LOAD code (RX) at file off 0x1000.
        let mut ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
        b[ph + 0x08..ph + 0x10].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&0x0000_0080_0000_1000u64.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&0x0000_0080_0000_1000u64.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
        // Phdr 1 — PT_TLS at file off 0x2000.
        ph = 64 + 56;
        b[ph..ph + 0x04].copy_from_slice(&7u32.to_le_bytes()); // PT_TLS
        b[ph + 0x04..ph + 0x08].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        b[ph + 0x08..ph + 0x10].copy_from_slice(&TLS_FILE_OFF.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&TLS_VADDR.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&TLS_VADDR.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&TLS_FILE_SIZE.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&TLS_MEM_SIZE.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&TLS_ALIGN.to_le_bytes());
        b
    }

    let bytes = write_one_tls();
    let image = match parse_elf(&bytes) {
        Ok(i) => i,
        Err(_) => return TestResult::Fail("parse_elf failed on PT_TLS image"),
    };
    let tls = match image.tls {
        Some(t) => t,
        None => return TestResult::Fail("image.tls should be Some for PT_TLS ELF"),
    };
    if tls.file_off != TLS_FILE_OFF {
        return TestResult::Fail("tls.file_off mismatch");
    }
    if tls.file_size != TLS_FILE_SIZE {
        return TestResult::Fail("tls.file_size mismatch");
    }
    if tls.mem_size != TLS_MEM_SIZE {
        return TestResult::Fail("tls.mem_size mismatch");
    }
    if tls.align != TLS_ALIGN {
        return TestResult::Fail("tls.align mismatch");
    }
    if tls.vaddr != TLS_VADDR {
        return TestResult::Fail("tls.vaddr mismatch");
    }

    // Negative path: a second PT_TLS must be rejected. Cheaper to
    // build a fresh 3-phdr image inline than to try patching the
    // single-TLS bytes above.
    fn write_two_tls() -> alloc::vec::Vec<u8> {
        const FSIZE: usize = 0x3000;
        let mut b = alloc::vec![0u8; FSIZE];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
        b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&0x0000_0080_0000_1111u64.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&3u16.to_le_bytes());
        // Phdr 0 — PT_LOAD.
        let mut ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes());
        b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes());
        b[ph + 0x08..ph + 0x10].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&0x0000_0080_0000_1000u64.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&0x0000_0080_0000_1000u64.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
        // Phdr 1 — first PT_TLS.
        ph = 64 + 56;
        b[ph..ph + 0x04].copy_from_slice(&7u32.to_le_bytes());
        b[ph + 0x04..ph + 0x08].copy_from_slice(&4u32.to_le_bytes());
        b[ph + 0x08..ph + 0x10].copy_from_slice(&0x2000u64.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&TLS_VADDR.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&TLS_VADDR.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x40u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x40u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&16u64.to_le_bytes());
        // Phdr 2 — second PT_TLS (illegal).
        ph = 64 + 2 * 56;
        b[ph..ph + 0x04].copy_from_slice(&7u32.to_le_bytes());
        b[ph + 0x04..ph + 0x08].copy_from_slice(&4u32.to_le_bytes());
        b[ph + 0x08..ph + 0x10].copy_from_slice(&0x2040u64.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&(TLS_VADDR + 0x100).to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&(TLS_VADDR + 0x100).to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x40u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x40u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&16u64.to_le_bytes());
        b
    }

    match parse_elf(&write_two_tls()) {
        Err(ElfError::MultiplePtTls) => TestResult::Pass,
        Err(_) => TestResult::Fail("two PT_TLS produced wrong error variant"),
        Ok(_) => TestResult::Fail("two PT_TLS should have been rejected"),
    }
}
kernel_test_in!("userspace", smoke_userspace_parse_pt_tls);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_apply_relative_relocations() -> TestResult {
    // PT_DYNAMIC walk-through. Build a minimal ELF with one PT_LOAD
    // covering [0x80_0000_1000, 0x80_0000_2000), one PT_DYNAMIC
    // pointing at a 5-entry dynamic array inside the segment, and a
    // single Elf64_Rela whose r_offset names a slot inside the same
    // segment. After load, the R_X86_64_RELATIVE relocation should
    // have written its addend into the slot — proving DT_RELA
    // walking + r_offset → user-vaddr translation + page-table-
    // backed write all work end-to-end.
    use crate::load_user_process_with;
    use narf_memory::x86_64::paging;
    use narf_memory::VirtAddr;

    const SEG_VA: u64 = 0x0000_0080_0000_1000;
    const SEG_FOFF: u64 = 0x1000;
    // r_offset inside the segment (byte 0x80 from base — well clear
    // of both the rela array and the dynamic array we lay out below).
    const RELOC_OFF_IN_SEG: u64 = 0x80;
    const RELOC_VA: u64 = SEG_VA + RELOC_OFF_IN_SEG;
    const ADDEND: u64 = 0x12345678;
    // Where the rela entry lives inside the segment (file + vaddr).
    const RELA_OFF_IN_SEG: u64 = 0x100;
    // Where the dynamic array lives inside the segment.
    const DYN_OFF_IN_SEG: u64 = 0x200;

    fn build() -> alloc::vec::Vec<u8> {
        // Total file size: 0x2000 — first 0x1000 = ELF header + phdrs
        // (zero-padded), second 0x1000 = the PT_LOAD page.
        const FSIZE: usize = 0x2000;
        let mut b = alloc::vec![0u8; FSIZE];
        // ELF header.
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        b[0x12..0x14].copy_from_slice(&0x3Eu16.to_le_bytes()); // EM_X86_64
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        b[0x18..0x20].copy_from_slice(&(SEG_VA + 0x111).to_le_bytes()); // entry inside seg
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[0x28..0x30].copy_from_slice(&0u64.to_le_bytes()); // e_shoff
        b[0x30..0x34].copy_from_slice(&0u32.to_le_bytes()); // e_flags
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[0x38..0x3A].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
                                                            // Phdr 0 — PT_LOAD covering the page at file_off 0x1000 →
                                                            // vaddr SEG_VA, with R+W perms (so the relocation can patch
                                                            // the slot — kernel writes through identity-map so PF_W is
                                                            // for completeness only).
        let mut ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 0x04..ph + 0x08].copy_from_slice(&6u32.to_le_bytes()); // PF_R|PF_W
        b[ph + 0x08..ph + 0x10].copy_from_slice(&SEG_FOFF.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&SEG_VA.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&SEG_VA.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes()); // filesz
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes()); // memsz
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes()); // align
                                                                           // Phdr 1 — PT_DYNAMIC. Its file region is the dynamic array
                                                                           // we lay down at DYN_OFF_IN_SEG (5 × 16 bytes = 80).
        ph = 64 + 56;
        let dyn_foff = SEG_FOFF + DYN_OFF_IN_SEG;
        let dyn_va = SEG_VA + DYN_OFF_IN_SEG;
        b[ph..ph + 0x04].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        b[ph + 0x04..ph + 0x08].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        b[ph + 0x08..ph + 0x10].copy_from_slice(&dyn_foff.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&dyn_va.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&dyn_va.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&80u64.to_le_bytes()); // 5 × 16
        b[ph + 0x28..ph + 0x30].copy_from_slice(&80u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&8u64.to_le_bytes());

        // Lay out the Elf64_Rela entry at SEG_FOFF + RELA_OFF_IN_SEG.
        // r_offset = RELOC_VA, r_info = (sym=0 << 32) | type=8, addend=ADDEND.
        let rela_foff = (SEG_FOFF + RELA_OFF_IN_SEG) as usize;
        b[rela_foff..rela_foff + 8].copy_from_slice(&RELOC_VA.to_le_bytes());
        b[rela_foff + 8..rela_foff + 16].copy_from_slice(&8u64.to_le_bytes());
        b[rela_foff + 16..rela_foff + 24].copy_from_slice(&ADDEND.to_le_bytes());

        // Lay out the dynamic array. Tags use the standard DT_* wire
        // numbers — DT_RELA=7, DT_RELASZ=8, DT_RELAENT=9, DT_RELACOUNT=
        // 0x6FFFFFF9, DT_NULL=0.
        let rela_va = SEG_VA + RELA_OFF_IN_SEG;
        let dyn_foff_us = dyn_foff as usize;
        let mut p = dyn_foff_us;
        // DT_RELA = rela array vaddr.
        b[p..p + 8].copy_from_slice(&7i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&rela_va.to_le_bytes());
        p += 16;
        // DT_RELASZ = 24.
        b[p..p + 8].copy_from_slice(&8i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&24u64.to_le_bytes());
        p += 16;
        // DT_RELAENT = 24.
        b[p..p + 8].copy_from_slice(&9i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&24u64.to_le_bytes());
        p += 16;
        // DT_RELACOUNT = 1.
        b[p..p + 8].copy_from_slice(&0x6FFFFFF9i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&1u64.to_le_bytes());
        p += 16;
        // DT_NULL terminator.
        b[p..p + 8].copy_from_slice(&0i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes());

        b
    }

    let bytes = build();
    // SAFETY: the test harness keeps the low 4 GiB identity-mapped and the
    // frame allocator initialised, satisfying the loader's `# Safety` contract;
    // `bytes` lives for the whole call.
    // SAFETY: Valid memory or trusted environment
    let proc = match unsafe { load_user_process_with(&bytes, &[], &[], &[]) } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("load_user_process_with failed"),
    };
    let image = crate::parse_elf(&bytes).unwrap();
    // SAFETY: `proc` was just built by `load_user_process_with` from the same
    // `bytes`, so its `address_space` is mapped and matches `image` (parsed from
    // those bytes); `bytes`/`image` outlive the call. The test harness keeps the
    // low 4 GiB identity-mapped, satisfying the loader's `# Safety` contract.
    unsafe {
        crate::loader::apply_relocations(&bytes[..], &image, &proc.address_space, 0, false).unwrap()
    };

    // Read back the slot through the AS — same translate-and-cast
    // pattern the other smokes use.
    let read_u64 = |vaddr: u64| -> Option<u64> {
        let p =
            // SAFETY: `proc.address_space.root` is this test process's live page-table
            // root, identity-reachable as `translate` requires; the walk only reads
            // table entries for the page-aligned `vaddr`.
            // SAFETY: `proc.address_space.root` is this test process's live page-table
            // root, identity-reachable as `translate` requires; the walk only reads
            // table entries for the page-aligned `vaddr`.
            // SAFETY: Valid memory or trusted environment
            unsafe { paging::translate(proc.address_space.root, VirtAddr::new(vaddr & !0xFFF)) }?;
        // SAFETY: `p` is the phys frame `translate` just resolved for this page;
        // OR-ing the in-page offset stays within that identity-mapped frame, and the
        // `u64` read is aligned because callers pass 8-byte-aligned `vaddr`s.
        // SAFETY: Valid memory or trusted environment
        Some(unsafe {
            *narf_memory::PhysAddr::new(p.as_u64() | (vaddr & 0xFFF)).kernel_ptr::<u64>()
        })
    };
    let got = match read_u64(RELOC_VA) {
        Some(v) => v,
        None => return TestResult::Fail("relocation site not materialised"),
    };
    if got != ADDEND {
        return TestResult::Fail("R_X86_64_RELATIVE didn't write the addend");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_apply_relative_relocations);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_relr_decode() -> TestResult {
    // DT_RELR bitmap decode + read-modify-write semantics. Modern
    // glibc/ld-linux (Debian 13, "-z pack-relative-relocs") emit their
    // RELATIVE relocations here; the loader was blind to the table, so
    // an interpreter loaded that way ran with un-biased pointers and
    // #GP'd. This exercises the pure `for_each_relr_target_from` decoder:
    //   entry 0 (even)  → address 0x1000: relocate the slot there.
    //   entry 1 (odd)   → bitmap over the 63 slots after 0x1008; bits
    //                     1, 3, 63 set → slots 0, 2, 62.
    //   entry 2 (even)  → address 0x2000: relocate that slot.
    // The bitmap word: bit 0 is the tag, bit N (N≥1) marks the slot at
    // cursor + (N−1)*8.
    use crate::loader::for_each_relr_target_from;

    const BITMAP: u64 = 1 | (1u64 << 1) | (1u64 << 3) | (1u64 << 63);
    let mut table = alloc::vec::Vec::<u8>::new();
    table.extend_from_slice(&0x1000u64.to_le_bytes()); // address entry
    table.extend_from_slice(&BITMAP.to_le_bytes()); // bitmap entry
    table.extend_from_slice(&0x2000u64.to_le_bytes()); // address entry

    // Expected relocated slots, in table order.
    let expected: [u64; 5] = [
        0x1000,          // entry 0
        0x1008,          // bitmap bit 1 → slot 0
        0x1018,          // bitmap bit 3 → slot 2
        0x1008 + 62 * 8, // bitmap bit 63 → slot 62 (0x11F8)
        0x2000,          // entry 2
    ];

    let mut visited = alloc::vec::Vec::<u64>::new();
    for_each_relr_target_from(&table, 0, |va| visited.push(va));
    if visited.as_slice() != expected {
        return TestResult::Fail("RELR decode visited the wrong slot sequence");
    }

    // Read-modify-write check: each named slot holds a link-time value;
    // applying bias must add it exactly once. Model memory as a map
    // from slot vaddr → value and replay the walk with a bias.
    const BIAS: u64 = 0x0000_0080_0000_0000;
    let seeds: [(u64, u64); 5] = [
        (0x1000, 0x11),
        (0x1008, 0x22),
        (0x1018, 0x33),
        (0x1008 + 62 * 8, 0x44),
        (0x2000, 0x55),
    ];
    let mut mem = alloc::vec::Vec::<(u64, u64)>::from(seeds);
    for_each_relr_target_from(&table, 0, |va| {
        if let Some(slot) = mem.iter_mut().find(|(a, _)| *a == va) {
            slot.1 = slot.1.wrapping_add(BIAS);
        }
    });
    for (i, (_, v)) in mem.iter().enumerate() {
        if *v != seeds[i].1.wrapping_add(BIAS) {
            return TestResult::Fail("RELR RMW didn't add bias exactly once per slot");
        }
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_relr_decode);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_apply_relr_relocations() -> TestResult {
    // End-to-end DT_RELR: build an ET_DYN with a PT_LOAD, a PT_DYNAMIC
    // naming a RELR table, and seeded slots; load it (bias =
    // PROGRAM_DYN_BASE), run `apply_relocations`, and read the slots
    // back. Each RELR-covered slot must hold `link_time_value + bias`
    // EXACTLY ONCE (RELR is read-modify-write, so a double-apply would
    // show `+ 2*bias` — the non-canonical corruption that broke glibc
    // ld.so). A slot the bitmap does NOT mark must be untouched.
    use crate::load_user_process_with;
    use narf_memory::x86_64::paging;
    use narf_memory::VirtAddr;

    const SEG_VA: u64 = 0x1000; // link-time p_vaddr (small — ET_DYN)
    const SEG_FOFF: u64 = 0x1000;
    // Seeded slots (link-time vaddrs) + their pre-relocation values.
    const A_VA: u64 = SEG_VA + 0x80; // via RELR address entry
    const B_VA: u64 = SEG_VA + 0x88; // via bitmap bit 1 (slot 0)
    const C_VA: u64 = SEG_VA + 0x98; // via bitmap bit 3 (slot 2)
    const U_VA: u64 = SEG_VA + 0x90; // between B and C, bit 2 unset → untouched
    const A_VAL: u64 = 0x1111;
    const B_VAL: u64 = 0x2222;
    const C_VAL: u64 = 0x3333;
    const U_VAL: u64 = 0x4444;
    const RELR_VA: u64 = SEG_VA + 0x100;
    const DYN_VA: u64 = SEG_VA + 0x200;

    fn build() -> alloc::vec::Vec<u8> {
        const FSIZE: usize = 0x2000;
        let mut b = alloc::vec![0u8; FSIZE];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        b[0x12..0x14].copy_from_slice(&0x3Eu16.to_le_bytes()); // EM_X86_64
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        b[0x18..0x20].copy_from_slice(&(SEG_VA + 0x111).to_le_bytes()); // entry inside seg
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[0x38..0x3A].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
                                                            // Phdr 0 — PT_LOAD (R+W) at SEG_VA, file page 0x1000.
        let mut ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 0x04..ph + 0x08].copy_from_slice(&6u32.to_le_bytes()); // PF_R|PF_W
        b[ph + 0x08..ph + 0x10].copy_from_slice(&SEG_FOFF.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&SEG_VA.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&SEG_VA.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes()); // filesz
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes()); // memsz
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes()); // align
                                                                           // Phdr 1 — PT_DYNAMIC over the dynamic array (4 × 16 = 64).
        ph = 64 + 56;
        let dyn_foff = SEG_FOFF + (DYN_VA - SEG_VA);
        b[ph..ph + 0x04].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        b[ph + 0x04..ph + 0x08].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        b[ph + 0x08..ph + 0x10].copy_from_slice(&dyn_foff.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&DYN_VA.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&DYN_VA.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&64u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&64u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&8u64.to_le_bytes());

        // Seed the four slots with their link-time values.
        let put = |b: &mut [u8], va: u64, val: u64| {
            let off = (SEG_FOFF + (va - SEG_VA)) as usize;
            b[off..off + 8].copy_from_slice(&val.to_le_bytes());
        };
        put(&mut b, A_VA, A_VAL);
        put(&mut b, B_VA, B_VAL);
        put(&mut b, C_VA, C_VAL);
        put(&mut b, U_VA, U_VAL);

        // RELR table: [address(A_VA), bitmap]. After the address entry
        // the cursor sits at A_VA+8 == B_VA; bitmap bit 1 → B_VA (slot 0),
        // bit 3 → C_VA (slot 2). Bit 2 (U_VA) is left unset.
        let relr_foff = (SEG_FOFF + (RELR_VA - SEG_VA)) as usize;
        b[relr_foff..relr_foff + 8].copy_from_slice(&A_VA.to_le_bytes());
        let bitmap: u64 = 1 | (1u64 << 1) | (1u64 << 3);
        b[relr_foff + 8..relr_foff + 16].copy_from_slice(&bitmap.to_le_bytes());

        // Dynamic array: DT_RELR=0x24, DT_RELRSZ=0x23, DT_RELRENT=0x25, DT_NULL.
        let mut p = dyn_foff as usize;
        let ent = |b: &mut [u8], p: &mut usize, tag: i64, val: u64| {
            b[*p..*p + 8].copy_from_slice(&tag.to_le_bytes());
            b[*p + 8..*p + 16].copy_from_slice(&val.to_le_bytes());
            *p += 16;
        };
        ent(&mut b, &mut p, 0x24, RELR_VA); // DT_RELR
        ent(&mut b, &mut p, 0x23, 16); // DT_RELRSZ (2 entries)
        ent(&mut b, &mut p, 0x25, 8); // DT_RELRENT
        ent(&mut b, &mut p, 0, 0); // DT_NULL
        b
    }

    let bytes = build();
    // SAFETY: harness keeps the low 4 GiB identity-mapped + frame allocator up;
    // `bytes` lives for the whole call.
    // SAFETY: Valid memory or trusted environment
    let proc = match unsafe { load_user_process_with(&bytes, &[], &[], &[]) } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("load_user_process_with failed"),
    };
    // ET_DYN load base is randomised per exec — read the bias the loader
    // actually used rather than assuming PROGRAM_DYN_BASE.
    let bias = proc.program_bias;
    let image = crate::parse_elf(&bytes).unwrap();
    // SAFETY: `proc` was just built from `bytes`; its AS is mapped and matches
    // `image`. bias is the ET_DYN load bias the loader applied.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        crate::loader::apply_relocations(&bytes[..], &image, &proc.address_space, bias, true)
            .unwrap()
    };

    let read_u64 = |vaddr: u64| -> Option<u64> {
        let p =
            // SAFETY: `proc.address_space.root` is this test process's live page-table
            // root; the walk reads table entries for the page-aligned `vaddr`.
            // SAFETY: Valid memory or trusted environment
            unsafe { paging::translate(proc.address_space.root, VirtAddr::new(vaddr & !0xFFF)) }?;
        // SAFETY: `p` is the phys frame just resolved; OR-ing the in-page offset
        // stays within it and the `u64` read is 8-aligned by construction.
        // SAFETY: Valid memory or trusted environment
        Some(unsafe {
            *narf_memory::PhysAddr::new(p.as_u64() | (vaddr & 0xFFF)).kernel_ptr::<u64>()
        })
    };

    // Each covered slot must be link_time_value + bias, applied once.
    for (va, val) in [(A_VA, A_VAL), (B_VA, B_VAL), (C_VA, C_VAL)] {
        match read_u64(va + bias) {
            Some(got) if got == val.wrapping_add(bias) => {}
            Some(_) => return TestResult::Fail("RELR slot not link_time+bias (double-apply?)"),
            None => return TestResult::Fail("RELR slot not materialised"),
        }
    }
    // The unmarked slot must be untouched.
    match read_u64(U_VA + bias) {
        Some(got) if got == U_VAL => TestResult::Pass,
        Some(_) => TestResult::Fail("RELR relocated a slot the bitmap did not mark"),
        None => TestResult::Fail("RELR untouched-slot not materialised"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_apply_relr_relocations);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_apply_symbol_relocations() -> TestResult {
    // Symbol-resolved relocation walk-through. Mirrors the
    // RELATIVE-only smoke above, but the dynamic array also names a
    // DT_SYMTAB pointing at a 2-entry symbol table; the rela entry's
    // r_info encodes (sym_idx=1, type=R_X86_64_64). Sym 1 is defined
    // (st_value=0x80_0000_1100, st_shndx=1), so the patch site at
    // r_offset should end up holding `st_value + r_addend`.
    use crate::load_user_process_with;
    use narf_memory::x86_64::paging;
    use narf_memory::VirtAddr;

    const SEG_VA: u64 = 0x0000_0080_0000_1000;
    const SEG_FOFF: u64 = 0x1000;
    const RELOC_OFF_IN_SEG: u64 = 0x80;
    const RELOC_VA: u64 = SEG_VA + RELOC_OFF_IN_SEG;
    const SYM_VALUE: u64 = SEG_VA + 0x100;
    const ADDEND: u64 = 0x42;
    const RELA_OFF_IN_SEG: u64 = 0x180;
    const SYMTAB_OFF_IN_SEG: u64 = 0x1C0;
    const DYN_OFF_IN_SEG: u64 = 0x300;

    fn build() -> alloc::vec::Vec<u8> {
        const FSIZE: usize = 0x2000;
        let mut b = alloc::vec![0u8; FSIZE];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        b[0x12..0x14].copy_from_slice(&0x3Eu16.to_le_bytes()); // EM_X86_64
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        b[0x18..0x20].copy_from_slice(&(SEG_VA + 0x111).to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[0x38..0x3A].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

        // Phdr 0: PT_LOAD covering the page.
        let mut ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 0x04..ph + 0x08].copy_from_slice(&6u32.to_le_bytes()); // PF_R|PF_W
        b[ph + 0x08..ph + 0x10].copy_from_slice(&SEG_FOFF.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&SEG_VA.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&SEG_VA.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());

        // Phdr 1: PT_DYNAMIC. 5 dynamic entries × 16 = 80 bytes.
        ph = 64 + 56;
        let dyn_foff = SEG_FOFF + DYN_OFF_IN_SEG;
        let dyn_va = SEG_VA + DYN_OFF_IN_SEG;
        b[ph..ph + 0x04].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        b[ph + 0x04..ph + 0x08].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        b[ph + 0x08..ph + 0x10].copy_from_slice(&dyn_foff.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&dyn_va.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&dyn_va.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&80u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&80u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&8u64.to_le_bytes());

        // Elf64_Rela @ RELA_OFF_IN_SEG: r_offset, r_info, r_addend.
        // r_info = (sym_idx 1 << 32) | type R_X86_64_64 (1).
        let rela_foff = (SEG_FOFF + RELA_OFF_IN_SEG) as usize;
        let r_info: u64 = (1u64 << 32) | 1u64;
        b[rela_foff..rela_foff + 8].copy_from_slice(&RELOC_VA.to_le_bytes());
        b[rela_foff + 8..rela_foff + 16].copy_from_slice(&r_info.to_le_bytes());
        b[rela_foff + 16..rela_foff + 24].copy_from_slice(&ADDEND.to_le_bytes());

        // Symbol table @ SYMTAB_OFF_IN_SEG. Two 24-byte entries.
        // Entry 0: all-zero (the canonical STN_UNDEF placeholder).
        // Entry 1: defined symbol — st_value=SYM_VALUE, st_shndx=1.
        let sym_foff = (SEG_FOFF + SYMTAB_OFF_IN_SEG) as usize;
        // Entry 0 is already zeroed by the vec init.
        let s1 = sym_foff + 24;
        // st_name(4) | st_info(1) | st_other(1) | st_shndx(2) | st_value(8) | st_size(8).
        b[s1..s1 + 4].copy_from_slice(&0u32.to_le_bytes()); // st_name
        b[s1 + 4] = 0; // st_info
        b[s1 + 5] = 0; // st_other
        b[s1 + 6..s1 + 8].copy_from_slice(&1u16.to_le_bytes()); // st_shndx (defined)
        b[s1 + 8..s1 + 16].copy_from_slice(&SYM_VALUE.to_le_bytes()); // st_value
        b[s1 + 16..s1 + 24].copy_from_slice(&0u64.to_le_bytes()); // st_size

        // Dynamic array.
        let rela_va = SEG_VA + RELA_OFF_IN_SEG;
        let symtab_va = SEG_VA + SYMTAB_OFF_IN_SEG;
        let mut p = dyn_foff as usize;
        // DT_RELA = 7.
        b[p..p + 8].copy_from_slice(&7i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&rela_va.to_le_bytes());
        p += 16;
        // DT_RELASZ = 8 → 24 bytes (one entry).
        b[p..p + 8].copy_from_slice(&8i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&24u64.to_le_bytes());
        p += 16;
        // DT_RELAENT = 9 → 24.
        b[p..p + 8].copy_from_slice(&9i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&24u64.to_le_bytes());
        p += 16;
        // DT_SYMTAB = 6 → symtab_va.
        b[p..p + 8].copy_from_slice(&6i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&symtab_va.to_le_bytes());
        p += 16;
        // DT_NULL.
        b[p..p + 8].copy_from_slice(&0i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes());

        b
    }

    let bytes = build();
    // SAFETY: the test harness keeps the low 4 GiB identity-mapped and the
    // frame allocator initialised, satisfying the loader's `# Safety` contract;
    // `bytes` lives for the whole call.
    // SAFETY: Valid memory or trusted environment
    let proc = match unsafe { load_user_process_with(&bytes, &[], &[], &[]) } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("load_user_process_with failed"),
    };
    let image = crate::parse_elf(&bytes).unwrap();
    // SAFETY: `proc` was just built by `load_user_process_with` from the same
    // `bytes`, so its `address_space` is mapped and matches `image` (parsed from
    // those bytes); `bytes`/`image` outlive the call. The test harness keeps the
    // low 4 GiB identity-mapped, satisfying the loader's `# Safety` contract.
    unsafe {
        crate::loader::apply_relocations(&bytes[..], &image, &proc.address_space, 0, false).unwrap()
    };

    let read_u64 = |vaddr: u64| -> Option<u64> {
        let p =
            // SAFETY: `proc.address_space.root` is this test process's live page-table
            // root, identity-reachable as `translate` requires; the walk only reads
            // table entries for the page-aligned `vaddr`.
            // SAFETY: `proc.address_space.root` is this test process's live page-table
            // root, identity-reachable as `translate` requires; the walk only reads
            // table entries for the page-aligned `vaddr`.
            // SAFETY: Valid memory or trusted environment
            unsafe { paging::translate(proc.address_space.root, VirtAddr::new(vaddr & !0xFFF)) }?;
        // SAFETY: `p` is the phys frame `translate` just resolved for this page;
        // OR-ing the in-page offset stays within that identity-mapped frame, and the
        // `u64` read is aligned because callers pass 8-byte-aligned `vaddr`s.
        // SAFETY: Valid memory or trusted environment
        Some(unsafe {
            *narf_memory::PhysAddr::new(p.as_u64() | (vaddr & 0xFFF)).kernel_ptr::<u64>()
        })
    };
    let got = match read_u64(RELOC_VA) {
        Some(v) => v,
        None => return TestResult::Fail("relocation site not materialised"),
    };
    if got != SYM_VALUE.wrapping_add(ADDEND) {
        return TestResult::Fail("R_X86_64_64 didn't write S+A");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_apply_symbol_relocations);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_unresolved_symbol_errors() -> TestResult {
    // Same shape as `smoke_userspace_apply_symbol_relocations` but
    // sym_idx 1 is SHN_UNDEF (st_value=0, st_shndx=0). The loader
    // must surface `LoadBytesError::UnresolvedSymbol { idx: 1, .. }`
    // rather than silently writing zero. This image has no DT_STRTAB
    // and a zero `st_name`, so the captured name buffer is all-zero —
    // the dedicated `_carries_name` smoke covers the populated path.
    use crate::{load_user_process_with, LoadBytesError};

    const SEG_VA: u64 = 0x0000_0080_0000_1000;
    const SEG_FOFF: u64 = 0x1000;
    const RELOC_OFF_IN_SEG: u64 = 0x80;
    const RELOC_VA: u64 = SEG_VA + RELOC_OFF_IN_SEG;
    const RELA_OFF_IN_SEG: u64 = 0x180;
    const SYMTAB_OFF_IN_SEG: u64 = 0x1C0;
    const DYN_OFF_IN_SEG: u64 = 0x300;

    fn build() -> alloc::vec::Vec<u8> {
        const FSIZE: usize = 0x2000;
        let mut b = alloc::vec![0u8; FSIZE];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
        b[0x12..0x14].copy_from_slice(&0x3Eu16.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&(SEG_VA + 0x111).to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&2u16.to_le_bytes());

        let mut ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes());
        b[ph + 0x04..ph + 0x08].copy_from_slice(&6u32.to_le_bytes());
        b[ph + 0x08..ph + 0x10].copy_from_slice(&SEG_FOFF.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&SEG_VA.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&SEG_VA.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());

        ph = 64 + 56;
        let dyn_foff = SEG_FOFF + DYN_OFF_IN_SEG;
        let dyn_va = SEG_VA + DYN_OFF_IN_SEG;
        b[ph..ph + 0x04].copy_from_slice(&2u32.to_le_bytes());
        b[ph + 0x04..ph + 0x08].copy_from_slice(&4u32.to_le_bytes());
        b[ph + 0x08..ph + 0x10].copy_from_slice(&dyn_foff.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&dyn_va.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&dyn_va.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&80u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&80u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&8u64.to_le_bytes());

        let rela_foff = (SEG_FOFF + RELA_OFF_IN_SEG) as usize;
        let r_info: u64 = (1u64 << 32) | 1u64;
        b[rela_foff..rela_foff + 8].copy_from_slice(&RELOC_VA.to_le_bytes());
        b[rela_foff + 8..rela_foff + 16].copy_from_slice(&r_info.to_le_bytes());
        b[rela_foff + 16..rela_foff + 24].copy_from_slice(&0u64.to_le_bytes());

        // Symbol table — entry 1 is an undefined symbol (st_value=0,
        // st_shndx=SHN_UNDEF=0). The vec is already zero, so leave
        // both entries at their zero defaults.
        let _sym_foff = (SEG_FOFF + SYMTAB_OFF_IN_SEG) as usize;

        let rela_va = SEG_VA + RELA_OFF_IN_SEG;
        let symtab_va = SEG_VA + SYMTAB_OFF_IN_SEG;
        let mut p = dyn_foff as usize;
        b[p..p + 8].copy_from_slice(&7i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&rela_va.to_le_bytes());
        p += 16;
        b[p..p + 8].copy_from_slice(&8i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&24u64.to_le_bytes());
        p += 16;
        b[p..p + 8].copy_from_slice(&9i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&24u64.to_le_bytes());
        p += 16;
        b[p..p + 8].copy_from_slice(&6i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&symtab_va.to_le_bytes());
        p += 16;
        b[p..p + 8].copy_from_slice(&0i64.to_le_bytes());
        b[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes());

        b
    }

    let bytes = build();
    // SAFETY: the test harness keeps the low 4 GiB identity-mapped and the
    // frame allocator initialised, satisfying the loader's `# Safety` contract;
    // `bytes` lives for the whole call.
    // SAFETY: Valid memory or trusted environment
    let proc = match unsafe { load_user_process_with(&bytes, &[], &[], &[]) } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("load_user_process_with failed"),
    };
    let image = crate::parse_elf(&bytes).unwrap();
    // SAFETY: `proc` was just built by `load_user_process_with` from the same
    // `bytes`, so its `address_space` is mapped and matches `image` (parsed from
    // those bytes); `bytes`/`image` outlive the call. The test harness keeps the
    // low 4 GiB identity-mapped, satisfying the loader's `# Safety` contract.
    match unsafe {
        crate::loader::apply_relocations(&bytes[..], &image, &proc.address_space, 0, false)
    } {
        Err(LoadBytesError::UnresolvedSymbol { idx: 1, name }) => {
            // No DT_STRTAB + st_name=0 → name buffer must be empty.
            if name == [0u8; 32] {
                TestResult::Pass
            } else {
                TestResult::Fail("UnresolvedSymbol.name should be empty without DT_STRTAB")
            }
        }
        Err(_) => TestResult::Fail(
            "expected UnresolvedSymbol{idx:1,..}, got different error from apply_relocations",
        ),
        Ok(_) => TestResult::Fail("expected UnresolvedSymbol error, got Ok"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_unresolved_symbol_errors);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_unresolved_symbol_carries_name() -> TestResult {
    // The loader walks DT_STRTAB and surfaces the symbol name
    // alongside the index. With strtab "\0printf\0exit\0" and
    // st_name=1, the name buffer must read "printf" + NUL-pad.
    use crate::{load_user_process_with, LoadBytesError};

    let strtab = b"\0printf\0exit\0";
    let bytes = build_unresolved_named_elf(strtab);
    // SAFETY: the test harness keeps the low 4 GiB identity-mapped and the
    // frame allocator initialised, satisfying the loader's `# Safety` contract;
    // `bytes` lives for the whole call.
    // SAFETY: Valid memory or trusted environment
    let proc = match unsafe { load_user_process_with(&bytes, &[], &[], &[]) } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("load_user_process_with failed"),
    };
    let image = crate::parse_elf(&bytes).unwrap();
    // SAFETY: `proc` was just built by `load_user_process_with` from the same
    // `bytes`, so its `address_space` is mapped and matches `image` (parsed from
    // those bytes); `bytes`/`image` outlive the call. The test harness keeps the
    // low 4 GiB identity-mapped, satisfying the loader's `# Safety` contract.
    match unsafe {
        crate::loader::apply_relocations(&bytes[..], &image, &proc.address_space, 0, false)
    } {
        Err(LoadBytesError::UnresolvedSymbol { idx: 1, name }) => {
            if &name[..6] != b"printf" {
                return TestResult::Fail("name buffer doesn't start with \"printf\"");
            }
            if name[6] != 0 {
                return TestResult::Fail("name buffer not NUL-terminated after \"printf\"");
            }
            TestResult::Pass
        }
        Err(_) => TestResult::Fail(
            "expected UnresolvedSymbol{idx:1,..}, got different error from apply_relocations",
        ),
        Ok(_) => TestResult::Fail("expected UnresolvedSymbol error, got Ok"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_unresolved_symbol_carries_name);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_unresolved_symbol_name_truncates() -> TestResult {
    // A 50-byte name must truncate to 32 bytes with no NUL byte
    // anywhere in the buffer — documents the truncation contract
    // explicitly so future churn doesn't silently regress it.
    use crate::{load_user_process_with, LoadBytesError};

    // 50-byte name, leading NUL + name + trailing NUL (preserves
    // SysV's strtab[0] convention).
    let long: &[u8] = b"verylongsymbolnamethatdefinitelyexceeds_thirty_two";
    assert!(long.len() == 50);
    let mut strtab = alloc::vec::Vec::with_capacity(1 + long.len() + 1);
    strtab.push(0u8);
    strtab.extend_from_slice(long);
    strtab.push(0u8);
    let bytes = build_unresolved_named_elf(&strtab);

    // SAFETY: the test harness keeps the low 4 GiB identity-mapped and the
    // frame allocator initialised, satisfying the loader's `# Safety` contract;
    // `bytes` lives for the whole call.
    // SAFETY: Valid memory or trusted environment
    let proc = match unsafe { load_user_process_with(&bytes, &[], &[], &[]) } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("load_user_process_with failed"),
    };
    let image = crate::parse_elf(&bytes).unwrap();
    // SAFETY: `proc` was just built by `load_user_process_with` from the same
    // `bytes`, so its `address_space` is mapped and matches `image` (parsed from
    // those bytes); `bytes`/`image` outlive the call. The test harness keeps the
    // low 4 GiB identity-mapped, satisfying the loader's `# Safety` contract.
    match unsafe {
        crate::loader::apply_relocations(&bytes[..], &image, &proc.address_space, 0, false)
    } {
        Err(LoadBytesError::UnresolvedSymbol { idx: 1, name }) => {
            // First 32 bytes must equal the source's first 32 bytes,
            // and *all* 32 must be non-zero (we truncated mid-name,
            // so no terminator was reached inside the buffer).
            if name[..32] != long[..32] {
                return TestResult::Fail("truncated name doesn't match source prefix");
            }
            if name.contains(&0) {
                return TestResult::Fail("truncated name should have no NUL inside the buffer");
            }
            TestResult::Pass
        }
        Err(_) => TestResult::Fail(
            "expected UnresolvedSymbol{idx:1,..}, got different error from apply_relocations",
        ),
        Ok(_) => TestResult::Fail("expected UnresolvedSymbol error, got Ok"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace",
    smoke_userspace_unresolved_symbol_name_truncates
);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_init_sysv_stack_layout() -> TestResult {
    // Verify `init_sysv_stack` lays out the System V x86_64 startup
    // contract: argc at [rsp], then argv pointers + NULL, then envp
    // pointers + NULL, then aux pairs ending in AT_NULL. Strings the
    // pointers name live in the upper portion of the stack.
    //
    // The helper walks the AS per page via translate, so the test
    // builds a real one-page user mapping rather than a fake
    // contiguous slab.
    use crate::{init_sysv_stack, AuxEntry};
    use narf_memory::{x86_64::paging, AddressSpace, Region, RegionPerms, VirtAddr};

    // SAFETY: the test harness runs with paging enabled (its `# Safety`
    // precondition); `new_for_user` only allocates a fresh user root that
    // inherits the kernel half, leaving the active address space untouched.
    // SAFETY: Valid memory or trusted environment
    let as_ = match unsafe { AddressSpace::new_for_user() } {
        Ok(a) => a,
        Err(_) => return TestResult::Fail("new_for_user"),
    };
    let frame = match narf_memory::alloc_frame() {
        Ok(f) => f.start_address(),
        Err(_) => return TestResult::Fail("alloc_frame"),
    };
    // SAFETY: `frame` is a freshly allocated 4 KiB frame, identity-mapped so
    // `frame.raw()` is a writable kernel pointer; zeroing exactly its 4096 bytes
    // stays in bounds and the frame is not aliased yet.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::ptr::write_bytes(frame.kernel_mut_ptr::<u8>(), 0, 4096);
    }

    // PML4[1]; PML4[0] is the kernel's identity-map (1 GiB huge
    // pages), where map_4kb can't carve a 4K mapping.
    let user_base: u64 = 0x0000_0080_0000_0000;
    let stack_top = user_base + 4096;
    if as_
        .map_region(Region {
            base: VirtAddr::new(user_base),
            len: 4096,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: alloc::vec![frame].into(),
        })
        .is_err()
    {
        return TestResult::Fail("map_region");
    }
    // SAFETY: `as_` was built via `new_for_user`, so its `root` is a valid user
    // root, satisfying `materialize`'s `# Safety` precondition.
    // SAFETY: Valid memory or trusted environment
    if unsafe { as_.materialize() }.is_err() {
        return TestResult::Fail("materialize");
    }

    let argv = ["argv0", "alpha"];
    let envp = ["KEY=val", "LANG=C"];
    let aux = [AuxEntry::Pagesz(4096), AuxEntry::Random(0x1234_5678)];
    // SAFETY: the single page `[user_base, stack_top)` was just mapped READ|WRITE
    // and materialised above, and the low-4-GiB identity map is live, meeting
    // `init_sysv_stack`'s `# Safety` contract.
    // SAFETY: Valid memory or trusted environment
    let rsp_v = match unsafe { init_sysv_stack(&as_, stack_top, 4096, &argv, &envp, &aux, None) } {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("init_sysv_stack overflowed unexpectedly"),
    };

    if (rsp_v & 0xF) != 0 {
        return TestResult::Fail("rsp not 16-byte aligned");
    }

    // Read back via translate so we exercise the same path the
    // helper used for writes (and so a future per-page-phys
    // refactor still yields identical output).
    let read_u64 = |vaddr: u64| -> u64 {
        // SAFETY: `as_.root` is the live user root for this test, identity-reachable
        // as `translate` requires; only walks its tables for the page-aligned vaddr.
        // SAFETY: Valid memory or trusted environment
        let p = unsafe { paging::translate(as_.root, VirtAddr::new(vaddr & !0xFFF)) }
            .map(|p| {
                narf_memory::PhysAddr::new(p.as_u64() | (vaddr & 0xFFF)).kernel_ptr::<u8>() as u64
            })
            .unwrap();
        // SAFETY: `p` is the identity-mapped phys for that mapped stack page; the
        // helper writes 8-byte-aligned words there, so this `u64` read is aligned
        // and in-bounds.
        // SAFETY: Valid memory or trusted environment
        unsafe { *(p as *const u64) }
    };

    if read_u64(rsp_v) != 2 {
        return TestResult::Fail("argc != 2");
    }
    let argv_p0 = read_u64(rsp_v + 8);
    let argv_p1 = read_u64(rsp_v + 16);
    if read_u64(rsp_v + 24) != 0 {
        return TestResult::Fail("argv NULL term");
    }
    let envp_p0 = read_u64(rsp_v + 32);
    let envp_p1 = read_u64(rsp_v + 40);
    if read_u64(rsp_v + 48) != 0 {
        return TestResult::Fail("envp NULL term");
    }
    if read_u64(rsp_v + 56) != 6 || read_u64(rsp_v + 64) != 4096 {
        return TestResult::Fail("aux[0] (PAGESZ)");
    }
    if read_u64(rsp_v + 72) != 25 || read_u64(rsp_v + 80) != 0x1234_5678 {
        return TestResult::Fail("aux[1] (RANDOM)");
    }
    if read_u64(rsp_v + 88) != 0 || read_u64(rsp_v + 96) != 0 {
        return TestResult::Fail("aux AT_NULL");
    }

    // Linux-compatible startup strings form one ascending, contiguous
    // argv-then-envp area. Avahi's process-title setup depends on this exact
    // relationship when it computes the writable span from argv[0] through
    // the end of the final environment string.
    if argv_p1 != argv_p0 + argv[0].len() as u64 + 1 {
        return TestResult::Fail("argv strings not ascending and contiguous");
    }
    if envp_p0 != argv_p1 + argv[1].len() as u64 + 1 {
        return TestResult::Fail("envp does not immediately follow argv");
    }
    if envp_p1 != envp_p0 + envp[0].len() as u64 + 1 {
        return TestResult::Fail("envp strings not ascending and contiguous");
    }
    let Some(title_span) = (envp_p1 + envp[1].len() as u64).checked_sub(argv_p0) else {
        return TestResult::Fail("Avahi-style process-title span underflowed");
    };
    if title_span == 0 || title_span >= 4096 {
        return TestResult::Fail("Avahi-style process-title span is out of bounds");
    }

    let check_str = |user_p: u64, expected: &str| -> bool {
        if user_p < user_base || user_p >= stack_top {
            return false;
        }
        // SAFETY: `as_.root` is the live top-level page-table frame for this test
        // address space; `translate` only walks that hierarchy for the page-aligned
        // `VirtAddr`, reading table entries with no aliasing.
        // SAFETY: Valid memory or trusted environment
        let kp = match unsafe { paging::translate(as_.root, VirtAddr::new(user_p & !0xFFF)) } {
            Some(p) => {
                narf_memory::PhysAddr::new(p.as_u64() | (user_p & 0xFFF)).kernel_ptr::<u8>() as u64
            }
            None => return false,
        };
        let ebytes = expected.as_bytes();
        for (i, &b) in ebytes.iter().enumerate() {
            // SAFETY: `kp` is the kernel-mapped address `translate` returned for this
            // user page; `i < ebytes.len()` keeps the read inside that mapped page.
            // SAFETY: Valid memory or trusted environment
            if unsafe { *((kp + i as u64) as *const u8) } != b {
                return false;
            }
        }
        // SAFETY: same mapped page as above; reading the terminating byte at
        // `ebytes.len()`, still within the page resolved by `translate`.
        // SAFETY: Valid memory or trusted environment
        unsafe { *((kp + ebytes.len() as u64) as *const u8) == 0 }
    };
    if !check_str(argv_p0, "argv0") {
        return TestResult::Fail("argv[0]");
    }
    if !check_str(argv_p1, "alpha") {
        return TestResult::Fail("argv[1]");
    }
    if !check_str(envp_p0, "KEY=val") {
        return TestResult::Fail("envp[0]");
    }
    if !check_str(envp_p1, "LANG=C") {
        return TestResult::Fail("envp[1]");
    }

    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_init_sysv_stack_layout);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_load_elf_bytes_end_to_end() -> TestResult {
    // End-to-end: hand-build a minimal ELF64 with a 1-page PT_LOAD
    // carrying 7 bytes of "payload", call load_elf_bytes, then walk
    // the returned AddressSpace via translate() to confirm the
    // backing phys frame is mapped AND the payload bytes are in
    // the frame.
    use crate::load_elf_bytes;
    use narf_memory::x86_64::paging;
    use narf_memory::VirtAddr;

    // Build ELF bytes: header (64) + 1 PHDR (56) + 0x1000 payload
    // area. Payload-area size is chosen so file_size == mem_size ==
    // 0x1000, which means `load_elf_bytes` copies the full page.
    let mut bytes: alloc::vec::Vec<u8> = alloc::vec::Vec::with_capacity(64 + 56 + 0x1000);
    // e_ident
    bytes.extend_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
    bytes.extend_from_slice(&0x3Eu16.to_le_bytes()); // e_machine
    bytes.extend_from_slice(&1u32.to_le_bytes()); // e_version
                                                  // Entry = 0x0000_0080_0000_1111 (some user vaddr inside PML4[1]).
    bytes.extend_from_slice(&0x0000_0080_0000_1111u64.to_le_bytes());
    bytes.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    bytes.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    bytes.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    bytes.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    bytes.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    bytes.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
    bytes.extend_from_slice(&0u16.to_le_bytes()); // e_shentsize
    bytes.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
    bytes.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx
                                                  // Program header — R|X 1-page segment.
    bytes.extend_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
    bytes.extend_from_slice(&5u32.to_le_bytes()); // p_flags = R|X
    bytes.extend_from_slice(&(64u64 + 56).to_le_bytes()); // p_offset = past PHDR
    bytes.extend_from_slice(&0x0000_0080_0000_1000u64.to_le_bytes()); // p_vaddr
    bytes.extend_from_slice(&0x0000_0080_0000_1000u64.to_le_bytes()); // p_paddr
    bytes.extend_from_slice(&0x1000u64.to_le_bytes()); // p_filesz
    bytes.extend_from_slice(&0x1000u64.to_le_bytes()); // p_memsz
    bytes.extend_from_slice(&0x1000u64.to_le_bytes()); // p_align
                                                       // 4 KiB of payload. First 7 bytes distinct so we can verify.
    bytes.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x69, 0x01]);
    bytes.resize(64 + 56 + 0x1000, 0);

    // SAFETY: the test harness keeps the low 4 GiB identity-mapped and the
    // frame allocator initialised, satisfying the loader's `# Safety` contract;
    // `bytes` lives for the whole call.
    // SAFETY: Valid memory or trusted environment
    let (as_arc, entry, _bias) = match unsafe { load_elf_bytes(&bytes) } {
        Ok(v) => v,
        Err(_) => return TestResult::Fail("load_elf_bytes failed on minimal ELF"),
    };

    if entry.0 != VirtAddr::new(0x0000_0080_0000_1111) {
        return TestResult::Fail("entry point mis-decoded");
    }
    if as_arc.region_count() != 1 {
        return TestResult::Fail("load_elf_bytes did not install one region");
    }

    // Walk the AS PML4 to find the PTE for the segment base, then
    // read back the first 7 bytes via the phys address.
    // SAFETY: `as_arc.root` is the live root `load_elf_bytes` just built, identity-
    // reachable as `translate` requires; only walks its tables for the segment base.
    // SAFETY: Valid memory or trusted environment
    let phys = match unsafe { paging::translate(as_arc.root, VirtAddr::new(0x0000_0080_0000_1000)) }
    {
        Some(p) => p,
        None => return TestResult::Fail("translate found no mapping for segment base"),
    };
    // Read back through the direct map.
    // SAFETY: `phys` is the frame `translate` resolved, via the direct map for the
    // segment base; the loader copied the segment there, so reading the leading
    // 7 bytes is in-bounds, and a `[u8; 7]` has alignment 1.
    // SAFETY: Valid memory or trusted environment
    let payload: [u8; 7] = unsafe { core::ptr::read_volatile(phys.kernel_ptr::<[u8; 7]>()) };
    if payload != [0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x69, 0x01] {
        return TestResult::Fail("segment payload bytes did not land in the mapped frame");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_load_elf_bytes_end_to_end);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_load_elf_bss_is_demand_zero() -> TestResult {
    use crate::load_elf_bytes;
    use narf_memory::x86_64::paging;
    use narf_memory::{RegionPerms, VirtAddr};

    const BASE: u64 = 0x0000_0080_0010_0000;
    const FILE_OFFSET: usize = 0x1000;
    const FILE_SIZE: usize = 0x1800;
    const MEMORY_SIZE: u64 = 0x5000;

    // Two file-image pages followed by three full BSS pages. The final file
    // byte lands halfway through page two, so that page also proves the ELF
    // zero-padding rule without forcing the following BSS resident.
    let mut bytes = alloc::vec![0u8; FILE_OFFSET + FILE_SIZE];
    bytes[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    bytes[0x10..0x12].copy_from_slice(&2u16.to_le_bytes());
    bytes[0x12..0x14].copy_from_slice(&0x3Eu16.to_le_bytes());
    bytes[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    bytes[0x18..0x20].copy_from_slice(&(BASE + 0x100).to_le_bytes());
    bytes[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
    bytes[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    bytes[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    bytes[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
    let ph = 64usize;
    bytes[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    bytes[ph + 4..ph + 8].copy_from_slice(&6u32.to_le_bytes());
    bytes[ph + 8..ph + 16].copy_from_slice(&(FILE_OFFSET as u64).to_le_bytes());
    bytes[ph + 16..ph + 24].copy_from_slice(&BASE.to_le_bytes());
    bytes[ph + 24..ph + 32].copy_from_slice(&BASE.to_le_bytes());
    bytes[ph + 32..ph + 40].copy_from_slice(&(FILE_SIZE as u64).to_le_bytes());
    bytes[ph + 40..ph + 48].copy_from_slice(&MEMORY_SIZE.to_le_bytes());
    bytes[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    bytes[FILE_OFFSET] = 0xA5;
    bytes[FILE_OFFSET + FILE_SIZE - 1] = 0x5A;

    // SAFETY: the kernel-test harness supplies the loader's identity-map and
    // initialized-frame-allocator preconditions.
    let (as_, _, _) = match unsafe { load_elf_bytes(&bytes) } {
        Ok(loaded) => loaded,
        Err(_) => return TestResult::Fail("BSS ELF failed to load"),
    };
    if as_.region_count() != 2 {
        return TestResult::Fail("ELF file image and BSS were not split");
    }
    let file = match as_.lookup(VirtAddr::new(BASE)) {
        Some(region) => region,
        None => return TestResult::Fail("file-image VMA missing"),
    };
    if file.len != 0x2000 || file.phys.len() != 2 {
        return TestResult::Fail("file-image VMA has the wrong resident span");
    }
    let bss = match as_.lookup(VirtAddr::new(BASE + 0x2000)) {
        Some(region) => region,
        None => return TestResult::Fail("BSS VMA missing"),
    };
    if bss.len != 0x3000 || !bss.perms.contains(RegionPerms::ANON_MERGEABLE) || !bss.phys.is_empty()
    {
        return TestResult::Fail("untouched BSS was eagerly backed");
    }

    // The partial file page is resident and zero after p_filesz.
    // SAFETY: this walks the live test address-space root and reads within the
    // second file-image frame returned by that translation.
    let file_tail = unsafe { paging::translate(as_.root, VirtAddr::new(BASE + 0x1000)) };
    let Some(file_tail) = file_tail else {
        return TestResult::Fail("last file-image page is absent");
    };
    // SAFETY: offset 0x800 is within the translated 4 KiB frame.
    if unsafe { core::ptr::read_volatile(file_tail.kernel_ptr::<u8>().add(0x800)) } != 0 {
        return TestResult::Fail("partial file page was not zero-padded");
    }

    // Full BSS starts absent, then one far-page fault grows only its sparse
    // prefix metadata and supplies a zeroed resident frame.
    // SAFETY: both translations walk this live root for a page-aligned user VA.
    if unsafe { paging::translate(as_.root, VirtAddr::new(BASE + 0x2000)) }.is_some() {
        return TestResult::Fail("untouched BSS unexpectedly had a PTE");
    }
    // SAFETY: the test owns the live root and the frame allocator is active.
    if unsafe { as_.demand_alloc_page(VirtAddr::new(BASE + 0x4000)) }.is_err() {
        return TestResult::Fail("BSS demand allocation failed");
    }
    // SAFETY: the successful demand allocation installed this leaf in the
    // test root, which remains live through the read below.
    let demanded = unsafe { paging::translate(as_.root, VirtAddr::new(BASE + 0x4000)) };
    let Some(demanded) = demanded else {
        return TestResult::Fail("BSS demand allocation installed no PTE");
    };
    // SAFETY: both offsets lie in the translated demand-zero frame.
    if unsafe {
        core::ptr::read_volatile(demanded.kernel_ptr::<u8>()) != 0
            || core::ptr::read_volatile(demanded.kernel_ptr::<u8>().add(4095)) != 0
    } {
        return TestResult::Fail("BSS demand page was not zeroed");
    }

    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_load_elf_bss_is_demand_zero);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_load_multi_segment() -> TestResult {
    // Multi-PT_LOAD: hand-build an ELF with TWO PT_LOAD segments at
    // non-adjacent vaddrs (.text at 0x80_0000_1000 R+X, .data at
    // 0x80_0000_5000 R+W) and verify load_user_process_with materialises
    // each segment to its own scattered phys backing. The freelist
    // allocator returns frames in arbitrary order — by the time the
    // second segment's pages are allocated, the freelist will not be
    // contiguous with the first segment's. The old single-base Region
    // shape silently miscompiled this layout (page 2 of segment 1 would
    // alias whatever frame happened to sit at phys+0x1000 in the
    // freelist, not the actual second-page allocation).
    use crate::load_user_process_with;
    use narf_memory::x86_64::paging;
    use narf_memory::VirtAddr;

    // Two segments, two pages each, with a 3-page hole between them so
    // the runtime vaddrs are clearly disjoint.
    const TEXT_VADDR: u64 = 0x0000_0080_0000_1000;
    const DATA_VADDR: u64 = 0x0000_0080_0000_5000;
    const TEXT_PAGES: usize = 2;
    const DATA_PAGES: usize = 2;
    const TEXT_FILESZ: u64 = (TEXT_PAGES as u64) * 0x1000;
    const DATA_FILESZ: u64 = (DATA_PAGES as u64) * 0x1000;

    // ELF layout: header (64) + 2 PHDRs (56 each) + .text bytes + .data bytes.
    let phoff: u64 = 64;
    let text_off: u64 = phoff + 2 * 56;
    let data_off: u64 = text_off + TEXT_FILESZ;
    let total: usize = (data_off + DATA_FILESZ) as usize;

    let mut bytes: alloc::vec::Vec<u8> = alloc::vec::Vec::with_capacity(total);
    bytes.extend_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
    bytes.extend_from_slice(&0x3Eu16.to_le_bytes()); // e_machine
    bytes.extend_from_slice(&1u32.to_le_bytes()); // e_version
    bytes.extend_from_slice(&(TEXT_VADDR + 0x111).to_le_bytes()); // entry
    bytes.extend_from_slice(&phoff.to_le_bytes()); // e_phoff
    bytes.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    bytes.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    bytes.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    bytes.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    bytes.extend_from_slice(&2u16.to_le_bytes()); // e_phnum
    bytes.extend_from_slice(&0u16.to_le_bytes()); // e_shentsize
    bytes.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
    bytes.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx
                                                  // .text PT_LOAD — R|X
    bytes.extend_from_slice(&1u32.to_le_bytes()); // p_type
    bytes.extend_from_slice(&5u32.to_le_bytes()); // p_flags = R|X
    bytes.extend_from_slice(&text_off.to_le_bytes()); // p_offset
    bytes.extend_from_slice(&TEXT_VADDR.to_le_bytes()); // p_vaddr
    bytes.extend_from_slice(&TEXT_VADDR.to_le_bytes()); // p_paddr
    bytes.extend_from_slice(&TEXT_FILESZ.to_le_bytes()); // p_filesz
    bytes.extend_from_slice(&TEXT_FILESZ.to_le_bytes()); // p_memsz
    bytes.extend_from_slice(&0x1000u64.to_le_bytes()); // p_align
                                                       // .data PT_LOAD — R|W
    bytes.extend_from_slice(&1u32.to_le_bytes()); // p_type
    bytes.extend_from_slice(&6u32.to_le_bytes()); // p_flags = R|W
    bytes.extend_from_slice(&data_off.to_le_bytes()); // p_offset
    bytes.extend_from_slice(&DATA_VADDR.to_le_bytes()); // p_vaddr
    bytes.extend_from_slice(&DATA_VADDR.to_le_bytes()); // p_paddr
    bytes.extend_from_slice(&DATA_FILESZ.to_le_bytes()); // p_filesz
    bytes.extend_from_slice(&DATA_FILESZ.to_le_bytes()); // p_memsz
    bytes.extend_from_slice(&0x1000u64.to_le_bytes()); // p_align
                                                       // Pad to file size, then plant per-page sentinel bytes so we can
                                                       // read them back through the AS to confirm the right phys was used
                                                       // per page.
    bytes.resize(total, 0);
    bytes[text_off as usize] = 0x11; // .text page 0 byte 0
    bytes[text_off as usize + 0x1000] = 0x12; // .text page 1 byte 0
    bytes[data_off as usize] = 0x21; // .data page 0 byte 0
    bytes[data_off as usize + 0x1000] = 0x22; // .data page 1 byte 0

    // SAFETY: the test harness keeps the low 4 GiB identity-mapped and the
    // frame allocator initialised, satisfying the loader's `# Safety` contract;
    // `bytes` lives for the whole call.
    // SAFETY: Valid memory or trusted environment
    let proc = match unsafe { load_user_process_with(&bytes, &[], &[], &[]) } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("load_user_process_with failed on multi-segment ELF"),
    };
    let root = proc.address_space.root;

    // For each page of each segment, translate the user vaddr and read
    // the sentinel back through the identity map. If materialize were
    // still doing single-base + i*0x1000, page-1 reads would be wrong
    // — they'd land at base+0x1000 in physical space, which (after
    // any prior allocations stir the freelist) is not the page-1
    // allocation.
    let checks: [(u64, u8); 4] = [
        (TEXT_VADDR, 0x11),
        (TEXT_VADDR + 0x1000, 0x12),
        (DATA_VADDR, 0x21),
        (DATA_VADDR + 0x1000, 0x22),
    ];
    for &(va, want) in checks.iter() {
        // SAFETY: `root` is the live loader-built root, identity-reachable as
        // `translate` requires; only walks its tables for this segment-page vaddr.
        // SAFETY: Valid memory or trusted environment
        let phys = match unsafe { paging::translate(root, VirtAddr::new(va)) } {
            Some(p) => p,
            None => return TestResult::Fail("translate returned None for a mapped page"),
        };
        // SAFETY: `phys` is the frame `translate` resolved, via the direct map; the
        // loader stored the per-page sentinel byte there, so a 1-byte read is valid.
        // SAFETY: Valid memory or trusted environment
        let got: u8 = unsafe { core::ptr::read_volatile(phys.kernel_ptr::<u8>()) };
        if got != want {
            return TestResult::Fail("per-page sentinel mismatch — scatter list not honoured");
        }
    }

    // Round-trip: write a sentinel into .data page 1 via the kernel's
    // identity view of the translated phys, re-translate, and confirm
    // the read sees the write. This validates that each page in a
    // multi-page R+W segment is independently mapped — not aliased.
    // SAFETY: `root` is the live loader-built root, identity-reachable as
    // `translate` requires; only walks its tables for the .data page-1 vaddr.
    // SAFETY: Valid memory or trusted environment
    let data_p1_phys = unsafe { paging::translate(root, VirtAddr::new(DATA_VADDR + 0x1000)) }
        .expect("data page 1 mapped");
    // SAFETY: `data_p1_phys` is the direct-map pointer for that mapped R+W page;
    // it is 4 KiB-aligned so a `u32` write at offset 0 is aligned and in-bounds.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        core::ptr::write_volatile(data_p1_phys.kernel_mut_ptr::<u32>(), 0xCAFEBABE);
    }
    // SAFETY: re-translating the same vaddr yields the direct-map pointer for the
    // page just written; reading the `u32` back at offset 0 is aligned and in-bounds.
    // SAFETY: Valid memory or trusted environment
    let echo: u32 = unsafe {
        let p = paging::translate(root, VirtAddr::new(DATA_VADDR + 0x1000)).expect("re-translate");
        core::ptr::read_volatile(p.kernel_ptr::<u32>())
    };
    if echo != 0xCAFEBABE {
        return TestResult::Fail("kernel-side write/read via translate did not round-trip");
    }

    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_load_multi_segment);

fn smoke_userspace_loader_into_address_space() -> TestResult {
    use crate::{load_into, ExecImage, ExecKind, LoadError, Segment, SegmentFlags};
    use narf_memory::{AddressSpace, PhysAddr, RegionPerms, VirtAddr};

    // Empty image must refuse.
    let empty = ExecImage::empty(ExecKind::Elf64Exec);
    let pool: alloc::vec::Vec<PhysAddr> = alloc::vec::Vec::new();
    let a = AddressSpace::empty();
    match load_into(&empty, pool.into_iter(), &a) {
        Err(LoadError::NoSegments) => {}
        _ => return TestResult::Fail("empty image should refuse"),
    }

    // Build an image with two segments.
    let rx = SegmentFlags::READ | SegmentFlags::EXEC;
    let rw = SegmentFlags::READ | SegmentFlags::WRITE;
    let mut img = ExecImage::empty(ExecKind::Elf64Exec);
    img.entry = 0x4000;
    img.segments.push(Segment {
        vaddr: 0x4000,
        file_off: 0,
        file_size: 0x1000,
        mem_size: 0x2000,
        flags: rx,
    });
    img.segments.push(Segment {
        vaddr: 0x7000,
        file_off: 0x1000,
        file_size: 0x800,
        mem_size: 0x1000,
        flags: rw,
    });

    // Pool: 2 pages for segment 1 + 1 page for segment 2 = 3 frames.
    let pool = alloc::vec![
        // These are metadata-only sentinels, not allocator-owned RAM. Keep
        // them below the reserved 1 MiB floor so dropping the AddressSpace
        // cannot publish them to the live buddy allocator.
        PhysAddr::new(0x10_000),
        PhysAddr::new(0x11_000),
        PhysAddr::new(0x12_000),
    ];
    let a2 = AddressSpace::empty();
    let ep = match load_into(&img, pool.into_iter(), &a2) {
        Ok(ep) => ep,
        Err(_) => return TestResult::Fail("loader failed on valid image"),
    };
    if ep.0 != VirtAddr::new(0x4000) {
        return TestResult::Fail("loader returned wrong entry point");
    }
    if a2.region_count() != 2 {
        return TestResult::Fail("loader did not install both segments");
    }
    // First region: RX, first pool frame.
    let r1 = a2.lookup(VirtAddr::new(0x4000)).expect("mapped");
    if r1.perms != (RegionPerms::READ | RegionPerms::EXEC) {
        return TestResult::Fail("first segment perms wrong");
    }
    if r1.phys.first().copied() != Some(PhysAddr::new(0x10_000)) {
        return TestResult::Fail("first segment did not pick first pool frame");
    }
    if r1.phys.get(1).copied() != Some(PhysAddr::new(0x11_000)) {
        return TestResult::Fail("first segment did not pick second pool frame for page 2");
    }
    if r1.len != 0x2000 {
        return TestResult::Fail("first segment len did not round up mem_size");
    }
    // Second region: RW, third pool frame (first two went to seg 1).
    let r2 = a2.lookup(VirtAddr::new(0x7000)).expect("mapped");
    if r2.phys.first().copied() != Some(PhysAddr::new(0x12_000)) {
        return TestResult::Fail("second segment picked wrong frame from pool");
    }

    // Insufficient pool → NoPhysFrames.
    let tiny = alloc::vec![PhysAddr::new(0x13_000)];
    let a3 = AddressSpace::empty();
    match load_into(&img, tiny.into_iter(), &a3) {
        Err(LoadError::NoPhysFrames) => {}
        _ => return TestResult::Fail("insufficient pool should surface NoPhysFrames"),
    }

    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_loader_into_address_space);

fn smoke_userspace_parse_minimal_elf64() -> TestResult {
    use crate::{parse_elf, ElfError, ExecKind, SegmentFlags};

    // Hand-crafted minimal ELF64 LE header + 1 PT_LOAD program
    // header. 64-byte ELF header, 56-byte program header, no
    // section table. PT_LOAD covers virt 0x400000 of 0x1000 bytes,
    // flags RX.
    let mut bytes = alloc::vec::Vec::with_capacity(64 + 56);
    // e_ident: 7F 'E' 'L' 'F', class 2 (64-bit), data 1 (LSB),
    // version 1, OS/ABI 0, abi-version 0, 7 bytes pad.
    bytes.extend_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
                                                  // e_machine must name the running arch — `parse_elf` enforces it.
                                                  // This test is not arch-gated, so a hardcoded EM_X86_64 would make
                                                  // it fail on aarch64.
    bytes.extend_from_slice(&EM_NATIVE_TEST.to_le_bytes()); // e_machine
    bytes.extend_from_slice(&1u32.to_le_bytes()); // e_version
    bytes.extend_from_slice(&0x401000u64.to_le_bytes()); // e_entry
    bytes.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    bytes.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    bytes.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    bytes.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    bytes.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    bytes.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
    bytes.extend_from_slice(&0u16.to_le_bytes()); // e_shentsize
    bytes.extend_from_slice(&0u16.to_le_bytes()); // e_shnum
    bytes.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx
                                                  // Program header: PT_LOAD, flags=PF_R|PF_X (5).
    bytes.extend_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
    bytes.extend_from_slice(&5u32.to_le_bytes()); // p_flags = R|X
    bytes.extend_from_slice(&0u64.to_le_bytes()); // p_offset
    bytes.extend_from_slice(&0x400000u64.to_le_bytes()); // p_vaddr
    bytes.extend_from_slice(&0x400000u64.to_le_bytes()); // p_paddr
    bytes.extend_from_slice(&0x1000u64.to_le_bytes()); // p_filesz
    bytes.extend_from_slice(&0x1000u64.to_le_bytes()); // p_memsz
    bytes.extend_from_slice(&0x1000u64.to_le_bytes()); // p_align

    let image = match parse_elf(&bytes) {
        Ok(i) => i,
        Err(_) => return TestResult::Fail("minimal ELF64 failed to parse"),
    };
    if image.kind != ExecKind::Elf64Exec {
        return TestResult::Fail("ET_EXEC not mapped to Elf64Exec");
    }
    if image.entry != 0x401000 {
        return TestResult::Fail("entry point mis-parsed");
    }
    if image.segments.len() != 1 {
        return TestResult::Fail("segment count off");
    }
    let s = &image.segments[0];
    if s.vaddr != 0x400000 || s.file_size != 0x1000 || s.mem_size != 0x1000 {
        return TestResult::Fail("segment fields mis-parsed");
    }
    if !s.flags.contains(SegmentFlags::READ) || !s.flags.contains(SegmentFlags::EXEC) {
        return TestResult::Fail("segment flags lost R|X");
    }
    if s.flags.contains(SegmentFlags::WRITE) {
        return TestResult::Fail("W bit appeared spuriously");
    }

    // Refusal paths.
    match parse_elf(&bytes[..32]) {
        Err(ElfError::TooShort) => {}
        _ => return TestResult::Fail("short slice should surface TooShort"),
    }
    let mut bad = bytes.clone();
    bad[0] = 0; // wreck ELF magic
    match parse_elf(&bad) {
        Err(ElfError::BadMagic) => {}
        _ => return TestResult::Fail("bad magic should surface BadMagic"),
    }
    let mut bad32 = bytes.clone();
    bad32[4] = 1; // ELFCLASS32
    match parse_elf(&bad32) {
        Err(ElfError::Not64Bit) => {}
        _ => return TestResult::Fail("32-bit ELF should be rejected"),
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_parse_minimal_elf64);

fn smoke_userspace_parse_rejects_foreign_machine() -> TestResult {
    // `e_machine` gate (Linux's `elf_check_arch`, reported as ENOEXEC).
    // Before this, the loader validated magic / ELFCLASS64 / ELFDATA2LSB
    // / e_type and then ignored e_machine entirely, so an aarch64 binary
    // was accepted on x86_64 and vice versa: its PT_LOADs mapped fine and
    // the process died on the first foreign instruction at its entry
    // point instead of execve returning ENOEXEC. The module loader
    // already enforced the equivalent for ET_REL.
    use crate::{parse_elf, ElfError};

    const EM_X86_64: u16 = 62;
    const EM_AARCH64: u16 = 183;
    // The machine that is NOT this build's, i.e. the one that must be
    // rejected. Also covers a nonsense machine (EM_NONE).
    let foreign = if EM_NATIVE_TEST == EM_X86_64 {
        EM_AARCH64
    } else {
        EM_X86_64
    };

    // Minimal ET_EXEC with one PT_LOAD, parameterised on e_machine so the
    // accept and reject cases differ in exactly that field.
    let build = |machine: u16| -> alloc::vec::Vec<u8> {
        let mut b = alloc::vec![0u8; 64 + 56];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        b[0x12..0x14].copy_from_slice(&machine.to_le_bytes()); // e_machine
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        b[0x18..0x20].copy_from_slice(&0x401000u64.to_le_bytes()); // e_entry
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
        b[ph + 0x10..ph + 0x18].copy_from_slice(&0x401000u64.to_le_bytes()); // p_vaddr
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes()); // p_filesz
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes()); // p_memsz
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align
        b
    };

    // The foreign-arch image must be rejected, and specifically as
    // WrongMachine — not as some incidental later error.
    match parse_elf(&build(foreign)) {
        Err(ElfError::WrongMachine) => {}
        Err(_) => return TestResult::Fail("foreign e_machine rejected for the wrong reason"),
        Ok(_) => return TestResult::Fail("foreign e_machine accepted — elf_check_arch missing"),
    }
    // EM_NONE is equally not this machine.
    match parse_elf(&build(0)) {
        Err(ElfError::WrongMachine) => {}
        Err(_) => return TestResult::Fail("EM_NONE rejected for the wrong reason"),
        Ok(_) => return TestResult::Fail("EM_NONE accepted"),
    }
    // The control: the same image naming the running machine still parses,
    // so the gate rejects the arch rather than the image shape.
    match parse_elf(&build(EM_NATIVE_TEST)) {
        Ok(_) => TestResult::Pass,
        Err(_) => TestResult::Fail("native e_machine should still parse"),
    }
}
kernel_test_in!("userspace", smoke_userspace_parse_rejects_foreign_machine);

/// Arch-neutral page-table walk for the auxv reader below. Mirrors
/// `process::resolve_user_phys_byte`: returns the physical address backing
/// `va`, in-page offset folded in.
#[cfg(target_arch = "x86_64")]
fn user_phys_of(root: narf_memory::PhysAddr, va: u64) -> Option<u64> {
    // SAFETY: `root` is a live user page-table root from the loader and the
    // walk only reads table entries for the page-aligned address.
    let p = unsafe {
        narf_memory::x86_64::paging::translate(root, narf_memory::VirtAddr::new(va & !0xFFF))
    }?;
    Some(p.as_u64() | (va & 0xFFF))
}

#[cfg(target_arch = "aarch64")]
fn user_phys_of(root: narf_memory::PhysAddr, va: u64) -> Option<u64> {
    // SAFETY: as above, against the aarch64 walker.
    let p = unsafe {
        narf_memory::aarch64::paging::translate(root, narf_memory::VirtAddr::new(va & !0xFFF))
    }?;
    Some(p.as_u64() | (va & 0xFFF))
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_at_random_block_is_written() -> TestResult {
    // AT_RANDOM — 16 bytes of CSPRNG material on the initial stack. musl's
    // `__init_libc` reads them for its stack canary and pointer guard, so a
    // process that starts without them runs with canary material libc had to
    // invent.
    //
    // This test is deliberately NOT arch-gated. The entropy block used to be
    // written under `cfg(target_arch = "x86_64")` because it called
    // `narf_arch::x86_64::hwrng::fill_key_32`, and every other arch took a
    // `None` arm — so on aarch64 no AT_RANDOM was emitted at all. Running the
    // same assertions on both arches is the point.
    use crate::{load_user_process_with, DEFAULT_USER_STACK_BASE, DEFAULT_USER_STACK_TOP};

    const AT_RANDOM: u64 = 25;

    // Minimal ET_DYN with one R|X PT_LOAD at link vaddr 0; the loader picks
    // the base, so no arch-specific load address is baked in here.
    let image = || -> alloc::vec::Vec<u8> {
        let mut b = alloc::vec![0u8; 0x2000];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&0x111u64.to_le_bytes()); // e_entry
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
        let ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // R|X
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
        b
    };

    // Read the 16 AT_RANDOM bytes of one freshly loaded process, or a
    // failure reason.
    let load_and_read = || -> Result<[u8; 16], &'static str> {
        let bytes = image();
        // SAFETY: the harness keeps the kernel direct map live and the frame
        // allocator initialised, which is the loader's `# Safety` contract; a
        // non-empty argv is what makes it emit an auxv block at all.
        let proc = match unsafe { load_user_process_with(&bytes, &["x"], &[], &[]) } {
            Ok(p) => p,
            Err(_) => return Err("load_user_process_with failed"),
        };
        let root = proc.address_space.root;
        let read_u64 = |va: u64| -> Option<u64> {
            let phys = user_phys_of(root, va)?;
            // SAFETY: `phys` is the frame the walk just resolved for this
            // user address; the read is 8-byte aligned by construction.
            Some(unsafe { *narf_memory::PhysAddr::new(phys).kernel_ptr::<u64>() })
        };

        // Walk the SysV initial stack: argc, argv[argc], NULL, envp.., NULL,
        // then (tag, value) pairs.
        let rsp = proc.stack_top.as_u64();
        let argc = read_u64(rsp).ok_or("rsp not materialised")?;
        let mut at = rsp + 8 + argc * 8;
        if read_u64(at) != Some(0) {
            return Err("argv NULL terminator missing");
        }
        at += 8;
        let mut guard = 0;
        while read_u64(at) != Some(0) {
            at += 8;
            guard += 1;
            if guard > 64 {
                return Err("envp NULL terminator missing");
            }
        }
        at += 8;

        let mut at_random = None;
        for _ in 0..64 {
            let tag = read_u64(at).ok_or("auxv not materialised")?;
            if tag == 0 {
                break;
            }
            let val = read_u64(at + 8).ok_or("auxv value not materialised")?;
            if tag == AT_RANDOM {
                at_random = Some(val);
            }
            at += 16;
        }
        let va = at_random.ok_or("auxv carries no AT_RANDOM")?;

        // It must point at the process's own stack, not at some other
        // mapping or a kernel address.
        if !(DEFAULT_USER_STACK_BASE..DEFAULT_USER_STACK_TOP).contains(&va) {
            return Err("AT_RANDOM does not point into the user stack");
        }

        let mut out = [0u8; 16];
        for (i, slot) in out.iter_mut().enumerate() {
            let phys = user_phys_of(root, va + i as u64).ok_or("AT_RANDOM page not mapped")?;
            // SAFETY: `phys` is the frame backing this stack byte.
            *slot = unsafe { *narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>() };
        }
        Ok(out)
    };

    let first = match load_and_read() {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    // The stack is handed over zero-filled, so an unwritten block reads as
    // all zeroes — that is exactly the pre-fix aarch64 state, modulo the
    // missing tag.
    if first.iter().all(|b| *b == 0) {
        return TestResult::Fail("AT_RANDOM block is all zeroes — never written");
    }
    // And it must be drawn per exec rather than being a fixed constant.
    let second = match load_and_read() {
        Ok(v) => v,
        Err(e) => return TestResult::Fail(e),
    };
    if first == second {
        return TestResult::Fail("AT_RANDOM identical across two execs — not random");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("userspace", smoke_userspace_at_random_block_is_written);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_relative_reloc_uses_native_type_code() -> TestResult {
    // Relocation TYPE NUMBERING is per-arch while the arithmetic is not.
    // `R_X86_64_RELATIVE` is 8; `R_AARCH64_RELATIVE` is 1027. The loader
    // carried only the x86_64 numbers, so a genuine aarch64 ET_DYN — whose
    // RELATIVE entries are 1027 — hit the catch-all and failed the whole load
    // with `UnsupportedRelocation`.
    //
    // Not arch-gated, and it asserts both directions:
    //   * the NATIVE code relocates (B + A written into the slot), and
    //   * the OTHER arch's code is REJECTED rather than silently accepted.
    // The second half is what pins the numbering: a loader using 8 on aarch64
    // fails the first, and one accepting both fails the second. The numbers
    // are written out from the psABIs (AMD64 psABI §4.4.1; "ELF for the Arm
    // 64-bit Architecture" §5.7.4) rather than read back from the loader's own
    // constants, so a typo there is caught.
    use crate::load_user_process_with;

    const R_RELATIVE_X86_64: u32 = 8;
    const R_RELATIVE_AARCH64: u32 = 1027;
    let (native, foreign) = if cfg!(target_arch = "x86_64") {
        (R_RELATIVE_X86_64, R_RELATIVE_AARCH64)
    } else {
        (R_RELATIVE_AARCH64, R_RELATIVE_X86_64)
    };

    // Link-time layout, all inside one R|W PT_LOAD mapped from file page
    // 0x1000. ET_DYN with a 0-based segment, so the loader picks the base and
    // no arch-specific load address is baked in.
    const SEG_VA: u64 = 0x1000;
    const SEG_FOFF: u64 = 0x1000;
    const RELOC_OFF_IN_SEG: u64 = 0x80;
    const RELA_OFF_IN_SEG: u64 = 0x100;
    const DYN_OFF_IN_SEG: u64 = 0x200;
    const ADDEND: u64 = 0x1234_5678;

    let build = |rtype: u32| -> alloc::vec::Vec<u8> {
        let mut b = alloc::vec![0u8; 0x2000];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&(SEG_VA + 0x111).to_le_bytes()); // e_entry
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&2u16.to_le_bytes()); // PT_LOAD + PT_DYNAMIC

        // Phdr 0 — PT_LOAD (R|W) mapping file page 0x1000 at SEG_VA.
        let mut ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes());
        b[ph + 0x04..ph + 0x08].copy_from_slice(&6u32.to_le_bytes()); // PF_R|PF_W
        b[ph + 0x08..ph + 0x10].copy_from_slice(&SEG_FOFF.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&SEG_VA.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&SEG_VA.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());

        // Phdr 1 — PT_DYNAMIC over the 4-entry dynamic array.
        ph = 64 + 56;
        let dyn_foff = SEG_FOFF + DYN_OFF_IN_SEG;
        let dyn_va = SEG_VA + DYN_OFF_IN_SEG;
        b[ph..ph + 0x04].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
        b[ph + 0x04..ph + 0x08].copy_from_slice(&4u32.to_le_bytes()); // PF_R
        b[ph + 0x08..ph + 0x10].copy_from_slice(&dyn_foff.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&dyn_va.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&dyn_va.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&(4u64 * 16).to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&(4u64 * 16).to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&8u64.to_le_bytes());

        // One Elf64_Rela { r_offset, r_info, r_addend } at RELA_OFF_IN_SEG.
        let rela = (SEG_FOFF + RELA_OFF_IN_SEG) as usize;
        b[rela..rela + 8].copy_from_slice(&(SEG_VA + RELOC_OFF_IN_SEG).to_le_bytes());
        // r_info = sym index (high 32) | type (low 32); sym 0 for RELATIVE.
        b[rela + 8..rela + 16].copy_from_slice(&u64::from(rtype).to_le_bytes());
        b[rela + 16..rela + 24].copy_from_slice(&ADDEND.to_le_bytes());

        // DT_RELA / DT_RELASZ / DT_RELAENT / DT_NULL.
        let dyn_at = dyn_foff as usize;
        for (i, (tag, val)) in [(7i64, SEG_VA + RELA_OFF_IN_SEG), (8, 24), (9, 24), (0, 0)]
            .into_iter()
            .enumerate()
        {
            let o = dyn_at + i * 16;
            b[o..o + 8].copy_from_slice(&tag.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
        }
        b
    };

    // Load an image carrying `rtype`, run the relocation pass, and report
    // either the (bias, slot value) pair or that the pass refused the type.
    enum Outcome {
        Applied { bias: u64, slot: u64 },
        Refused,
    }
    let run = |rtype: u32| -> Result<Outcome, &'static str> {
        let bytes = build(rtype);
        // SAFETY: the harness keeps the kernel direct map live and the frame
        // allocator initialised — the loader's `# Safety` contract.
        let proc = match unsafe { load_user_process_with(&bytes, &[], &[], &[]) } {
            Ok(p) => p,
            Err(_) => return Err("load_user_process_with failed"),
        };
        let image = crate::parse_elf(&bytes).map_err(|_| "parse_elf failed")?;
        let bias = proc.program_bias;
        // SAFETY: `proc`'s segments were just mapped and materialised from
        // these same bytes at `bias`, which is what the relocation pass needs.
        if unsafe {
            crate::loader::apply_relocations(&bytes[..], &image, &proc.address_space, bias, false)
        }
        .is_err()
        {
            return Ok(Outcome::Refused);
        }
        let va = SEG_VA + RELOC_OFF_IN_SEG + bias;
        let phys = user_phys_of(proc.address_space.root, va).ok_or("reloc slot not mapped")?;
        // SAFETY: `phys` is the frame backing the 8-byte-aligned slot.
        let slot = unsafe { *narf_memory::PhysAddr::new(phys).kernel_ptr::<u64>() };
        Ok(Outcome::Applied { bias, slot })
    };

    match run(native) {
        Err(e) => return TestResult::Fail(e),
        Ok(Outcome::Refused) => return TestResult::Fail("native RELATIVE type was rejected"),
        // RELATIVE is B + A: the load bias plus the addend, applied once.
        Ok(Outcome::Applied { bias, slot }) if slot != bias.wrapping_add(ADDEND) => {
            return TestResult::Fail("RELATIVE slot is not bias + addend");
        }
        Ok(Outcome::Applied { .. }) => {}
    }

    match run(foreign) {
        Err(e) => TestResult::Fail(e),
        Ok(Outcome::Refused) => TestResult::Pass,
        Ok(Outcome::Applied { .. }) => TestResult::Fail("foreign-arch RELATIVE type was accepted"),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "userspace",
    smoke_userspace_relative_reloc_uses_native_type_code
);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_tls_block_sits_where_relocations_say() -> TestResult {
    // The TLS variant contract, asserted on both arches from one test.
    //
    // A thread-local at template offset `s` is reached as
    // `tp + block_displacement_from_tp(template) + s`, and TWO independent
    // pieces of the kernel have to agree on that displacement:
    // `tls::stage_tls`, which physically copies the template image, and the
    // loader's TPREL relocation arm, which tells the binary where to look.
    // This test pins them to each other by reading the staged bytes back
    // through the displacement the relocation would use.
    //
    // The sign is the variant: NEGATIVE on x86_64 (variant II — block below
    // the thread pointer, `mov fs:[-n]`) and POSITIVE on aarch64 (variant I —
    // block above the ABI-reserved TCB words). aarch64 staged nothing at all
    // before this: `process.rs` left `fs_base` None off x86_64, so a fresh
    // image entered EL0 with `tpidr_el0 == 0`.
    use crate::load_user_process_with;

    // A recognisable initial image, one byte per position.
    const TLS_BYTES: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    const TLS_FOFF: u64 = 0x1000;
    const TLS_ALIGN: u64 = 8;

    let mut b = alloc::vec![0u8; 0x2000];
    b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&0x1111u64.to_le_bytes()); // e_entry
    b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&2u16.to_le_bytes()); // PT_LOAD + PT_TLS

    // Phdr 0 — PT_LOAD (R|X) so the image has a loadable segment.
    let mut ph = 64usize;
    b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes());
    b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes());
    b[ph + 0x08..ph + 0x10].copy_from_slice(&TLS_FOFF.to_le_bytes());
    b[ph + 0x10..ph + 0x18].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph + 0x18..ph + 0x20].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());

    // Phdr 1 — PT_TLS naming the 8 initial bytes at file offset TLS_FOFF.
    ph = 64 + 56;
    b[ph..ph + 0x04].copy_from_slice(&7u32.to_le_bytes()); // PT_TLS
    b[ph + 0x04..ph + 0x08].copy_from_slice(&4u32.to_le_bytes()); // PF_R
    b[ph + 0x08..ph + 0x10].copy_from_slice(&TLS_FOFF.to_le_bytes());
    b[ph + 0x10..ph + 0x18].copy_from_slice(&0x2000u64.to_le_bytes()); // p_vaddr
    b[ph + 0x18..ph + 0x20].copy_from_slice(&0x2000u64.to_le_bytes());
    b[ph + 0x20..ph + 0x28].copy_from_slice(&(TLS_BYTES.len() as u64).to_le_bytes()); // filesz
    b[ph + 0x28..ph + 0x30].copy_from_slice(&(TLS_BYTES.len() as u64).to_le_bytes()); // memsz
    b[ph + 0x30..ph + 0x38].copy_from_slice(&TLS_ALIGN.to_le_bytes());
    b[TLS_FOFF as usize..TLS_FOFF as usize + TLS_BYTES.len()].copy_from_slice(&TLS_BYTES);

    let image = match crate::parse_elf(&b) {
        Ok(i) => i,
        Err(_) => return TestResult::Fail("parse_elf failed"),
    };
    let template = match image.tls.as_ref() {
        Some(t) => t.clone(),
        None => return TestResult::Fail("PT_TLS was not parsed"),
    };
    let disp = match crate::tls::block_displacement_from_tp(&template) {
        Some(d) => d,
        None => return TestResult::Fail("block displacement overflowed"),
    };

    // Pin the displacement's VALUE from the ABI, not from the function under
    // test. Both the staging and the byte-check below go through
    // `block_displacement_from_tp`, so a displacement that is wrong but
    // *consistently* wrong would still round-trip — only an independent
    // expectation catches that.
    //
    //   variant II (x86_64): block below tp, so -align_up(mem_size, align)
    //                       = -align_up(8, 8) = -8
    //   variant I (aarch64): block above tp past the two reserved TCB words,
    //                       rounded to align: +align_up(16, 8) = +16
    const TCB_RESERVE_WORDS: i64 = 16;
    let want_disp: i64 = if cfg!(target_arch = "x86_64") {
        -(TLS_BYTES.len() as i64)
    } else {
        TCB_RESERVE_WORDS
    };
    if disp != want_disp {
        return TestResult::Fail("block displacement is not the ABI value for this variant");
    }

    // SAFETY: the harness keeps the kernel direct map live and the frame
    // allocator initialised — the loader's `# Safety` contract.
    let proc = match unsafe { load_user_process_with(&b, &["x"], &[], &[]) } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("load_user_process_with failed"),
    };
    let tp = match proc.fs_base {
        Some(tp) => tp,
        None => return TestResult::Fail("loader staged no thread pointer"),
    };
    if tp & (TLS_ALIGN - 1) != 0 {
        return TestResult::Fail("thread pointer is not template-aligned");
    }

    // Read the initial image back through the displacement a TPREL relocation
    // would hand the binary. If staging and the relocation formula disagree,
    // these bytes are not the ones we put in the ELF.
    let block = tp.wrapping_add(disp as u64);
    for (i, want) in TLS_BYTES.iter().enumerate() {
        let va = block.wrapping_add(i as u64);
        let phys = match user_phys_of(proc.address_space.root, va) {
            Some(p) => p,
            None => return TestResult::Fail("TLS block byte is not mapped"),
        };
        // SAFETY: `phys` is the frame backing this staged TLS byte.
        let got = unsafe { *narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>() };
        if got != *want {
            return TestResult::Fail("TLS initial image is not at tp + displacement");
        }
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "userspace",
    smoke_userspace_tls_block_sits_where_relocations_say
);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_exec_load_cost_bench() -> TestResult {
    // A MEASUREMENT, not an assertion.
    //
    // Exec today reads the whole binary into a `Vec` and then copies every
    // PT_LOAD page into freshly allocated frames, so its cost scales with file
    // size whether or not the process touches those pages. Demand paging
    // changes exactly two observable quantities — how long a load takes, and
    // how much memory it leaves resident — and nothing in the suite measured
    // either, so there was no way to tell a win from a regression.
    //
    // `stress-bench` cannot serve here: its own rootfs script notes that
    // "stress-ng workers fork() in-process (they don't re-exec the binary), so
    // they sidestep the busybox same-binary-exec bug" — it deliberately avoids
    // exec, and its Alpine rootfs is a build-time artifact this tree does not
    // carry.
    //
    // The numbers are printed rather than asserted so this cannot flake; the
    // only assertion is that the loads succeeded and left the text resident,
    // which is what makes the resident figure meaningful.
    use crate::load_user_process_with;

    // 1 MiB of text: large enough that per-page work dominates the fixed
    // per-exec cost, small enough that eight iterations stay well inside the
    // frame budget the other loader smokes already use.
    const TEXT_PAGES: u64 = 256;
    const TEXT_BYTES: u64 = TEXT_PAGES * 4096;
    const ITERS: u64 = 8;
    const SEG_FOFF: u64 = 0x1000;

    let mut b = alloc::vec![0u8; (SEG_FOFF + TEXT_BYTES) as usize];
    b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&(SEG_FOFF + 0x111).to_le_bytes()); // e_entry
    b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
    // One R|X PT_LOAD, page-aligned and congruent, no BSS tail — the shape a
    // real text segment has apart from its partial last page.
    let ph = 64usize;
    b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
    b[ph + 0x08..ph + 0x10].copy_from_slice(&SEG_FOFF.to_le_bytes());
    b[ph + 0x10..ph + 0x18].copy_from_slice(&SEG_FOFF.to_le_bytes()); // p_vaddr
    b[ph + 0x18..ph + 0x20].copy_from_slice(&SEG_FOFF.to_le_bytes());
    b[ph + 0x20..ph + 0x28].copy_from_slice(&TEXT_BYTES.to_le_bytes()); // filesz
    b[ph + 0x28..ph + 0x30].copy_from_slice(&TEXT_BYTES.to_le_bytes()); // memsz
    b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());

    let mut resident = 0u64; // resident PAGES, not bytes
    let start = narf_time::now_cycles();
    for _ in 0..ITERS {
        // SAFETY: the harness keeps the kernel direct map live and the frame
        // allocator initialised — the loader's `# Safety` contract.
        let proc = match unsafe { load_user_process_with(&b, &["x"], &[], &[]) } {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("bench load failed"),
        };
        // `mapped_bytes` is the VIRTUAL figure — its own doc notes that lazy
        // slots "contribute virtual bytes but not resident pages", so it counts
        // the 8 MiB reserved stack VA and would not move when text becomes
        // demand-paged. `resident_pages` is the one that measures backing.
        resident = proc.address_space.memory_stats().resident_pages;
        // Give the pid and the address space back before the next iteration.
        // Dropping `proc` alone left the user-PML4 live count raised, which a
        // LATER smoke (`..._execve_divergence_frees_address_space`) checks
        // against a baseline — so an unreleased benchmark broke a test that has
        // nothing to do with it. A measurement must not perturb the suite it
        // runs inside.
        let pid = proc.pid;
        drop(proc);
        crate::release_pid(pid);
    }
    let cycles = narf_time::now_cycles().wrapping_sub(start);

    {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "BENCH exec-load: text_pages={} iters={} cycles_per_load={} resident_pages_per_proc={}",
            TEXT_PAGES,
            ITERS,
            cycles / ITERS,
            resident
        );
    }

    // The text must actually be resident for the resident figure to mean
    // anything — an eager loader maps every file page up front. When this path
    // becomes demand-paged the expectation inverts, and that inversion is the
    // result being measured, so the bound is stated as "at least the text" and
    // will be revisited deliberately rather than silently.
    if resident < TEXT_PAGES {
        return TestResult::Fail("bench: text was not resident after an eager load");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("userspace", smoke_userspace_exec_load_cost_bench);

// ── execve smokes ───────────────────────────────────────────────
//
// `sys_execve` (Syscall::Execve = 179) replaces the current process
// image. Full end-to-end requires a polling user-task ctx (so the
// EXECVE longjmp + ExecRequest pickup can fire); the no-ctx path
// returns -ENOSYS after the load completes, which is exactly
// what we need to validate the load-side without entering ring 3.

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_execve_rejects_short_elf() -> TestResult {
    // execve(2) takes (path, argv, envp) on the Linux ABI: arg0 is the pathname
    // pointer. A non-null but unmapped/invalid pointer faults in copy_user_cstr
    // → EFAULT, before argv is even looked at.
    crate::syscall::__test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: 0xDEAD_BEEFu64, // any non-null pointer
            arg1: 32,             // < 64 — too short
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Execve.raw(), &mut ctx);
    let r = match ctx.ret {
        Some(r) => r,
        None => return TestResult::Fail("no return"),
    };
    if r != errno_ret(EFAULT) {
        return TestResult::Fail("bad execve pathname pointer should return -EFAULT");
    }
    crate::syscall::__test_clear_global();
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_execve_rejects_short_elf);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_execve_loads_elf_then_bails_without_user_ctx() -> TestResult {
    // End-to-end the load side via the Linux ABI: stage a valid minimal ELF
    // in a MemFs and execve its PATH (not an inline pointer — execve takes
    // (path, argv, envp)). The handler resolves + reads the file, runs
    // `load_user_process_with` to completion, updates /proc/[pid]/{argv,comm},
    // then discovers there's no active user-task ctx (kernel-test stub) and
    // bails with -ENOSYS. Confirms resolve→read→load→publish on clean input.
    // (Reaching that bail — not -ENOENT — proves the path resolved and the
    // image actually loaded.)
    //
    // The bail used to be `invalid_op()`, whose `value` is 0, and 0 from
    // execve means the exec succeeded: the caller carries on as the new
    // program from inside the old one. -ENOSYS is a value no caller can
    // mistake for success, and it is still a distinct enough signal to keep
    // serving as this fixture's "got all the way to the bail" marker.
    crate::syscall::__test_clear_global();
    // The path pointer is a kernel test address; opt into accepting it so
    // execve reaches the load+bail instead of the EFAULT user-pointer guard.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    let elf = build_minimal_elf_for_execve();
    let mount = {
        use narf_filesystem::{bootstrap_mount_authority, registry, MemFs};
        let auth = bootstrap_mount_authority();
        registry()
            .mount(
                &auth,
                "/execve-load",
                MemFs::with_programs("execve-load", &[("init", elf.as_slice())]),
            )
            .ok()
    };

    let path = b"/execve-load/init\0";
    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: 0, // argv = NULL → empty (POSIX)
            arg2: 0, // envp = NULL → empty
            arg3: 0,
            arg4: 0,
            arg5: 0,
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Execve.raw(), &mut ctx);
    let r = ctx.ret;
    if let Some(h) = &mount {
        let _ = narf_filesystem::registry().unmount(h, "/execve-load");
    }
    crate::syscall::__test_clear_global();
    // load completed but no user ctx → bail with -ENOSYS.
    match r {
        Some(r) if r == errno_ret(ENOSYS) => TestResult::Pass,
        Some(r) if r.value == 0 => {
            TestResult::Fail("execve reported success after bailing for lack of a user ctx")
        }
        _ => TestResult::Fail("expected the -ENOSYS fallback after load when no user ctx"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace",
    smoke_userspace_execve_loads_elf_then_bails_without_user_ctx
);

/// The Codex launcher uses two absolute links beneath a separately mounted
/// /home. Stat/open already cross the mount boundary; exec must follow the
/// same namespace walk instead of treating link text as filesystem-relative.
#[cfg(target_arch = "x86_64")]
fn smoke_userspace_execve_absolute_links_cross_mounts() -> TestResult {
    use narf_filesystem::{bootstrap_mount_authority, registry, FsInstance, MemFs};
    let _kbuf = crate::handlers::kernel_buffers_guard();
    crate::syscall::__test_clear_global();
    let mut table = SyscallTable::new();
    install_core_syscalls(&mut table);
    install_global(table);
    let auth = bootstrap_mount_authority();
    let links = MemFs::new("execve-links");
    let root = links.root();
    let result = (|| {
        for (name, target) in [
            ("current", "/execve-real"),
            ("launcher", "/execve-links/current/prog"),
        ] {
            if !matches!(
                crate::handlers::poll_blocking(root.symlink(name, target)),
                Some(Ok(_))
            ) {
                return TestResult::Fail("cannot stage execve launcher links");
            }
        }
        let elf = build_minimal_elf_for_execve();
        let executable = MemFs::with_programs("execve-real", &[("prog", &elf)]);
        let target_mount = match registry().mount(&auth, "/execve-real", executable) {
            Ok(handle) => handle,
            Err(_) => return TestResult::Fail("cannot mount execve target"),
        };
        let link_mount = match registry().mount(&auth, "/execve-links", links) {
            Ok(handle) => handle,
            Err(_) => {
                let _ = registry().unmount(&target_mount, "/execve-real");
                return TestResult::Fail("cannot mount execve links");
            }
        };
        let result = (|| {
            // ENOSYS is the existing handler fixture's post-load bail: it
            // proves that lookup and ELF loading succeeded without entering
            // ring 3. Mount policy belongs to the resolved target file.
            for (link_flags, target_flags, expected) in [
                (0, 0, ENOSYS),
                (0, narf_filesystem::mnt_flags::NOEXEC, EACCES),
                (narf_filesystem::mnt_flags::NOEXEC, 0, ENOSYS),
            ] {
                if !registry().set_flags_at("/execve-links", link_flags)
                    || !registry().set_flags_at("/execve-real", target_flags)
                {
                    return TestResult::Fail("cannot set execve mount flags");
                }
                let path = b"/execve-links/launcher\0";
                let mut ctx = StubCtx {
                    args: SyscallArgs {
                        arg0: path.as_ptr() as u64,
                        arg1: 0,
                        arg2: 0,
                        arg3: 0,
                        arg4: 0,
                        arg5: 0,
                    },
                    ret: None,
                };
                kernel_syscall_entry(Syscall::Execve.raw(), &mut ctx);
                if ctx.ret != Some(errno_ret(expected)) {
                    return TestResult::Fail(
                        "execve absolute-link lookup or target noexec policy failed",
                    );
                }
            }
            TestResult::Pass
        })();
        let _ = registry().unmount(&link_mount, "/execve-links");
        let _ = registry().unmount(&target_mount, "/execve-real");
        result
    })();
    crate::syscall::__test_clear_global();
    result
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace",
    smoke_userspace_execve_absolute_links_cross_mounts
);

/// `load_elf_binary` opens `PT_INTERP` with `open_exec`, the same
/// LOOKUP_FOLLOW walk as any open from the task's root: an absolute symlink
/// on the way restarts at that root and crosses into whatever is mounted
/// below it. bubblewrap builds exactly that root for glycin's image loaders
/// (`--ro-bind /usr /usr --symlink /usr/lib /lib64`): `/lib64` is an
/// absolute link on the sandbox's own filesystem and `/usr` is another
/// mount, so `/lib64/ld-linux-x86-64.so.2` names a file in a different
/// filesystem from the link. The interpreter has to load from there.
#[cfg(target_arch = "x86_64")]
fn smoke_userspace_execve_interp_through_absolute_link_in_root() -> TestResult {
    // ENOSYS is the fixture's bail after a complete load (no user context to
    // return into); ENOENT is the interpreter lookup failing.
    match execve_in_lib64_link_root(0, 0o755) {
        Ok(ret) if ret == Some(errno_ret(ENOSYS)) => TestResult::Pass,
        Ok(ret) if ret == Some(errno_ret(ENOENT)) => {
            TestResult::Fail("PT_INTERP via /lib64 -> /usr/lib missed the task root")
        }
        Ok(_) => TestResult::Fail("execve of the sandboxed dynamic program did not load"),
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace/exec-interp",
    smoke_userspace_execve_interp_through_absolute_link_in_root
);

/// `open_exec` refuses an interpreter on a noexec mount as it refuses the
/// image: `do_open_execat`'s `path_noexec` is -EACCES, and
/// `load_elf_binary` returns it from the execve.
#[cfg(target_arch = "x86_64")]
fn smoke_userspace_execve_interp_on_a_noexec_mount_is_eacces() -> TestResult {
    match execve_in_lib64_link_root(narf_filesystem::mnt_flags::NOEXEC, 0o755) {
        Ok(ret) if ret == Some(errno_ret(EACCES)) => TestResult::Pass,
        Ok(_) => TestResult::Fail("an interpreter on a noexec mount was not refused with EACCES"),
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace/exec-interp-noexec",
    smoke_userspace_execve_interp_on_a_noexec_mount_is_eacces
);

/// `open_exec` wants the execute permission for the interpreter as for the
/// image. Without an x bit nobody has it, root included.
#[cfg(target_arch = "x86_64")]
fn smoke_userspace_execve_interp_without_an_x_bit_is_eacces() -> TestResult {
    match execve_in_lib64_link_root(0, 0o644) {
        Ok(ret) if ret == Some(errno_ret(EACCES)) => TestResult::Pass,
        Ok(_) => TestResult::Fail("an interpreter without an x bit was not refused with EACCES"),
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace/exec-interp",
    smoke_userspace_execve_interp_without_an_x_bit_is_eacces
);

/// Build the glycin-shaped sandbox root — `prog` (PT_INTERP
/// `/lib64/ld-narf-interp.so`) and `lib64 -> /usr/lib` on one filesystem, the
/// interpreter with `perms` on a second mounted at its `usr` with `usr_flags` —
/// root the task there and `execve("/prog")`. Returns what the execve returned.
#[cfg(target_arch = "x86_64")]
fn execve_in_lib64_link_root(
    usr_flags: u64,
    perms: u16,
) -> Result<Option<SyscallReturn>, &'static str> {
    use narf_filesystem::{bootstrap_mount_authority, registry, FsInstance, MemFs};
    const ROOT: &str = "/execve-interp-root";
    const USR: &str = "/execve-interp-root/usr";
    // A one-page interpreter: ET_EXEC with a low entry, loaded at the
    // interpreter bias like the registered `ld-narf` of the loader smoke.
    fn interp_elf() -> alloc::vec::Vec<u8> {
        const CODE_VA: u64 = 0x1000;
        const ENTRY: u64 = 0x1234;
        let mut b = alloc::vec![0u8; 0x2000];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        b[0x12..0x14].copy_from_slice(&0x3Eu16.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&ENTRY.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
        let ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
        b[ph + 0x08..ph + 0x10].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&CODE_VA.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&CODE_VA.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
        b
    }

    let _kbuf = crate::handlers::kernel_buffers_guard();
    crate::syscall::__test_clear_global();
    crate::interp::__test_clear_interpreters();
    let mut table = SyscallTable::new();
    install_core_syscalls(&mut table);
    install_global(table);
    let auth = bootstrap_mount_authority();

    // The sandbox root: the dynamic program, `lib64 -> /usr/lib`, and the
    // `usr` directory the /usr mount covers. /usr holds the interpreter.
    let prog = build_pt_interp_elf("/lib64/ld-narf-interp.so");
    let sandbox = MemFs::with_programs("execve-interp-root", &[("prog", &prog)]);
    let usr = MemFs::new("execve-interp-usr");
    let staged = (|| {
        let root = sandbox.root();
        if !matches!(
            crate::handlers::poll_blocking(root.symlink("lib64", "/usr/lib")),
            Some(Ok(_))
        ) || !matches!(
            crate::handlers::poll_blocking(root.mkdir("usr")),
            Some(Ok(_))
        ) {
            return Err("cannot stage the sandbox root");
        }
        let usr_root = usr.root();
        let lib = match crate::handlers::poll_blocking(usr_root.mkdir("lib")) {
            Some(Ok(dir)) => dir,
            _ => return Err("cannot stage /usr/lib"),
        };
        let file = match crate::handlers::poll_blocking(lib.create("ld-narf-interp.so")) {
            Some(Ok(file)) => file,
            _ => return Err("cannot create the interpreter"),
        };
        let bytes = interp_elf();
        match crate::handlers::poll_blocking(file.write(0, &bytes)) {
            Some(Ok(n)) if n == bytes.len() => {}
            _ => return Err("cannot write the interpreter"),
        }
        match crate::handlers::poll_blocking(file.set_perms(perms)) {
            Some(Ok(())) => Ok(()),
            _ => Err("cannot set the interpreter's mode"),
        }
    })();
    if let Err(why) = staged {
        crate::syscall::__test_clear_global();
        return Err(why);
    }
    let root_mount = match registry().mount(&auth, ROOT, sandbox) {
        Ok(handle) => handle,
        Err(_) => {
            crate::syscall::__test_clear_global();
            return Err("cannot mount the sandbox root");
        }
    };
    let usr_mount = match registry().mount(&auth, USR, usr) {
        Ok(handle) => handle,
        Err(_) => {
            let _ = registry().unmount(&root_mount, ROOT);
            crate::syscall::__test_clear_global();
            return Err("cannot mount the sandbox /usr");
        }
    };
    if usr_flags != 0 && !registry().set_flags_at(USR, usr_flags) {
        let _ = registry().unmount(&usr_mount, USR);
        let _ = registry().unmount(&root_mount, ROOT);
        crate::syscall::__test_clear_global();
        return Err("cannot set the sandbox /usr mount flags");
    }

    let task = crate::handlers::current_task_id();
    let result = if crate::handlers::install_root_dir(task, ROOT) {
        let path = b"/prog\0";
        let mut ctx = StubCtx {
            args: SyscallArgs {
                arg0: path.as_ptr() as u64,
                arg1: 0,
                arg2: 0,
                arg3: 0,
                arg4: 0,
                arg5: 0,
            },
            ret: None,
        };
        kernel_syscall_entry(Syscall::Execve.raw(), &mut ctx);
        Ok(ctx.ret)
    } else {
        Err("cannot install the sandbox root")
    };
    crate::handlers::__test_root_dir_reset();
    let _ = registry().unmount(&usr_mount, USR);
    let _ = registry().unmount(&root_mount, ROOT);
    crate::syscall::__test_clear_global();
    result
}

/// Byte-built ET_EXEC for the execve page-in smokes (#740): one PT_LOAD
/// R|X, file offset 0x1000 → vaddr 0x80_0000_1000, entry +0x111. The
/// header DECLARES `declared_pages` of filesz/memsz; the byte vector
/// carries only `present_pages` of segment content, so
/// `present < declared` builds a truncated image.
#[cfg(target_arch = "x86_64")]
fn build_execve_elf(declared_pages: u64, present_pages: usize) -> alloc::vec::Vec<u8> {
    let mut b = alloc::vec![0u8; 0x1000 + present_pages * 0x1000];
    b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // e_type ET_EXEC
    b[0x12..0x14].copy_from_slice(&0x3Eu16.to_le_bytes()); // e_machine x86_64
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // e_version
    b[0x18..0x20].copy_from_slice(&0x0000_0080_0000_1111u64.to_le_bytes()); // e_entry
    b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    let ph = 64usize;
    b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
    b[ph + 0x08..ph + 0x10].copy_from_slice(&0x1000u64.to_le_bytes()); // p_offset
    b[ph + 0x10..ph + 0x18].copy_from_slice(&0x0000_0080_0000_1000u64.to_le_bytes()); // p_vaddr
    b[ph + 0x18..ph + 0x20].copy_from_slice(&0x0000_0080_0000_1000u64.to_le_bytes()); // p_paddr
    b[ph + 0x20..ph + 0x28].copy_from_slice(&(declared_pages * 0x1000).to_le_bytes()); // p_filesz
    b[ph + 0x28..ph + 0x30].copy_from_slice(&(declared_pages * 0x1000).to_le_bytes()); // p_memsz
    b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align
    b
}

/// Stage `elf` in a fresh MemFs mount and execve its path through the
/// real handler, returning the syscall's raw return value.
#[cfg(target_arch = "x86_64")]
fn execve_staged(mount_point: &'static str, elf: &[u8]) -> Option<crate::syscall::SyscallReturn> {
    use narf_filesystem::{bootstrap_mount_authority, registry, MemFs};
    let auth = bootstrap_mount_authority();
    let mount = registry()
        .mount(
            &auth,
            mount_point,
            MemFs::with_programs(mount_point, &[("init", elf)]),
        )
        .ok();
    let path = alloc::format!("{mount_point}/init\0");
    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: 0, // argv = NULL → empty (POSIX)
            arg2: 0, // envp = NULL → empty
            arg3: 0,
            arg4: 0,
            arg5: 0,
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Execve.raw(), &mut ctx);
    if let Some(h) = &mount {
        let _ = narf_filesystem::registry().unmount(h, mount_point);
    }
    ctx.ret
}

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_execve_demand_image_loads_and_bails() -> TestResult {
    // The handler-level half of demand-paged exec: a 32-page image is over the
    // loader's demand floor, so the execve handler's load demand-pages
    // it and the image's pages fault in on first touch after entry, with
    // no eager page-in inside execve. In
    // the kernel-test harness there is no user ctx, so — exactly like
    // the minimal-ELF smoke above — success is the -ENOSYS bail AFTER
    // the load. The demand behaviour itself is proven
    // in `abi_execve_pagein_tests`, which drives the same load through
    // `ExecSource::File` directly.
    crate::syscall::__test_clear_global();
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    let elf = build_execve_elf(32, 32);
    let r = execve_staged("/execve-pagein", &elf);
    crate::syscall::__test_clear_global();
    match r {
        Some(r) if r == errno_ret(ENOSYS) => TestResult::Pass,
        _ => TestResult::Fail("expected the -ENOSYS bail after a demand-sized load"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace",
    smoke_userspace_execve_demand_image_loads_and_bails
);

/// An `ET_EXEC` image of one R|X page at `vaddr`, after an empty `PT_LOAD` at
/// address 0.
fn one_page_exec_at(vaddr: u64) -> alloc::vec::Vec<u8> {
    let mut b = alloc::vec![0u8; 0x2000];
    b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&(vaddr + 0x100).to_le_bytes()); // e_entry
    b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
    for (index, at, size) in [(0usize, 0u64, 0u64), (1, vaddr, 0x1000)] {
        let ph = 64 + index * 56;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // R|X
        b[ph + 0x08..ph + 0x10].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&at.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&at.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&size.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&size.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
    }
    b
}

/// `elf_map` goes through `security_mmap_addr` like `mmap(2)`: a segment below
/// `mmap_min_addr` is refused, one at it or at the usual 0x400000 loads, and an
/// empty segment maps nothing wherever it says it lies.
fn smoke_userspace_load_elf_respects_mmap_min_addr() -> TestResult {
    use crate::{load_elf_bytes, LoadBytesError};
    use narf_memory::{AddressSpace, VirtAddr};

    const FLOOR: u64 = AddressSpace::USER_FIXED_FLOOR;
    for low in [0, 0x1000, FLOOR - 0x1000] {
        // SAFETY: the kernel-test harness supplies the loader's identity-map
        // and initialized-frame-allocator preconditions.
        match unsafe { load_elf_bytes(&one_page_exec_at(low)) } {
            Err(LoadBytesError::BelowMmapMinAddr) => {}
            Err(_) => return TestResult::Fail("a low segment failed for another reason"),
            Ok(_) => return TestResult::Fail("a segment below mmap_min_addr was loaded"),
        }
    }
    for vaddr in [FLOOR, 0x40_0000] {
        // SAFETY: as above.
        let Ok((space, _, _)) = (unsafe { load_elf_bytes(&one_page_exec_at(vaddr)) }) else {
            return TestResult::Fail("a segment at or above mmap_min_addr was refused");
        };
        if space.lookup(VirtAddr::new(vaddr)).is_none() {
            return TestResult::Fail("the image's segment was not mapped");
        }
        if space.region_count() != 1 {
            return TestResult::Fail("an empty segment was mapped");
        }
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_load_elf_respects_mmap_min_addr);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_execve_below_mmap_min_addr_eperm() -> TestResult {
    crate::syscall::__test_clear_global();
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    let r = execve_staged("/execve-low", &one_page_exec_at(0));
    crate::syscall::__test_clear_global();
    match r {
        Some(r) if r == errno_ret(EPERM) => TestResult::Pass,
        _ => TestResult::Fail("execve of a segment below mmap_min_addr was not -EPERM"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace",
    smoke_userspace_execve_below_mmap_min_addr_eperm
);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_execve_truncated_eager_elf_enoexec() -> TestResult {
    // Exec-semantics regression: an 8-page segment is below the
    // demand floor and loads EAGERLY, so truncating it (4 of 8 pages
    // present) must keep failing execve synchronously with -ENOEXEC —
    // the answer it gave before demand paging existed. The
    // loader-level twin (same fixture shape, error-variant assertion)
    // is `smoke_execve_pagein_truncated_eager_fails_load`.
    crate::syscall::__test_clear_global();
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    let elf = build_execve_elf(8, 4);
    let r = execve_staged("/execve-trunc", &elf);
    crate::syscall::__test_clear_global();
    match r {
        Some(r) if r == errno_ret(ENOEXEC) => TestResult::Pass,
        _ => TestResult::Fail("expected -ENOEXEC for a truncated eager image"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace",
    smoke_userspace_execve_truncated_eager_elf_enoexec
);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_execve_rejects_inline_elf_pointer() -> TestResult {
    // Legacy-ABI guard. execve was (elf_ptr, elf_len); it is now Linux
    // (path, argv, envp). Passing the ELF *bytes* as arg0 means the handler
    // reads the ELF magic as a path string ("\x7fELF…", not absolute), which
    // cannot resolve — so execve must REJECT it, never silently load the
    // inline image as if the old ABI were still in effect.
    crate::syscall::__test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    let elf = build_minimal_elf_for_execve();
    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: elf.as_ptr() as u64,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Execve.raw(), &mut ctx);
    let r = match ctx.ret {
        Some(r) => r,
        None => return TestResult::Fail("no return"),
    };
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK || (r.value as i64) < 0 {
        TestResult::Pass
    } else {
        TestResult::Fail("execve must reject the ELF bytes passed as a path (legacy ABI)")
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace",
    smoke_userspace_execve_rejects_inline_elf_pointer
);

// ── Wave-67 — PID + mount namespaces ───────────────────────────────

/// CLONE_NEWPID via the namespace module directly: the task gets
/// bound as inner pid 1, and `self_inner_pid` returns 1 even though
/// the outer pid is whatever the root pool minted.
#[cfg(feature = "container")]
fn smoke_unshare_pid_ns_sees_self_as_pid_one() -> TestResult {
    crate::pid_ns::__test_reset();
    let fake_task: u64 = 0xABCD_1234;
    let fake_outer: u64 = 4242;
    let ns = crate::pid_ns::unshare_pid_ns(fake_task, fake_outer);
    if ns.outer_to_inner(fake_outer) != Some(1) {
        return TestResult::Fail("first bind should be inner pid 1");
    }
    if crate::pid_ns::self_inner_pid(fake_task, fake_outer) != 1 {
        return TestResult::Fail("self_inner_pid != 1 after unshare");
    }
    // Outer pid still resolvable for kernel-side delivery.
    if ns.inner_to_outer(1) != Some(fake_outer) {
        return TestResult::Fail("inner→outer translation broken");
    }
    crate::pid_ns::__test_reset();
    TestResult::Pass
}
#[cfg(feature = "container")]
kernel_test_in!("userspace", smoke_unshare_pid_ns_sees_self_as_pid_one);

// ── execve leak regression tests ─────────────────────────────────────
//
// Root causes pinned here (found via the Fedora-KDE 5-minute kernel-heap
// OOM: "memory allocation of N bytes failed" under fork+exec churn):
//
//   1. `load_user_process_with` minted a fresh pid for EVERY load — but
//      execve replaces an image inside an existing process, so the minted
//      pid was discarded and never released: one pid-pool entry leaked
//      per exec.
//   2. The execve commit paths DIVERGE (own-stack `enter_user_mode_at_top`
//      inline; longjmp-model via the EXECVE hook). Divergence abandons the
//      syscall frames, so destructors of live locals never run — the new
//      image's `UserProcess` (including a strong `Arc<AddressSpace>` that
//      kept the whole post-exec AS alive FOREVER, surviving process exit),
//      the ELF buffer, and the argv/envp copies all leaked per exec.

/// Net pids currently allocated in the root pid namespace.
#[cfg(target_arch = "x86_64")]
fn net_allocated_pids() -> u64 {
    crate::pid_pool_in_use_count() as u64
}

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_execve_does_not_leak_pid() -> TestResult {
    // Drive the real execve handler over a valid staged ELF (same fixture
    // as smoke_userspace_execve_loads_elf_then_bails_without_user_ctx: the
    // load completes, then the handler bails for want of a user ctx). The
    // pid pool must be EXACTLY as it was: exec replaces an image, it does
    // not create a process. Pre-fix the loader minted (and leaked) one pid
    // per exec — under a desktop boot's service churn that marched the pool
    // toward PID_MAX exhaustion.
    //
    // The path pointer below is a kernel address; scope the kernel-buffer
    // opt-in so the copy-in validators accept it and the handler really
    // reaches the loader (without it the path copy can bail first and the
    // pid assertion would vacuously pass).
    let _kbuf = crate::handlers::kernel_buffers_guard();
    crate::syscall::__test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    let elf = build_minimal_elf_for_execve();
    let mount = {
        use narf_filesystem::{bootstrap_mount_authority, registry, MemFs};
        let auth = bootstrap_mount_authority();
        registry()
            .mount(
                &auth,
                "/execve-pid-leak",
                MemFs::with_programs("execve-pid-leak", &[("init", elf.as_slice())]),
            )
            .ok()
    };

    let before = net_allocated_pids();

    let path = b"/execve-pid-leak/init\0";
    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Execve.raw(), &mut ctx);
    let after = net_allocated_pids();

    if let Some(h) = &mount {
        let _ = narf_filesystem::registry().unmount(h, "/execve-pid-leak");
    }
    crate::syscall::__test_clear_global();

    if ctx.ret != Some(errno_ret(ENOSYS)) {
        return TestResult::Fail("execve fixture drifted: expected the no-user-ctx bail");
    }
    if after != before {
        return TestResult::Fail("execve leaked a pid (net allocated pids changed across exec)");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_execve_does_not_leak_pid);

#[cfg(target_arch = "x86_64")]
struct ExecJmpCell(core::cell::UnsafeCell<narf_scheduler::JmpBuf>);
#[cfg(target_arch = "x86_64")]
// SAFETY: written by exactly one test, single-threaded kernel-test runner.
unsafe impl Sync for ExecJmpCell {}
#[cfg(target_arch = "x86_64")]
static EXEC_LEAK_JMP: ExecJmpCell =
    ExecJmpCell(core::cell::UnsafeCell::new(narf_scheduler::JmpBuf {
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
        rsp: 0,
        rip: 0,
    }));

/// Stand-in for the production execve hook: longjmp straight back into
/// the test, abandoning the execve syscall frames exactly the way the
/// real hook abandons them into the polling routine.
#[cfg(target_arch = "x86_64")]
unsafe fn exec_leak_test_hook(_uctx: *mut crate::user_task::UserTaskCtx) -> ! {
    // SAFETY: the jmp buf was filled by the setjmp in the test body below,
    // whose frame is still live (it is waiting for this longjmp).
    unsafe { narf_scheduler::longjmp(EXEC_LEAK_JMP.0.get(), 1) }
}

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_execve_divergence_frees_address_space() -> TestResult {
    // The execve commit path never returns to its caller — it longjmps (or
    // iretqs) away, abandoning the syscall frames, so anything still owned
    // by a local at that point leaks forever. This test runs the REAL
    // handler with a longjmp hook (production shape) and then checks the
    // one observable that matters: after the staged ExecRequest is consumed
    // and dropped, the freshly-loaded address space must be GONE — live
    // user-PML4 count back at baseline. Pre-fix the abandoned frame held a
    // strong Arc<AddressSpace> (inside the leaked UserProcess), so every
    // exec left one dead AS (PML4 tree + every mapped frame) behind — the
    // Fedora-KDE 5-minute kernel-heap OOM.
    use crate::user_task::{clear_current, install_current, UserTaskCtx};

    fn exec_leak_task_lookup() -> u64 {
        crate::PID_MAX - 200
    }
    struct TaskLookupReset;
    impl Drop for TaskLookupReset {
        fn drop(&mut self) {
            crate::handlers::__test_reset_task_id_lookup();
        }
    }
    let _task_lookup_reset = TaskLookupReset;
    crate::install_task_id_lookup(exec_leak_task_lookup);

    // The path pointer below is a kernel address; with a user ctx installed
    // the copy-in validators enforce the user half, so scope the kernel-
    // buffer opt-in the way every syscall-driving e2e fixture does.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    crate::syscall::__test_clear_global();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    let elf = build_minimal_elf_for_execve();
    let mount = {
        use narf_filesystem::{bootstrap_mount_authority, registry, MemFs};
        let auth = bootstrap_mount_authority();
        registry()
            .mount(
                &auth,
                "/execve-as-leak",
                MemFs::with_programs("execve-as-leak", &[("init", elf.as_slice())]),
            )
            .ok()
    };

    // A live user ctx (so execve reaches the hook) + the longjmp hook.
    let uctx: *mut UserTaskCtx =
        alloc::boxed::Box::into_raw(alloc::boxed::Box::new(UserTaskCtx::new()));
    crate::user_task::install_execve_hook(exec_leak_test_hook);

    let baseline = narf_memory::paging::user_pml4_live();

    let path = b"/execve-as-leak/init\0";
    let mut ctx = StubCtx {
        args: SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        },
        ret: None,
    };
    // IRQs masked across install_current → execve → longjmp: the `CURRENT`
    // uctx cell is per-CPU, and a timer preemption between the install and
    // the handler's read can migrate this test task to another CPU, where
    // the cell is empty — execve then takes the no-user-ctx bail instead of
    // the hook. (The production poll path installs and reads on one CPU
    // with the same no-preempt guarantee.)
    let reached_hook = narf_lib::sync::without_interrupts(|| {
        install_current(uctx);
        // SAFETY: EXEC_LEAK_JMP is a valid JmpBuf; the hook longjmps back here.
        let resumed = unsafe { narf_scheduler::setjmp(EXEC_LEAK_JMP.0.get()) };
        if resumed == 0 {
            kernel_syscall_entry(Syscall::Execve.raw(), &mut ctx);
            // The hook must have fired (and longjmp'd past this line).
            return false;
        }
        true
    });
    if !reached_hook {
        crate::user_task::__test_clear_execve_hook();
        clear_current();
        // SAFETY: uctx came from Box::into_raw above; nothing else owns it.
        drop(unsafe { alloc::boxed::Box::from_raw(uctx) });
        if let Some(h) = &mount {
            let _ = narf_filesystem::registry().unmount(h, "/execve-as-leak");
        }
        crate::syscall::__test_clear_global();
        return TestResult::Fail("execve never reached the exec hook (fixture drifted)");
    }

    // Back from the longjmp: consume the staged ExecRequest the way the
    // polling routine would, then drop it — the LAST intended reference
    // to the new image's address space.
    // SAFETY: uctx is still owned by this test; execve published the
    // request pointer with Box::into_raw.
    let req_ptr = unsafe {
        (*uctx)
            .pending_exec
            .swap(core::ptr::null_mut(), AtomicOrd::AcqRel)
    };
    let had_req = !req_ptr.is_null();
    if had_req {
        // SAFETY: non-null pending_exec is always a Box::into_raw'd ExecRequest.
        // SAFETY: non-null pending_exec is always a Box::into_raw'd ExecRequest.
        drop(unsafe { alloc::boxed::Box::from_raw(req_ptr) });
        // Undo the scheduler-side publication too. `replace_address_space`
        // stores a clone of the new AS in this CPU's ACTIVE_USER_AS cell
        // whenever it targets the current task; production moves it back to
        // the task when the task stops, but this test longjmped past that. Without this the new AS stays live and
        // the count below measures the fixture — and because the publication
        // only happens when CURRENT_TASK held this test's id, the assertion was
        // nondeterministic: it ambushed three unrelated changes before anyone
        // noticed it was measuring scheduler residue rather than exec cleanup.
        let task = narf_scheduler::TaskId(crate::handlers::current_task_id());
        if narf_scheduler::current_task_id() == task {
            narf_scheduler::__test_clear_published_address_space(task);
        }
    }

    crate::user_task::__test_clear_execve_hook();
    clear_current();
    // SAFETY: uctx came from Box::into_raw above; nothing else owns it.
    drop(unsafe { alloc::boxed::Box::from_raw(uctx) });
    if let Some(h) = &mount {
        let _ = narf_filesystem::registry().unmount(h, "/execve-as-leak");
    }
    crate::syscall::__test_clear_global();

    if !had_req {
        return TestResult::Fail("execve staged no ExecRequest before the hook");
    }
    let after = narf_memory::paging::user_pml4_live();
    if after != baseline {
        return TestResult::Fail(
            "execve divergence leaked the new address space (user PML4 live count did not return to baseline)",
        );
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "userspace/exec",
    smoke_userspace_execve_divergence_frees_address_space
);

#[cfg(target_arch = "x86_64")]
fn smoke_userspace_loader_stamps_caller_pid() -> TestResult {
    // The rooted loader takes the ProcessId from its caller: exec passes the
    // calling process's EXISTING pid, spawn paths mint a fresh one. The
    // loader itself must neither mint nor release anything.
    use crate::{load_user_process_with_root, ProcessId};

    let elf = build_minimal_elf_for_execve();
    let before = net_allocated_pids();
    // SAFETY: kernel-test environment has the identity map + frame allocator.
    let proc =
        match unsafe { load_user_process_with_root(&elf, &[], &[], &[], None, ProcessId(4242)) } {
            Ok(p) => p,
            Err(_) => return TestResult::Fail("rooted load failed on the minimal ELF"),
        };
    let stamped = proc.pid.raw();
    drop(proc);
    let after = net_allocated_pids();
    if stamped != 4242 {
        return TestResult::Fail("loader did not stamp the caller-supplied pid");
    }
    if after != before {
        return TestResult::Fail(
            "rooted loader touched the pid pool (must neither mint nor release)",
        );
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("userspace", smoke_userspace_loader_stamps_caller_pid);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_exec_demand_pages_text_from_file() -> TestResult {
    // The coverage for demand-paged exec. Before this, the loader's
    // FILE_DEMAND branch was wired but nothing in the tree drove it: a probe
    // placed inside it printed nothing across a full boot-smoke, because
    // boot-init does not load its binary through the path-based `execve` that
    // supplies the `TcbArc<dyn FileOps>`. Code on the exec path that no test
    // enters is code that works by assumption.
    //
    // Three things are asserted, each of which fails for a different way the
    // conversion could be wrong:
    //
    //   1. The load leaves the text UNBACKED (FILE_DEMAND, empty `phys`, no
    //      leaf in the page tables) and drops `resident_pages` by at least the
    //      text page count against the eager load of the same image. An eager
    //      fallback — the likely silent failure, since the loader quietly
    //      treats a `None` file as "copy everything" — cannot pass this.
    //   2. A faulted page carries the bytes of ITS OWN file offset, not page
    //      zero's. Every page is filled with a distinct value so an off-by-one
    //      page in the offset arithmetic is visible rather than plausible.
    //   3. The partial last page is the file's tail followed by zeroes. A
    //      `p_filesz` that is not a page multiple is the normal shape of real
    //      text, and reading past EOF must zero-fill rather than leak or fail.
    use crate::handlers::install_address_space_lookup;
    use crate::{alloc_pid, load_user_process_with_root_file};
    use alloc::sync::Arc;
    use narf_filesystem::{FileOps, FsFuture, Stat};
    use narf_lib::sync::IrqSafeSpinLock;
    use narf_memory::{AddressSpace, RegionPerms, VirtAddr};

    // `mapped_file::demand_frame` resolves a faulting address against the
    // CURRENT user address space — at a real fault that is the faulting
    // process's, but a kernel test has no current user task, so the fault would
    // find no mapping owner and fail for a reason that has nothing to do with
    // the loader. Publishing the loaded process here is what the other
    // FILE_DEMAND smokes in `sys_mmap` do, and it is cleared again in teardown
    // so no later test inherits a stale address space.
    static DEMAND_AS: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);
    fn demand_as_lookup() -> Option<Arc<AddressSpace>> {
        DEMAND_AS.lock().clone()
    }

    // Above the loader's small-image floor (64 KiB), with a partial last page:
    // 23 full pages plus a 100-byte tail. A segment under the floor is copied
    // eagerly by design, so a test below it would assert the eager path while
    // claiming to cover the demand one.
    const TEXT_PAGES: u64 = 24;
    const TAIL_BYTES: u64 = 100;
    const TEXT_BYTES: u64 = (TEXT_PAGES - 1) * 4096 + TAIL_BYTES;
    const SEG_FOFF: u64 = 0x1000;
    // Page k is filled with this byte, in the file and so in memory.
    let page_byte = |k: u64| -> u8 { 0x41u8.wrapping_add(k as u8) };

    let mut b = alloc::vec![0u8; (SEG_FOFF + TEXT_BYTES) as usize];
    b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&(SEG_FOFF + 0x40).to_le_bytes()); // e_entry
    b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
    // One R|X PT_LOAD, file offset congruent with the link vaddr modulo the
    // page size — the condition the loader requires before it may demand-page
    // a segment, since a non-congruent segment's page cannot be filled by a
    // single aligned file read.
    let ph = 64usize;
    b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
    b[ph + 0x08..ph + 0x10].copy_from_slice(&SEG_FOFF.to_le_bytes()); // p_offset
    b[ph + 0x10..ph + 0x18].copy_from_slice(&SEG_FOFF.to_le_bytes()); // p_vaddr
    b[ph + 0x18..ph + 0x20].copy_from_slice(&SEG_FOFF.to_le_bytes()); // p_paddr
    b[ph + 0x20..ph + 0x28].copy_from_slice(&TEXT_BYTES.to_le_bytes()); // p_filesz
    b[ph + 0x28..ph + 0x30].copy_from_slice(&TEXT_BYTES.to_le_bytes()); // p_memsz
    b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
    for k in 0..TEXT_PAGES {
        let start = (SEG_FOFF + k * 4096) as usize;
        let end = core::cmp::min(start + 4096, b.len());
        b[start..end].fill(page_byte(k));
    }
    // The header bytes overlap no segment page: the segment starts at 0x1000.
    debug_assert!(SEG_FOFF as usize >= ph + 56);

    // A file whose size ends mid-page, so the loader's last read is short and
    // the rest of that page has to come from zeroing rather than from the file.
    struct FileImage(alloc::vec::Vec<u8>);
    impl FileOps for FileImage {
        fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            let off = offset as usize;
            let n = if off >= self.0.len() {
                0
            } else {
                let n = core::cmp::min(self.0.len() - off, buf.len());
                buf[..n].copy_from_slice(&self.0[off..off + n]);
                n
            };
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
            let n = buf.len();
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: self.0.len() as u64,
                blocks: self.0.len().div_ceil(512) as u64,
                mode: narf_filesystem::Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
    }

    // The control: the same image with no file source must still load eagerly.
    // Its resident figure is the baseline the demand load is measured against,
    // so a change in the eager path cannot make this test pass vacuously.
    // SAFETY: the harness keeps the kernel direct map live and the frame
    // allocator initialised — the loader's `# Safety` contract.
    let eager = match unsafe {
        load_user_process_with_root_file(&b[..], &["x"], &[], &[], None, alloc_pid(), None, None)
    } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("eager control load failed"),
    };
    let eager_resident = eager.address_space.memory_stats().resident_pages;
    let eager_pid = eager.pid;
    drop(eager);
    crate::release_pid(eager_pid);
    if eager_resident < TEXT_PAGES {
        return TestResult::Fail("eager control did not make the text resident");
    }

    let ops: TcbArc<dyn FileOps> = TcbArc::new(FileImage(b.clone()));
    // SAFETY: as above; `ops` outlives the load.
    let proc = match unsafe {
        load_user_process_with_root_file(
            &b[..],
            &["x"],
            &[],
            &[],
            None,
            alloc_pid(),
            Some(&ops),
            None,
        )
    } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("demand load failed"),
    };
    let root = proc.address_space.root;
    let text_va = proc.program_bias.wrapping_add(SEG_FOFF);
    let resident = proc.address_space.memory_stats().resident_pages;
    *DEMAND_AS.lock() = Some(Arc::clone(&proc.address_space));
    install_address_space_lookup(demand_as_lookup);
    {
        // Printed next to `BENCH exec-load`'s eager figure so the saving is a
        // number in the log rather than an inference from a passing assertion.
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "BENCH exec-demand: text_pages={} resident_eager={} resident_demand={}",
            TEXT_PAGES,
            eager_resident,
            resident
        );
    }

    // `proc` must be released whichever way the checks end, and a closure that
    // moved it could not be defined before the checks that read it — so the
    // checks run in a borrowing closure and teardown happens once, after.
    let checks = || -> Result<(), &'static str> {
        match proc.address_space.lookup(VirtAddr::new(text_va)) {
            Some(region)
                if region.perms.contains(RegionPerms::FILE_DEMAND) && region.phys.is_empty() => {}
            Some(_) => return Err("text segment was not published FILE_DEMAND"),
            None => return Err("text segment is not mapped at all"),
        }
        if resident + TEXT_PAGES > eager_resident {
            return Err("demand load left the text resident");
        }
        if user_phys_of(root, text_va).is_some() {
            return Err("demand text has a leaf before any fault");
        }

        // A middle page: its own bytes, not page zero's.
        const PROBE: u64 = 3;
        let probe_va = text_va + PROBE * 4096;
        // SAFETY: `probe_va` lies in this process's FILE_DEMAND text region.
        if unsafe {
            proc.address_space
                .demand_alloc_page(VirtAddr::new(probe_va))
        }
        .is_err()
        {
            return Err("demand fault on a text page failed");
        }
        let phys = user_phys_of(root, probe_va).ok_or("demand fault published no leaf")?;
        // SAFETY: `phys` is the live frame the fault just installed for this page.
        let got = unsafe {
            core::slice::from_raw_parts(narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>(), 4096)
        };
        if got.iter().any(|byte| *byte != page_byte(PROBE)) {
            return Err("faulted text page holds the wrong file offset");
        }

        // The partial last page: file tail, then zeroes.
        let tail_va = text_va + (TEXT_PAGES - 1) * 4096;
        // SAFETY: as above, for the segment's last page.
        if unsafe { proc.address_space.demand_alloc_page(VirtAddr::new(tail_va)) }.is_err() {
            return Err("demand fault on the partial page failed");
        }
        let tail_phys =
            user_phys_of(root, tail_va).ok_or("partial page fault published no leaf")?;
        // SAFETY: as above, for the partial page's frame.
        let tail = unsafe {
            core::slice::from_raw_parts(
                narf_memory::PhysAddr::new(tail_phys).kernel_ptr::<u8>(),
                4096,
            )
        };
        if tail[..TAIL_BYTES as usize]
            .iter()
            .any(|byte| *byte != page_byte(TEXT_PAGES - 1))
        {
            return Err("partial page is missing the file's tail bytes");
        }
        if tail[TAIL_BYTES as usize..].iter().any(|byte| *byte != 0) {
            return Err("partial page past EOF was not zero-filled");
        }
        Ok(())
    };
    let verdict = checks();
    *DEMAND_AS.lock() = None;
    let pid = proc.pid;
    drop(proc);
    crate::release_pid(pid);
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "userspace/elf",
    smoke_userspace_exec_demand_pages_text_from_file
);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_exec_demand_zero_fills_split_bss_page() -> TestResult {
    // `binfmt_elf`'s `padzero()`, on the demand path.
    //
    // When a segment's `p_memsz` exceeds its `p_filesz` the file image ends
    // mid-page and the rest of that page is `.bss`, which must read as zero.
    // The file almost always has bytes there — the next segment, the section
    // headers — so a fault that simply reads a page from the file surfaces them
    // as initialised data where the C runtime guarantees zeroes, and nothing
    // reports it. Linux's comment on `padzero` says it outright: "otherwise
    // this memory will contain the junk from the file that should not be
    // present."
    //
    // Linux keeps the segment mapped from the file and clears that tail with
    // `clear_user` right after `elf_map`, which faults the page in to do it.
    // Here the window travels with the mapping owner and the fault clears the
    // tail of the private copy it just filled — same bytes, page still lazy.
    //
    // The image below puts 0xFF immediately after the segment's file image, so
    // a missing zero fill cannot be mistaken for anything else.
    use crate::handlers::install_address_space_lookup;
    use crate::{alloc_pid, load_user_process_with_root_file};
    use alloc::sync::Arc;
    use narf_filesystem::{FileOps, FsFuture, Stat};
    use narf_lib::sync::IrqSafeSpinLock;
    use narf_memory::{AddressSpace, RegionPerms, VirtAddr};

    static SPLIT_AS: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);
    fn split_as_lookup() -> Option<Arc<AddressSpace>> {
        SPLIT_AS.lock().clone()
    }

    const SEG_FOFF: u64 = 0x1000;
    // Over the loader's 64 KiB floor, ending 0x64 bytes into its last page so
    // the `.bss` starts mid-page.
    const FILE_SIZE: u64 = 64 * 1024 + 0x64;
    const MEM_SIZE: u64 = FILE_SIZE + 0x1000;
    const TRAILING: u64 = 0x1000;
    const SPLIT_PAGE: u64 = FILE_SIZE & !0xFFF;

    let mut b = alloc::vec![0u8; (SEG_FOFF + FILE_SIZE + TRAILING) as usize];
    b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&(SEG_FOFF + 0x40).to_le_bytes()); // e_entry
    b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
    let ph = 64usize;
    b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b[ph + 0x04..ph + 0x08].copy_from_slice(&6u32.to_le_bytes()); // PF_R|PF_W
    b[ph + 0x08..ph + 0x10].copy_from_slice(&SEG_FOFF.to_le_bytes()); // p_offset
    b[ph + 0x10..ph + 0x18].copy_from_slice(&SEG_FOFF.to_le_bytes()); // p_vaddr
    b[ph + 0x18..ph + 0x20].copy_from_slice(&SEG_FOFF.to_le_bytes()); // p_paddr
    b[ph + 0x20..ph + 0x28].copy_from_slice(&FILE_SIZE.to_le_bytes()); // p_filesz
    b[ph + 0x28..ph + 0x30].copy_from_slice(&MEM_SIZE.to_le_bytes()); // p_memsz
    b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
    let image_start = SEG_FOFF as usize;
    let image_end = (SEG_FOFF + FILE_SIZE) as usize;
    b[image_start..image_end].fill(0x5A);
    b[image_end..].fill(0xFF); // the junk a bare file read would surface

    struct FileImage(alloc::vec::Vec<u8>);
    impl FileOps for FileImage {
        fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            let off = offset as usize;
            let n = if off >= self.0.len() {
                0
            } else {
                let n = core::cmp::min(self.0.len() - off, buf.len());
                buf[..n].copy_from_slice(&self.0[off..off + n]);
                n
            };
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
            let n = buf.len();
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: self.0.len() as u64,
                blocks: self.0.len().div_ceil(512) as u64,
                mode: narf_filesystem::Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
    }

    let ops: TcbArc<dyn FileOps> = TcbArc::new(FileImage(b.clone()));
    // SAFETY: the harness keeps the kernel direct map live and the frame
    // allocator initialised — the loader's `# Safety` contract.
    let proc = match unsafe {
        load_user_process_with_root_file(
            &b[..],
            &["x"],
            &[],
            &[],
            None,
            alloc_pid(),
            Some(&ops),
            None,
        )
    } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("split-BSS load failed"),
    };
    let root = proc.address_space.root;
    let seg_va = proc.program_bias.wrapping_add(SEG_FOFF);
    *SPLIT_AS.lock() = Some(Arc::clone(&proc.address_space));
    install_address_space_lookup(split_as_lookup);

    let checks = || -> Result<(), &'static str> {
        // A mid-page `.bss` is no longer a reason to fall back to the eager
        // copy: the segment is demand-paged like any other.
        match proc.address_space.lookup(VirtAddr::new(seg_va)) {
            Some(region) if region.perms.contains(RegionPerms::FILE_DEMAND) => Ok(()),
            Some(_) => Err("a segment with a mid-page BSS was not demand-paged"),
            None => Err("split-BSS segment is not mapped"),
        }?;

        let split_va = seg_va + SPLIT_PAGE;
        // SAFETY: `split_va` lies in this process's FILE_DEMAND region.
        if unsafe {
            proc.address_space
                .demand_alloc_page(VirtAddr::new(split_va))
        }
        .is_err()
        {
            return Err("demand fault on the split BSS page failed");
        }
        let phys = user_phys_of(root, split_va).ok_or("split page fault published no leaf")?;
        // SAFETY: `phys` is the live frame the fault installed for this page.
        let page = unsafe {
            core::slice::from_raw_parts(narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>(), 4096)
        };
        let split_off = (FILE_SIZE & 0xFFF) as usize;
        if page[..split_off].iter().any(|byte| *byte != 0x5A) {
            return Err("split page lost the file bytes before p_filesz");
        }
        if page[split_off..].iter().any(|byte| *byte != 0) {
            return Err("split page's BSS head was not zero-filled");
        }

        // And a full page before the split still comes from the file, so the
        // zero fill is a window rather than a blanket.
        let earlier_va = seg_va + SPLIT_PAGE - 4096;
        // SAFETY: as above, for an earlier page of the same region.
        if unsafe {
            proc.address_space
                .demand_alloc_page(VirtAddr::new(earlier_va))
        }
        .is_err()
        {
            return Err("demand fault on a full file page failed");
        }
        let earlier = user_phys_of(root, earlier_va).ok_or("full file page has no leaf")?;
        // SAFETY: `earlier` is that page's live frame.
        let earlier_page = unsafe {
            core::slice::from_raw_parts(
                narf_memory::PhysAddr::new(earlier).kernel_ptr::<u8>(),
                4096,
            )
        };
        if earlier_page.iter().any(|byte| *byte != 0x5A) {
            return Err("a full file page before the split was zeroed or misread");
        }
        Ok(())
    };
    let verdict = checks();
    *SPLIT_AS.lock() = None;
    let pid = proc.pid;
    drop(proc);
    crate::release_pid(pid);
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "userspace/elf",
    smoke_userspace_exec_demand_zero_fills_split_bss_page
);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_exec_reads_headers_not_whole_file() -> TestResult {
    // `execve` used to read the entire binary into a `Vec` before the loader
    // could look at it, so a 1 MiB image cost 1 MiB of I/O and 1 MiB of
    // allocation even once its text was demand-paged and never copied. The
    // residency win was real; the I/O was not won at all.
    //
    // This counts bytes actually pulled through `FileOps::read` for a load of a
    // 1 MiB image whose single text segment is demand-paged, and requires the
    // total to be a few hundred bytes — the ELF header, the program headers,
    // and the second header read that AT_PHDR needs. Under the old code the
    // count is the whole file, so this fails by three orders of magnitude.
    //
    // It then faults one page and requires the count to grow by exactly one
    // page: what the process touches is what the kernel reads. Linux reaches
    // the same place from the other side — `load_elf_phdrs` reads the phdr
    // table and `elf_map` mmaps the rest, so the image is never read whole.
    use crate::handlers::install_address_space_lookup;
    use crate::{alloc_pid, load_user_process_with_root_file};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU64, Ordering};
    use narf_filesystem::{FileOps, FsFuture, Stat};
    use narf_lib::sync::IrqSafeSpinLock;
    use narf_memory::{AddressSpace, VirtAddr};

    const TEXT_PAGES: u64 = 256;
    const TEXT_BYTES: u64 = TEXT_PAGES * 4096;
    const SEG_FOFF: u64 = 0x1000;
    // This image's load reads the 64-byte ELF header, its single 56-byte
    // program header, and the 64 bytes AT_PHDR re-reads: 184 bytes, measured.
    // The ceiling sits above that and BELOW 424, which is what the same load
    // cost while the image was parsed three times on the way down (three
    // header+phdr pairs plus the AT_PHDR read). So this catches a regression to
    // re-parsing — which costs device round trips for bytes already in hand —
    // and not merely a regression to reading the whole file, which would miss
    // by three orders of magnitude.
    const HEADER_READ_CEILING: u64 = 256;

    static READ_BYTES: AtomicU64 = AtomicU64::new(0);
    static EXEC_AS: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);
    fn exec_as_lookup() -> Option<Arc<AddressSpace>> {
        EXEC_AS.lock().clone()
    }

    struct CountingFile(alloc::vec::Vec<u8>);
    impl FileOps for CountingFile {
        fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            let off = offset as usize;
            let n = if off >= self.0.len() {
                0
            } else {
                let n = core::cmp::min(self.0.len() - off, buf.len());
                buf[..n].copy_from_slice(&self.0[off..off + n]);
                n
            };
            READ_BYTES.fetch_add(n as u64, Ordering::Relaxed);
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
            let n = buf.len();
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: self.0.len() as u64,
                blocks: self.0.len().div_ceil(512) as u64,
                mode: narf_filesystem::Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
    }

    let mut b = alloc::vec![0u8; (SEG_FOFF + TEXT_BYTES) as usize];
    b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&(SEG_FOFF + 0x40).to_le_bytes()); // e_entry
    b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
    let ph = 64usize;
    b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
    b[ph + 0x08..ph + 0x10].copy_from_slice(&SEG_FOFF.to_le_bytes()); // p_offset
    b[ph + 0x10..ph + 0x18].copy_from_slice(&SEG_FOFF.to_le_bytes()); // p_vaddr
    b[ph + 0x18..ph + 0x20].copy_from_slice(&SEG_FOFF.to_le_bytes()); // p_paddr
    b[ph + 0x20..ph + 0x28].copy_from_slice(&TEXT_BYTES.to_le_bytes()); // p_filesz
    b[ph + 0x28..ph + 0x30].copy_from_slice(&TEXT_BYTES.to_le_bytes()); // p_memsz
    b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
    for k in 0..TEXT_PAGES {
        let start = (SEG_FOFF + k * 4096) as usize;
        b[start..start + 4096].fill(0x41u8.wrapping_add(k as u8));
    }
    let file_size = b.len() as u64;

    let ops: TcbArc<dyn FileOps> = TcbArc::new(CountingFile(b));
    // The real type `execve` hands the loader, not a test stand-in.
    let source = crate::handlers::ExecSource::File {
        ops: TcbArc::clone(&ops),
        size: file_size,
    };

    READ_BYTES.store(0, Ordering::Relaxed);
    // SAFETY: the harness keeps the kernel direct map live and the frame
    // allocator initialised — the loader's `# Safety` contract.
    let proc = match unsafe {
        load_user_process_with_root_file(
            &source,
            &["x"],
            &[],
            &[],
            None,
            alloc_pid(),
            Some(&ops),
            None,
        )
    } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("file-sourced load failed"),
    };
    let after_load = READ_BYTES.load(Ordering::Relaxed);
    let text_va = proc.program_bias.wrapping_add(SEG_FOFF);
    *EXEC_AS.lock() = Some(Arc::clone(&proc.address_space));
    install_address_space_lookup(exec_as_lookup);

    let checks = || -> Result<(), &'static str> {
        if after_load >= file_size {
            return Err("the whole image was still read");
        }
        if after_load > HEADER_READ_CEILING {
            return Err("more than the headers was read");
        }
        if after_load == 0 {
            return Err("nothing was read at all — the image cannot have parsed");
        }
        // One touched page, one page of I/O.
        // SAFETY: `text_va` lies in this process's FILE_DEMAND text region.
        if unsafe {
            proc.address_space
                .demand_alloc_page(VirtAddr::new(text_va + 8 * 4096))
        }
        .is_err()
        {
            return Err("demand fault on a text page failed");
        }
        let faulted = READ_BYTES.load(Ordering::Relaxed) - after_load;
        if faulted == 0 || faulted > 4096 {
            return Err("a demand fault did not read exactly its own page");
        }
        Ok(())
    };
    let verdict = checks();
    *EXEC_AS.lock() = None;
    let pid = proc.pid;
    drop(proc);
    crate::release_pid(pid);
    {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "BENCH exec-io: file_bytes={} read_at_load={}",
            file_size,
            after_load
        );
    }
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "userspace",
    smoke_userspace_exec_reads_headers_not_whole_file
);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_exec_loads_multi_gigabyte_binary() -> TestResult {
    // A 6 GiB binary, loaded on a machine that could not hold it.
    //
    // `execve` used to read the whole image into a `Vec`, so image size was
    // bounded by kernel memory and capped at 64 MiB with E2BIG — a limit Linux
    // does not have, and one that a real Chromium or Qt WebEngine build exceeds
    // on its own. Nothing allocates per byte of image now, so the bound that
    // should apply is the pages the process actually touches.
    //
    // The file here is synthetic and sparse: `stat()` reports 6 GiB and reads
    // are fabricated from the offset, so the test needs no more memory than the
    // pages it faults. The byte at file offset `f` is `(f >> 12) as u8`, the
    // page index truncated — which makes a faulted page's contents prove WHICH
    // file offset was read.
    //
    // The second fault is past 4 GiB deliberately. Every offset on this path is
    // u64, but a single `as u32`/`as usize` truncation anywhere in it would go
    // unnoticed until a binary crossed that line, and would then read the wrong
    // page rather than fail.
    use crate::handlers::install_address_space_lookup;
    use crate::{alloc_pid, load_user_process_with_root_file};
    use alloc::sync::Arc;
    use narf_filesystem::{FileOps, FsFuture, Stat};
    use narf_lib::sync::IrqSafeSpinLock;
    use narf_memory::{AddressSpace, RegionPerms, VirtAddr};

    const SEG_FOFF: u64 = 0x1000;
    const FILE_SIZE: u64 = 6 * 1024 * 1024 * 1024; // 6 GiB
    const TEXT_BYTES: u64 = FILE_SIZE - SEG_FOFF;
    // Two probes: one ordinary low page, one past the 32-bit boundary.
    const LOW_PAGE_FOFF: u64 = SEG_FOFF + 8 * 4096;
    const HIGH_PAGE_FOFF: u64 = 4 * 1024 * 1024 * 1024 + 0x1000;

    static HUGE_AS: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);
    fn huge_as_lookup() -> Option<Arc<AddressSpace>> {
        HUGE_AS.lock().clone()
    }
    // Byte value at a file offset, for a page-aligned read.
    fn byte_at(file_off: u64) -> u8 {
        (file_off >> 12) as u8
    }

    struct SparseHugeFile {
        header: alloc::vec::Vec<u8>,
    }
    impl FileOps for SparseHugeFile {
        fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            let n = if offset >= FILE_SIZE {
                0
            } else {
                let avail = (FILE_SIZE - offset) as usize;
                let n = core::cmp::min(avail, buf.len());
                for (i, slot) in buf[..n].iter_mut().enumerate() {
                    let at = offset + i as u64;
                    *slot = if (at as usize) < self.header.len() {
                        self.header[at as usize]
                    } else {
                        byte_at(at)
                    };
                }
                n
            };
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
            let n = buf.len();
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: FILE_SIZE,
                blocks: FILE_SIZE.div_ceil(512),
                mode: narf_filesystem::Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
    }

    // Only the headers are stored; the 6 GiB of "text" is fabricated.
    let mut header = alloc::vec![0u8; SEG_FOFF as usize];
    header[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    header[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    header[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
    header[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    header[0x18..0x20].copy_from_slice(&(SEG_FOFF + 0x40).to_le_bytes()); // e_entry
    header[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    header[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    header[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    header[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
    let ph = 64usize;
    header[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    header[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
    header[ph + 0x08..ph + 0x10].copy_from_slice(&SEG_FOFF.to_le_bytes()); // p_offset
    header[ph + 0x10..ph + 0x18].copy_from_slice(&SEG_FOFF.to_le_bytes()); // p_vaddr
    header[ph + 0x18..ph + 0x20].copy_from_slice(&SEG_FOFF.to_le_bytes()); // p_paddr
    header[ph + 0x20..ph + 0x28].copy_from_slice(&TEXT_BYTES.to_le_bytes()); // p_filesz
    header[ph + 0x28..ph + 0x30].copy_from_slice(&TEXT_BYTES.to_le_bytes()); // p_memsz
    header[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());

    let ops: TcbArc<dyn FileOps> = TcbArc::new(SparseHugeFile { header });
    let source = crate::handlers::ExecSource::File {
        ops: TcbArc::clone(&ops),
        size: FILE_SIZE,
    };

    // SAFETY: the harness keeps the kernel direct map live and the frame
    // allocator initialised — the loader's `# Safety` contract.
    let proc = match unsafe {
        load_user_process_with_root_file(
            &source,
            &["x"],
            &[],
            &[],
            None,
            alloc_pid(),
            Some(&ops),
            None,
        )
    } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("6 GiB image failed to load"),
    };
    let root = proc.address_space.root;
    let text_va = proc.program_bias.wrapping_add(SEG_FOFF);
    let resident = proc.address_space.memory_stats().resident_pages;
    *HUGE_AS.lock() = Some(Arc::clone(&proc.address_space));
    install_address_space_lookup(huge_as_lookup);

    let checks = || -> Result<(), &'static str> {
        // 6 GiB of text, and the whole process is smaller than a megabyte.
        if resident > 256 {
            return Err("a 6 GiB image left more than 1 MiB resident");
        }
        match proc.address_space.lookup(VirtAddr::new(text_va)) {
            Some(region)
                if region.perms.contains(RegionPerms::FILE_DEMAND)
                    && region.len >= TEXT_BYTES & !0xFFF => {}
            Some(_) => return Err("the 6 GiB text segment is not one demand-paged region"),
            None => return Err("the 6 GiB text segment is not mapped"),
        }

        for probe_foff in [LOW_PAGE_FOFF, HIGH_PAGE_FOFF] {
            let va = text_va + (probe_foff - SEG_FOFF);
            // SAFETY: `va` lies in this process's FILE_DEMAND text region.
            // SAFETY: `va` lies in this process's FILE_DEMAND text region.
            if unsafe { proc.address_space.demand_alloc_page(VirtAddr::new(va)) }.is_err() {
                return Err("demand fault inside the 6 GiB image failed");
            }
            let phys = user_phys_of(root, va).ok_or("faulted page published no leaf")?;
            // SAFETY: `phys` is the live frame the fault installed.
            let page = unsafe {
                core::slice::from_raw_parts(
                    narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>(),
                    4096,
                )
            };
            let want = byte_at(probe_foff);
            if page.iter().any(|byte| *byte != want) {
                return Err("a faulted page came from the wrong file offset");
            }
        }

        // Two touched pages, one 4 GiB into the mapping, must consume at most
        // two 64-slot backing blocks. This bounds slot payload, excluding the
        // block directory and its spare capacity; it is not a timing claim.
        {
            use core::fmt::Write as _;
            let slots = proc
                .address_space
                .lookup(VirtAddr::new(text_va))
                .map(|region| region.materialized_pages())
                .unwrap_or(0);
            let _ = writeln!(
                narf_console::Writer,
                "BENCH region-metadata: touched_pages=2 backing_slots={} slot_bytes={}",
                slots,
                slots * core::mem::size_of::<narf_memory::PhysAddr>()
            );
            if !(2..=128).contains(&slots) {
                return Err("two distant faults allocated offset-sized backing metadata");
            }
        }
        Ok(())
    };
    let verdict = checks();
    *HUGE_AS.lock() = None;
    let pid = proc.pid;
    drop(proc);
    crate::release_pid(pid);
    {
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "BENCH exec-huge: file_bytes={} resident_pages_after_load={}",
            FILE_SIZE,
            resident
        );
    }
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "userspace/elf",
    smoke_userspace_exec_loads_multi_gigabyte_binary
);

/// Build an ELF whose `PT_GNU_PROPERTY` segment carries `desc` as the
/// descriptor of an `NT_GNU_PROPERTY_TYPE_0` note.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn property_image(desc: &[u8], note_type: u32, name: &[u8; 4]) -> alloc::vec::Vec<u8> {
    const SEG_FOFF: u64 = 0x1000;
    const NOTE_FOFF: usize = 0x800;
    let mut b = alloc::vec![0u8; (SEG_FOFF + 0x1000) as usize];
    b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&(SEG_FOFF + 0x40).to_le_bytes()); // e_entry
    b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&2u16.to_le_bytes()); // two phdrs
                                                        // phdr 0: the R|X PT_LOAD.
    let ph = 64usize;
    b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes());
    b[ph + 0x08..ph + 0x10].copy_from_slice(&SEG_FOFF.to_le_bytes());
    b[ph + 0x10..ph + 0x18].copy_from_slice(&SEG_FOFF.to_le_bytes());
    b[ph + 0x18..ph + 0x20].copy_from_slice(&SEG_FOFF.to_le_bytes());
    b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
    // The note: n_namesz, n_descsz, n_type, "GNU\0", then desc.
    let note_len = 16 + desc.len();
    b[NOTE_FOFF..NOTE_FOFF + 4].copy_from_slice(&4u32.to_le_bytes());
    b[NOTE_FOFF + 4..NOTE_FOFF + 8].copy_from_slice(&(desc.len() as u32).to_le_bytes());
    b[NOTE_FOFF + 8..NOTE_FOFF + 12].copy_from_slice(&note_type.to_le_bytes());
    b[NOTE_FOFF + 12..NOTE_FOFF + 16].copy_from_slice(name);
    b[NOTE_FOFF + 16..NOTE_FOFF + 16 + desc.len()].copy_from_slice(desc);
    // phdr 1: PT_GNU_PROPERTY over exactly that note.
    let ph1 = ph + 56;
    b[ph1..ph1 + 0x04].copy_from_slice(&0x6474_e553u32.to_le_bytes());
    b[ph1 + 0x04..ph1 + 0x08].copy_from_slice(&4u32.to_le_bytes()); // PF_R
    b[ph1 + 0x08..ph1 + 0x10].copy_from_slice(&(NOTE_FOFF as u64).to_le_bytes());
    b[ph1 + 0x20..ph1 + 0x28].copy_from_slice(&(note_len as u64).to_le_bytes());
    b[ph1 + 0x28..ph1 + 0x30].copy_from_slice(&(note_len as u64).to_le_bytes());
    b[ph1 + 0x30..ph1 + 0x38].copy_from_slice(&8u64.to_le_bytes());
    b
}

/// One `GNU_PROPERTY_*_FEATURE_1_AND` record: type, 4-byte bitmap, padded to 8.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn feature_record(pr_type: u32, bits: u32) -> alloc::vec::Vec<u8> {
    let mut r = alloc::vec::Vec::new();
    r.extend_from_slice(&pr_type.to_le_bytes());
    r.extend_from_slice(&4u32.to_le_bytes()); // pr_datasz
    r.extend_from_slice(&bits.to_le_bytes());
    r.extend_from_slice(&0u32.to_le_bytes()); // pad to 8
    r
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_parses_gnu_property_note() -> TestResult {
    use crate::parse_elf;
    // `PT_GNU_PROPERTY` is how a binary says which hardware-security features
    // it was BUILT for, and that is the only safe basis for enabling them:
    // BTI faults an indirect branch that does not land on a `BTI` instruction,
    // so turning it on for a binary compiled without landing pads kills it on
    // its first PLT call. Linux reads the same note in
    // `arch_parse_elf_property`.
    //
    // Both feature words are checked on both arches deliberately. The note is
    // architecture-neutral data — a cross-compiled image carries whichever word
    // its target uses — and a parser that only decoded the running arch's word
    // would silently report "no features" for the other, which is
    // indistinguishable from a binary that opted out.
    const AARCH64_AND: u32 = 0xc000_0000;
    const X86_AND: u32 = 0xc000_0002;

    // aarch64: BTI | MTE set, PAC clear.
    let img = property_image(&feature_record(AARCH64_AND, 0b101), 5, b"GNU\0");
    let props = match parse_elf(&img) {
        Ok(image) => image.properties,
        Err(_) => return TestResult::Fail("an image with a valid property note failed to parse"),
    };
    if !props.aarch64_bti || !props.aarch64_mte || props.aarch64_pac {
        return TestResult::Fail("aarch64 feature bits decoded wrongly");
    }

    // x86: SHSTK only.
    let img = property_image(&feature_record(X86_AND, 0b10), 5, b"GNU\0");
    let props = match parse_elf(&img) {
        Ok(image) => image.properties,
        Err(_) => return TestResult::Fail("x86 property note failed to parse"),
    };
    if !props.x86_shstk || props.x86_ibt {
        return TestResult::Fail("x86 feature bits decoded wrongly");
    }

    // Two records, ascending — both must land, and an unknown type between
    // them must be skipped rather than ending the walk.
    let mut desc = feature_record(0x1000_0000, 0);
    desc.extend_from_slice(&feature_record(AARCH64_AND, 0b1));
    desc.extend_from_slice(&feature_record(X86_AND, 0b1));
    let img = property_image(&desc, 5, b"GNU\0");
    let props = match parse_elf(&img) {
        Ok(image) => image.properties,
        Err(_) => return TestResult::Fail("multi-record property note failed to parse"),
    };
    if !props.aarch64_bti || !props.x86_ibt {
        return TestResult::Fail("a record after an unknown pr_type was not decoded");
    }

    // An image with no property segment reports no features, and does not fail.
    let plain = property_image(&feature_record(AARCH64_AND, 0b111), 5, b"GNU\0");
    let mut no_prop = plain.clone();
    no_prop[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes()); // drop the second phdr
    match parse_elf(&no_prop) {
        Ok(image) if image.properties == crate::ElfProperties::default() => TestResult::Pass,
        Ok(_) => TestResult::Fail("an image without PT_GNU_PROPERTY reported features"),
        Err(_) => TestResult::Fail("an image without PT_GNU_PROPERTY failed to parse"),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("userspace/elf", smoke_userspace_parses_gnu_property_note);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_rejects_malformed_gnu_property() -> TestResult {
    use crate::parse_elf;
    // Each of these is a shape Linux's `parse_elf_property` rejects with
    // -ENOEXEC. They matter more than the happy path: every one of them would
    // otherwise decode as "no features", which is indistinguishable from a
    // binary that opted out — so a malformed note would silently disable an
    // enforcement the binary asked for, in exactly the direction an attacker
    // would want.
    const AARCH64_AND: u32 = 0xc000_0000;
    const X86_AND: u32 = 0xc000_0002;

    // pr_datasz claims more than the note holds.
    let mut oversize = alloc::vec::Vec::new();
    oversize.extend_from_slice(&AARCH64_AND.to_le_bytes());
    oversize.extend_from_slice(&64u32.to_le_bytes()); // datasz past the end
    oversize.extend_from_slice(&1u32.to_le_bytes());
    oversize.extend_from_slice(&0u32.to_le_bytes());
    if parse_elf(&property_image(&oversize, 5, b"GNU\0")).is_ok() {
        return TestResult::Fail("a record claiming data past the note was accepted");
    }

    // Records must be sorted and unique on pr_type; a duplicate would let a
    // second record override the first.
    let mut duplicate = feature_record(AARCH64_AND, 0b111);
    duplicate.extend_from_slice(&feature_record(AARCH64_AND, 0));
    if parse_elf(&property_image(&duplicate, 5, b"GNU\0")).is_ok() {
        return TestResult::Fail("duplicate pr_type was accepted");
    }
    let mut descending = feature_record(X86_AND, 0b1);
    descending.extend_from_slice(&feature_record(AARCH64_AND, 0b1));
    if parse_elf(&property_image(&descending, 5, b"GNU\0")).is_ok() {
        return TestResult::Fail("out-of-order pr_type was accepted");
    }

    // A feature word too short to hold its bitmap.
    let mut short = alloc::vec::Vec::new();
    short.extend_from_slice(&AARCH64_AND.to_le_bytes());
    short.extend_from_slice(&2u32.to_le_bytes()); // datasz = 2, needs 4
    short.extend_from_slice(&0u32.to_le_bytes());
    short.extend_from_slice(&0u32.to_le_bytes());
    if parse_elf(&property_image(&short, 5, b"GNU\0")).is_ok() {
        return TestResult::Fail("a 2-byte feature word was accepted");
    }

    // A truncated record header (under 8 bytes of remaining descriptor).
    let mut stub = feature_record(AARCH64_AND, 0b1);
    stub.extend_from_slice(&[0u8; 4]);
    if parse_elf(&property_image(&stub, 5, b"GNU\0")).is_ok() {
        return TestResult::Fail("a trailing partial record header was accepted");
    }

    // A note that is not a GNU property note is not an error — it simply
    // carries no properties. Linux ignores these too rather than failing an
    // exec over a note it does not recognise.
    let other_type = property_image(&feature_record(AARCH64_AND, 0b111), 3, b"GNU\0");
    match parse_elf(&other_type) {
        Ok(image) if image.properties == crate::ElfProperties::default() => {}
        Ok(_) => return TestResult::Fail("a non-property note yielded properties"),
        Err(_) => return TestResult::Fail("a non-property note failed the parse"),
    }
    let other_name = property_image(&feature_record(AARCH64_AND, 0b111), 5, b"AND\0");
    match parse_elf(&other_name) {
        Ok(image) if image.properties == crate::ElfProperties::default() => TestResult::Pass,
        Ok(_) => TestResult::Fail("a non-GNU note name yielded properties"),
        Err(_) => TestResult::Fail("a non-GNU note name failed the parse"),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "userspace/elf",
    smoke_userspace_rejects_malformed_gnu_property
);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_max_align_tracks_pt_load() -> TestResult {
    use crate::parse_elf;
    // `maximum_alignment()` in `fs/binfmt_elf.c`. A toolchain asks for 2 MiB
    // when it wants the segment eligible for a huge mapping, and a
    // non-power-of-two value is skipped as malformed rather than failing the
    // image — both behaviours are pinned here because the loader consumes this
    // to choose the load base.
    let mut b = property_image(&feature_record(0xc000_0000, 0), 5, b"GNU\0");
    let ph = 64usize;

    // Baseline: the helper builds a 4 KiB-aligned PT_LOAD.
    match parse_elf(&b) {
        Ok(image) if image.max_align == 4096 => {}
        Ok(image) => {
            let _ = image;
            return TestResult::Fail("default alignment should be the page size");
        }
        Err(_) => return TestResult::Fail("baseline image failed to parse"),
    }

    // 2 MiB is honoured.
    b[ph + 0x30..ph + 0x38].copy_from_slice(&0x20_0000u64.to_le_bytes());
    match parse_elf(&b) {
        Ok(image) if image.max_align == 0x20_0000 => {}
        Ok(_) => return TestResult::Fail("a 2 MiB p_align was not picked up"),
        Err(_) => return TestResult::Fail("2 MiB-aligned image failed to parse"),
    }

    // A non-power-of-two alignment is skipped, leaving the page-size floor.
    b[ph + 0x30..ph + 0x38].copy_from_slice(&0x30_0000u64.to_le_bytes());
    match parse_elf(&b) {
        Ok(image) if image.max_align == 4096 => {}
        Ok(_) => return TestResult::Fail("a non-power-of-two p_align was honoured"),
        Err(_) => return TestResult::Fail("odd-aligned image failed to parse"),
    }

    // An alignment below the page size never lowers the floor.
    b[ph + 0x30..ph + 0x38].copy_from_slice(&64u64.to_le_bytes());
    match parse_elf(&b) {
        Ok(image) if image.max_align == 4096 => TestResult::Pass,
        Ok(_) => TestResult::Fail("a sub-page p_align lowered the floor"),
        Err(_) => TestResult::Fail("sub-page-aligned image failed to parse"),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("userspace/elf", smoke_userspace_max_align_tracks_pt_load);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_auxv_reports_real_hwcaps() -> TestResult {
    // AT_HWCAP is how a process discovers what the CPU can do before it may
    // execute a feature-dependent instruction. This kernel emitted no AT_HWCAP
    // entry at all and a hardcoded `AT_HWCAP2 = 0`, so on aarch64 libc fell back
    // to its generic string routines and — more to the point — no program could
    // discover Memory Tagging, which this kernel supports.
    //
    // Read back from the process's own stack rather than from the builder: the
    // entry has to survive `init_sysv_stack`'s layout to be worth anything, and
    // an auxv the loader believes in but never writes is the exact failure this
    // suite has hit before with AT_RANDOM.
    use crate::load_user_process_with;

    const AT_HWCAP: u64 = 16;
    const AT_HWCAP2: u64 = 26;
    const AT_NULL: u64 = 0;

    let image = || -> alloc::vec::Vec<u8> {
        let mut b = alloc::vec![0u8; 0x2000];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&0x1040u64.to_le_bytes()); // e_entry
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
        let ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes());
        b[ph + 0x08..ph + 0x10].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
        b
    };

    let bytes = image();
    // SAFETY: the harness keeps the kernel direct map live and the frame
    // allocator initialised — the loader's `# Safety` contract.
    let proc = match unsafe { load_user_process_with(&bytes, &["x"], &["A=1"], &[]) } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("load failed"),
    };
    let root = proc.address_space.root;
    let sp = proc.stack_top.as_u64();

    let read_u64 = |va: u64| -> Option<u64> {
        let phys = user_phys_of(root, va)?;
        // SAFETY: `phys` backs this mapped stack qword.
        Some(unsafe { core::ptr::read_unaligned(narf_memory::PhysAddr::new(phys).kernel_ptr()) })
    };

    // SysV layout: argc, argv[], NULL, envp[], NULL, then the auxv pairs.
    let find_aux = |tag: u64| -> Option<u64> {
        let argc = read_u64(sp)?;
        let mut cursor = sp + 8 + (argc + 1) * 8;
        while read_u64(cursor)? != 0 {
            cursor += 8;
        }
        cursor += 8;
        for _ in 0..64 {
            let key = read_u64(cursor)?;
            let val = read_u64(cursor + 8)?;
            if key == AT_NULL {
                return None;
            }
            if key == tag {
                return Some(val);
            }
            cursor += 16;
        }
        None
    };

    let (want_hwcap, want_hwcap2) = crate::hwcap::hwcaps();
    let verdict = match (find_aux(AT_HWCAP), find_aux(AT_HWCAP2)) {
        (None, _) => TestResult::Fail("AT_HWCAP is absent from the auxv"),
        (_, None) => TestResult::Fail("AT_HWCAP2 is absent from the auxv"),
        (Some(cap), Some(cap2)) => {
            if cap != want_hwcap || cap2 != want_hwcap2 {
                TestResult::Fail("auxv HWCAP words disagree with the probed capabilities")
            } else if cap == 0 {
                // Every machine this kernel runs on has *some* capability: on
                // aarch64 FP and AdvSIMD are mandatory in ARMv8-A, and on
                // x86_64 CPUID.1:EDX always reports at least FPU. A zero word
                // means the probe silently failed rather than the CPU being
                // bare, which is what the old hardcoded zero looked like.
                TestResult::Fail("AT_HWCAP is zero — the probe reported nothing")
            } else {
                TestResult::Pass
            }
        }
    };
    let pid = proc.pid;
    drop(proc);
    crate::release_pid(pid);
    verdict
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("userspace/elf", smoke_userspace_auxv_reports_real_hwcaps);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_auxv_carries_execfn() -> TestResult {
    // AT_EXECFN is the path `execve` was given. glibc expands `$ORIGIN` in an
    // RPATH from its directory, so a bundled application resolves its own
    // libraries through it; absent, the process falls back to /proc/self/exe or
    // fails outright.
    //
    // The distinction this test pins is that AT_EXECFN is NOT argv[0]. argv[0]
    // is whatever the caller chose — "-bash" for a login shell, the applet name
    // for a multi-call binary like busybox — so resolving $ORIGIN from it would
    // point at the wrong directory. The image below is loaded with an argv[0]
    // deliberately unlike the path, and the entry must follow the path.
    use crate::{alloc_pid, load_user_process_with_root_file};

    const AT_EXECFN: u64 = 31;
    const AT_NULL: u64 = 0;
    const PATH: &str = "/usr/lib/narf/real-binary";
    const ARGV0: &str = "-notthepath";

    let mut b = alloc::vec![0u8; 0x2000];
    b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&0x1040u64.to_le_bytes());
    b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
    b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
    let ph = 64usize;
    b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes());
    b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes());
    b[ph + 0x08..ph + 0x10].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph + 0x10..ph + 0x18].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph + 0x18..ph + 0x20].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
    b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());

    // SAFETY: the harness keeps the kernel direct map live and the frame
    // allocator initialised — the loader's `# Safety` contract.
    let proc = match unsafe {
        load_user_process_with_root_file(
            &b[..],
            &[ARGV0],
            &["HOME=/root"],
            &[],
            None,
            alloc_pid(),
            None,
            Some(PATH),
        )
    } {
        Ok(p) => p,
        Err(_) => return TestResult::Fail("load failed"),
    };
    let root = proc.address_space.root;
    let sp = proc.stack_top.as_u64();

    let read_u64 = |va: u64| -> Option<u64> {
        let phys = user_phys_of(root, va)?;
        // SAFETY: `phys` backs this mapped stack qword.
        Some(unsafe { core::ptr::read_unaligned(narf_memory::PhysAddr::new(phys).kernel_ptr()) })
    };
    let read_u8 = |va: u64| -> Option<u8> {
        let phys = user_phys_of(root, va)?;
        // SAFETY: `phys` backs this mapped stack byte.
        Some(unsafe { *narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>() })
    };

    let verdict = (|| -> Result<(), &'static str> {
        let argc = read_u64(sp).ok_or("argc unmapped")?;
        if argc != 1 {
            return Err("argc is not 1");
        }
        let argv0_ptr = read_u64(sp + 8).ok_or("argv[0] unmapped")?;
        let mut cursor = sp + 8 + (argc + 1) * 8;
        while read_u64(cursor).ok_or("envp walk left the stack")? != 0 {
            cursor += 8;
        }
        cursor += 8;
        let mut execfn: Option<u64> = None;
        for _ in 0..64 {
            let key = read_u64(cursor).ok_or("auxv walk left the stack")?;
            let val = read_u64(cursor + 8).ok_or("auxv walk left the stack")?;
            if key == AT_NULL {
                break;
            }
            if key == AT_EXECFN {
                execfn = Some(val);
            }
            cursor += 16;
        }
        let at = execfn.ok_or("AT_EXECFN is absent from the auxv")?;
        if at == argv0_ptr {
            return Err("AT_EXECFN points at argv[0] rather than the exec path");
        }
        // Read the NUL-terminated string back and compare it to the path.
        let mut got = alloc::vec::Vec::new();
        for i in 0..PATH.len() as u64 + 1 {
            let byte = read_u8(at + i).ok_or("AT_EXECFN string is not mapped")?;
            if byte == 0 {
                break;
            }
            got.push(byte);
        }
        if got.as_slice() != PATH.as_bytes() {
            return Err("AT_EXECFN does not name the exec path");
        }
        Ok(())
    })();

    let pid = proc.pid;
    drop(proc);
    crate::release_pid(pid);
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("userspace/elf", smoke_userspace_auxv_carries_execfn);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_load_base_honours_segment_alignment() -> TestResult {
    // A toolchain that wants its text eligible for a huge mapping says so with
    // `p_align = 2 MiB`. `binfmt_elf` rounds the randomised load bias DOWN to
    // that alignment (`load_bias &= ~(alignment - 1)`); a loader that ignores it
    // places the segment at a 4 KiB boundary, where no 2 MiB entry can ever back
    // it no matter what the memory subsystem is capable of.
    use crate::load_user_process_with;
    use crate::loader::PROGRAM_DYN_BASE;

    let image = |align: u64| -> alloc::vec::Vec<u8> {
        let mut b = alloc::vec![0u8; 0x2000];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&0x1040u64.to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
        let ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes());
        b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes());
        b[ph + 0x08..ph + 0x10].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&align.to_le_bytes());
        b
    };

    let load = |align: u64| -> Result<u64, &'static str> {
        let bytes = image(align);
        // SAFETY: the harness keeps the kernel direct map live and the frame
        // allocator initialised — the loader's `# Safety` contract.
        let proc = match unsafe { load_user_process_with(&bytes, &["x"], &[], &[]) } {
            Ok(p) => p,
            Err(_) => return Err("load failed"),
        };
        let bias = proc.program_bias;
        let pid = proc.pid;
        drop(proc);
        crate::release_pid(pid);
        Ok(bias)
    };

    // 2 MiB alignment must be honoured, several draws over, because the base is
    // randomised and a single pass could be aligned by luck.
    for _ in 0..8 {
        let bias = match load(0x20_0000) {
            Ok(b) => b,
            Err(why) => return TestResult::Fail(why),
        };
        if bias & 0x1F_FFFF != 0 {
            return TestResult::Fail("a 2 MiB-aligned image did not land 2 MiB-aligned");
        }
        // The nominal base stays unmapped: ABI tests use it as a known-bad user
        // pointer, so rounding down must never land the image exactly on it
        // when randomisation is active.
        if bias < PROGRAM_DYN_BASE {
            return TestResult::Fail("alignment pushed the base below its window");
        }
    }

    // A page-aligned image is unaffected — the bias keeps page granularity and
    // stays inside the window.
    let bias = match load(0x1000) {
        Ok(b) => b,
        Err(why) => return TestResult::Fail(why),
    };
    if bias & 0xFFF != 0 {
        return TestResult::Fail("a page-aligned image lost page alignment");
    }
    if bias < PROGRAM_DYN_BASE {
        return TestResult::Fail("page-aligned base fell below its window");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "userspace/elf",
    smoke_userspace_load_base_honours_segment_alignment
);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_clone_settls_programs_child_tls() -> TestResult {
    // `CLONE_SETTLS` is how every threading library gives a new thread its
    // thread pointer: libc allocates the TLS block itself and hands the kernel
    // the pointer to install in FS_BASE (x86_64) or TPIDR_EL0 (aarch64). The
    // kernel implemented it and NOTHING covered it — so a regression would have
    // stayed silent until a threaded program ran, and then presented as
    // corruption inside libc rather than as a failed clone.
    //
    // The case worth pinning is `CLONE_SETTLS` with `tls == 0`. It must install
    // zero, not fall back to inheriting the parent's register: inheriting would
    // hand two threads the same TLS block, and that corruption surfaces far from
    // its cause.
    use crate::handlers::__test_clone_tls_base;

    const CLONE_SETTLS: u64 = 0x0008_0000;
    const CLONE_VM: u64 = 0x0000_0100;
    const TP: u64 = 0x7f00_1234_5000;

    if __test_clone_tls_base(CLONE_SETTLS, TP) != Some(TP) {
        return TestResult::Fail("CLONE_SETTLS did not install the requested thread pointer");
    }
    // Set alongside the flags a real pthread_create passes.
    if __test_clone_tls_base(CLONE_SETTLS | CLONE_VM, TP) != Some(TP) {
        return TestResult::Fail("CLONE_SETTLS ignored the thread pointer when combined");
    }
    if __test_clone_tls_base(CLONE_SETTLS, 0) != Some(0) {
        return TestResult::Fail("CLONE_SETTLS with tls==0 inherited instead of installing zero");
    }
    // Without the flag the child inherits the live register — whatever it is,
    // including None outside a user task. Compared against the same source the
    // production path reads, so this holds in any harness state.
    // The inherit branch's own source, read through the same hook so the
    // comparison holds in any harness state.
    let inherited = __test_clone_tls_base(0, 0xdead_beef);
    if __test_clone_tls_base(CLONE_VM, TP) != inherited {
        return TestResult::Fail("a clone without CLONE_SETTLS did not inherit the live register");
    }
    if __test_clone_tls_base(0, 0) != inherited {
        return TestResult::Fail("a plain fork did not inherit the live register");
    }
    // And the inherit branch must genuinely ignore the tls argument rather than
    // happening to agree with it.
    if inherited == Some(0xdead_beef) {
        return TestResult::Fail("the inherit branch used the tls argument");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "userspace/tls",
    smoke_userspace_clone_settls_programs_child_tls
);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_coredump_notes_are_well_formed() -> TestResult {
    // A core dump carried exactly one note, NT_PRSTATUS, so a debugger got
    // registers and memory with no idea which program produced them. NT_PRPSINFO
    // (name and command line) and NT_AUXV are added; both had a source already
    // in the /proc bookkeeping.
    //
    // The note format is the thing worth testing, because getting it wrong fails
    // silently: a debugger walking PT_NOTE lands mid-header on the next note and
    // stops, dropping every note after the malformed one — so a wrong pad in the
    // first note would discard the rest and look like they were never written.
    // This walks the segment the way a consumer does.
    use crate::coredump::{__test_prpsinfo, build_note_segment};

    const NT_PRSTATUS: u32 = 1;
    const NT_PRPSINFO: u32 = 3;
    const NT_AUXV: u32 = 6;

    let regs = Default::default();
    let info = __test_prpsinfo(4242, b"crasher");
    // A plausible auxv tail: AT_PAGESZ then AT_NULL.
    let mut auxv = alloc::vec::Vec::new();
    auxv.extend_from_slice(&6u64.to_ne_bytes());
    auxv.extend_from_slice(&4096u64.to_ne_bytes());
    auxv.extend_from_slice(&0u64.to_ne_bytes());
    auxv.extend_from_slice(&0u64.to_ne_bytes());

    let seg = build_note_segment(&regs, &info, &auxv);

    // Walk it: n_namesz, n_descsz, n_type, name padded to 4, desc padded to 4.
    let mut seen: alloc::vec::Vec<(u32, u32)> = alloc::vec::Vec::new();
    let mut off = 0usize;
    while off + 12 <= seg.len() {
        let namesz = u32::from_ne_bytes(seg[off..off + 4].try_into().unwrap_or([0; 4]));
        let descsz = u32::from_ne_bytes(seg[off + 4..off + 8].try_into().unwrap_or([0; 4]));
        let ntype = u32::from_ne_bytes(seg[off + 8..off + 12].try_into().unwrap_or([0; 4]));
        if namesz == 0 {
            return TestResult::Fail("a note declared a zero-length name");
        }
        let name_at = off + 12;
        let name_end = name_at + namesz as usize;
        if name_end > seg.len() {
            return TestResult::Fail("a note's name runs past the segment");
        }
        if &seg[name_at..name_end - 1] != b"CORE" || seg[name_end - 1] != 0 {
            return TestResult::Fail("a note is not a NUL-terminated CORE note");
        }
        let desc_at = (name_end + 3) & !3;
        let desc_end = desc_at + descsz as usize;
        if desc_end > seg.len() {
            return TestResult::Fail("a note's descriptor runs past the segment");
        }
        seen.push((ntype, descsz));
        off = (desc_end + 3) & !3;
    }
    if off != seg.len() {
        return TestResult::Fail("the note segment has trailing bytes — a pad is wrong");
    }

    // All three present, in the order a consumer expects to find them.
    let types: alloc::vec::Vec<u32> = seen.iter().map(|(t, _)| *t).collect();
    if types != alloc::vec![NT_PRSTATUS, NT_PRPSINFO, NT_AUXV] {
        return TestResult::Fail("the note segment does not carry PRSTATUS, PRPSINFO and AUXV");
    }
    // The auxv descriptor must be the bytes handed in, not a truncation.
    if seen[2].1 as usize != auxv.len() {
        return TestResult::Fail("the AUXV note's descriptor size does not match its input");
    }
    // PRPSINFO must be the full 136-byte struct — a short one reads as garbage
    // fields rather than being rejected.
    if seen[1].1 != 136 {
        return TestResult::Fail("NT_PRPSINFO is not the expected 136-byte elf_prpsinfo");
    }
    // An empty auxv omits the note rather than emitting an empty one.
    let without = build_note_segment(&regs, &info, &[]);
    if without.len() >= seg.len() {
        return TestResult::Fail("an empty auxv still emitted a note");
    }
    TestResult::Pass
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "userspace/elf",
    smoke_userspace_coredump_notes_are_well_formed
);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_boot_path_load_demand_pages() -> TestResult {
    // Boot-init used to slurp its PID 1 into a `Vec` (`read_path_from_vfs`) and
    // hand the loader a byte slice, so the one process on the system guaranteed
    // to be large — systemd is tens of megabytes — was the only one that paid the
    // full read and the full resident cost, while every process it went on to
    // exec got demand paging. The asymmetry was an accident of which function
    // boot happened to call.
    //
    // `load_user_process_from_path` is the fix, and it is tested HERE rather than
    // through boot because the systemd path needs an `init=/usr/lib/systemd/systemd` token and a
    // real rootfs that CI does not have — the same "wired but never executed"
    // trap that this loader's demand paging fell into once already. Driving the
    // function directly is what makes the change verified rather than plausible.
    use crate::process::{load_user_process_from_path, resolve_exec_file};
    use narf_filesystem::{bootstrap_mount_authority, registry, MemFs};
    use narf_memory::{RegionPerms, VirtAddr};

    // 64 pages of congruent, page-aligned text: over the loader's demand floor,
    // and large enough that eager copying would be unmistakable in the resident
    // count.
    const TEXT_PAGES: u64 = 64;
    const TEXT_BYTES: u64 = TEXT_PAGES * 4096;
    const SEG_FOFF: u64 = 0x1000;

    let mut elf = alloc::vec![0u8; (SEG_FOFF + TEXT_BYTES) as usize];
    elf[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    elf[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    elf[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
    elf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    elf[0x18..0x20].copy_from_slice(&(SEG_FOFF + 0x40).to_le_bytes());
    elf[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
    elf[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    elf[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    elf[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes());
    let ph = 64usize;
    elf[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
    elf[ph + 0x08..ph + 0x10].copy_from_slice(&SEG_FOFF.to_le_bytes());
    elf[ph + 0x10..ph + 0x18].copy_from_slice(&SEG_FOFF.to_le_bytes());
    elf[ph + 0x18..ph + 0x20].copy_from_slice(&SEG_FOFF.to_le_bytes());
    elf[ph + 0x20..ph + 0x28].copy_from_slice(&TEXT_BYTES.to_le_bytes());
    elf[ph + 0x28..ph + 0x30].copy_from_slice(&TEXT_BYTES.to_le_bytes());
    elf[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
    for k in 0..TEXT_PAGES {
        let start = (SEG_FOFF + k * 4096) as usize;
        elf[start..start + 4096].fill(0x51u8.wrapping_add(k as u8));
    }

    let auth = bootstrap_mount_authority();
    let mount = registry()
        .mount(
            &auth,
            "/boot-path-load",
            MemFs::with_seeds("boot-path-load", &[("pid1", elf.as_slice())]),
        )
        .ok();
    let path = "/boot-path-load/pid1";

    let verdict = (|| -> Result<(), &'static str> {
        // The resolver boot uses for its "is it there?" check must agree with the
        // file the loader then opens.
        let (_, size) =
            resolve_exec_file(path).ok_or("resolve_exec_file did not find the image")?;
        if size != elf.len() as u64 {
            return Err("resolve_exec_file reported the wrong size");
        }

        // SAFETY: the harness keeps the kernel direct map live and the frame
        // allocator initialised — the loader's `# Safety` contract.
        let proc = match unsafe {
            load_user_process_from_path(path, &["pid1"], &[], &[], None, crate::alloc_pid())
        } {
            Ok(p) => p,
            Err(_) => return Err("load_user_process_from_path failed"),
        };
        let resident = proc.address_space.memory_stats().resident_pages;
        let text_va = proc.program_bias.wrapping_add(SEG_FOFF);
        let demand = proc
            .address_space
            .lookup(VirtAddr::new(text_va))
            .is_some_and(|region| {
                region.perms.contains(RegionPerms::FILE_DEMAND) && region.phys.is_empty()
            });
        let pid = proc.pid;
        drop(proc);
        crate::release_pid(pid);

        if !demand {
            return Err("a path-loaded image was copied eagerly");
        }
        // 64 pages of text must not be resident. The stack and the auxv pages are,
        // so this is a ceiling rather than zero.
        if resident >= TEXT_PAGES {
            return Err("a path-loaded image left its text resident");
        }
        Ok(())
    })();

    if let Some(h) = &mount {
        let _ = registry().unmount(h, "/boot-path-load");
    }
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!("userspace/elf", smoke_userspace_boot_path_load_demand_pages);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn smoke_userspace_bti_guards_only_declaring_images() -> TestResult {
    // aarch64 Branch Target Identification, driven by the binary's own
    // `PT_GNU_PROPERTY` note. The kernel detected FEAT_BTI and never enabled it:
    // `bti.rs` had `caps()` and a comment saying the descriptor GP bit "is a
    // `memory/` concern", and nothing in `memory/` set it.
    //
    // The NEGATIVE case is the one that matters. BTI faults an indirect branch
    // that does not land on a `BTI` instruction, so guarding a binary compiled
    // without landing pads kills it on its first PLT call — a crash with no
    // diagnostic pointing back here. An over-eager guard bit is far worse than a
    // missing one, so this test checks both directions and would fail if the
    // loader ever guarded by policy rather than by declaration.
    use crate::load_user_process_with;
    use narf_memory::{RegionPerms, VirtAddr};

    const SEG_FOFF: u64 = 0x1000;
    const AARCH64_AND: u32 = 0xc000_0000;
    const BTI_BIT: u32 = 1 << 0;

    // An ET_DYN with one R|X PT_LOAD, optionally carrying a property note that
    // declares BTI.
    let image = |declare_bti: bool| -> alloc::vec::Vec<u8> {
        let note_foff = 0x800usize;
        let mut b = alloc::vec![0u8; (SEG_FOFF + 0x1000) as usize];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        b[0x12..0x14].copy_from_slice(&EM_NATIVE_TEST.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&(SEG_FOFF + 0x40).to_le_bytes());
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&(if declare_bti { 2u16 } else { 1u16 }).to_le_bytes());
        let ph = 64usize;
        b[ph..ph + 0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 0x04..ph + 0x08].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
        b[ph + 0x08..ph + 0x10].copy_from_slice(&SEG_FOFF.to_le_bytes());
        b[ph + 0x10..ph + 0x18].copy_from_slice(&SEG_FOFF.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&SEG_FOFF.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x28..ph + 0x30].copy_from_slice(&0x1000u64.to_le_bytes());
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
        if declare_bti {
            // NT_GNU_PROPERTY_TYPE_0 note: "GNU\0", one FEATURE_1_AND record.
            let desc_len = 16usize; // pr_type, pr_datasz, 4-byte bitmap, pad
            b[note_foff..note_foff + 4].copy_from_slice(&4u32.to_le_bytes());
            b[note_foff + 4..note_foff + 8].copy_from_slice(&(desc_len as u32).to_le_bytes());
            b[note_foff + 8..note_foff + 12].copy_from_slice(&5u32.to_le_bytes());
            b[note_foff + 12..note_foff + 16].copy_from_slice(b"GNU\0");
            let d = note_foff + 16;
            b[d..d + 4].copy_from_slice(&AARCH64_AND.to_le_bytes());
            b[d + 4..d + 8].copy_from_slice(&4u32.to_le_bytes());
            b[d + 8..d + 12].copy_from_slice(&BTI_BIT.to_le_bytes());
            let ph1 = ph + 56;
            let note_len = (16 + desc_len) as u64;
            b[ph1..ph1 + 0x04].copy_from_slice(&0x6474_e553u32.to_le_bytes());
            b[ph1 + 0x04..ph1 + 0x08].copy_from_slice(&4u32.to_le_bytes()); // PF_R
            b[ph1 + 0x08..ph1 + 0x10].copy_from_slice(&(note_foff as u64).to_le_bytes());
            b[ph1 + 0x20..ph1 + 0x28].copy_from_slice(&note_len.to_le_bytes());
            b[ph1 + 0x28..ph1 + 0x30].copy_from_slice(&note_len.to_le_bytes());
            b[ph1 + 0x30..ph1 + 0x38].copy_from_slice(&8u64.to_le_bytes());
        }
        b
    };

    // Load and report whether the text region carries GUARDED.
    let guarded_of = |declare_bti: bool| -> Result<bool, &'static str> {
        let bytes = image(declare_bti);
        // SAFETY: the harness keeps the kernel direct map live and the frame
        // allocator initialised — the loader's `# Safety` contract.
        let proc = match unsafe { load_user_process_with(&bytes, &["x"], &[], &[]) } {
            Ok(p) => p,
            Err(_) => return Err("load failed"),
        };
        let text_va = proc.program_bias.wrapping_add(SEG_FOFF);
        let guarded = proc
            .address_space
            .lookup(VirtAddr::new(text_va))
            .map(|region| region.perms.contains(RegionPerms::GUARDED));
        let pid = proc.pid;
        drop(proc);
        crate::release_pid(pid);
        guarded.ok_or("text segment is not mapped")
    };

    // A binary that did NOT declare BTI must never be guarded — on either arch,
    // and regardless of what the CPU supports.
    match guarded_of(false) {
        Ok(true) => return TestResult::Fail("an image without the BTI property was guarded"),
        Ok(false) => {}
        Err(why) => return TestResult::Fail(why),
    }

    // A binary that declared it is guarded exactly when the hardware has
    // FEAT_BTI. Comparing against the same capability the loader consults keeps
    // this meaningful on a CPU without BTI (where the answer is "not guarded")
    // instead of skipping.
    #[cfg(target_arch = "aarch64")]
    let want = narf_arch::aarch64::bti::caps();
    // x86_64 has no page-attribute equivalent: CET/IBT is MSR state and a shadow
    // stack, so a declaring image must still come back unguarded here.
    #[cfg(not(target_arch = "aarch64"))]
    let want = false;

    match guarded_of(true) {
        Ok(got) if got == want => TestResult::Pass,
        Ok(_) => TestResult::Fail("a BTI-declaring image did not match the CPU's capability"),
        Err(why) => TestResult::Fail(why),
    }
}
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
kernel_test_in!(
    "userspace/elf",
    smoke_userspace_bti_guards_only_declaring_images
);

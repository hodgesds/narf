// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What loading a program costs the kernel: the sizes in ELF headers do not
//! decide how much it allocates, and a load that fails gives back what it took.

use alloc::vec::Vec;

use narf_memory::{AddressSpace, AddressSpaceError, VirtAddr};

use crate::abi_test_support::*;
use crate::elf::ExecBytes;
use crate::loader::LoadError;
use crate::process::DEFAULT_USER_STACK_TOP;
use crate::{ElfError, LoadBytesError, ProcessLoadError, TlsError, UserProcess, TLS_REGION_BASE};

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_TLS: u32 = 7;
const PF_R: u32 = 4;
const PF_X: u32 = 1;

const SIGSEGV: u32 = 11;

const PAGE: u64 = 4096;
/// Where the test programs lie, and where their bytes start in the image.
const TEXT_VA: u64 = 0x0000_0080_0000_1000;
const TEXT_OFF: u64 = 0x1000;

/// A program header with `p_filesz == p_memsz`, readable.
#[derive(Copy, Clone)]
struct Header {
    p_type: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

const fn header(p_type: u32, offset: u64, vaddr: u64, size: u64) -> Header {
    Header {
        p_type,
        offset,
        vaddr,
        filesz: size,
        memsz: size,
        align: PAGE,
    }
}

/// One page of text at [`TEXT_VA`].
const TEXT: Header = header(PT_LOAD, TEXT_OFF, TEXT_VA, PAGE);

/// A native ELF64 image of `size` bytes with these program headers.
fn image(e_type: u16, headers: &[Header], size: u64) -> Vec<u8> {
    let machine: u16 = if cfg!(target_arch = "x86_64") {
        62
    } else {
        183
    };
    let mut b = alloc::vec![0u8; size as usize];
    b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b[0x10..0x12].copy_from_slice(&e_type.to_le_bytes());
    b[0x12..0x14].copy_from_slice(&machine.to_le_bytes());
    b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    b[0x18..0x20].copy_from_slice(&(TEXT_VA + 0x100).to_le_bytes()); // e_entry
    b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    b[0x38..0x3A].copy_from_slice(&(headers.len() as u16).to_le_bytes());
    for (h, at) in headers.iter().zip((64..).step_by(56)) {
        let p: &mut [u8] = &mut b[at..at + 56];
        p[..0x04].copy_from_slice(&h.p_type.to_le_bytes());
        p[0x04..0x08].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        p[0x08..0x10].copy_from_slice(&h.offset.to_le_bytes());
        p[0x10..0x18].copy_from_slice(&h.vaddr.to_le_bytes());
        p[0x18..0x20].copy_from_slice(&h.vaddr.to_le_bytes());
        p[0x20..0x28].copy_from_slice(&h.filesz.to_le_bytes());
        p[0x28..0x30].copy_from_slice(&h.memsz.to_le_bytes());
        p[0x30..0x38].copy_from_slice(&h.align.to_le_bytes());
    }
    b
}

/// Load an image that has no file, which copies all of its segments.
fn load<S: ExecBytes + ?Sized>(src: &S, argv: &[&str]) -> Result<UserProcess, ProcessLoadError> {
    let pid = crate::alloc_pid();
    // SAFETY: the kernel-test harness keeps the kernel's direct map live and
    // the frame allocator initialised, which is the loader's contract.
    let loaded = unsafe {
        crate::load_user_process_with_root_file(src, argv, &[], &[], None, pid, None, None)
    };
    if loaded.is_err() {
        crate::release_pid(pid);
    }
    loaded
}

fn unload(process: UserProcess) {
    let pid = process.pid;
    drop(process);
    crate::release_pid(pid);
}

/// What a load that has to fail failed with.
fn failure(loaded: Result<UserProcess, ProcessLoadError>) -> Option<ProcessLoadError> {
    match loaded {
        Ok(process) => {
            unload(process);
            None
        }
        Err(e) => Some(e),
    }
}

/// How many loads [`pages_lost`] does.
const LOADS: usize = 32;
/// Each load of these tests has this many pages in hand when it fails, or more.
const PAGES_IN_HAND: u64 = 240;

/// Free memory that [`LOADS`] times `load` takes and does not give back.
fn pages_lost(mut load: impl FnMut() -> Result<(), &'static str>) -> Result<u64, &'static str> {
    // What the first one leaves in the caches of the heap is not lost.
    load()?;
    let before = narf_memory::frame_stats().free;
    for _ in 0..LOADS {
        load()?;
    }
    let after = narf_memory::frame_stats().free;
    Ok(before.saturating_sub(after) as u64)
}

/// An image whose bytes cannot be read from `end` on.
struct Unreadable {
    bytes: Vec<u8>,
    end: u64,
}

impl ExecBytes for Unreadable {
    fn size(&self) -> u64 {
        self.bytes.len() as u64
    }
    fn read_exact_at(&self, off: u64, dst: &mut [u8]) -> Result<(), ElfError> {
        if off + dst.len() as u64 > self.end {
            return Err(ElfError::ImageReadFailed);
        }
        self.bytes[..].read_exact_at(off, dst)
    }
}

/// Wherever a load fails, it gives back the pages that it has allocated: for a
/// segment that overlaps another, for one that cannot be read, for the stack
/// and for the TLS block.
fn smoke_exec_load_failure_gives_the_pages_back() -> TestResult {
    const SIZE: u64 = 256 * PAGE;
    let overlap = image(
        ET_EXEC,
        &[
            header(PT_LOAD, TEXT_OFF, TEXT_VA, SIZE),
            header(PT_LOAD, TEXT_OFF, TEXT_VA + SIZE - PAGE, SIZE),
        ],
        TEXT_OFF + SIZE,
    );
    let unreadable = Unreadable {
        bytes: image(
            ET_EXEC,
            &[header(PT_LOAD, TEXT_OFF, TEXT_VA, SIZE)],
            TEXT_OFF + SIZE,
        ),
        end: TEXT_OFF + SIZE - PAGE,
    };
    let on_the_stack = image(
        ET_EXEC,
        &[
            TEXT,
            header(PT_LOAD, TEXT_OFF, DEFAULT_USER_STACK_TOP - PAGE, PAGE),
        ],
        TEXT_OFF + PAGE,
    );
    let argument = "a".repeat(SIZE as usize);
    let mut tls = header(PT_TLS, TEXT_OFF, TEXT_VA, 16);
    tls.memsz = PAGES_IN_HAND * PAGE;
    let on_the_tls = image(
        ET_EXEC,
        &[TEXT, header(PT_LOAD, TEXT_OFF, TLS_REGION_BASE, PAGE), tls],
        TEXT_OFF + PAGE,
    );

    let overlaps = AddressSpaceError::Overlap;
    let in_segment = |e| ProcessLoadError::Load(LoadBytesError::Load(LoadError::AddressSpace(e)));
    let not_read = ProcessLoadError::Load(LoadBytesError::Elf(ElfError::ImageReadFailed));
    let lost = [
        pages_lost(|| {
            (failure(load(&overlap[..], &["x"])) == Some(in_segment(overlaps)))
                .then_some(())
                .ok_or("overlapping segments did not fail as such")
        }),
        pages_lost(|| {
            (failure(load(&unreadable, &["x"])) == Some(not_read))
                .then_some(())
                .ok_or("an unreadable segment did not fail as such")
        }),
        pages_lost(|| {
            // The stack is where the segment is only if it is not randomized.
            let randomized = narf_memory::kaslr::set_user_aslr(false);
            let failed = failure(load(&on_the_stack[..], &[argument.as_str()]));
            narf_memory::kaslr::set_user_aslr(randomized);
            (failed == Some(ProcessLoadError::StackMapFailed))
                .then_some(())
                .ok_or("a segment in the place of the stack did not fail as such")
        }),
        pages_lost(|| {
            (failure(load(&on_the_tls[..], &["x"]))
                == Some(ProcessLoadError::Tls(TlsError::Map(overlaps))))
            .then_some(())
            .ok_or("a segment in the place of the TLS block did not fail as such")
        }),
    ];
    let messages = [
        "overlapping segments kept memory",
        "an unreadable segment kept memory",
        "a stack that could not be mapped kept memory",
        "a TLS block that could not be mapped kept memory",
    ];
    for (lost, message) in lost.into_iter().zip(messages) {
        match lost {
            Err(message) => return TestResult::Fail(message),
            // The rest of the kernel allocates as well, but not that much.
            Ok(pages) if pages >= LOADS as u64 * PAGES_IN_HAND / 2 => {
                return TestResult::Fail(message);
            }
            Ok(_) => {}
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/exec",
    smoke_exec_load_failure_gives_the_pages_back
);

/// The bytes at `va`, which has a page.
fn mapped_bytes<const N: usize>(space: &AddressSpace, va: u64) -> Option<[u8; N]> {
    let region = space.lookup(VirtAddr::new(va))?;
    let phys = region.backing_at(((va - region.base.as_u64()) / PAGE) as usize);
    let at = (va % PAGE) as usize;
    if phys.raw() == 0 || at + N > PAGE as usize {
        return None;
    }
    // SAFETY: the region holds the frame while `space` is borrowed, and the
    // bytes lie inside it.
    Some(unsafe {
        phys.kernel_ptr::<u8>()
            .add(at)
            .cast::<[u8; N]>()
            .read_unaligned()
    })
}

/// The kernel lays out a small TLS block. A program whose `PT_TLS` asks for a
/// large one, by its size or its alignment, runs without it, as every program
/// does on Linux.
fn smoke_exec_load_stages_only_a_small_tls_block() -> TestResult {
    const INITIAL: &[u8; 16] = b"tls initial data";
    let run = |memsz: u64, align: u64, body: &dyn Fn(&UserProcess, u64) -> bool| {
        let mut tls = header(PT_TLS, TEXT_OFF, TEXT_VA, INITIAL.len() as u64);
        tls.memsz = memsz;
        tls.align = align;
        let mut bytes = image(ET_EXEC, &[TEXT, tls], TEXT_OFF + PAGE);
        bytes[TEXT_OFF as usize..][..INITIAL.len()].copy_from_slice(INITIAL);
        let Ok(process) = load(&bytes[..], &["x"]) else {
            return false;
        };
        let good = process
            .address_space
            .lookup(VirtAddr::new(TLS_REGION_BASE))
            .is_some_and(|region| body(&process, region.len));
        unload(process);
        good
    };

    let small = crate::TlsTemplate {
        file_off: TEXT_OFF,
        file_size: INITIAL.len() as u64,
        mem_size: 0x40,
        align: 16,
        vaddr: TEXT_VA,
    };
    let staged = run(small.mem_size, small.align, &|process, _| {
        let at = process
            .fs_base
            .zip(crate::tls::block_displacement_from_tp(&small))
            .map(|(tp, displacement)| tp.wrapping_add_signed(displacement));
        at.and_then(|at| mapped_bytes(&process.address_space, at)) == Some(*INITIAL)
    });
    if !staged {
        return TestResult::Fail("a small TLS block does not hold the initial data");
    }
    for (memsz, align) in [
        (3 << 20, 16),
        (1 << 60, 16),
        (u64::MAX, 1),
        (0x40, 1 << 40),
        (0x40, 1 << 63),
    ] {
        // The kernel's own block takes two pages.
        if !run(memsz, align, &|process, len| {
            process.fs_base.is_some() && len <= 2 * PAGE
        }) {
            return TestResult::Fail("a program with a large PT_TLS did not load without it");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/exec",
    smoke_exec_load_stages_only_a_small_tls_block
);

/// `load_elf_binary` on `PT_INTERP`: the first one names the interpreter, in 2
/// to `PATH_MAX` bytes that end in a NUL.
fn smoke_exec_parse_bounds_the_interpreter_path() -> TestResult {
    let parse = |path: &[u8]| {
        let interp = header(PT_INTERP, TEXT_OFF, 0, path.len() as u64);
        let second = header(PT_INTERP, 0, 0, 1);
        let mut bytes = image(ET_EXEC, &[TEXT, interp, second], TEXT_OFF + 2 * PAGE);
        bytes[TEXT_OFF as usize..][..path.len()].copy_from_slice(path);
        crate::parse_elf(&bytes).map(|image| image.interp)
    };
    let mut longest = alloc::vec![b'/'; PAGE as usize];
    longest[PAGE as usize - 1] = 0;
    let mut too_long = longest.clone();
    too_long.push(0);
    for path in [&b"/lib/ld.so\0"[..], &b"/\0"[..], &longest[..]] {
        let name = core::str::from_utf8(&path[..path.len() - 1]).ok();
        match parse(path) {
            Ok(interp) if interp.is_some() && interp.as_deref() == name => {}
            _ => return TestResult::Fail("a good interpreter path was not taken"),
        }
    }
    // Also when the first one names nothing that can be opened.
    if parse(&b"\xFF\0"[..]) != Ok(None) {
        return TestResult::Fail("a second PT_INTERP was read");
    }
    for path in [&b""[..], &b"\0"[..], &b"/lib/ld.so"[..], &too_long[..]] {
        if parse(path) != Err(ElfError::InterpOutOfBounds) {
            return TestResult::Fail("a bad interpreter path was not refused");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/exec",
    smoke_exec_parse_bounds_the_interpreter_path
);

/// A `PT_DYNAMIC` array is read up to 64 KiB, and only once, however long it is
/// and however many headers name one.
fn smoke_exec_parse_bounds_the_dynamic_array() -> TestResult {
    const ENTRIES: u64 = 3 * 4096;
    let array = header(PT_DYNAMIC, TEXT_OFF, TEXT_VA, ENTRIES * 16);
    let mut bytes = image(
        ET_EXEC,
        &[TEXT, array, array, array],
        TEXT_OFF + ENTRIES * 16,
    );
    bytes[TEXT_OFF as usize..].fill(1);
    match crate::parse_elf(&bytes) {
        Ok(image) if image.dynamic.len() == 4096 => {}
        Ok(_) => return TestResult::Fail("a long PT_DYNAMIC was read beyond its limit"),
        Err(_) => return TestResult::Fail("a long PT_DYNAMIC failed the image"),
    }
    // An ordinary one, up to its DT_NULL.
    bytes[TEXT_OFF as usize + 3 * 16..][..16].fill(0);
    match crate::parse_elf(&bytes) {
        Ok(image) if image.dynamic.len() == 3 => {}
        _ => return TestResult::Fail("the entries before DT_NULL were not read"),
    }
    // An empty one, before one that is not.
    let empty = header(PT_DYNAMIC, 0, 0, 0);
    let mut bytes = image(ET_EXEC, &[TEXT, empty, array], TEXT_OFF + ENTRIES * 16);
    bytes[TEXT_OFF as usize..].fill(1);
    match crate::parse_elf(&bytes) {
        Ok(image) if image.dynamic.is_empty() => TestResult::Pass,
        _ => TestResult::Fail("a second PT_DYNAMIC was read"),
    }
}
kernel_test_in!("userspace/exec", smoke_exec_parse_bounds_the_dynamic_array);

/// A segment that ends past the user half, or an alignment that no load address
/// has, fails the load before anything is mapped.
fn smoke_exec_load_refuses_segments_out_of_reach() -> TestResult {
    let mut endless = TEXT;
    endless.memsz = u64::MAX;
    let mut beyond = TEXT;
    beyond.memsz = AddressSpace::USER_HALF_END;
    let mut aligned = header(PT_LOAD, TEXT_OFF, TEXT_OFF, PAGE);
    aligned.align = 1 << 63;
    for (e_type, segment) in [
        (ET_EXEC, endless),
        (ET_EXEC, beyond),
        (ET_DYN, endless),
        (ET_DYN, aligned),
    ] {
        let bytes = image(e_type, &[segment], TEXT_OFF + PAGE);
        if failure(load(&bytes[..], &["x"]))
            != Some(ProcessLoadError::Load(LoadBytesError::ImageWindowOverflow))
        {
            return TestResult::Fail("a segment out of reach was not refused as such");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/exec",
    smoke_exec_load_refuses_segments_out_of_reach
);

/// Every segment of an image without a file is copied, so together they may not
/// come to more than twice its size, however many of them name the same bytes.
fn smoke_exec_load_bounds_the_copies_of_an_image() -> TestResult {
    const SIZE: u64 = 16 * PAGE;
    let copies: Vec<Header> = (0..3)
        .map(|nr| header(PT_LOAD, TEXT_OFF, TEXT_VA + nr * SIZE, SIZE))
        .collect();
    let of = |count: usize| image(ET_EXEC, &copies[..count], TEXT_OFF + SIZE);
    if failure(load(&of(3)[..], &["x"]))
        != Some(ProcessLoadError::Load(LoadBytesError::ByteCopyOutOfBounds))
    {
        return TestResult::Fail("segments of three times the image were not refused");
    }
    match load(&of(2)[..], &["x"]) {
        Ok(process) => unload(process),
        Err(_) => return TestResult::Fail("two segments of the same bytes did not load"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/exec",
    smoke_exec_load_bounds_the_copies_of_an_image
);

/// The pages of a new program count towards the memory cgroup of the task that
/// loads it, and stop counting when they are given back.
#[cfg(feature = "cgroup")]
fn smoke_exec_load_is_charged_to_the_memory_cgroup() -> TestResult {
    use narf_filesystem::cgroupfs::{attach_by_path, task_exited, task_released};
    use narf_memory::frame::user_charged_bytes;

    const CONTROL: &core::ffi::CStr = c"/sys/fs/cgroup/cgroup.subtree_control";
    const GROUP: &core::ffi::CStr = c"/sys/fs/cgroup/t_exec_load";
    /// A process id that no task has. The allocator charges to it.
    const PID: u64 = 3_300_000_801;
    const SIZE: u64 = 16 * PAGE;

    let set_control = |text: &[u8]| {
        let Some(fd) = call_open(CONTROL.as_ptr() as u64, 1).and_then(|fd| u64::try_from(fd).ok())
        else {
            return false;
        };
        let written = call(
            Syscall::Write.raw(),
            a2(fd, text.as_ptr() as u64, text.len() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd));
        written.is_some_and(|written| written > 0)
    };
    let program = image(
        ET_EXEC,
        &[header(PT_LOAD, TEXT_OFF, TEXT_VA, SIZE)],
        TEXT_OFF + SIZE,
    );
    let mut built_in = true;
    let result = with_setup(|| {
        if !set_control(b"+memory") {
            built_in = false;
            return Ok(());
        }
        let _ = call_rmdir(GROUP.as_ptr() as u64);
        let outcome = (|| {
            if call_mkdir(GROUP.as_ptr() as u64, 0o755) != Some(0) {
                return Err("mkdir of the test cgroup failed");
            }
            attach_by_path("/t_exec_load", PID).map_err(|_| "placing the process failed")?;
            let before = user_charged_bytes();
            narf_memory::install_cgroup_pid_provider(|| Some(PID));
            let loaded = load(&program[..], &["x"]);
            narf_scheduler::install_memory_pid_provider();
            let during = user_charged_bytes();
            unload(loaded.map_err(|_| "the program did not load")?);
            let after = user_charged_bytes();
            if during < before + SIZE + PAGE {
                return Err("the segment and the stack were not charged");
            }
            if after > before {
                return Err("the charge outlived the program");
            }
            Ok(())
        })();
        task_exited(PID);
        task_released(PID);
        let _ = call_rmdir(GROUP.as_ptr() as u64);
        let _ = set_control(b"-memory");
        outcome
    });
    if built_in {
        result
    } else {
        TestResult::Skip("the memory controller is not built in")
    }
}
#[cfg(feature = "cgroup")]
kernel_test_in!(
    "userspace/exec",
    smoke_exec_load_is_charged_to_the_memory_cgroup
);

/// `elf_map`: a segment whose place in the page differs from that of its bytes
/// in the file cannot be mapped. That is found past the point of no return, so the
/// caller does not run on: `bprm_execve` has it die of SIGSEGV.
fn smoke_execve_refuses_a_misaligned_segment() -> TestResult {
    let good = image(ET_EXEC, &[TEXT], TEXT_OFF + PAGE);
    let misaligned = image(
        ET_EXEC,
        &[header(PT_LOAD, TEXT_OFF + 8, TEXT_VA, 0x100)],
        TEXT_OFF + PAGE,
    );
    // Only bytes of the file have to be mapped.
    let mut bss = header(PT_LOAD, TEXT_OFF + 8, TEXT_VA + PAGE, 0);
    bss.memsz = PAGE;
    let with_bss = image(ET_EXEC, &[TEXT, bss], TEXT_OFF + PAGE);
    with_programs(
        "/exec-load",
        "exec-load",
        &[
            ("good", good.as_slice()),
            ("misaligned", misaligned.as_slice()),
            ("bss", with_bss.as_slice()),
        ],
        || {
            // The harness has no user task to enter a new image with, so an
            // exec that succeeds ends in -ENOSYS.
            for (path, end, killed) in [
                (c"/exec-load/misaligned", ENOEXEC, true),
                (c"/exec-load/good", ENOSYS, false),
                (c"/exec-load/bss", ENOSYS, false),
            ] {
                if call(Syscall::Execve.raw(), a2(path.as_ptr() as u64, 0, 0)) != Some(end) {
                    return Err("wrong end of an execve");
                }
                if crate::handlers::is_signal_pending(FAKE_TASK) != killed {
                    return Err("not just the execve past its point of no return is fatal");
                }
                crate::handlers::clear_signal_pending(FAKE_TASK, SIGSEGV);
            }
            Ok(())
        },
    )
}
kernel_test_in!("userspace/exec", smoke_execve_refuses_a_misaligned_segment);

/// Want of memory is told from a bad image: `ENOMEM`, and not `ENOEXEC`, for
/// which a shell goes on to read the file as a script.
fn smoke_exec_load_tells_no_memory_from_a_bad_image() -> TestResult {
    let segment = |e| ProcessLoadError::Load(LoadBytesError::Load(LoadError::AddressSpace(e)));
    let none = narf_memory::FrameAllocError::Exhausted;
    for (error, no_memory) in [
        (ProcessLoadError::StackAllocFailed, true),
        (ProcessLoadError::Load(LoadBytesError::NoFrame), true),
        (ProcessLoadError::Tls(TlsError::Frames(none)), true),
        (
            ProcessLoadError::Tls(TlsError::Materialize(AddressSpaceError::AllocationFailed)),
            true,
        ),
        (
            ProcessLoadError::Load(LoadBytesError::Elf(ElfError::NoMemory)),
            true,
        ),
        (segment(AddressSpaceError::AllocationFailed), true),
        (segment(AddressSpaceError::Overlap), false),
        (ProcessLoadError::StackMapFailed, false),
        (
            ProcessLoadError::Load(LoadBytesError::Elf(ElfError::BadMagic)),
            false,
        ),
    ] {
        if error.is_out_of_memory() != no_memory {
            return TestResult::Fail("a load error is of the wrong kind");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/exec",
    smoke_exec_load_tells_no_memory_from_a_bad_image
);

/// `setup_arg_pages`: the stack of a new program is its arguments and 128 KiB more, of
/// which only what the loader wrote has pages. All of it counts as committed, and it
/// grows to RLIMIT_STACK as it is used.
fn smoke_exec_stack_begins_small_and_grows_to_its_limit() -> TestResult {
    let program = image(ET_EXEC, &[TEXT], TEXT_OFF + PAGE);
    let argument = "a".repeat(3 * PAGE as usize);
    let Ok(process) = load(&program[..], &[argument.as_str()]) else {
        return TestResult::Fail("the program did not load");
    };
    let result = (|| {
        let space = &process.address_space;
        let top = space.stack_top();
        let stack = || {
            space
                .lookup(VirtAddr::new(top - 1))
                .ok_or("there is no stack")
        };
        let first = stack()?;
        // The word at the top makes the strings reach into a fourth page.
        if first.base.as_u64() != top - (4 + 32) * PAGE || first.len != (4 + 32) * PAGE {
            return Err("the stack is not the arguments and 128 KiB");
        }
        if !first.perms.contains(narf_memory::RegionPerms::ACCOUNT) {
            return Err("the stack does not count as committed");
        }
        let backed = (first.phys.indexed()).filter(|(_, phys)| phys.raw() != 0);
        if !(4..=6).contains(&backed.count()) {
            return Err("more of the stack has pages than was written");
        }
        let limits = narf_memory::StackGrowthLimits {
            stack_bytes: crate::process::DEFAULT_USER_STACK_RESERVED,
            ..narf_memory::StackGrowthLimits::UNLIMITED
        };
        // SAFETY: the loaded address space has a live root, and the allocator and the
        // direct map are up.
        let grow = |to| unsafe { space.try_grow_stack_limited(VirtAddr::new(to), limits) };
        let lowest = top - crate::process::DEFAULT_USER_STACK_RESERVED;
        let before = space.committed_pages();
        if grow(lowest - 8) != Err(AddressSpaceError::StackLimit) {
            return Err("the stack grew past RLIMIT_STACK");
        }
        grow(lowest).map_err(|_| "the stack does not grow to RLIMIT_STACK")?;
        let grown = (stack()?.len - first.len) / PAGE;
        if stack()?.base.as_u64() != lowest || space.committed_pages() != before + grown {
            return Err("what the stack grew by does not count as committed");
        }
        Ok(())
    })();
    unload(process);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!(
    "userspace/exec",
    smoke_exec_stack_begins_small_and_grows_to_its_limit
);

/// Load an image as execve does. `passed` runs at the point of no return; the second
/// result tells whether it was passed.
fn load_past(
    src: &[u8],
    argv: &[&str],
    passed: &dyn Fn(),
) -> (Result<UserProcess, ProcessLoadError>, bool) {
    let past = core::cell::Cell::new(false);
    let no_return = || {
        past.set(true);
        passed();
    };
    let pid = crate::alloc_pid();
    // SAFETY: as in `load`.
    let loaded = unsafe {
        crate::process::load_user_process_past(
            src,
            argv,
            &[],
            &[],
            None,
            pid,
            None,
            None,
            &no_return,
        )
    };
    if loaded.is_err() {
        crate::release_pid(pid);
    }
    (loaded, past.get())
}

/// `load_elf_binary`: the headers of the program and of its interpreter are looked at
/// before the point of no return, and the segments are mapped after it.
fn smoke_exec_load_reads_all_headers_before_it_maps() -> TestResult {
    const NAME: &[u8] = b"/no/such/interpreter\0";
    let twice = [TEXT, TEXT];
    let interp = header(PT_INTERP, TEXT_OFF, TEXT_VA, NAME.len() as u64);
    let mut no_interpreter = image(ET_EXEC, &[TEXT, TEXT, interp], TEXT_OFF + PAGE);
    no_interpreter[TEXT_OFF as usize..][..NAME.len()].copy_from_slice(NAME);
    let mut no_program = image(ET_EXEC, &twice, TEXT_OFF + PAGE);
    no_program[1] = b'X';
    with_setup(|| {
        let (loaded, past) = load_past(&no_program, &["x"], &|| {});
        let bad_magic = ProcessLoadError::Load(LoadBytesError::Elf(ElfError::BadMagic));
        if past || failure(loaded) != Some(bad_magic) {
            return Err("what is no program was found too late");
        }
        let (loaded, past) = load_past(&no_interpreter, &["x"], &|| {});
        let missing = matches!(
            failure(loaded),
            Some(ProcessLoadError::InterpUnavailable | ProcessLoadError::InterpRefused(_))
        );
        if past || !missing {
            return Err("a missing interpreter was found too late");
        }
        let (loaded, past) = load_past(&image(ET_EXEC, &twice, TEXT_OFF + PAGE), &["x"], &|| {});
        if !past || failure(loaded).is_none() {
            return Err("segments were mapped before the point of no return");
        }
        Ok(())
    })
}
kernel_test_in!(
    "userspace/exec",
    smoke_exec_load_reads_all_headers_before_it_maps
);

/// `setup_new_exec`: `vm.overcommit_memory` is asked about the new program as if the old
/// one was gone, and about the argument strings while it is there.
fn smoke_exec_counts_the_new_program_without_the_old() -> TestResult {
    use narf_memory::{commit, Region, RegionPerms};

    use crate::abi_map_limits_tests::Overcommit;

    let _settings = Overcommit::never(1 << 20);
    // A CPU keeps less than this to itself, and no more is kept for administrators.
    let unit = (commit::batch() as u64 * 2).max(2048);
    let size = 8 * unit;
    let mut data = header(PT_LOAD, TEXT_OFF, TEXT_VA + PAGE, PAGE);
    data.memsz = size * PAGE;
    let mut program = image(ET_EXEC, &[TEXT, data], TEXT_OFF + PAGE);
    // The second segment is to be written.
    let flags = 64 + 56 + 4;
    program[flags..flags + 4].copy_from_slice(&(PF_R | 2u32).to_le_bytes());
    with_setup(|| {
        let before = commit::memory_committed();
        let old = AddressSpace::empty();
        old.map_region(Region {
            base: VirtAddr::new(TEXT_VA),
            len: size * PAGE,
            perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::ANON_MERGEABLE,
            phys: Vec::new().into(),
        })
        .map_err(|_| "the old program was refused")?;
        Overcommit::leave(2 * unit);
        let (loaded, past) = load_past(&program, &["x"], &|| {});
        if !past || !failure(loaded).is_some_and(|error| error.is_out_of_memory()) {
            return Err("two programs were allowed where one has room");
        }
        let (loaded, _) = load_past(&program, &["x"], &|| old.count_committed(false));
        let process = loaded.map_err(|_| "the old program counts next to the new one")?;
        let held = process.address_space.committed_pages();
        if old.committed_pages() != 0 || commit::memory_committed() != before + held {
            return Err("not just the new program counts");
        }
        unload(process);
        old.count_committed(true);
        if old.committed_pages() != size || commit::memory_committed() != before + size {
            return Err("a program that goes on does not count");
        }
        // The strings have no room at all.
        commit::set_overcommit_kbytes(4);
        let (loaded, past) = load_past(&program, &["x"], &|| {});
        if past || failure(loaded) != Some(ProcessLoadError::StackAllocFailed) {
            return Err("the argument strings were not asked about first");
        }
        drop(old);
        if commit::memory_committed() != before {
            return Err("a program that is gone counts");
        }
        Ok(())
    })
}
kernel_test_in!(
    "userspace/exec",
    smoke_exec_counts_the_new_program_without_the_old
);

/// The memory of the old program counts again if the exec does not come to its end, and
/// not if it does and nobody else runs in it.
fn smoke_exec_old_program_counts_as_long_as_it_runs() -> TestResult {
    use crate::exec_old::OldProgram;

    with_setup(|| {
        install_test_address_space()?;
        let space = crate::handlers::current_address_space().ok_or("no address space")?;
        let args = SyscallArgs {
            arg0: 0,
            arg1: 8 * PAGE,
            arg2: 3,    // PROT_READ | PROT_WRITE
            arg3: 0x22, // MAP_PRIVATE | MAP_ANONYMOUS
            arg4: (-1i64) as u64,
            arg5: 0,
        };
        if call(Syscall::Mmap.raw(), args).is_none_or(|at| at <= 0) {
            return Err("the old program got no memory");
        }
        let held = space.committed_pages();
        let failed = OldProgram::give_up(FAKE_TASK);
        if held < 8 || space.committed_pages() != 0 {
            return Err("the old program counts past the point of no return");
        }
        drop(failed);
        if space.committed_pages() != held {
            return Err("a program that was not replaced does not count");
        }
        OldProgram::give_up(FAKE_TASK).finish(FAKE_TASK);
        if space.committed_pages() != 0 {
            return Err("a program that was replaced counts");
        }
        space.count_committed(true);
        Ok(())
    })
}
kernel_test_in!(
    "userspace/exec",
    smoke_exec_old_program_counts_as_long_as_it_runs
);

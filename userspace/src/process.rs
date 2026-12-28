// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! User-process bundle.
//!
//! `UserProcess` is everything the kernel needs to actually run a
//! loaded ELF: the address space, the entry point, a freshly-
//! allocated user stack (mapped into the AS with R+W+U perms), and
//! the monotonic `ProcessId`. `load_user_process(bytes)` is the
//! one-shot wrapper around `load_elf_bytes` that also carves out
//! the user stack.
//!
//! Once you have a `UserProcess` the remaining steps to run it are:
//! 1. `proc.address_space.activate()` — MOV CR3 to its PML4.
//! 2. `enter_user_mode(proc.entry.0.raw(), proc.stack_top.as_u64())`
//!    — iretq into user.
//! 3. Register syscall handlers (the core set lives in
//!    `handlers::install_core_syscalls`) so `int 0x80` from the
//!    running user program routes into the kernel.

use alloc::sync::Arc;

use crate::handlers::CheckedPath;
use crate::new_frames::NewFrames;
use narf_memory::{AddressSpace, AddressSpaceError, PhysAddr, Region, RegionPerms, VirtAddr};

use crate::{
    alloc_pid, interp, loader::load_elf_into_at, loader::load_elf_into_at_file,
    loader::LoadBytesError, AuxEntry, EntryPoint, ProcessId,
};

/// What the stack of a new program has below its arguments (`setup_arg_pages`:
/// "randomly 32*4k (or 2*64k) pages"), if RLIMIT_STACK allows it. None of it has a page
/// before it is touched. The stack grows from there, up to RLIMIT_STACK
/// (`AddressSpace::try_grow_stack_with_limits`).
pub const DEFAULT_USER_STACK_BYTES: u64 = 128 * 1024;

/// RLIMIT_STACK of a program that nobody gave another one (`_STK_LIM`).
pub const DEFAULT_USER_STACK_RESERVED: u64 = 8 * 1024 * 1024;

/// Exclusive top of the user stack region (highest byte + 1) without
/// randomization, which moves it down by up to
/// [`USER_STACK_RANDOM_BITS`](narf_memory::kaslr::USER_STACK_RANDOM_BITS). RSP starts
/// just below it; argv/auxv are laid downward from it. Sits just below
/// the 128-TiB low-half canonical boundary, inside PML4[255].
pub const DEFAULT_USER_STACK_TOP: u64 = 0x0000_7FFF_FFFE_0000;

/// The lowest address of any stack with the default RLIMIT_STACK.
pub const DEFAULT_USER_STACK_BASE: u64 = DEFAULT_USER_STACK_TOP
    - (1 << narf_memory::kaslr::USER_STACK_RANDOM_BITS)
    - DEFAULT_USER_STACK_RESERVED;

/// Exclusive top of an IA-32 task's stack region: `STACK_TOP` is
/// `TASK_SIZE_LOW` = `IA32_PAGE_OFFSET` for a `TIF_ADDR32` task
/// (`arch/x86/include/asm/page_64_types.h`), the end of its 32-bit
/// address space.
pub const COMPAT32_USER_STACK_TOP: u64 = narf_memory::AddressSpace::COMPAT32_TASK_SIZE;

#[derive(Clone, Debug)]
pub struct LoadedMapping {
    pub addr: u64,
    pub len: u64,
    /// Bytes from the rounded mapping start through the segment's file end.
    /// Retains p_filesz (rather than p_memsz) for Linux's end_code accounting.
    pub file_len: u64,
    pub pgoff: u64,
    pub prot: u32,
    /// Backing filesystem identity in Linux `st_dev` encoding and `st_ino`.
    /// Both are zero when the loader did not receive a filesystem object
    /// (for example an in-memory fexecve image).
    pub device: u64,
    pub inode: u64,
    /// `None` identifies the main program; exec owns its resolved path.
    pub filename: Option<alloc::string::String>,
}

/// Everything the kernel holds about a loaded-but-not-yet-running
/// user process.
#[derive(Debug)]
pub struct UserProcess {
    pub pid: ProcessId,
    pub address_space: Arc<AddressSpace>,
    pub entry: EntryPoint,
    /// Virtual address of the highest user-stack byte (RSP starts
    /// here). RSP grows downward into the mapped region.
    pub stack_top: VirtAddr,
    /// Per-task TLS thread-pointer (FS base on x86_64). `Some` when
    /// the binary's PT_TLS template was staged; `None` when the
    /// binary has no thread-local storage. The polling future and
    /// the testbin runner write this into `IA32_FS_BASE` before
    /// each user-mode entry so `mov rax, fs:[N]` lands in the
    /// per-task TLS block.
    pub fs_base: Option<u64>,
    /// Initial user GS base (x86_64), applied on the task's first entry: 0 for
    /// a freshly loaded image (execve zeroes it, Linux `start_thread_common`),
    /// the parent's live value for fork/clone (`copy_thread`). Later changes
    /// (`arch_prctl(ARCH_SET_GS)`, `WRGSBASE`) live in the scheduler's
    /// per-task slot, which is saved and restored across every switch.
    pub gs_base: u64,
    /// First-arg value to pass into the entry point (as RDI on
    /// x86_64). Used by `clone(2)` so a thread's start routine
    /// receives its argument; ordinary `_start` doesn't read RDI
    /// (argc/argv come off the stack). `None` defers to whatever
    /// is in the trap frame's RDI at first iretq (= 0 for fresh
    /// tasks), preserving the historical no-arg behaviour.
    pub entry_arg: Option<u64>,
    /// Exact PT_LOAD and stack VMAs committed by the loader.
    pub loaded_mappings: alloc::vec::Vec<LoadedMapping>,
    /// Load bias applied to the program image: 0 for ET_EXEC, and the
    /// randomised PML4[1] base for ET_DYN. Callers that need to know
    /// where a PIE actually landed (auxv construction, `/proc` maps, a
    /// test asserting a computed address) must read this rather than a
    /// constant — the base is drawn per exec.
    pub program_bias: u64,
    /// x86_64: enter (or, for a fork/clone child, resume) this task's user
    /// code in compatibility mode, CS = `__USER32_CS` (0x23) — Linux
    /// `start_thread_ia32` for an ELF32 image, the parent's CS for a child
    /// (`TrapContext::in_compat_mode`). A fresh image starts with DS = ES =
    /// SS = `__USER_DS` and FS = GS = 0. `entry_arg` is not delivered: the
    /// i386 ABI has no register argument at entry. Ignored on aarch64.
    pub ia32: bool,
    /// The segment state the task starts with (x86_64): empty for a fresh
    /// image, the parent's (`compat32::tls::current_segments`) for
    /// fork/clone, with `clone(CLONE_SETTLS)`'s descriptor applied by
    /// `compat32::tls::clone_settls`. Applied on the first entry, before the
    /// FS/GS bases; from then on the scheduler saves and restores it across
    /// every switch.
    pub segs: UserSegments,
}

/// A task's x86 user segment state (Linux `thread_struct`'s `tls_array`
/// and `ds`/`es`/`fsindex`/`gsindex`). Plain data on every architecture;
/// only x86_64 applies it.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct UserSegments {
    /// GDT TLS descriptors for slots 12..=14 (`set_thread_area`).
    pub tls: [u64; 3],
    pub ds: u16,
    pub es: u16,
    pub fs: u16,
    pub gs: u16,
}

/// Errors from `load_user_process`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProcessLoadError {
    Load(LoadBytesError),
    /// The image names a `PT_INTERP` interpreter that could not be
    /// resolved (neither registered in-memory nor readable through the
    /// VFS). A dynamic binary is unrunnable without its interpreter:
    /// entering the program's own entry point leaves every GOT/PLT slot
    /// unrelocated, so glibc's `_start` `call`s through a zeroed slot
    /// and the process dies at rip=0 before its first instruction of
    /// real code. execve maps this to -ENOENT (Linux semantics).
    InterpUnavailable,
    /// `open_exec` of the `PT_INTERP` interpreter failed with this (positive)
    /// errno, which is execve's: EACCES for a file that the caller may not
    /// execute, on a `noexec` mount (`path_noexec`) or behind a directory that
    /// the caller may not search, and that of a walk which could not be carried
    /// out.
    InterpRefused(i64),
    /// The argument strings are more than `vm.overcommit_memory` allows
    /// (`get_arg_page`): `E2BIG`.
    ArgumentsRefused,
    /// The program has more mapped than `RLIMIT_AS` or `RLIMIT_DATA` allows.
    PastLimits,
    StackAllocFailed,
    StackMapFailed,
    StackMaterializeFailed,
    /// argv / envp / aux total exceeded the user stack region.
    StackOverflow,
    /// PT_TLS staging (allocate + map + populate the per-task TLS
    /// block) failed. Per-thread TLS is required by relibc Path B,
    /// so a binary with `PT_TLS` that fails to stage is unrunnable.
    Tls(crate::tls::TlsError),
}

impl ProcessLoadError {
    /// Whether the load failed for want of memory, which is `ENOMEM`, and not
    /// for what the image is.
    pub(crate) fn is_out_of_memory(&self) -> bool {
        use crate::loader::LoadError;
        use crate::tls::TlsError;
        match self {
            Self::StackAllocFailed | Self::PastLimits | Self::Tls(TlsError::Frames(_)) => true,
            Self::Load(e) => matches!(
                e,
                LoadBytesError::NoFrame
                    | LoadBytesError::Elf(crate::ElfError::NoMemory)
                    | LoadBytesError::Load(LoadError::AddressSpace(
                        AddressSpaceError::AllocationFailed
                    ))
            ),
            Self::Tls(TlsError::Map(e) | TlsError::Materialize(e)) => {
                *e == AddressSpaceError::AllocationFailed
            }
            _ => false,
        }
    }
}

impl From<crate::tls::TlsError> for ProcessLoadError {
    fn from(e: crate::tls::TlsError) -> Self {
        ProcessLoadError::Tls(e)
    }
}

impl From<LoadBytesError> for ProcessLoadError {
    fn from(e: LoadBytesError) -> Self {
        ProcessLoadError::Load(e)
    }
}

/// Parse + load `bytes` into a fresh `UserProcess` with a mapped
/// stack below `DEFAULT_USER_STACK_TOP`.
/// `stack_top` points at the highest mapped byte; nothing is laid
/// out on the stack — `_start` reads zeroes if it tries to fetch
/// argc.
///
/// For a process that needs argv / envp / auxv on the stack at
/// entry, use `load_user_process_with` instead.
///
/// # Safety
/// - Identity mapping of the low 4 GiB must still be live (the
///   Stage-4 structural contract all of `load_elf_bytes` rides on).
/// - Frame allocator must be initialised.
pub unsafe fn load_user_process(bytes: &[u8]) -> Result<UserProcess, ProcessLoadError> {
    // SAFETY: thin forwarder — the caller's `# Safety` contract (live
    // low-4-GiB identity map + initialised frame allocator) is exactly
    // what `load_user_process_with` requires; empty argv/envp/aux are valid.
    // SAFETY: Valid memory or trusted environment
    unsafe { load_user_process_with(bytes, &[], &[], &[]) }
}

/// Parse + load `bytes` into a fresh `UserProcess`, initialising
/// the user stack with the System V x86_64 startup contract:
/// argc + argv pointers + envp pointers + aux vector + the strings
/// they name. `stack_top` in the returned process is updated to
/// the new RSP value (the address `_start` should be invoked with),
/// not the highest stack byte.
///
/// # Safety
/// Same contract as [`load_user_process`]: identity-mapped low
/// 4 GiB + initialised frame allocator.
pub unsafe fn load_user_process_with(
    bytes: &[u8],
    argv: &[&str],
    envp: &[&str],
    aux: &[AuxEntry],
) -> Result<UserProcess, ProcessLoadError> {
    // SAFETY: this is the default global-root form of the rooted loader below.
    // Spawn semantics: a fresh process gets a fresh pid.
    unsafe { load_user_process_with_root(bytes, argv, envp, aux, None, alloc_pid()) }
}

/// Load an ELF as a new process, resolving a filesystem-backed `PT_INTERP`
/// below `root` when supplied.
///
/// This is for direct kernel boot of a dynamic PID 1 from an already-mounted
/// root filesystem.  Unlike an `execve`, boot has no current user task whose
/// chroot can provide the interpreter's root, so the caller supplies the
/// absolute VFS prefix explicitly.  The caller must install the same root on
/// the reserved task before publishing it to the scheduler.
///
/// `pid` is the ProcessId the returned `UserProcess` is stamped with.
/// Spawn paths mint a fresh one (`alloc_pid()`); `execve` passes the calling
/// process's EXISTING pid — exec replaces an image, it does not create a
/// process, and the pre-fix `alloc_pid()` here leaked one pool entry per
/// exec (never released, since exec discards the loader's pid).
///
/// # Safety
/// Same contract as [`load_user_process_with`]. `root`, if present, must name
/// an absolute mounted directory.
pub unsafe fn load_user_process_with_root(
    bytes: &[u8],
    argv: &[&str],
    envp: &[&str],
    aux: &[AuxEntry],
    root: Option<&str>,
    pid: crate::ProcessId,
) -> Result<UserProcess, ProcessLoadError> {
    // SAFETY: forwarding this fn's contract; `None` keeps the eager path.
    unsafe { load_user_process_with_root_file(bytes, argv, envp, aux, root, pid, None, None) }
}

/// [`load_user_process_with_root`], demand-paging the program image from
/// `file`. `execve` passes the binary it resolved, so a process pays for the
/// pages it touches rather than for the whole image.
///
/// # Safety
/// Same contract as [`load_user_process_with_root`].
#[allow(clippy::too_many_arguments)]
pub unsafe fn load_user_process_with_root_file<S: crate::elf::ExecBytes + ?Sized>(
    src: &S,
    argv: &[&str],
    envp: &[&str],
    aux: &[AuxEntry],
    root: Option<&str>,
    pid: crate::ProcessId,
    file: Option<&alloc::sync::Arc<dyn narf_filesystem::FileOps>>,
    execfn: Option<&str>,
) -> Result<UserProcess, ProcessLoadError> {
    // SAFETY: forwarding this function's contract.
    unsafe { load_user_process_past(src, argv, envp, aux, root, pid, file, execfn, &|| {}) }
}

/// [`load_user_process_with_root_file`] for execve, which tells the caller when it
/// comes to `begin_new_exec`, the point of no return: `no_return` runs once the headers
/// of the image and of its interpreter are read and the argument strings have room,
/// and before anything of the image is mapped. An error before it is execve's. After
/// one behind it `bprm_execve` ends the process.
///
/// # Safety
/// Same contract as [`load_user_process_with_root`].
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn load_user_process_past<S: crate::elf::ExecBytes + ?Sized>(
    src: &S,
    argv: &[&str],
    envp: &[&str],
    aux: &[AuxEntry],
    root: Option<&str>,
    pid: crate::ProcessId,
    file: Option<&alloc::sync::Arc<dyn narf_filesystem::FileOps>>,
    execfn: Option<&str>,
    no_return: &dyn Fn(),
) -> Result<UserProcess, ProcessLoadError> {
    let strings = commit_arg_strings(argv, envp, execfn)?;
    let (image, address_space) = match crate::loader::prepare_elf(src) {
        Ok(prepared) => prepared,
        Err(error) => {
            // "p_filesz > p_memsz" is found where the segments are mapped.
            if matches!(
                error,
                LoadBytesError::Elf(crate::ElfError::SegmentFileSizeExceedsMemSize)
            ) {
                no_return();
            }
            return Err(error.into());
        }
    };
    // FS-backed PT_INTERP fallback: when the in-memory `interp::`
    // registry misses, read the path through the VFS. The mount the
    // path lives under is whatever `registry().resolve_absolute`
    // finds — initramfs at "/" handles `/lib/ld-musl-...` once the
    // CPIO stages the interpreter there. The FS API is async; we
    // wrap with `poll_blocking` (same pattern Wave-59 used for
    // `sys_listdir`). Bytes are owned for the duration of this
    // function; `load_elf_into_at` copies them into freshly-mapped
    // user pages so a borrowed slice is sufficient.
    // PT_INTERP resolves under the execing task's chroot: a container
    // execs a dynamic binary whose interpreter (/lib/ld-musl-...) must
    // come from its *own* bundle rootfs, not the host's /lib. The
    // execve already ran in this (the child) task's context, which set
    // its chroot before exec, so `apply_chroot` keyed on the current
    // task rewrites the interpreter path into the rootfs. Outside any
    // chroot, `apply_chroot` returns the path unchanged.
    //
    // `load_elf_binary` opens it with `open_exec`, the LOOKUP_FOLLOW walk
    // every open takes from `current->fs->root`, so the symlinks on the way
    // are expanded through the task's mounts: an absolute link restarts at
    // the task root and may land in another mount. bubblewrap's
    // `--symlink /usr/lib /lib64` over a separately bound /usr is exactly
    // that, and the filesystem-local walk `resolve_exec_file`
    // does would restart the link at the root of the filesystem holding it.
    // The image itself and `#!` interpreters already resolve this way
    // (`do_execve_resolved`'s `read_exec`).
    // Why `open_exec` failed, where that is not for want of the file.
    let mut interp_refused = None;
    // Filesystem-backed interpreter, resolved but NOT read here: the
    // file is handed to the loader as `ExecSource::File` and
    // demand-paged like the program, so execve reads only its headers
    // — never a whole-file slurp into a kernel `Vec` (the old
    // `read_path_and_file_from_vfs` path, with its 64 MiB cap and
    // fallible bulk allocation).
    // With the file goes the reference on the mount it was opened through,
    // which its segments hold as `vma->vm_file` does.
    let mut interp_mount = None;
    // `load_elf_binary` has it open until it is loaded, and then its segments do.
    let mut interp_open: Option<crate::proc_identity::ExecutableFile> = None;
    // Nobody writes to it until it is loaded.
    let mut _interp_run = None;
    let interp_fs_owned: Option<(alloc::sync::Arc<dyn narf_filesystem::FileOps>, u64)> = image
        .interp
        .as_deref()
        .filter(|name| interp::lookup_interpreter(name).is_none())
        .and_then(|name| {
            let resolved = match root {
                Some(prefix) if prefix != "/" => {
                    CheckedPath::unwalked(alloc::format!("{}{}", prefix, name))
                }
                // The initial root, for a program that the kernel starts.
                Some(_) => {
                    CheckedPath::unwalked(crate::handlers::resolve_vfs_symlink_path(name, true)?)
                }
                None => {
                    let task = crate::handlers::current_task_id();
                    let start = crate::handlers::WalkStart::default();
                    let walked =
                        crate::handlers::walk_path(task, name, start).and_then(CheckedPath::follow);
                    match walked {
                        Ok(walked) => walked,
                        Err(errno) => {
                            interp_refused = Some(-errno);
                            return None;
                        }
                    }
                }
            };
            // `do_open_execat`: `if (path_noexec(&file->f_path)) goto exit;`
            // with -EACCES, on the mount the interpreter was opened from.
            let noexec = narf_filesystem::mnt_flags::NOEXEC;
            if narf_filesystem::any_restricted_mounts()
                && crate::handlers::current_mount_flags_at(&resolved) & noexec != 0
            {
                interp_refused = Some(crate::handlers::EACCES);
                return None;
            }
            let mut opened = resolve_exec_file(&resolved)?;
            let open = crate::landlock::OpenFor {
                read: true,
                write: false,
                exec: true,
            };
            let file = crate::landlock::Found::File(&*opened.0);
            let task = crate::handlers::current_task_id();
            // With a root given it is a helper, which the kernel starts.
            let is_own = root.is_none();
            if is_own {
                let allowed = crate::handlers::may_exec_inode(task, &*opened.0)
                    .and_then(|()| crate::landlock::file_open(task, &resolved, file, open))
                    .and_then(|_| {
                        crate::fsnotify::hooks::may_open(task, &opened.0, &resolved, true)
                    });
                if let Err(errno) = allowed {
                    interp_refused = Some(errno);
                    return None;
                }
            }
            interp_mount = crate::handlers::mount_active_at(task, &resolved);
            let flags = crate::handlers::FMODE_EXEC;
            match crate::handlers::open_served_file(opened.0, flags, false) {
                Ok(served) => opened.0 = served,
                Err(errno) => {
                    interp_refused = Some(errno);
                    return None;
                }
            }
            _interp_run = match crate::fd::deny_write_access(&opened.0, interp_mount.as_deref()) {
                Ok(run) => run,
                Err(errno) => {
                    interp_refused = Some(errno);
                    return None;
                }
            };
            let ops = alloc::sync::Arc::clone(&opened.0);
            let interpreter = crate::handlers::executable_running(ops, &resolved, None);
            interpreter.opened_to_run();
            // A helper waits for nobody's answer: who starts it may be no task that can,
            // or one that is about to end.
            if is_own {
                if let Err(errno) = interpreter.may_read(crate::handlers::EXEC_PREFIX_BYTES) {
                    interp_refused = Some(errno);
                    return None;
                }
            }
            interpreter.accessed();
            interp_open = Some(interpreter);
            Some(opened)
        });
    if let Some(errno) = interp_refused {
        return Err(ProcessLoadError::InterpRefused(errno));
    }
    let interp_image = match image.interp.as_deref() {
        None => None,
        Some(name) => {
            let registered: Option<&[u8]> = interp::lookup_interpreter(name).map(|s| s as &[u8]);
            // Parse the interpreter ONCE. Filesystem-backed: from the file
            // source, with bounded range reads — the file is never slurped
            // whole. Registered (in-memory): from its bytes, as before.
            let parsed = match (&registered, interp_fs_owned.as_ref()) {
                (Some(bytes), _) => crate::parse_elf(bytes),
                (None, Some((file, size))) => {
                    let source = crate::handlers::ExecSource::File {
                        ops: alloc::sync::Arc::clone(file),
                        size: *size,
                    };
                    crate::elf::parse_from(&source)
                }
                (None, None) => {
                    // HARD FAILURE — never fall through to the program's own
                    // entry. A PT_INTERP binary started without its interpreter
                    // has an unrelocated GOT: _start's very first indirect call
                    // lands on a zeroed slot (#PF faultva=0 rip=0). This exact
                    // fallback intermittently killed freshly fork+exec'd
                    // processes whenever the interp read transiently failed
                    // under contended block I/O. Linux fails the execve with
                    // ENOENT instead.
                    narf_console::klog!("execve: PT_INTERP {} unresolvable; failing load", name);
                    return Err(ProcessLoadError::InterpUnavailable);
                }
            };
            let parsed = parsed.map_err(interp_error)?;
            // `elf_check_arch(interp_elf_ex)`, which is that of the program's own ABI.
            if parsed.is_compat32() != image.is_compat32() {
                return Err(ProcessLoadError::InterpRefused(narf_lib::errno::ELIBBAD));
            }
            Some(parsed)
        }
    };
    no_return();
    // The image comes back parsed: with a file-backed source, re-parsing it
    // here would re-read the header and program headers from the device for
    // bytes the loader already had.
    // SAFETY: caller upholds this fn's `# Safety` contract (live low-4-GiB
    // identity map + initialised frame allocator), which is precisely what
    // the loader needs to map the program's PT_LOAD segments.
    let crate::loader::LoadedElf {
        address_space,
        program_entry,
        program_bias,
        mut image,
    } = unsafe { crate::loader::map_prepared_elf(image, address_space, src, file) }?;

    // An i386 ELF32 image runs under the IA-32 compat ABI in a `TASK_SIZE_32`
    // address space (`load_elf_binary` built for Elf32). Its layout choices
    // differ below: interpreter, stack window, startup-stack word size, no
    // 64-bit vDSO and no staged TLS.
    let compat32 = image.is_compat32();

    // PT_INTERP follow-through: if the program names an interpreter
    // and we have its bytes registered, load it at a fixed bias and
    // hand the scheduler the interpreter's entry. The interpreter
    // is then responsible for relocating the program and jumping to
    // `AT_ENTRY`. Bias is well-separated from the typical low-half
    // program load address so the two ranges never collide.
    // Interpreter load base. Randomised like the program base — a fixed
    // ld.so base is the most useful thing an attacker can be handed,
    // since the interpreter is the one object guaranteed to be mapped and
    // full of gadgets. The nominal base is a user-range address well
    // clear of the program window and the mmap arena.
    const INTERP_NOMINAL_BASE: u64 = 0x0000_4000_0000_0000;
    // An IA-32 interpreter's base is chosen once its size is known (see
    // `compat32_interp_bias`); 0 stands in until then.
    let mut interp_bias: u64 = if compat32 {
        0
    } else if crate::handlers::randomize_user_layout() {
        narf_memory::kaslr::user_elf_slot(INTERP_NOMINAL_BASE)
    } else {
        INTERP_NOMINAL_BASE
    };

    // Mirror Linux binfmt_elf's `start_data` / `end_data` bookkeeping for
    // RLIMIT_DATA: each PT_LOAD contributes its start and file-backed end;
    // the load bias cancels when the span is subtracted. The interpreter is
    // intentionally excluded because Linux charges the main executable here.
    let start_data = image
        .segments
        .iter()
        .map(|segment| segment.vaddr)
        .max()
        .unwrap_or(0);
    let end_data = image
        .segments
        .iter()
        .map(|segment| segment.vaddr.saturating_add(segment.file_size))
        .max()
        .unwrap_or(0);
    address_space.set_program_data_bytes(end_data.saturating_sub(start_data));
    let mut entry = program_entry;
    let mut interp_loaded = false;

    // Program-side relocations are never applied by the kernel.
    // PT_DYNAMIC may name R_X86_64_RELATIVE entries, but the program
    // loads at vaddr 0 by convention so there is no bias to apply, and
    // when the binary names a dynamic linker, ld-musl resolves every
    // program relocation (including symbol-bound R_X86_64_GLOB_DAT /
    // JUMP_SLOT against `write`, `__libc_start_main`, `__cxa_finalize`,
    // …) after the kernel hands control to its entry point. A kernel
    // pass here would `UnresolvedSymbol`-fail on those externals —
    // they're defined inside libc.so, which ld-musl hasn't mapped yet
    // at this point. Static-PIE binaries self-relocate the same way
    // (see below); the kernel trusts self-relocation for the program
    // exactly as it does for the interpreter.
    // `program_bias` comes back from `load_elf_bytes` above — it is the
    // bias that was actually used to map the segments. This used to be
    // recomputed here from a second copy of PROGRAM_DYN_BASE, kept in
    // sync by comment; with a randomised base a second draw would give a
    // different answer, so the loader now reports the one it picked.
    let segment_mapping = |seg: &crate::Segment,
                           bias: u64,
                           filename: Option<alloc::string::String>,
                           file_identity: Option<(u64, u64)>| {
        let vaddr = seg.vaddr.wrapping_add(bias);
        let mut prot = 0;
        if seg.flags.contains(crate::SegmentFlags::READ) {
            prot |= 1;
        }
        if seg.flags.contains(crate::SegmentFlags::WRITE) {
            prot |= 2;
        }
        if seg.flags.contains(crate::SegmentFlags::EXEC) {
            prot |= 4;
        }
        LoadedMapping {
            addr: vaddr & !0xfff,
            file_len: (vaddr & 0xfff).saturating_add(seg.file_size),
            len: ((vaddr & 0xfff)
                .saturating_add(seg.mem_size)
                .saturating_add(0xfff))
                & !0xfff,
            pgoff: seg.file_off & !0xfff,
            prot,
            device: file_identity.map(|(dev, _)| dev).unwrap_or(0),
            inode: file_identity.map(|(_, ino)| ino).unwrap_or(0),
            filename,
        }
    };
    let program_file_identity = file.map(|file| (file.inode_attrs().dev, file.ino()));
    let mut loaded_mappings: alloc::vec::Vec<LoadedMapping> = image
        .segments
        .iter()
        .map(|seg| segment_mapping(seg, program_bias, None, program_file_identity))
        .collect();
    // Static-PIE binaries (no interpreter, but PT_DYNAMIC is present)
    // use rcrt1.o from musl to self-relocate using AT_PHDR. The kernel
    // must NOT apply relocations itself, otherwise R_X86_64_RELATIVE
    // biases will be applied twice and crash the process!
    if let (Some(name), Some(interp_image)) = (image.interp.as_deref(), interp_image) {
        let registered: Option<&[u8]> = interp::lookup_interpreter(name).map(|s| s as &[u8]);
        {
            if compat32 {
                interp_bias = compat32_interp_bias(&interp_image, &address_space)?;
            }
            // Demand-page the interpreter when it came from the filesystem:
            // every segment — read-only text and writable data alike —
            // faults in on first touch like the program's, instead of
            // being read page-by-page into fresh frames inside execve.
            // Nothing in the exec path writes interp pages before first
            // touch any more: Linux never relocates any interpreter
            // (ld.so relocates itself in bootstrap), so the kernel
            // relocation pass that used to force writable segments eager
            // is gone. A registered interpreter has no file behind it
            // and keeps the eager in-memory load.
            //
            // SAFETY: `address_space` is the live AS from `load_elf_bytes`;
            // interp_bias is a randomised user-range base well-separated from the
            // program's load range (for an IA-32 image, a span reserved from the
            // compat mmap cursor), so appending the interp's segments here
            // cannot collide with pages already mapped.
            // SAFETY: Valid memory or trusted environment
            let interp_entry = match interp_fs_owned.as_ref() {
                Some((file, size)) => {
                    let source = crate::handlers::ExecSource::File {
                        ops: alloc::sync::Arc::clone(file),
                        size: *size,
                    };
                    // What `/proc/<pid>/maps` printed from the exec image
                    // table for these segments, now on their owner rows.
                    let opened = interp_open.as_ref().and_then(|file| file.opened.as_ref());
                    let provenance = alloc::sync::Arc::new(crate::mapped_file::MappingProvenance {
                        device: file.inode_attrs().dev,
                        inode: file.ino(),
                        pathname: Some(alloc::string::String::from(name)),
                        writable: false,
                        _mount: interp_mount.take(),
                        file: opened.map(alloc::sync::Arc::downgrade),
                    });
                    // SAFETY: Live AS, well-separated `interp_bias`
                    // (argument above): the interp segments cannot collide
                    // with pages already mapped; `source` is the resolved
                    // interpreter file.
                    unsafe {
                        load_elf_into_at_file(
                            &source,
                            &address_space,
                            interp_bias,
                            Some(file),
                            true,
                            Some(&provenance),
                        )
                    }?
                }
                None => {
                    let interp_bytes =
                        registered.expect("registered interpreter present when no FS interpreter");
                    // SAFETY: Live AS, well-separated `interp_bias`
                    // (argument above): the interp segments cannot collide
                    // with pages already mapped; `interp_bytes` is the
                    // registered in-memory interpreter.
                    unsafe { load_elf_into_at(interp_bytes, &address_space, interp_bias) }?
                }
            };
            // SAFETY: AS already has its PML4 from `load_elf_bytes`;
            // we just appended interp regions and materialize is
            // idempotent for the program pages already installed.
            // SAFETY: Valid memory or trusted environment
            unsafe { address_space.materialize() }
                .map_err(|e| LoadBytesError::Load(crate::loader::LoadError::AddressSpace(e)))?;

            let interp_file_identity = interp_fs_owned
                .as_ref()
                .map(|(file, _)| (file.inode_attrs().dev, file.ino()));
            loaded_mappings.extend(interp_image.segments.iter().map(|seg| {
                segment_mapping(
                    seg,
                    interp_bias,
                    Some(alloc::string::String::from(name)),
                    interp_file_identity,
                )
            }));
            // No kernel relocation pass for ANY interpreter, IA-32 or
            // native: Linux never relocates any interpreter — ld.so
            // relocates itself in bootstrap (musl `_dlstart`, glibc
            // `_dl_start`) — and i386 uses `Elf32_Rel` whose addends
            // live in the slots, so a second pass would add the load
            // bias twice. The interpreter already self-relocates its
            // own DT_RELR today (it has a correct AT_BASE); the kernel
            // pass only ever added RELA on top, redundantly for the
            // idempotent absolute writes and load-bearing only for the
            // page walks and the eager-writable requirement it imposed.
            // Entry is the interpreter's own entry at its load bias;
            // AT_ENTRY still forwards the program's entry via auxv.

            entry = EntryPoint(VirtAddr::new(interp_entry));
            interp_loaded = true;
        }
    }

    // Map the user stack as `setup_arg_pages` leaves it. Its end moves down by a
    // random number of pages (`randomize_stack_top`). An IA-32 task's stack ends
    // below `TASK_SIZE_32` (`STACK_TOP` = `IA32_PAGE_OFFSET` under `TIF_ADDR32`).
    //
    // What the loader writes there itself, the arguments, the AT_RANDOM block and
    // the auxv, goes through the direct map rather than by faulting. So those pages
    // are allocated here, and no others.
    let nominal_top = if compat32 {
        COMPAT32_USER_STACK_TOP
    } else {
        DEFAULT_USER_STACK_TOP
    };
    let stack_top_v = if crate::handlers::randomize_user_layout() {
        narf_memory::kaslr::user_stack_top(nominal_top, compat32)
    } else {
        nominal_top
    };
    // Publish it for `/proc/<pid>/stat`'s startstack, which used to report
    // the fixed nominal top.
    address_space.set_stack_top(stack_top_v);
    let stack_size = InitialStack::of(
        argv,
        envp,
        execfn,
        crate::handlers::current_stack_growth_limits().stack_bytes,
    )
    .ok_or(ProcessLoadError::StackOverflow)?;
    let stack_region_base = stack_top_v - stack_size.pages * PAGE_BYTES;

    // `VM_STACK_FLAGS`, which has VM_ACCOUNT.
    let mut stack_perms =
        RegionPerms::READ | RegionPerms::WRITE | RegionPerms::STACK_SEGMENT | RegionPerms::ACCOUNT;
    if let Some(flags) = image.stack_flags {
        if flags.contains(crate::SegmentFlags::EXEC) {
            stack_perms = stack_perms | RegionPerms::EXEC;
        }
    } else {
        // SysV ABI historical default is executable stack if no PT_GNU_STACK.
        stack_perms = stack_perms | RegionPerms::EXEC;
    }

    // They are a part of the stack from here on.
    drop(strings);
    map_stack(&address_space, stack_region_base, &stack_size, stack_perms)?;
    loaded_mappings.push(LoadedMapping {
        addr: stack_region_base,
        file_len: 0,
        len: stack_size.pages * PAGE_BYTES,
        pgoff: 0,
        prot: if stack_perms.contains(RegionPerms::EXEC) {
            7
        } else {
            3
        },
        device: 0,
        inode: 0,
        filename: Some(alloc::string::String::from("[stack]")),
    });

    // Map the vDSO (+ its vvar page) read-only / RX into the process, so
    // libc can read the clock without a syscall. `vdso_base` (the ELF
    // header address) is published below as AT_SYSINFO_EHDR. `None` when no
    // vDSO image is registered (build host lacked clang) — programs then
    // fall back to plain syscalls.
    //
    // Never for an IA-32 task: the vDSO is a 64-bit object at a 64-bit
    // address, which an i386 libc would parse as an `Elf32_Ehdr`. Until a
    // vDSO32 exists this is Linux with `vdso32=0`: `ARCH_DLINFO_IA32` emits
    // neither AT_SYSINFO nor AT_SYSINFO_EHDR, and libc makes plain
    // `int 0x80` syscalls.
    let vdso_base = if compat32 {
        None
    } else {
        crate::vdso::map_into(&address_space)
    };
    // `may_expand_vm`, which Linux asks at each of these mappings.
    if !address_space.is_within(crate::handlers::current_mapping_limits()) {
        return Err(ProcessLoadError::PastLimits);
    }

    // SAFETY: AS is from `load_elf_bytes` (hence `new_for_user`)
    // and stack region was just pushed.
    // SAFETY: Valid memory or trusted environment
    unsafe { address_space.materialize() }.map_err(|error| match error {
        AddressSpaceError::AllocationFailed => ProcessLoadError::StackAllocFailed,
        _ => ProcessLoadError::StackMaterializeFailed,
    })?;

    // The part of the stack that has pages — what `init_sysv_stack` treats as
    // the writable window `[stack_top_v - stack_bytes, stack_top_v)`.
    let stack_bytes = stack_size.written * PAGE_BYTES;

    // AT_RANDOM: 16 bytes of CSPRNG-grade entropy living at the top
    // of the user stack. musl's __init_libc reads these for ASLR
    // cookies + stack canaries. We carve the entropy off the top
    // and shrink `stack_top_v` so init_sysv_stack lays argv strings
    // BELOW the entropy block (no overwrite).
    //
    // Drawn from `narf_filesystem::csprng` — the ChaCha20 pool that also
    // backs /dev/random, /dev/urandom and `getrandom(2)`, matching Linux,
    // whose AT_RANDOM comes from `get_random_bytes`. The pool seeds from
    // hardware entropy through narf-crypto (seed-grade RDSEED/RNDR, or
    // the labelled RDRAND conditioned class on x86_64; #996/#1026) and
    // is arch-neutral. Since #1026 the draw is the fallible `try_fill`:
    // on entropy-less hardware the pool never seeds, and AT_RANDOM is
    // then OMITTED — the same `(stack_top_v, None)` shape as the
    // no-interpreter path below — rather than publishing predictable
    // or zero canary/pointer-guard material and calling it entropy.
    //
    // This block used to be `cfg(target_arch = "x86_64")`, with the other
    // arches taking a `None` arm, because it called
    // `narf_arch::x86_64::hwrng::fill_key_32` and no aarch64 equivalent
    // exists. The consequence was that an aarch64 process got NO AT_RANDOM
    // at all: musl's `__init_libc` reads those 16 bytes for its stack
    // canary and pointer guard, so every aarch64 process ran with canary
    // material libc had to invent from an absent auxv entry. Going through
    // the CSPRNG removes the arch dependency rather than adding a second
    // per-arch entropy path — the same reason `sys_getrandom` stopped using
    // the old per-arch helpers.
    //
    // Only emitted when an interpreter was actually loaded — the
    // NARF-native (no-interpreter) path keeps the all-zero top-of-
    // stack contract that the smoke tests assert against. We determine
    // this by checking if args/envp/auxv are completely empty. An IA-32
    // image is never NARF-native: it always gets Linux's startup block.
    let linux_startup =
        compat32 || interp_loaded || !argv.is_empty() || !envp.is_empty() || !aux.is_empty();
    let (stack_top_v, at_random_vaddr) = if linux_startup {
        let entropy_va = stack_top_v - 16;
        let mut key = [0u8; 16];
        match narf_filesystem::csprng::try_fill(&mut key) {
            Ok(()) => {
                let root = address_space.root;
                for (i, &byte) in key.iter().enumerate() {
                    if let Some(phys) = resolve_user_phys_byte(root, entropy_va + i as u64) {
                        // SAFETY: stack region is mapped+materialised R+W
                        // above; reached through the kernel direct map (this
                        // runs with a user CR3 live, which no longer carries
                        // the low identity map).
                        unsafe {
                            *narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>() = byte;
                        }
                    }
                }
                (entropy_va, Some(entropy_va))
            }
            // Pool unseeded (no hardware entropy source): omit
            // AT_RANDOM rather than publish the zero buffer as
            // canary material (#1026).
            Err(_) => (stack_top_v, None),
        }
    } else {
        (stack_top_v, None)
    };

    // Build the final aux vector: caller-supplied entries take
    // precedence; we append interp-related defaults (AT_ENTRY,
    // AT_BASE, AT_PAGESZ) only when the caller didn't already set
    // them. This is what relibc / a Shiva-style ld-narf needs to
    // find the program after the interpreter starts.
    // AT_PHDR / AT_PHENT / AT_PHNUM let the dynamic linker walk
    // the program's program-header table at runtime. ld-musl
    // needs these to find PT_DYNAMIC (and from there the
    // .dynsym / .dynstr / .rela.* tables) so it can patch the
    // program's relocations. Without them ld-musl loads an
    // uninitialised pointer from the auxv block, dereferences
    // it, and SIGSEGVs at vaddr 0 before reaching its symbol
    // resolver.
    //
    // A self-relocating ET_DYN (static-PIE glibc via `rcrt1.o` /
    // `_dl_relocate_static_pie`, or musl's `rcrt1`) derives its
    // *load bias* from AT_PHDR as `l_addr = AT_PHDR - PT_PHDR.p_vaddr`
    // and then applies every R_X86_64_RELATIVE / _IRELATIVE with that
    // bias. If AT_PHDR is off by even one page the whole self-relocation
    // is skewed: internal pointers (IFUNC-resolved memcpy, malloc hooks,
    // the exit-handler list) point into unmapped/wrong VA and the first
    // indirect call/return through one lands mid-instruction in garbage
    // → #GP. So AT_PHDR must be *exactly* the runtime address of the
    // phdr table.
    //
    // Prefer the binary's own `PT_PHDR` header (`p_vaddr + bias`): it is
    // the authoritative, PT_LOAD-order-independent value the loader is
    // supposed to publish (Linux `create_elf_tables` does the same), and
    // it agrees with the `l_addr = AT_PHDR - PT_PHDR.p_vaddr` arithmetic
    // the self-relocator runs. Fall back to deriving it from the first
    // PT_LOAD segment (the phdrs sit at file-offset `e_phoff`, which that
    // segment maps at `vaddr - file_off + e_phoff`) only when the ELF
    // omits PT_PHDR (rare: some hand-written / fully-static objects).
    // One 64-byte header read, not three indexes into a whole-file buffer. A
    // failed read leaves the zeros, which is the same lenient outcome the
    // `unwrap_or` gave when the buffer was too short.
    let mut ehdr = [0u8; 64];
    let _ = src.read_exact_at(0, &mut ehdr);
    // `Elf32_Ehdr` keeps `e_phoff` at 0x1C (4 bytes) and `e_phentsize` /
    // `e_phnum` at 0x2A / 0x2C; AT_PHENT is then sizeof(Elf32_Phdr).
    let (e_phoff, e_phentsize, e_phnum) = if compat32 {
        (
            u64::from(u32::from_le_bytes(
                ehdr[0x1C..0x20].try_into().unwrap_or([0; 4]),
            )),
            u16::from_le_bytes(ehdr[0x2A..0x2C].try_into().unwrap_or([0; 2])),
            u16::from_le_bytes(ehdr[0x2C..0x2E].try_into().unwrap_or([0; 2])),
        )
    } else {
        (
            u64::from_le_bytes(ehdr[0x20..0x28].try_into().unwrap_or([0; 8])),
            u16::from_le_bytes(ehdr[0x36..0x38].try_into().unwrap_or([0; 2])),
            u16::from_le_bytes(ehdr[0x38..0x3a].try_into().unwrap_or([0; 2])),
        )
    };
    let first_load = image.segments.first();
    // ET_DYN binaries' PT_PHDR / PT_LOAD vaddrs are 0-relative; bias
    // them by `program_bias` so AT_PHDR points at the actual runtime
    // mapping. ET_EXEC (bias 0) keeps the declared vaddr.
    let at_phdr = match image.phdr_vaddr {
        Some(pv) => pv.wrapping_add(program_bias),
        None => first_load
            .map(|s| {
                s.vaddr
                    .wrapping_sub(s.file_off)
                    .wrapping_add(e_phoff)
                    .wrapping_add(program_bias)
            })
            .unwrap_or(0),
    };

    // AT_HWCAP / AT_HWCAP2 — what the hardware can actually do. Emitted from
    // probed state rather than as zero words: libc reads these before it may
    // execute a feature-dependent instruction, and on aarch64 `HWCAP2_MTE` is
    // the only way a program learns Memory Tagging is available at all.
    let (hwcap, hwcap2) = crate::hwcap::hwcaps();
    let mut final_aux = aux.to_vec();
    if linux_startup {
        for default in [
            AuxEntry::Pagesz(4096),
            AuxEntry::Entry(program_entry.0.as_u64()),
            AuxEntry::Base(if interp_loaded { interp_bias } else { 0 }),
            AuxEntry::Phdr(at_phdr),
            AuxEntry::PhEnt(e_phentsize as u32),
            AuxEntry::PhNum(e_phnum as u32),
            // musl's __init_libc enters "secure mode" (issetugid()/
            // secure_getenv() report set-uid) UNLESS the auxv presents
            // AT_UID==AT_EUID, AT_GID==AT_EGID, and AT_SECURE==0. Real Linux
            // always emits these; NARF must too, or every process looks
            // set-uid — which makes libdbus (via issetugid) refuse the
            // session bus ("Unable to autolaunch when setuid") and stalls
            // startplasma/plasmashell. `execve` passes the real values (the
            // new credential and `bprm->secureexec`, see `exec_auxv`), which
            // take precedence over these; the defaults are for images the
            // kernel starts itself, which run as root with uid == euid.
            // Linux emits these on every exec. Without them libc falls
            // back to compiled-in guesses: AT_CLKTCK drives
            // sysconf(_SC_CLK_TCK) (must agree with `times()`, which uses
            // CLK_TCK_HZ), AT_MINSIGSTKSZ drives glibc's dynamic
            // MINSIGSTKSZ/SIGSTKSZ (must agree with what sigaltstack
            // actually accepts), and AT_FLAGS / AT_HWCAP2 are the
            // always-present zero words.
            AuxEntry::Flags(0),
            AuxEntry::Clktck(crate::handlers::CLK_TCK_HZ),
            AuxEntry::Hwcap(hwcap),
            AuxEntry::Hwcap2(hwcap2),
            AuxEntry::MinSigStkSz(crate::handlers::MIN_SIGSTKSZ),
            AuxEntry::Uid(0),
            AuxEntry::Euid(0),
            AuxEntry::Gid(0),
            AuxEntry::Egid(0),
            AuxEntry::Secure(false),
        ] {
            let tag = default.tag();
            if !final_aux.iter().any(|e| e.tag() == tag) {
                final_aux.push(default);
            }
        }
        // Linux-compat AT_RANDOM stamp. Only emitted when the entropy
        // block was actually written (i.e. this is an argv/envp/auxv or
        // interpreter-bearing exec, not the all-zero-stack native path).
        if let Some(va) = at_random_vaddr {
            let tag = AuxEntry::Random(0).tag();
            if !final_aux.iter().any(|e| e.tag() == tag) {
                final_aux.push(AuxEntry::Random(va));
            }
        }
    }

    // AT_SYSINFO_EHDR: hand libc the vDSO base so it can resolve the
    // __vdso_* / __kernel_* symbols (added regardless of interpreter; a
    // static binary that calls getauxval(AT_SYSINFO_EHDR) wants it too).
    if let Some(base) = vdso_base {
        let tag = AuxEntry::SysInfoEhdr(0).tag();
        if !final_aux.iter().any(|e| e.tag() == tag) {
            final_aux.push(AuxEntry::SysInfoEhdr(base));
        }
    }

    // Lay out argc/argv/envp/auxv if anything was supplied; an
    // entirely empty (no-args) process keeps the all-zero stack. An IA-32
    // image gets the 32-bit block (`elf_addr_t` = `Elf32_Addr`) with its
    // `AT_PLATFORM` string.
    let rsp = if compat32 {
        // SAFETY: same mapped + materialized stack window as below.
        unsafe {
            init_compat32_stack(
                &address_space,
                stack_top_v,
                stack_bytes,
                argv,
                envp,
                &final_aux,
                execfn,
                COMPAT32_PLATFORM,
            )
        }
        .map_err(|_| ProcessLoadError::StackOverflow)?
    } else if argv.is_empty() && envp.is_empty() && final_aux.is_empty() {
        stack_top_v
    } else {
        // SAFETY: the stack region [stack_top_v - stack_bytes .. stack_top_v]
        // was just mapped + materialized RW above, and the low-4-GiB identity
        // map is live (this fn's `# Safety` contract) — both preconditions
        // `init_sysv_stack` documents.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            init_sysv_stack(
                &address_space,
                stack_top_v,
                stack_bytes,
                argv,
                envp,
                &final_aux,
                execfn,
            )
        }
        .map_err(|_| ProcessLoadError::StackOverflow)?
    };

    // PT_TLS staging: if the binary names a TLS template, allocate
    // a per-task block + initial image and program the thread
    // pointer. Even when PT_TLS is *absent*, we stage a minimal
    // TCB-only TLS region — the Rust stdlib's lazy thread-locals,
    // narf-libc's errno + stdio statics, and `narf_user_runtime::
    // thread_pointer()` itself all emit `mov fs:[0]` to read the
    // TCB self-pointer; with FS_BASE = 0 that load reads linear
    // address 0 and the user task #PFs before reaching `main`.
    // Synthesising an empty `TlsTemplate { mem_size = 0 }` makes
    // `stage_tls` allocate a 4-KiB region whose first qword holds
    // `*fs:[0] = fs_base`, satisfying the read.
    //
    // Not for an IA-32 task. `compat_start_thread` enters it with zero FS/GS
    // bases and selectors; an i386 libc builds its own TLS and installs it
    // with `set_thread_area` (GDT TLS slots, `%gs`). A kernel-staged 64-bit
    // block would sit above 4 GiB, where a 32-bit task cannot address it.
    let fs_base = if compat32 {
        None
    } else {
        // The synthetic-TLS path needs room for thread-local accesses on
        // whichever side of the thread pointer this arch's TLS variant puts
        // the block — `tls::stage_tls` places it and
        // `tls::block_displacement_from_tp` says which side.
        //
        // Variant II (x86_64, SysV-AMD64, as glibc / relibc / the Rust stdlib
        // assume): TLS variables live at NEGATIVE offsets from the thread
        // pointer; only the TCB self-pointer and dtv fields sit above it.
        // Errno in particular is generated as `*(fs:[0] - 8)` (see the
        // narf_libc::stdio::fwrite disassembly that drove this).
        //
        // Variant I (aarch64): the block sits ABOVE the reserved TCB words, so
        // the same headroom is consumed upwards instead. Either way the
        // synthetic template just needs to be big enough.
        //
        // 4 KiB is overkill for narf-libc's small TLS surface today (errno +
        // STDOUT slots) but matches the page-round already done downstream and
        // leaves headroom for a future relibc swap.
        const SYNTHETIC_TLS_HEADROOM: u64 = 4096;
        // A program whose template is larger than the kernel stages gets the
        // synthetic one, and lays out its TLS itself as on Linux.
        let template = image.tls.take().filter(crate::tls::is_staged);
        image.tls = Some(template.unwrap_or(crate::TlsTemplate {
            file_off: 0,
            file_size: 0,
            mem_size: SYNTHETIC_TLS_HEADROOM,
            align: 8,
            vaddr: 0,
        }));
        // SAFETY: low-4-GiB identity map + frame allocator are the
        // same Stage-4 invariants the rest of this routine rides on.
        // SAFETY: Valid memory or trusted environment
        Some(unsafe { crate::tls::stage_tls(&image, src, &address_space) }?)
    };

    // The IA-32 mm state later syscalls need: where `brk(2)` starts
    // (`mm->start_brk`) and whether the image wants `READ_IMPLIES_EXEC`
    // (`elf_read_implies_exec`: an IA-32 binary without PT_GNU_STACK).
    #[cfg(target_arch = "x86_64")]
    if compat32 {
        crate::compat32::mm::register(
            address_space.identity(),
            crate::compat32::mm::CompatMm {
                start_brk: crate::compat32::mm::start_brk(&image, program_bias),
                read_implies_exec: image.stack_flags.is_none(),
            },
        );
    }

    // `/proc/<pid>/auxv` and `/proc/<pid>/environ` describe the image that
    // has just been committed, not merely an execve request.  Publish only
    // after every fallible loader stage has completed, so a failed PT_TLS
    // setup cannot make procfs expose an image that never became runnable.
    // The proc tables are task-keyed while this loader is process-keyed; a
    // boot-time process has no mapping yet and deliberately falls back to
    // its PID, whereas execve resolves the already-running task id here.
    // A helper that the kernel starts has none yet either, and its PID can be
    // the id of another task by now (`umh::prepare_quietly` does the rest).
    let is_helper = crate::umh::walks_as_kernel(crate::handlers::current_task_id());
    let task = crate::handlers::proc_pid_to_tid(pid.raw());
    if !is_helper {
        crate::handlers::set_proc_environ(task, envp);
    }
    let proc_auxv: alloc::vec::Vec<(u64, u64)> = final_aux
        .iter()
        // init_sysv_stack stops at an explicit caller-supplied AT_NULL, so
        // procfs must stop there too instead of exposing later internal
        // defaults that userspace cannot reach through its startup stack.
        .take_while(|entry| !matches!(entry, AuxEntry::Null))
        .map(aux_pair)
        .map(|(tag, value)| (u64::from(tag), value))
        .collect();
    if !is_helper {
        crate::handlers::set_proc_auxv_pairs(task, &proc_auxv);
    }

    Ok(UserProcess {
        pid,
        address_space,
        entry,
        stack_top: VirtAddr::new(rsp),
        fs_base,
        gs_base: 0,
        entry_arg: None,
        loaded_mappings,
        program_bias,
        // An i386 ELF32 image is entered in compatibility mode, CS =
        // `__USER32_CS` (Linux `start_thread_ia32`); a fresh image starts
        // with no TLS descriptors and null FS/GS.
        ia32: compat32,
        segs: UserSegments::default(),
    })
}

// ── System V x86_64 startup-stack layout ────────────────────────────
//
// The SysV-AMD64 ABI ("System V Application Binary Interface,
// x86-64 Architecture Processor Supplement", §3.4.1) pins the
// initial process stack:
//
//   high  ┌──────────────────────────┐
//         │ string area              │  envp[*], argv[*] bytes
//         │ ...                      │
//         ├──────────────────────────┤
//         │ aux vector               │  AT_* (key, val) pairs, terminated AT_NULL
//         ├──────────────────────────┤
//         │ envp[n] = NULL           │
//         │ envp[n-1] ptr            │
//         │ ...                      │
//         │ envp[0] ptr              │
//         ├──────────────────────────┤
//         │ argv[argc] = NULL        │
//         │ argv[argc-1] ptr         │
//         │ ...                      │
//         │ argv[0] ptr              │
//         ├──────────────────────────┤  ← rsp on entry to _start, 16-byte aligned
//         │ argc                     │
//   low   └──────────────────────────┘
//
// _start reads `argc` at [rsp]; the loader convention is that the
// stack is 16-byte aligned at this point so XMM stores work without
// `movups`. We arrange that explicitly.
//
// The string area lives above the aux/env/argv pointer arrays so
// the pointers can name absolute addresses inside the stack region
// without forward-references. Within that area Linux-compatible
// startup code expects argv followed by envp at increasing addresses;
// process-title helpers use the span from argv[0] through the final
// environment string as one contiguous, positively sized buffer.

const PAGE_BYTES: u64 = narf_memory::PAGE_SIZE;

/// Room for what the loader writes besides the arguments: argc, the auxv, the
/// AT_RANDOM block and AT_PLATFORM's string, and what aligns them.
const STACK_TABLES_BYTES: u64 = 4096;

/// How large the stack of a new program is, in pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InitialStack {
    pages: u64,
    /// The last ones, which the loader writes.
    written: u64,
}

impl InitialStack {
    /// `setup_arg_pages` with an RLIMIT_STACK of `limit` bytes: the pages of the
    /// argument strings and 128 KiB more, or up to the limit. `None` if the limit has no
    /// room for what is to be written (`create_elf_tables`, which gets EFAULT).
    fn of(argv: &[&str], envp: &[&str], execfn: Option<&str>, limit: u64) -> Option<Self> {
        let strings = arg_string_bytes(argv, envp, execfn);
        let pointers = (argv.len() as u64 + envp.len() as u64 + 2) * 8;
        let written = (strings + pointers + STACK_TABLES_BYTES).div_ceil(PAGE_BYTES);
        // `bprm->p` starts below a last word that stays zero.
        let strings = (strings + 8).div_ceil(PAGE_BYTES);
        let limit = limit / PAGE_BYTES;
        let expanded = (strings + DEFAULT_USER_STACK_BYTES / PAGE_BYTES).min(limit);
        let pages = expanded.max(strings).max(written);
        (written <= limit.max(strings)).then_some(Self { pages, written })
    }
}

/// Map the main stack at `base`, with zeroed pages where the loader writes. The others
/// get theirs at the first access.
#[inline(never)]
fn map_stack(
    space: &AddressSpace,
    base: u64,
    size: &InitialStack,
    perms: RegionPerms,
) -> Result<(), ProcessLoadError> {
    let mut frames = NewFrames::default();
    for index in size.pages - size.written..size.pages {
        frames
            .add(index as usize)
            .map_err(|_| ProcessLoadError::StackAllocFailed)?;
    }
    frames
        .map(space, base, size.pages as usize, perms)
        .map_err(stack_map_error)
}

/// Count the argument strings in `vm_committed_as`, next to the memory of the program
/// that makes the call: `create_init_stack_vma` asks for the first page, `ENOMEM` if it
/// is refused, and `get_arg_page` for the others, `E2BIG`.
#[inline(never)]
fn commit_arg_strings(
    argv: &[&str],
    envp: &[&str],
    execfn: Option<&str>,
) -> Result<narf_memory::commit::Committed, ProcessLoadError> {
    let mut held = narf_memory::commit::Committed::new();
    held.charge(1, Some(0))
        .map_err(|_| ProcessLoadError::StackAllocFailed)?;
    // `bprm->p` starts below a last word that stays zero.
    let pages = (arg_string_bytes(argv, envp, execfn) + 8).div_ceil(PAGE_BYTES);
    held.charge(pages - 1, Some(1))
        .map_err(|_| ProcessLoadError::ArgumentsRefused)?;
    Ok(held)
}

/// What `load_elf_binary` makes of the headers of an interpreter: `ELIBBAD` for one that
/// is no program of this machine, and `EIO` for a header that cannot be read.
fn interp_error(error: crate::ElfError) -> ProcessLoadError {
    use crate::ElfError;
    ProcessLoadError::InterpRefused(match error {
        ElfError::TooShort | ElfError::ImageReadFailed => narf_lib::errno::EIO,
        ElfError::NoMemory => narf_lib::errno::ENOMEM,
        _ => narf_lib::errno::ELIBBAD,
    })
}

/// Why the stack could not be mapped.
fn stack_map_error(error: AddressSpaceError) -> ProcessLoadError {
    match error {
        AddressSpaceError::AllocationFailed => ProcessLoadError::StackAllocFailed,
        _ => ProcessLoadError::StackMapFailed,
    }
}

/// Bytes of the argument strings: every argv and envp string with its NUL, and
/// `AT_EXECFN`'s copy.
fn arg_string_bytes(argv: &[&str], envp: &[&str], execfn: Option<&str>) -> u64 {
    (argv.iter().chain(envp).chain(execfn.as_ref()))
        .map(|s| s.len() as u64 + 1)
        .sum()
}

/// Errors `init_sysv_stack` can surface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SysVStackError {
    /// Total bytes argv + envp + auxv + arrays + alignment exceed
    /// the supplied stack region.
    Overflow,
}

/// Resolve the page-table-installed phys backing for a user vaddr,
/// going via the address-space root. Returns the byte the kernel
/// would write to (identity-mapped low-4-GiB cast). Returns `None`
/// when the vaddr isn't materialised.
#[cfg(target_arch = "x86_64")]
fn resolve_user_phys_byte(root: PhysAddr, vaddr: u64) -> Option<u64> {
    let page = vaddr & !0xFFFu64;
    let off = vaddr & 0xFFFu64;
    // SAFETY: `root` is the address space's PML4 phys frame and `page` is a
    // page-aligned user vaddr; `translate` only reads the page-table hierarchy
    // through the live low-4-GiB identity map, performing no writes.
    // SAFETY: Valid memory or trusted environment
    let p = unsafe { narf_memory::x86_64::paging::translate(root, VirtAddr::new(page)) }?;
    Some(p.as_u64() + off)
}

/// aarch64 form. `narf_memory::aarch64::paging::translate` has the same
/// signature and return convention as the x86_64 one, so this is the
/// same walk against a different module.
///
/// This was a `None` stub reading "aarch64 paging::translate isn't in
/// narf-memory yet". It is — `memory/src/aarch64/paging.rs` grew a full
/// L0→L3 walker (blocks included) — so the stub was stale, and with it
/// every user process on aarch64 got a zeroed startup stack: argc/argv/
/// envp/auxv and the AT_RANDOM block are all written through this
/// helper, and a `None` makes each write silently do nothing.
#[cfg(target_arch = "aarch64")]
fn resolve_user_phys_byte(root: PhysAddr, vaddr: u64) -> Option<u64> {
    let page = vaddr & !0xFFFu64;
    let off = vaddr & 0xFFFu64;
    // SAFETY: `root` is the address space's L0/TTBR0 phys frame and `page` is
    // a page-aligned user vaddr; `translate` only reads descriptors through
    // the kernel direct map and performs no writes.
    let p = unsafe { narf_memory::aarch64::paging::translate(root, VirtAddr::new(page)) }?;
    Some(p.as_u64() + off)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn resolve_user_phys_byte(_root: PhysAddr, _vaddr: u64) -> Option<u64> {
    // No page-table walker for this arch.
    None
}

/// Initialise a user stack with the System V x86_64 startup
/// contract: argc + argv pointers + envp pointers + aux vector +
/// the strings they name. Returns the new RSP — the user vaddr
/// the entry point should be invoked with so `[rsp] = argc`.
///
/// # Layout
/// See module-level diagram. Strings live at the top, pointer
/// arrays + argc at the bottom, and the result is 16-byte aligned.
///
/// # Safety
/// - The stack region must already be mapped + materialised in
///   the address space at `stack_top_vaddr - stack_bytes ..
///   stack_top_vaddr` with READ+WRITE perms.
/// - The low-4-GiB identity map must be live; this routine writes
///   through the kernel's identity view of each page's phys.
pub unsafe fn init_sysv_stack(
    address_space: &AddressSpace,
    stack_top_vaddr: u64,
    stack_bytes: u64,
    argv: &[&str],
    envp: &[&str],
    aux: &[AuxEntry],
    execfn: Option<&str>,
) -> Result<u64, SysVStackError> {
    // 1. Compute total string bytes (each str + a NUL).
    //
    // `execfn` is the path `execve` was given, which becomes `AT_EXECFN`. It is
    // NOT `argv[0]`: a caller chooses argv[0] freely (a login shell passes
    // "-bash", a multi-call binary like busybox passes the applet name), while
    // glibc expands `$ORIGIN` in an RPATH from `AT_EXECFN`'s directory — so
    // substituting argv[0] would resolve a bundled application's libraries
    // relative to the wrong place.
    let mut strings_bytes: u64 = 0;
    for s in argv.iter().chain(envp.iter()) {
        strings_bytes = strings_bytes.saturating_add(s.len() as u64 + 1);
    }
    if let Some(name) = execfn {
        strings_bytes = strings_bytes.saturating_add(name.len() as u64 + 1);
    }
    // Round up to 8-byte alignment so the aux/env/argv arrays below
    // sit aligned; SysV doesn't require it for correctness but it
    // matches Linux's startup layout and keeps inspection sane.
    let strings_padded = (strings_bytes + 7) & !7;

    // 2. Aux array: each AuxEntry occupies 16 bytes (key u64 + val u64).
    //    Add a final AT_NULL terminator.
    let aux_bytes = ((aux.len() as u64) + u64::from(execfn.is_some()) + 1) * 16;

    // 3. envp pointer array: one u64 per entry + NULL terminator.
    let envp_bytes = ((envp.len() as u64) + 1) * 8;

    // 4. argv pointer array: one u64 per entry + NULL terminator.
    let argv_bytes = ((argv.len() as u64) + 1) * 8;

    // 5. argc (one u64).
    let argc_bytes = 8u64;

    // 6. The bottom of the structure must be 16-byte aligned at argc.
    //    Compute a tentative total, then pad on top.
    let tentative = strings_padded + aux_bytes + envp_bytes + argv_bytes + argc_bytes;
    let final_pad = (16 - (tentative & 0xF)) & 0xF;
    let total = tentative + final_pad;

    if total > stack_bytes {
        return Err(SysVStackError::Overflow);
    }

    let root = address_space.root;

    // Per-byte writer that resolves the destination phys per-page
    // through the AS — multi-page user stacks aren't necessarily
    // physically contiguous, so we can't precompute a single base.
    let write_u8 = |vaddr: u64, byte: u8| -> Result<(), SysVStackError> {
        let phys = resolve_user_phys_byte(root, vaddr).ok_or(SysVStackError::Overflow)?;
        // SAFETY: `phys` is a materialized stack-page phys returned by
        // `resolve_user_phys_byte`, reached through the kernel direct map
        // (this runs with a user CR3 live, which no longer carries the low
        // identity map); a single byte write is in-bounds for that page.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            *narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>() = byte;
        }
        Ok(())
    };
    let write_u64 = |vaddr: u64, val: u64| -> Result<(), SysVStackError> {
        // u64 writes never cross a page boundary if vaddr is 8-aligned
        // (which all our targets are by construction).
        let phys = resolve_user_phys_byte(root, vaddr).ok_or(SysVStackError::Overflow)?;
        // SAFETY: `phys` is a materialized stack-page phys reached through
        // the kernel direct map; callers only pass 8-aligned vaddrs so the
        // u64 store stays within the single resolved page.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            *narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u64>() = val;
        }
        Ok(())
    };

    // String area: lay argv followed by envp at increasing addresses.
    // This is observable Linux startup-stack behaviour: process-title
    // helpers compute `last_env_end - argv[0]` and expect a positive,
    // contiguous span. Laying argv top-down before envp reverses that
    // relationship and makes the subtraction underflow.
    let mut argv_ptrs = alloc::vec::Vec::with_capacity(argv.len());
    let mut envp_ptrs = alloc::vec::Vec::with_capacity(envp.len());
    let mut cursor_vaddr = stack_top_vaddr - strings_bytes;
    for s in argv.iter() {
        for (i, &b) in s.as_bytes().iter().enumerate() {
            write_u8(cursor_vaddr + i as u64, b)?;
        }
        write_u8(cursor_vaddr + s.len() as u64, 0)?;
        argv_ptrs.push(cursor_vaddr);
        cursor_vaddr += s.len() as u64 + 1;
    }
    for s in envp.iter() {
        for (i, &b) in s.as_bytes().iter().enumerate() {
            write_u8(cursor_vaddr + i as u64, b)?;
        }
        write_u8(cursor_vaddr + s.len() as u64, 0)?;
        envp_ptrs.push(cursor_vaddr);
        cursor_vaddr += s.len() as u64 + 1;
    }

    // Placed ABOVE the env strings deliberately: process-title helpers compute
    // `last_env_end - argv[0]` and expect that span to cover argv+envp only, so
    // the exec filename goes after it rather than inside it.
    let execfn_ptr = match execfn {
        Some(name) => {
            for (i, &b) in name.as_bytes().iter().enumerate() {
                write_u8(cursor_vaddr + i as u64, b)?;
            }
            write_u8(cursor_vaddr + name.len() as u64, 0)?;
            let at = cursor_vaddr;
            cursor_vaddr += name.len() as u64 + 1;
            Some(at)
        }
        None => None,
    };
    let _ = cursor_vaddr;

    // The bottom of the layout (lowest addr, the user RSP) sits
    // `total` bytes below the top. From there going up: argc,
    // argv*, envp*, aux*, then strings.
    let rsp_vaddr = stack_top_vaddr - total;
    let mut wv = rsp_vaddr;

    write_u64(wv, argv.len() as u64)?;
    wv += 8;

    for &p in argv_ptrs.iter() {
        write_u64(wv, p)?;
        wv += 8;
    }
    write_u64(wv, 0)?;
    wv += 8; // argv NULL term.

    for &p in envp_ptrs.iter() {
        write_u64(wv, p)?;
        wv += 8;
    }
    write_u64(wv, 0)?;
    wv += 8; // envp NULL term.

    for e in aux.iter() {
        let (key, val) = aux_pair(e);
        write_u64(wv, key as u64)?;
        write_u64(wv + 8, val)?;
        wv += 16;
    }
    if let Some(at) = execfn_ptr {
        let (key, val) = aux_pair(&AuxEntry::ExecFn(at));
        write_u64(wv, key as u64)?;
        write_u64(wv + 8, val)?;
        wv += 16;
    }
    write_u64(wv, 0)?; // AT_NULL key
    write_u64(wv + 8, 0)?; // AT_NULL val

    Ok(rsp_vaddr)
}

/// `COMPAT_ELF_PLATFORM` (`arch/x86/include/asm/elf.h`): the `AT_PLATFORM`
/// string of an IA-32 task.
const COMPAT32_PLATFORM: &str = "i686";

/// `AT_PLATFORM` — address of the platform string on the startup stack.
const AT_PLATFORM: u32 = 15;

/// Where an IA-32 interpreter loads. `load_elf_interp` maps an ET_DYN
/// interpreter with no address hint, so `get_unmapped_area` places it in the
/// compat mmap region; bottom-up, that is the next free span at this address
/// space's mmap cursor, which starts at its randomized floor and has already
/// been moved past anything the program mapped there. Reserving the span
/// from the cursor keeps later mmaps clear of it, as the mapping does on
/// Linux. An ET_EXEC interpreter names its own addresses (bias 0).
///
/// The interpreter must be an IA-32 image (`elf_check_arch` on
/// `interp_elf_ex`); a 64-bit one is refused here, before anything maps.
fn compat32_interp_bias(
    interp: &crate::ExecImage,
    address_space: &AddressSpace,
) -> Result<u64, ProcessLoadError> {
    if !interp.is_compat32() {
        return Err(ProcessLoadError::Load(LoadBytesError::Elf(
            crate::ElfError::WrongMachine,
        )));
    }
    if !interp.kind.is_dyn() {
        return Ok(0);
    }
    let span = interp
        .segments
        .iter()
        .map(|seg| seg.vaddr.saturating_add(seg.mem_size))
        .max()
        .unwrap_or(0)
        .saturating_add(0xFFF)
        & !0xFFF;
    let base = address_space.reserve_mmap_va_aligned(span, interp.max_align.max(4096));
    if base == 0 {
        return Err(ProcessLoadError::Load(LoadBytesError::ImageWindowOverflow));
    }
    Ok(base)
}

/// Initialise an IA-32 task's startup stack below `stack_top_vaddr`:
/// `create_elf_tables` built for Elf32 (`compat_binfmt_elf.c`, where
/// `elf_addr_t` is `Elf32_Addr`). From `esp` up: a 4-byte `argc`, 4-byte
/// `argv[]` and `envp[]` pointers each NULL-terminated, then `Elf32_auxv_t`
/// pairs (`aux`, `AT_EXECFN`, `AT_PLATFORM`, `AT_NULL`); the strings —
/// argv, envp, the exec name, the platform — sit above at increasing
/// addresses, as [`init_sysv_stack`] lays them. `esp` is 16-byte aligned
/// (`STACK_ROUND`), which the i386 psABI requires at `_start`. Every
/// auxv value must fit 32 bits; the loader only produces ones that do.
///
/// # Safety
/// Same contract as [`init_sysv_stack`].
#[allow(clippy::too_many_arguments)]
unsafe fn init_compat32_stack(
    address_space: &AddressSpace,
    stack_top_vaddr: u64,
    stack_bytes: u64,
    argv: &[&str],
    envp: &[&str],
    aux: &[AuxEntry],
    execfn: Option<&str>,
    platform: &str,
) -> Result<u64, SysVStackError> {
    let mut strings_bytes: u64 = 0;
    for s in argv.iter().chain(envp.iter()) {
        strings_bytes = strings_bytes.saturating_add(s.len() as u64 + 1);
    }
    if let Some(name) = execfn {
        strings_bytes = strings_bytes.saturating_add(name.len() as u64 + 1);
    }
    strings_bytes = strings_bytes.saturating_add(platform.len() as u64 + 1);

    // Elf32_auxv_t is 8 bytes: the caller's entries, AT_EXECFN when there is
    // an exec name, AT_PLATFORM, and the AT_NULL terminator.
    let aux_bytes = ((aux.len() as u64) + u64::from(execfn.is_some()) + 2) * 8;
    let envp_bytes = ((envp.len() as u64) + 1) * 4;
    let argv_bytes = ((argv.len() as u64) + 1) * 4;
    let block = aux_bytes + envp_bytes + argv_bytes + 4;

    // The strings end at the top; the pointer block ends below them, and its
    // bottom (argc) is rounded down to 16 bytes.
    let strings_start = stack_top_vaddr
        .checked_sub(strings_bytes)
        .ok_or(SysVStackError::Overflow)?;
    let esp = (strings_start & !3)
        .checked_sub(block)
        .ok_or(SysVStackError::Overflow)?
        & !0xF;
    if stack_top_vaddr - esp > stack_bytes {
        return Err(SysVStackError::Overflow);
    }

    let root = address_space.root;
    let write_u8 = |vaddr: u64, byte: u8| -> Result<(), SysVStackError> {
        let phys = resolve_user_phys_byte(root, vaddr).ok_or(SysVStackError::Overflow)?;
        // SAFETY: `phys` is a materialized stack-page byte returned by
        // `resolve_user_phys_byte`, reached through the kernel direct map.
        unsafe {
            *narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u8>() = byte;
        }
        Ok(())
    };
    // Every 32-bit slot is 4-aligned (esp is 16-aligned and each slot is a
    // multiple of 4 above it), so a slot never straddles a page.
    let write_u32 = |vaddr: u64, val: u32| -> Result<(), SysVStackError> {
        let phys = resolve_user_phys_byte(root, vaddr).ok_or(SysVStackError::Overflow)?;
        // SAFETY: `phys` is a materialized stack-page address for a 4-aligned
        // user vaddr, so the u32 store stays inside the resolved page.
        unsafe {
            *narf_memory::PhysAddr::new(phys).kernel_mut_ptr::<u32>() = val;
        }
        Ok(())
    };
    let write_str = |at: u64, s: &str| -> Result<u64, SysVStackError> {
        for (i, &b) in s.as_bytes().iter().enumerate() {
            write_u8(at + i as u64, b)?;
        }
        write_u8(at + s.len() as u64, 0)?;
        Ok(at + s.len() as u64 + 1)
    };

    let mut cursor = strings_start;
    let mut argv_ptrs = alloc::vec::Vec::with_capacity(argv.len());
    for &s in argv {
        argv_ptrs.push(cursor);
        cursor = write_str(cursor, s)?;
    }
    let mut envp_ptrs = alloc::vec::Vec::with_capacity(envp.len());
    for &s in envp {
        envp_ptrs.push(cursor);
        cursor = write_str(cursor, s)?;
    }
    let execfn_ptr = match execfn {
        Some(name) => {
            let at = cursor;
            cursor = write_str(cursor, name)?;
            Some(at)
        }
        None => None,
    };
    let platform_ptr = cursor;
    let _ = write_str(cursor, platform)?;

    let mut wv = esp;
    write_u32(wv, argv.len() as u32)?;
    wv += 4;
    for &p in &argv_ptrs {
        write_u32(wv, p as u32)?;
        wv += 4;
    }
    write_u32(wv, 0)?;
    wv += 4;
    for &p in &envp_ptrs {
        write_u32(wv, p as u32)?;
        wv += 4;
    }
    write_u32(wv, 0)?;
    wv += 4;
    for e in aux {
        let (key, val) = aux_pair(e);
        write_u32(wv, key)?;
        write_u32(wv + 4, val as u32)?;
        wv += 8;
    }
    if let Some(at) = execfn_ptr {
        write_u32(wv, AuxEntry::ExecFn(0).tag())?;
        write_u32(wv + 4, at as u32)?;
        wv += 8;
    }
    write_u32(wv, AT_PLATFORM)?;
    write_u32(wv + 4, platform_ptr as u32)?;
    wv += 8;
    write_u32(wv, 0)?; // AT_NULL key
    write_u32(wv + 4, 0)?; // AT_NULL val
    Ok(esp)
}

fn aux_pair(e: &AuxEntry) -> (u32, u64) {
    let key = e.tag();
    let val = match *e {
        AuxEntry::Null => 0,
        AuxEntry::Entry(v) => v,
        AuxEntry::Phdr(v) => v,
        AuxEntry::PhEnt(v) => v as u64,
        AuxEntry::PhNum(v) => v as u64,
        AuxEntry::Base(v) => v,
        AuxEntry::ExecFn(v) => v,
        AuxEntry::Pagesz(v) => v as u64,
        AuxEntry::Hwcap(v) => v,
        AuxEntry::Random(v) => v,
        AuxEntry::Secure(b) => {
            if b {
                1
            } else {
                0
            }
        }
        AuxEntry::Uid(v) => v as u64,
        AuxEntry::Euid(v) => v as u64,
        AuxEntry::Gid(v) => v as u64,
        AuxEntry::Egid(v) => v as u64,
        AuxEntry::SysInfoEhdr(v) => v,
        AuxEntry::Flags(v) => v,
        AuxEntry::Clktck(v) => v,
        AuxEntry::Hwcap2(v) => v,
        AuxEntry::MinSigStkSz(v) => v,
    };
    (key, val)
}

// ── FS-backed PT_INTERP lookup ──────────────────────────────────────
//
// When the in-memory `interp::` registry misses, we read the
// interpreter from the VFS. The mount the path lives under is
// whatever `registry().resolve_absolute` finds — initramfs at "/"
// covers `/lib/ld-musl-x86_64.so.1` once the CPIO stages it there.
//
// The narf-filesystem API is async; each future is pumped with
// `handlers::poll_io_to_completion` (huge backstop, never drops the
// future mid-flight). A small bounded budget here used to overrun
// whenever the interp read contended with other block I/O — a
// fork+exec loop plus journal writes was enough — and the overrun
// ALSO dropped the in-flight read future, leaving its virtio-blk
// request DMA'ing into a recycled scratch buffer. The resulting
// `None` then silently loaded the program with NO interpreter,
// which crashed it at rip=0 (see `ProcessLoadError::InterpUnavailable`).

/// Read `abs_path` (a POSIX-style absolute path like
/// `/lib/ld-musl-x86_64.so.1`) through the VFS into an owned byte
/// vector. Returns `None` when the path doesn't resolve, the file
/// is empty, the read exceeds 64 MiB (defensive cap — a sane ld-musl
/// is <200 KiB), or any read short-circuits with `FsError`.
/// Resolve an absolute path to its `FileOps` and size, through the CALLER'S
/// mount namespace.
///
/// Shared by [`read_path_from_vfs`], which then slurps the whole file, and by
/// [`load_user_process_from_path`], which hands the `FileOps` to the loader so
/// the image is demand-paged instead. Both need the same namespace-aware walk:
/// resolving globally instead returns `None` for a binary reachable only through
/// a task's private mount table, which is how a pivot_rooted service sandbox
/// presents its own rootfs.
pub fn resolve_exec_file(
    abs_path: &str,
) -> Option<(alloc::sync::Arc<dyn narf_filesystem::FileOps>, u64)> {
    use crate::handlers::poll_io_to_completion;

    let walked = crate::handlers::is_walked(abs_path);
    let (file, parent) = crate::handlers::current_resolve_absolute(abs_path, |_fs, root, rel| {
        let found = if walked {
            narf_filesystem::resolve_async_dentry_parent_nofollow(root, rel)
        } else {
            narf_filesystem::resolve_async_dentry_parent(root, rel)
        };
        poll_io_to_completion(found).and_then(|r| r.ok())
    })
    .flatten()?;
    if !file.admits_caller() {
        return None;
    }
    // `open_exec` goes through `->open`: the directory the file was found
    // in checks it (`fscrypt_file_open`, see `DirOps::check_open_child`).
    // A refusal fails the load as a missing file does.
    if let Some(check) = parent
        .as_ref()
        .and_then(|parent| parent.check_open_child(file.as_ref()))
    {
        poll_io_to_completion(check)?.ok()?;
    }
    let stat = poll_io_to_completion(file.stat_async()).and_then(|r| r.ok())?;
    if stat.size == 0 {
        return None;
    }
    Some((file, stat.size))
}

/// Load a process directly from a filesystem path, demand-paging its image.
///
/// This is the boot-time counterpart to `execve`'s path. Boot-init used to slurp
/// its PID 1 into a `Vec` with [`read_path_from_vfs`] and hand the loader a byte
/// slice, which meant the one process on the system guaranteed to be large —
/// systemd — got neither demand paging nor header-only reads, while every
/// `execve` after it did. There was no reason for the asymmetry beyond which
/// function boot happened to call.
///
/// `AT_EXECFN` is set from `abs_path`, as `execve` sets it from the path it
/// resolved, so a PID 1 with an `$ORIGIN`-relative RPATH resolves it the same way
/// here as it would after an exec.
///
/// # Safety
/// Same contract as [`load_user_process_with_root`].
pub unsafe fn load_user_process_from_path(
    abs_path: &str,
    argv: &[&str],
    envp: &[&str],
    aux: &[AuxEntry],
    root: Option<&str>,
    pid: crate::ProcessId,
) -> Result<UserProcess, ProcessLoadError> {
    let (file, size) = resolve_exec_file(abs_path).ok_or(ProcessLoadError::Load(
        LoadBytesError::Elf(crate::ElfError::TooShort),
    ))?;
    let source = crate::handlers::ExecSource::File {
        ops: alloc::sync::Arc::clone(&file),
        size,
    };
    crate::handlers::accessed_at(&*file, abs_path);
    // SAFETY: forwarding this function's own contract.
    unsafe {
        load_user_process_with_root_file(
            &source,
            argv,
            envp,
            aux,
            root,
            pid,
            Some(&file),
            Some(abs_path),
        )
    }
}

fn read_path_and_file_from_vfs(
    abs_path: &str,
) -> Option<(
    alloc::vec::Vec<u8>,
    alloc::sync::Arc<dyn narf_filesystem::FileOps>,
)> {
    use crate::handlers::poll_io_to_completion;

    // 1. Walk the VFS to a FileOps for `abs_path`, through the CALLER'S mount
    //    namespace — not the global registry. This slurps the ELF interpreter
    //    (ld.so) during execve; a systemd service sandbox unshare(NEWNS)s and
    //    pivot_roots into a privately-bound rootfs, so /lib64/ld-linux-*.so.2 is
    //    reachable ONLY via the task's private mount table. Resolving globally
    //    returned None → the dynamic PIE loaded with NO interpreter → the entry
    //    fell to the load bias and the process jumped to a null/uninitialised
    //    RIP (#PF faultva=0 rip=0, SIGSEGV) before executing a single syscall.
    // 2. stat() to size the read; cap at 64 MiB.
    const MAX_INTERP_BYTES: u64 = 64 * 1024 * 1024;
    let (file, size) = resolve_exec_file(abs_path)?;
    if size > MAX_INTERP_BYTES {
        return None;
    }

    // 3. Read in one shot. Most FSes (initramfs / memfs / FAT /
    //    ext2 file read) honour a full-length read; we loop on
    //    short reads defensively.
    let epoch = crate::mapped_file::read_epoch();
    // Fallible: under memory pressure a large image must fail this exec,
    // not panic the kernel (`vec!` aborts on allocation failure — observed
    // on a 4 GiB soak: a 287,736-byte ld.so read took the machine down).
    let mut buf = alloc::vec::Vec::new();
    if buf.try_reserve_exact(size as usize).is_err() {
        return None;
    }
    buf.resize(size as usize, 0u8);
    let mut filled: u64 = 0;
    while filled < size {
        let n = poll_io_to_completion(file.read(filled, &mut buf[filled as usize..]))
            .and_then(|r| r.ok())?;
        if n == 0 {
            // EOF before we hit `size` — truncate to what we got.
            buf.truncate(filled as usize);
            break;
        }
        filled = filled.saturating_add(n as u64);
    }
    // As every other read of file data: see `mapped_file::overlay_dirty`.
    crate::mapped_file::overlay_dirty(&file, 0, &mut buf, epoch);
    crate::handlers::accessed_at(&*file, abs_path);
    Some((buf, file))
}

pub fn read_path_from_vfs(abs_path: &str) -> Option<alloc::vec::Vec<u8>> {
    read_path_and_file_from_vfs(abs_path).map(|(bytes, _)| bytes)
}
// ── Whole-remainder consolidation (#3133) ──
//
// Guard decisions for the ranked structural-perf follow-ons;
// wiring each follow-on remains gated on the hardware probes
// named in the issue. No benchmark claim is made.

/// fork/execve follow-on admission (E3/E5a/E6/E7): each small
/// follow-on is safe only under its stated precondition; this
/// decision refuses the ones whose precondition is unproven
/// instead of bundling them blind.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ForkExecFollowons {
    /// E5a: drop the post-interp `materialize()` — safe only when
    /// nothing between it and the post-stack one reads interp
    /// pages (vdso mapping included).
    pub drop_post_interp_materialize: bool,
    /// E3: resolve phys once per page and memcpy byte runs in
    /// `init_sysv_stack` — always shape-preserving.
    pub stack_memcpy_runs: bool,
    /// E6: lower the demand floor — only with fault-around proven
    /// on the exec path and a measured floor, never a guess.
    pub lower_demand_floor: bool,
    /// E7: fold the literal walk check into the resolving walk —
    /// safe when the resolving walk reports the same errors.
    pub fold_literal_walk: bool,
}

/// Decide which follow-ons may land given their preconditions.
pub fn fork_exec_followons(
    vdso_needs_installed_ptes: bool,
    fault_around_on_exec: bool,
    measured_floor_bytes: Option<u64>,
    current_floor_bytes: u64,
    resolving_walk_same_errors: bool,
) -> ForkExecFollowons {
    ForkExecFollowons {
        drop_post_interp_materialize: !vdso_needs_installed_ptes,
        stack_memcpy_runs: true,
        lower_demand_floor: fault_around_on_exec
            && matches!(measured_floor_bytes, Some(f) if f < current_floor_bytes),
        fold_literal_walk: resolving_walk_same_errors,
    }
}

/// Probe verdict separating clock from mechanism for the
/// structural gaps: given the measured gap ratio and the clock
/// ratio (permille, 1000 = parity), decide whether a mechanism
/// fix is still owed or the remainder is clock.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GapVerdict {
    /// Gap is explained by clock; do not optimise.
    ClockOnly,
    /// A mechanism remainder stands after clock apportionment.
    MechanismRemainder,
    /// Inputs cannot decide (no clock measurement).
    Unpinned,
}

/// Apportion a measured gap. `gap_permille` is NARF time over
/// Linux time ×1000; `clock_permille` is the same for the clock
/// frequency ratio. A mechanism remainder is owed only when the
/// gap exceeds clock by more than the 10% noise band.
pub fn gap_verdict(gap_permille: u32, clock_permille: Option<u32>) -> GapVerdict {
    match clock_permille {
        None => GapVerdict::Unpinned,
        Some(clock) => {
            if gap_permille.saturating_mul(10) > clock.saturating_mul(11) {
                GapVerdict::MechanismRemainder
            } else {
                GapVerdict::ClockOnly
            }
        }
    }
}

#[cfg(test)]
mod lane9_fork_exec_remainder_tests {
    use super::*;

    #[test]
    fn fork_exec_and_gap() {
        let f = fork_exec_followons(false, true, Some(16_384), 65_536, true);
        assert!(f.drop_post_interp_materialize && f.lower_demand_floor);
        let f = fork_exec_followons(true, false, None, 65_536, false);
        assert!(!f.drop_post_interp_materialize && !f.lower_demand_floor);
        assert!(f.stack_memcpy_runs);
        assert_eq!(
            gap_verdict(2400, Some(1240)),
            GapVerdict::MechanismRemainder
        );
        assert_eq!(gap_verdict(1300, Some(1240)), GapVerdict::ClockOnly);
        assert_eq!(gap_verdict(2400, None), GapVerdict::Unpinned);
    }
}

// ── Closes-whole consumer wiring (#3133) ────────────────────────────
// The exec path consumes the follow-on admission and the gap
// verdict together: a follow-on runs only under its precondition,
// and mechanism work is owed only when the gap exceeds clock by
// more than the noise band. Numbers stay out of the tree.

/// Exec consumer decision: admitted follow-ons plus whether a
/// mechanism remainder is still owed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ForkExecConsumer {
    /// Follow-ons admitted under their preconditions.
    pub followons: ForkExecFollowons,
    /// Clock-vs-mechanism verdict for the residual gap.
    pub gap: GapVerdict,
}

/// Build the exec consumer decision.
pub fn fork_exec_consumer(
    vdso_needs_installed_ptes: bool,
    fault_around_on_exec: bool,
    measured_floor_bytes: Option<u64>,
    current_floor_bytes: u64,
    resolving_walk_same_errors: bool,
    gap_permille: u32,
    clock_permille: Option<u32>,
) -> ForkExecConsumer {
    ForkExecConsumer {
        followons: fork_exec_followons(
            vdso_needs_installed_ptes,
            fault_around_on_exec,
            measured_floor_bytes,
            current_floor_bytes,
            resolving_walk_same_errors,
        ),
        gap: gap_verdict(gap_permille, clock_permille),
    }
}

#[cfg(test)]
mod closes_fork_exec_wiring_tests {
    use super::*;

    #[test]
    fn exec_consumer_admission_and_gap() {
        let c = fork_exec_consumer(false, true, Some(16_384), 65_536, true, 2400, Some(1240));
        assert!(c.followons.drop_post_interp_materialize);
        assert!(c.followons.lower_demand_floor);
        assert_eq!(c.gap, GapVerdict::MechanismRemainder);
        let c = fork_exec_consumer(true, false, None, 65_536, false, 1300, Some(1240));
        assert!(!c.followons.drop_post_interp_materialize);
        assert_eq!(c.gap, GapVerdict::ClockOnly);
    }
}

#[cfg(feature = "kernel-test")]
mod stack_size_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// How large `setup_arg_pages` makes a stack under a limit.
    fn smoke_exec_stack_size_follows_the_limit() -> TestResult {
        const PAGES: u64 = DEFAULT_USER_STACK_BYTES / PAGE_BYTES;
        let long = "x".repeat(2 * PAGE_BYTES as usize);
        let size = |argv: &[&str], limit_pages: u64| {
            InitialStack::of(argv, &["a=b"], Some("/bin/x"), limit_pages * PAGE_BYTES)
        };
        let of = |pages, written| Some(InitialStack { pages, written });
        if size(&["x"], 2048) != of(1 + PAGES, 2) || size(&[&long], 2048) != of(3 + PAGES, 4) {
            return TestResult::Fail("a stack is not its arguments and 128 KiB");
        }
        if size(&["x"], 20) != of(20, 2) || size(&["x"], u64::MAX / PAGE_BYTES) != of(1 + PAGES, 2)
        {
            return TestResult::Fail("RLIMIT_STACK does not cap the first stack");
        }
        if size(&["x"], 1).is_some() || size(&[&long], 4) != of(4, 4) {
            return TestResult::Fail("a stack that does not fit was made");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/exec", smoke_exec_stack_size_follows_the_limit);
}

// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NARF minimal VMM: run the payload guest over `/dev/kvm`.
//!
//! ```text
//! narf-vmm [--mock] [PAYLOAD]
//! ```
//!
//! With no argument the built-in payload runs (serial out,
//! `VMMCALL`/`VMCALL`, `HLT` — see `vmm_core::builtin_payload`).
//! With `PAYLOAD`, that flat binary is loaded at
//! `vmm_core::PAYLOAD_LOAD_GPA` and entered there in flat
//! 32-bit protected mode. `--mock` runs the same dispatch loop
//! against `vmm_core::MockBackend` scripted with the payload
//! exit shape, which is the only mode that can succeed until
//! guest execution is wired behind `KVM_RUN`: the real path
//! opens the device,
//! checks the API version, creates the VM/vCPU, registers the
//! guest-RAM memslot, sets regs/sregs, mmaps `kvm_run`, and
//! loops on `KVM_RUN` — and fails honestly, with the errno,
//! when any of that is absent. It never fabricates a guest.
//!
//! Exit codes: 0 = guest halted (payload completed),
//! 1 = usage / payload file error, 2 = guest shutdown or reset
//! request, 3 = unmodelled exit or exit budget exhausted,
//! 4 = `/dev/kvm` setup failure.
//!
//! All exit semantics live in `vmm-core` (host-fixture-tested);
//! this file is only fds, ioctls and mmaps. Ioctls go through
//! the raw syscall path because narf-libc's `ioctl` is an
//! ENOTTY stub (the getty pattern), and the `kvm_run` mmap
//! needs inline asm because narf-libc's `mmap` is anonymous-
//! only (the testbin fb0 pattern).

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use narf_libc as libc;
use narf_linux_kvm_uapi::{
    KvmRun, KvmUserspaceMemoryRegion, KVM_API_VERSION, KVM_CREATE_VCPU, KVM_CREATE_VM, KVM_EXIT_IO,
    KVM_EXIT_IO_IN, KVM_GET_API_VERSION, KVM_GET_VCPU_MMAP_SIZE, KVM_RUN, KVM_SET_REGS,
    KVM_SET_SREGS, KVM_SET_USER_MEMORY_REGION,
};
use vmm_core::{
    builtin_payload, builtin_payload_len, decode_exit_io, load_payload, payload_regs,
    payload_sregs, run_loop, Backend, MockBackend, MockExit, Outcome, Vmm, BUILTIN_PAYLOAD_MSG,
    DEFAULT_MAX_EXITS, GUEST_RAM_SIZE, IO_DATA_CAP, PAYLOAD_LOAD_GPA, SERIAL_BASE,
};

/// x86_64 Linux syscall numbers (the Linux-compat ABI surface).
const SYS_MMAP: u64 = 9;
const SYS_IOCTL: u64 = 16;

const PROT_READ: u64 = 0x1;
const PROT_WRITE: u64 = 0x2;
const MAP_SHARED: u64 = 0x01;

fn write_all(fd: i32, bytes: &[u8]) {
    let mut written = 0usize;
    while written < bytes.len() {
        // SAFETY: bytes is a valid slice; posix_write is a syscall shim.
        let n = unsafe {
            libc::posix_write(
                fd,
                bytes.as_ptr().add(written) as *const _,
                bytes.len() - written,
            )
        };
        if n <= 0 {
            break;
        }
        written += n as usize;
    }
}

fn print_u64(fd: i32, mut value: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    if value == 0 {
        write_all(fd, b"0");
        return;
    }
    while value > 0 {
        i -= 1;
        buf[i] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    write_all(fd, &buf[i..]);
}

fn print_i64(fd: i32, value: i64) {
    if value < 0 {
        write_all(fd, b"-");
        print_u64(fd, value.unsigned_abs());
    } else {
        print_u64(fd, value as u64);
    }
}

/// Report a setup failure with its errno and return the
/// setup-failure exit code. The message names the step so a
/// missing `/dev/kvm` (ENOSYS/ENOENT today) reads as exactly
/// that, not as a guest failure.
fn setup_fail(step: &[u8], errno: i64) -> i32 {
    write_all(2, b"narf-vmm: ");
    write_all(2, step);
    write_all(2, b" failed, errno ");
    print_i64(2, errno);
    write_all(2, b"\n");
    4
}

/// One ioctl via the raw syscall path. Returns the raw result:
/// non-negative on success (a new fd for CREATE_VM/VCPU, the
/// version for GET_API_VERSION), `-errno` on failure, per the
/// Linux syscall convention the compat layer follows.
fn ioctl(fd: i32, request: u32, arg: u64) -> i64 {
    // SAFETY: fd/request/arg are caller-validated; pointer args
    // point at live repr(C) ABI structs for the call duration.
    unsafe { narf_user_runtime::syscall3_raw(SYS_IOCTL, fd as u64, u64::from(request), arg) as i64 }
}

/// `mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0)`
/// via inline asm (six syscall args; narf-user-runtime exposes
/// at most four). On failure returns the errno, so a missing
/// run-area backing (`ENODEV` until the frames are wired)
/// reads as itself, not as a fabricated `ENOMEM`.
fn mmap_shared(fd: i32, len: usize) -> Result<*mut u8, i64> {
    // SAFETY: fd is a live vCPU fd; hint 0 lets the kernel pick
    // the address; rcx/r11 are clobbered by `syscall` itself.
    let ret = unsafe {
        let ret: u64;
        core::arch::asm!(
            "syscall",
            inlateout("rax") SYS_MMAP => ret,
            in("rdi") 0u64,
            in("rsi") len as u64,
            in("rdx") PROT_READ | PROT_WRITE,
            in("r10") MAP_SHARED,
            in("r8") fd as u64,
            in("r9") 0u64,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
        ret
    };
    // Linux error returns are -errno in [-4095, -1].
    if ret == 0 {
        Err(12) // ENOMEM: a null success is not a mapping.
    } else if ret > u64::MAX - 4096 {
        Err(ret.wrapping_neg() as i64)
    } else {
        Ok(ret as *mut u8)
    }
}

/// The real `/dev/kvm` backend: `KVM_RUN` on the vCPU fd plus
/// marshalling of the shared `kvm_run` page. IO OUT data is
/// copied out of the page before dispatch; IO IN data is
/// copied back by `observe_io` before the next entry.
struct KvmBackend {
    vcpu_fd: i32,
    run_page: *mut u8,
    run_page_len: usize,
    /// Where the last IO IN result must land in the page.
    pending_io_in: Option<(usize, usize)>, // (offset, len)
}

impl Backend for KvmBackend {
    fn run(&mut self, run: &mut KvmRun, io_data: &mut [u8; IO_DATA_CAP]) -> Result<(), i32> {
        // A signal delivered to the VMM thread interrupts
        // KVM_RUN with EINTR and no exit state; Linux VMMs
        // re-enter (the immediate_exit flag is how a signal
        // handler asks for a real exit instead). Retry here
        // so vmm-core never sees a spurious backend error.
        let ret = loop {
            let ret = ioctl(self.vcpu_fd, KVM_RUN, 0);
            if ret != -4 {
                // -EINTR
                break ret;
            }
        };
        if ret < 0 {
            return Err((-ret) as i32);
        }
        // SAFETY: run_page is the mmap'd kvm_run page, at least
        // size_of::<KvmRun>() bytes (checked at setup); the
        // kernel filled it during KVM_RUN.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.run_page,
                run as *mut KvmRun as *mut u8,
                core::mem::size_of::<KvmRun>(),
            );
        }
        self.pending_io_in = None;
        if run.exit_reason == KVM_EXIT_IO {
            let io = decode_exit_io(run);
            let total = usize::from(io.size).saturating_mul(io.count as usize);
            let offset = io.data_offset as usize;
            if total <= IO_DATA_CAP && offset.saturating_add(total) <= self.run_page_len {
                if io.direction == KVM_EXIT_IO_IN {
                    self.pending_io_in = Some((offset, total));
                } else {
                    // SAFETY: bounds checked against the page
                    // length just above.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            self.run_page.add(offset),
                            io_data.as_mut_ptr(),
                            total,
                        );
                    }
                }
            }
            // An out-of-page data_offset leaves io_data stale;
            // dispatch then sees the malformed size/count and
            // errors, or the bytes are wrong — either way the
            // backend violated the ABI, and the counters in
            // the report show the exit. Bounds are checked
            // here precisely so this cannot read unmapped
            // memory.
        }
        Ok(())
    }

    fn observe_io(&mut self, io_data: &[u8; IO_DATA_CAP]) {
        if let Some((offset, len)) = self.pending_io_in.take() {
            // SAFETY: offset/len were bounds-checked against
            // the page in `run`.
            unsafe {
                core::ptr::copy_nonoverlapping(io_data.as_ptr(), self.run_page.add(offset), len);
            }
        }
    }
}

fn report_outcome(outcome: Outcome, exits: u64, hypercalls: u64) -> i32 {
    write_all(2, b"narf-vmm: exits ");
    print_u64(2, exits);
    write_all(2, b", hypercalls ");
    print_u64(2, hypercalls);
    match outcome {
        Outcome::Halted => {
            write_all(2, b", guest halted\n");
            0
        }
        Outcome::Shutdown => {
            write_all(2, b", guest shutdown\n");
            2
        }
        Outcome::ResetRequested => {
            write_all(2, b", guest requested reset (not rebooting)\n");
            2
        }
        Outcome::Error(err) => {
            write_all(2, b", error: ");
            // Debug-format the error without alloc: the variants
            // are few enough to spell out.
            match err {
                vmm_core::ExitError::FailEntry { reason, cpu } => {
                    write_all(2, b"fail-entry reason ");
                    print_u64(2, reason);
                    write_all(2, b" cpu ");
                    print_u64(2, u64::from(cpu));
                }
                vmm_core::ExitError::InternalError { suberror } => {
                    write_all(2, b"internal-error suberror ");
                    print_u64(2, u64::from(suberror));
                }
                vmm_core::ExitError::Exception {
                    exception,
                    error_code,
                } => {
                    write_all(2, b"exception ");
                    print_u64(2, u64::from(exception));
                    write_all(2, b" error-code ");
                    print_u64(2, u64::from(error_code));
                }
                vmm_core::ExitError::UnclaimedMmio {
                    phys_addr,
                    is_write,
                    len,
                } => {
                    write_all(
                        2,
                        if is_write {
                            b"unclaimed mmio write"
                        } else {
                            b"unclaimed mmio read"
                        },
                    );
                    write_all(2, b" at gpa ");
                    print_u64(2, phys_addr);
                    write_all(2, b" len ");
                    print_u64(2, u64::from(len));
                }
                vmm_core::ExitError::UnhandledMsr { is_write } => {
                    write_all(
                        2,
                        if is_write {
                            b"unhandled wrmsr exit"
                        } else {
                            b"unhandled rdmsr exit"
                        },
                    );
                }
                vmm_core::ExitError::MemoryFault => write_all(2, b"memory fault exit"),
                vmm_core::ExitError::UnknownReason(reason) => {
                    write_all(2, b"unknown exit reason ");
                    print_u64(2, u64::from(reason));
                }
                vmm_core::ExitError::MalformedIo {
                    direction,
                    size,
                    count,
                } => {
                    write_all(2, b"malformed io exit dir ");
                    print_u64(2, u64::from(direction));
                    write_all(2, b" size ");
                    print_u64(2, u64::from(size));
                    write_all(2, b" count ");
                    print_u64(2, u64::from(count));
                }
                vmm_core::ExitError::ExitBudgetExhausted { exits } => {
                    write_all(2, b"exit budget exhausted at ");
                    print_u64(2, exits);
                }
                vmm_core::ExitError::Backend { errno } => {
                    write_all(2, b"backend errno ");
                    print_i64(2, i64::from(errno));
                }
            }
            write_all(2, b"\n");
            3
        }
        Outcome::Continue => {
            // run_loop never returns Continue; if it ever did,
            // that is a VMM bug, reported as such.
            write_all(2, b", internal error: loop returned Continue\n");
            3
        }
    }
}

/// `--mock`: the payload exit shape against the scripted
/// backend. Proves the dispatch loop end-to-end on a system
/// with no `/dev/kvm` yet.
fn run_mock() -> i32 {
    static SCRIPT: &[MockExit] = &[
        MockExit::IoOut {
            port: SERIAL_BASE,
            bytes: BUILTIN_PAYLOAD_MSG,
        },
        MockExit::Hypercall,
        MockExit::Hlt,
    ];
    let mut vmm = Vmm::new();
    let mut backend = MockBackend::new(SCRIPT);
    let report = run_loop(&mut vmm, &mut backend, DEFAULT_MAX_EXITS, &mut |b| {
        write_all(1, &[b]);
    });
    report_outcome(report.outcome, report.exits, report.hypercalls)
}

/// Read the payload file (or assemble the built-in one) into
/// guest RAM at the load GPA. Returns false after printing the
/// reason.
fn load_into_ram(ram: &mut [u8], payload_path: Option<*const u8>) -> bool {
    match payload_path {
        None => {
            let mut buf = [0u8; 512];
            let Some(len) = builtin_payload(&mut buf, BUILTIN_PAYLOAD_MSG) else {
                write_all(2, b"narf-vmm: built-in payload does not fit its buffer\n");
                return false;
            };
            debug_assert_eq!(len, builtin_payload_len(BUILTIN_PAYLOAD_MSG));
            match load_payload(ram, &buf[..len], PAYLOAD_LOAD_GPA) {
                Ok(()) => true,
                Err(_) => {
                    write_all(2, b"narf-vmm: built-in payload does not fit guest RAM\n");
                    false
                }
            }
        }
        Some(path) => {
            // SAFETY: path is an argv C string.
            let fd = unsafe { libc::posix_open(path as *const _, libc::O_RDONLY, 0) };
            if fd < 0 {
                write_all(2, b"narf-vmm: cannot open payload file\n");
                return false;
            }
            let start = PAYLOAD_LOAD_GPA as usize;
            let mut filled = 0usize;
            loop {
                if start + filled >= ram.len() {
                    // Probe for one more byte: exactly-full is
                    // fine, one byte more is too large.
                    let mut extra = [0u8; 1];
                    // SAFETY: extra is a live 1-byte buffer.
                    let n = unsafe { libc::posix_read(fd, extra.as_mut_ptr() as *mut _, 1) };
                    if n > 0 {
                        write_all(2, b"narf-vmm: payload larger than guest RAM\n");
                        // SAFETY: fd is open.
                        unsafe { libc::posix_close(fd) };
                        return false;
                    }
                    break;
                }
                // SAFETY: ram[start+filled..] is a live slice.
                let n = unsafe {
                    libc::posix_read(
                        fd,
                        ram.as_mut_ptr().add(start + filled) as *mut _,
                        ram.len() - start - filled,
                    )
                };
                if n < 0 {
                    write_all(2, b"narf-vmm: payload read failed\n");
                    // SAFETY: fd is open.
                    unsafe { libc::posix_close(fd) };
                    return false;
                }
                if n == 0 {
                    break;
                }
                filled += n as usize;
            }
            // SAFETY: fd is open.
            unsafe { libc::posix_close(fd) };
            if filled == 0 {
                write_all(2, b"narf-vmm: payload file is empty\n");
                return false;
            }
            true
        }
    }
}

fn run_real(payload_path: Option<*const u8>) -> i32 {
    // SAFETY: static NUL-terminated path.
    let kvm_fd = unsafe { libc::posix_open(b"/dev/kvm\0".as_ptr() as *const _, libc::O_RDWR, 0) };
    if kvm_fd < 0 {
        // No selectable backend (no node), or no CAP_SYS_ADMIN
        // (capability-gated open): reported plainly with the
        // errno open set.
        let errno = libc::errno();
        return setup_fail(b"open /dev/kvm", i64::from(errno));
    }
    let version = ioctl(kvm_fd, KVM_GET_API_VERSION, 0);
    if version < 0 {
        return setup_fail(b"KVM_GET_API_VERSION", -version);
    }
    if version != i64::from(KVM_API_VERSION) {
        write_all(2, b"narf-vmm: KVM API version ");
        print_i64(2, version);
        write_all(2, b", expected ");
        print_u64(2, u64::from(KVM_API_VERSION));
        write_all(2, b"\n");
        return 4;
    }
    let vm_fd = ioctl(kvm_fd, KVM_CREATE_VM, 0);
    if vm_fd < 0 {
        return setup_fail(b"KVM_CREATE_VM", -vm_fd);
    }
    let vm_fd = vm_fd as i32;

    // Guest RAM: anonymous mmap (the shape narf-libc supports).
    // SAFETY: anonymous mapping request, no pointer args read.
    let ram_ptr = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            GUEST_RAM_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if ram_ptr.is_null() || ram_ptr == libc::MAP_FAILED {
        return setup_fail(b"guest RAM mmap", i64::from(libc::errno()));
    }
    // SAFETY: ram_ptr is a fresh GUEST_RAM_SIZE mapping.
    let ram = unsafe { core::slice::from_raw_parts_mut(ram_ptr as *mut u8, GUEST_RAM_SIZE) };
    if !load_into_ram(ram, payload_path) {
        return 1;
    }

    let region = KvmUserspaceMemoryRegion {
        slot: 0,
        flags: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_RAM_SIZE as u64,
        userspace_addr: ram_ptr as u64,
    };
    let ret = ioctl(
        vm_fd,
        KVM_SET_USER_MEMORY_REGION,
        &region as *const KvmUserspaceMemoryRegion as u64,
    );
    if ret < 0 {
        return setup_fail(b"KVM_SET_USER_MEMORY_REGION", -ret);
    }

    let vcpu_fd = ioctl(vm_fd, KVM_CREATE_VCPU, 0);
    if vcpu_fd < 0 {
        return setup_fail(b"KVM_CREATE_VCPU", -vcpu_fd);
    }
    let vcpu_fd = vcpu_fd as i32;

    let mmap_size = ioctl(kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0);
    if mmap_size < 0 {
        return setup_fail(b"KVM_GET_VCPU_MMAP_SIZE", -mmap_size);
    }
    let run_page_len = mmap_size as usize;
    if run_page_len < core::mem::size_of::<KvmRun>() {
        write_all(2, b"narf-vmm: vcpu mmap size smaller than struct kvm_run\n");
        return 4;
    }
    let run_page = match mmap_shared(vcpu_fd, run_page_len) {
        Ok(page) => page,
        Err(errno) => return setup_fail(b"kvm_run mmap", errno),
    };

    let sregs = payload_sregs();
    let ret = ioctl(vcpu_fd, KVM_SET_SREGS, &sregs as *const _ as u64);
    if ret < 0 {
        return setup_fail(b"KVM_SET_SREGS", -ret);
    }
    let regs = payload_regs();
    let ret = ioctl(vcpu_fd, KVM_SET_REGS, &regs as *const _ as u64);
    if ret < 0 {
        return setup_fail(b"KVM_SET_REGS", -ret);
    }

    let mut vmm = Vmm::new();
    let mut backend = KvmBackend {
        vcpu_fd,
        run_page,
        run_page_len,
        pending_io_in: None,
    };
    let report = run_loop(&mut vmm, &mut backend, DEFAULT_MAX_EXITS, &mut |b| {
        write_all(1, &[b]);
    });
    report_outcome(report.outcome, report.exits, report.hypercalls)
}

unsafe fn cstr_eq(a: *const u8, b: &[u8]) -> bool {
    let mut i = 0usize;
    loop {
        // SAFETY: a is a NUL-terminated argv string.
        let byte = unsafe { *a.add(i) };
        if i == b.len() {
            return byte == 0;
        }
        if byte != b[i] {
            return false;
        }
        i += 1;
    }
}

#[no_mangle]
// argv is the kernel-exec-provided argument vector; the entry
// signature is fixed.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn main(argc: i32, argv: *const *const u8, _envp: *const *const u8) -> i32 {
    let mut mock = false;
    let mut payload_path: Option<*const u8> = None;
    let mut i = 1i32;
    while i < argc {
        // SAFETY: i < argc, argv[i] is a valid C string.
        let arg = unsafe { *argv.offset(i as isize) };
        if arg.is_null() {
            break;
        }
        // SAFETY: arg is a NUL-terminated argv string.
        if unsafe { cstr_eq(arg, b"--mock") } {
            mock = true;
        } else if payload_path.is_none() {
            payload_path = Some(arg);
        } else {
            write_all(2, b"usage: narf-vmm [--mock] [PAYLOAD]\n");
            return 1;
        }
        i += 1;
    }
    if mock {
        if payload_path.is_some() {
            write_all(2, b"usage: narf-vmm [--mock] [PAYLOAD]\n");
            return 1;
        }
        run_mock()
    } else {
        run_real(payload_path)
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    write_all(2, b"narf-vmm: panic\n");
    loop {
        core::hint::spin_loop();
    }
}

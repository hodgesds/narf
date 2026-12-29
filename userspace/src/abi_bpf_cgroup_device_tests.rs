// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — the cgroup-v2 device controller:
//! `BPF_PROG_TYPE_CGROUP_DEVICE` programs attached with
//! `BPF_PROG_ATTACH(BPF_CGROUP_DEVICE)` and enforced on device open and
//! mknod (`kernel/bpf/cgroup.c`, `security/device_cgroup.c`).

use crate::abi_test_support::*;

const BPF_MAP_CREATE: u64 = 0;
const BPF_PROG_LOAD: u64 = 5;
const BPF_PROG_ATTACH: u64 = 8;
const BPF_PROG_DETACH: u64 = 9;
const BPF_PROG_QUERY: u64 = 16;
const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_MAP_TYPE_RINGBUF: u32 = 27;
const BPF_PROG_TYPE_CGROUP_DEVICE: u32 = 15;
const BPF_PROG_TYPE_TRACING: u32 = 26;
const BPF_CGROUP_DEVICE: u32 = 6;
const BPF_F_ALLOW_OVERRIDE: u32 = 1;
const BPF_F_ALLOW_MULTI: u32 = 2;
const BPF_F_REPLACE: u32 = 4;
const BPF_F_QUERY_EFFECTIVE: u32 = 1;

const ATTR_LEN: usize = 128;

fn put_u32(buf: &mut [u8; ATTR_LEN], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(buf: &mut [u8; ATTR_LEN], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn get_u32(buf: &[u8; ATTR_LEN], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}
fn get_u64(buf: &[u8; ATTR_LEN], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(b)
}

fn bpf(cmd: u64, attr: &mut [u8; ATTR_LEN]) -> Option<i64> {
    call(
        Syscall::Bpf.raw(),
        a2(cmd, attr.as_mut_ptr() as u64, ATTR_LEN as u64),
    )
}

fn load(prog_type: u32, insns: &[u8]) -> Option<i64> {
    let license = b"GPL\0";
    let mut attr = [0u8; ATTR_LEN];
    put_u32(&mut attr, 0, prog_type);
    put_u32(&mut attr, 4, (insns.len() / 8) as u32);
    put_u64(&mut attr, 8, insns.as_ptr() as u64);
    put_u64(&mut attr, 16, license.as_ptr() as u64);
    bpf(BPF_PROG_LOAD, &mut attr)
}

fn encode(insns: &[(u8, u8, u8, i16, i32)]) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec::Vec::with_capacity(insns.len() * 8);
    for &(code, dst, src, off, imm) in insns {
        out.push(code);
        out.push((src << 4) | dst);
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&imm.to_le_bytes());
    }
    out
}

/// `r0 = v; exit`.
fn ret_imm(v: i32) -> alloc::vec::Vec<u8> {
    encode(&[(0xb7, 0, 0, 0, v), (0x95, 0, 0, 0, 0)])
}

/// A runc-shaped device filter, read with the `BPF_W` / `BPF_H`-free loads
/// runc and systemd emit: allow only reading `c 1:3` (`/dev/null`).
fn allow_null_read_only() -> alloc::vec::Vec<u8> {
    encode(&[
        (0x61, 2, 1, 0, 0),      // r2 = ctx->access_type (u32)
        (0xbf, 3, 2, 0, 0),      // r3 = r2
        (0x57, 3, 0, 0, 0xffff), // r3 &= 0xffff  (dev type)
        (0x77, 2, 0, 0, 16),     // r2 >>= 16      (access)
        (0x61, 4, 1, 4, 0),      // r4 = ctx->major
        (0x61, 5, 1, 8, 0),      // r5 = ctx->minor
        (0xb7, 0, 0, 0, 0),      // r0 = 0
        (0x55, 3, 0, 5, 2),      // if r3 != CHAR goto exit
        (0x55, 4, 0, 4, 1),      // if major != 1 goto exit
        (0x55, 5, 0, 3, 3),      // if minor != 3 goto exit
        (0x57, 2, 0, 0, -3),     // r2 &= ~READ
        (0x55, 2, 0, 1, 0),      // anything but READ: exit
        (0xb7, 0, 0, 0, 1),      // r0 = 1
        (0x95, 0, 0, 0, 0),      // exit
    ])
}

fn attach(cg_fd: i64, prog_fd: i64, flags: u32, replace_fd: i64) -> Option<i64> {
    let mut attr = [0u8; ATTR_LEN];
    put_u32(&mut attr, 0, cg_fd as u32);
    put_u32(&mut attr, 4, prog_fd as u32);
    put_u32(&mut attr, 8, BPF_CGROUP_DEVICE);
    put_u32(&mut attr, 12, flags);
    put_u32(&mut attr, 16, replace_fd as u32);
    bpf(BPF_PROG_ATTACH, &mut attr)
}

fn detach(cg_fd: i64, prog_fd: i64) -> Option<i64> {
    let mut attr = [0u8; ATTR_LEN];
    put_u32(&mut attr, 0, cg_fd as u32);
    put_u32(&mut attr, 4, prog_fd as u32);
    put_u32(&mut attr, 8, BPF_CGROUP_DEVICE);
    bpf(BPF_PROG_DETACH, &mut attr)
}

/// `BPF_PROG_QUERY`: (ret, attach_flags, count, ids[..4], revision).
fn query(cg_fd: i64, query_flags: u32, cap: u32) -> (Option<i64>, u32, u32, [u32; 4], u64) {
    let mut ids = [0u32; 4];
    let mut attr = [0u8; ATTR_LEN];
    put_u32(&mut attr, 0, cg_fd as u32);
    put_u32(&mut attr, 4, BPF_CGROUP_DEVICE);
    put_u32(&mut attr, 8, query_flags);
    put_u64(&mut attr, 16, ids.as_mut_ptr() as u64);
    put_u32(&mut attr, 24, cap);
    let r = bpf(BPF_PROG_QUERY, &mut attr);
    (
        r,
        get_u32(&attr, 12),
        get_u32(&attr, 24),
        ids,
        get_u64(&attr, 56),
    )
}

/// `BPF_OBJ_GET_INFO_BY_FD` is not needed to learn a program's id: a
/// query right after a single attach reports it.
fn close(fd: i64) {
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
}

fn open_rel(path: &[u8], flags: u64) -> Option<i64> {
    call_open(path.as_ptr() as u64, flags)
}

/// Make `/sys/fs/cgroup/<name>` and open it. The caller removes it.
fn cgroup_dir(path: &'static [u8]) -> Result<i64, &'static str> {
    let _ = call_rmdir(path.as_ptr() as u64);
    if call_mkdir(path.as_ptr() as u64, 0o755) != Some(0) {
        return Err("mkdir of a test cgroup failed");
    }
    match open_rel(path, crate::fd::O_RDONLY as u64) {
        Some(fd) if fd >= 0 => Ok(fd),
        _ => Err("opening a test cgroup directory failed"),
    }
}

fn smoke_abi_bpf_cgroup_device_load() -> TestResult {
    with_setup(|| {
        let fd =
            load(BPF_PROG_TYPE_CGROUP_DEVICE, &allow_null_read_only()).ok_or("bpf() not Ok")?;
        if fd < 0 {
            return Err("a runc-shaped CGROUP_DEVICE filter did not load");
        }
        close(fd);
        // The narrow loads are a property of the device context only: a
        // tracing program's context is still one field per word.
        let narrow = encode(&[(0x61, 0, 1, 4, 0), (0x95, 0, 0, 0, 0)]);
        if load(BPF_PROG_TYPE_TRACING, &narrow).is_none_or(|r| r >= 0) {
            return Err("a narrow load of a tracing context was accepted");
        }
        // A load past `struct bpf_cgroup_dev_ctx` is out of bounds.
        let past = encode(&[(0x61, 0, 1, 16, 0), (0x95, 0, 0, 0, 0)]);
        if load(BPF_PROG_TYPE_CGROUP_DEVICE, &past) != Some(EINVAL) {
            return Err("a load past the device context was not EINVAL");
        }
        // A misaligned field load is out of bounds too.
        let misaligned = encode(&[(0x61, 0, 1, 2, 0), (0x95, 0, 0, 0, 0)]);
        if load(BPF_PROG_TYPE_CGROUP_DEVICE, &misaligned) != Some(EINVAL) {
            return Err("a misaligned device-context load was not EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/bpf_cgroup", smoke_abi_bpf_cgroup_device_load);

fn smoke_abi_bpf_cgroup_device_enforced_on_open_and_mknod() -> TestResult {
    const PATH: &[u8] = b"/sys/fs/cgroup/t_devcg\0";
    const AT_FDCWD: u64 = (-100i64) as u64;
    const S_IFCHR: u64 = 0o020000;
    with_memfs("/abidevcg", "abidevcg", &[], || {
        narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
        narf_filesystem::cgroupfs::task_released(FAKE_TASK);
        let prog = load(BPF_PROG_TYPE_CGROUP_DEVICE, &allow_null_read_only())
            .filter(|fd| *fd >= 0)
            .ok_or("device filter did not load")?;
        let cg = cgroup_dir(PATH)?;
        let outcome = (|| {
            if attach(cg, prog, BPF_F_ALLOW_MULTI, 0) != Some(0) {
                return Err("BPF_PROG_ATTACH(BPF_CGROUP_DEVICE) failed");
            }
            // Outside the cgroup the filter does not apply.
            match open_rel(b"/dev/zero\0", crate::fd::O_RDONLY as u64) {
                Some(fd) if fd >= 0 => close(fd),
                _ => return Err("a task outside the cgroup was filtered"),
            }
            narf_filesystem::cgroupfs::attach_by_path("/t_devcg", FAKE_TASK)
                .map_err(|_| "moving the test task into the cgroup failed")?;
            match open_rel(b"/dev/null\0", crate::fd::O_RDONLY as u64) {
                Some(fd) if fd >= 0 => close(fd),
                _ => return Err("the filter refused a read open it allows"),
            }
            if open_rel(b"/dev/null\0", crate::fd::O_RDWR as u64) != Some(EPERM) {
                return Err("a write open the filter refuses was not EPERM");
            }
            if open_rel(b"/dev/zero\0", crate::fd::O_RDONLY as u64) != Some(EPERM) {
                return Err("a device the filter does not list was not EPERM");
            }
            // mknod needs BPF_DEVCG_ACC_MKNOD, which the filter never allows.
            let node = b"/abidevcg/null\0";
            let dev = u64::from(narf_filesystem::devfs::linux_makedev(1, 3) as u32);
            if call(
                Syscall::Mknodat.raw(),
                a3(AT_FDCWD, node.as_ptr() as u64, S_IFCHR | 0o600, dev),
            ) != Some(EPERM)
            {
                return Err("mknod of a device the filter refuses was not EPERM");
            }
            // Detaching restores access.
            if detach(cg, prog) != Some(0) {
                return Err("BPF_PROG_DETACH failed");
            }
            match open_rel(b"/dev/null\0", crate::fd::O_RDWR as u64) {
                Some(fd) if fd >= 0 => close(fd),
                _ => return Err("access stayed refused after the detach"),
            }
            Ok(())
        })();
        narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
        narf_filesystem::cgroupfs::task_released(FAKE_TASK);
        let _ = detach(cg, prog);
        close(cg);
        close(prog);
        let _ = call_rmdir(PATH.as_ptr() as u64);
        outcome
    })
}
kernel_test_in!(
    "syscall_abi/bpf_cgroup",
    smoke_abi_bpf_cgroup_device_enforced_on_open_and_mknod
);

fn smoke_abi_bpf_cgroup_device_attach_rules() -> TestResult {
    const PARENT: &[u8] = b"/sys/fs/cgroup/t_devcg_p\0";
    const CHILD: &[u8] = b"/sys/fs/cgroup/t_devcg_p/c\0";
    with_setup(|| {
        let a = load(BPF_PROG_TYPE_CGROUP_DEVICE, &ret_imm(1))
            .filter(|fd| *fd >= 0)
            .ok_or("program A did not load")?;
        let b = load(BPF_PROG_TYPE_CGROUP_DEVICE, &ret_imm(1))
            .filter(|fd| *fd >= 0)
            .ok_or("program B did not load")?;
        let tracing = load(BPF_PROG_TYPE_TRACING, &ret_imm(1))
            .filter(|fd| *fd >= 0)
            .ok_or("tracing program did not load")?;
        let _ = call_rmdir(CHILD.as_ptr() as u64);
        let parent = cgroup_dir(PARENT)?;
        let child = match cgroup_dir(CHILD) {
            Ok(fd) => fd,
            Err(e) => {
                close(parent);
                let _ = call_rmdir(PARENT.as_ptr() as u64);
                return Err(e);
            }
        };
        let outcome = (|| {
            // Flag combinations `__cgroup_bpf_attach` refuses.
            if attach(parent, a, BPF_F_ALLOW_OVERRIDE | BPF_F_ALLOW_MULTI, 0) != Some(EINVAL) {
                return Err("OVERRIDE|MULTI was not EINVAL");
            }
            if attach(parent, a, BPF_F_REPLACE, b) != Some(EINVAL) {
                return Err("REPLACE without MULTI was not EINVAL");
            }
            if attach(parent, tracing, 0, 0) != Some(EINVAL) {
                return Err("a tracing program attached as a device program");
            }
            if attach(tracing, a, 0, 0) != Some(EBADF) {
                return Err("a non-cgroup target fd was not EBADF");
            }
            // A non-overridable parent program forbids programs below it.
            if attach(parent, a, 0, 0) != Some(0) {
                return Err("plain attach to the parent failed");
            }
            if attach(child, b, 0, 0) != Some(EPERM) {
                return Err("a child attach under a non-overridable program was not EPERM");
            }
            // The mode of an occupied cgroup cannot change.
            if attach(parent, b, BPF_F_ALLOW_MULTI, 0) != Some(EPERM) {
                return Err("changing an occupied cgroup's mode was not EPERM");
            }
            // Single mode replaces in place.
            if attach(parent, b, 0, 0) != Some(0) {
                return Err("single-mode re-attach did not replace");
            }
            let (r, flags, cnt, ids, rev) = query(parent, 0, 4);
            if r != Some(0) || flags != 0 || cnt != 1 || rev != 2 {
                return Err("query after a replace did not report one program, revision 2");
            }
            let b_id = ids[0];
            // Legacy detach without the program fd works with CAP_SYS_ADMIN.
            if detach(parent, -1) != Some(0) {
                return Err("single-mode detach without a program fd failed");
            }
            if detach(parent, -1) != Some(ENOENT) {
                return Err("detach of an empty cgroup was not ENOENT");
            }

            // OVERRIDE: children may attach, and their programs replace the
            // parent's in the effective array.
            if attach(parent, a, BPF_F_ALLOW_OVERRIDE, 0) != Some(0) {
                return Err("OVERRIDE attach failed");
            }
            if attach(child, b, 0, 0) != Some(0) {
                return Err("attach under an overridable program failed");
            }
            let (_, _, cnt, ids, _) = query(child, BPF_F_QUERY_EFFECTIVE, 4);
            if cnt != 1 || ids[0] != b_id {
                return Err("an overriding child did not replace the parent's program");
            }
            let _ = detach(child, b);
            let (_, _, cnt, _, _) = query(child, BPF_F_QUERY_EFFECTIVE, 4);
            if cnt != 1 {
                return Err("an empty child did not inherit the parent's program");
            }
            let _ = detach(parent, a);

            // MULTI: programs accumulate down the tree, the cgroup's own first.
            if attach(parent, a, BPF_F_ALLOW_MULTI, 0) != Some(0)
                || attach(child, b, BPF_F_ALLOW_MULTI, 0) != Some(0)
            {
                return Err("MULTI attaches failed");
            }
            if attach(parent, a, BPF_F_ALLOW_MULTI, 0) != Some(EINVAL) {
                return Err("attaching the same program twice was not EINVAL");
            }
            let (r, _, cnt, ids, _) = query(child, BPF_F_QUERY_EFFECTIVE, 4);
            if r != Some(0) || cnt != 2 || ids[0] != b_id {
                return Err("MULTI effective array was not [child, parent]");
            }
            let (r, cnt) = {
                let (r, _, cnt, _, _) = query(child, BPF_F_QUERY_EFFECTIVE, 1);
                (r, cnt)
            };
            if r != Some(ENOSPC) || cnt != 2 {
                return Err("a short id buffer was not ENOSPC with the full count");
            }
            // REPLACE swaps one MULTI program for another.
            if attach(parent, b, BPF_F_ALLOW_MULTI | BPF_F_REPLACE, a) != Some(0) {
                return Err("MULTI|REPLACE failed");
            }
            let (_, flags, cnt, ids, _) = query(parent, 0, 4);
            if flags != BPF_F_ALLOW_MULTI || cnt != 1 || ids[0] != b_id {
                return Err("REPLACE did not swap the parent's program");
            }
            if detach(parent, -1) != Some(EINVAL) {
                return Err("MULTI detach without a program fd was not EINVAL");
            }
            if detach(parent, b) != Some(0) || detach(child, b) != Some(0) {
                return Err("MULTI detaches failed");
            }
            Ok(())
        })();
        let _ = detach(child, b);
        let _ = detach(parent, a);
        let _ = detach(parent, b);
        for fd in [child, parent, a, b, tracing] {
            close(fd);
        }
        let _ = call_rmdir(CHILD.as_ptr() as u64);
        let _ = call_rmdir(PARENT.as_ptr() as u64);
        outcome
    })
}
kernel_test_in!(
    "syscall_abi/bpf_cgroup",
    smoke_abi_bpf_cgroup_device_attach_rules
);

fn write_file(path: &[u8], text: &[u8]) -> Result<(), &'static str> {
    let fd = open_rel(path, crate::fd::O_WRONLY as u64)
        .filter(|fd| *fd >= 0)
        .ok_or("opening a cgroup file for writing failed")?;
    let written = call(
        Syscall::Write.raw(),
        a2(fd as u64, text.as_ptr() as u64, text.len() as u64),
    );
    close(fd);
    if written != Some(text.len() as i64) {
        return Err("writing a cgroup file failed");
    }
    Ok(())
}

fn read_number(path: &[u8]) -> Result<u64, &'static str> {
    // The CPUs keep some of what a cgroup is charged for the next charge.
    narf_memory::kmem::__drain_for_test();
    let fd = open_rel(path, crate::fd::O_RDONLY as u64)
        .filter(|fd| *fd >= 0)
        .ok_or("opening a cgroup file failed")?;
    let mut buf = [0u8; 32];
    let read = call(
        Syscall::Read.raw(),
        a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
    );
    close(fd);
    let len = read.filter(|len| *len > 0).ok_or("reading failed")? as usize;
    core::str::from_utf8(&buf[..len])
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .ok_or("a cgroup file did not hold a number")
}

fn create_map(map_type: u32, key: u32, value: u32, entries: u32) -> Option<i64> {
    let mut attr = [0u8; ATTR_LEN];
    put_u32(&mut attr, 0, map_type);
    put_u32(&mut attr, 4, key);
    put_u32(&mut attr, 8, value);
    put_u32(&mut attr, 12, entries);
    bpf(BPF_MAP_CREATE, &mut attr)
}

/// `make` by the test task, as the memory controller sees it.
fn made_charged(make: &dyn Fn() -> Option<i64>) -> i64 {
    narf_memory::install_cgroup_pid_provider(|| Some(FAKE_TASK));
    let fd = make();
    narf_memory::install_cgroup_pid_provider(|| None);
    fd.unwrap_or(i64::MIN)
}

/// A map or a program is charged to the memory cgroup of the task that makes it
/// for as long as it exists: `memory.max` refuses one with ENOMEM, and the bytes
/// go back to that cgroup whoever closes the last descriptor.
fn smoke_abi_bpf_memory_is_charged_to_its_maker() -> TestResult {
    const CONTROL: &[u8] = b"/sys/fs/cgroup/cgroup.subtree_control\0";
    const PATH: &[u8] = b"/sys/fs/cgroup/t_bpfmem\0";
    const CURRENT: &[u8] = b"/sys/fs/cgroup/t_bpfmem/memory.current\0";
    const MAX: &[u8] = b"/sys/fs/cgroup/t_bpfmem/memory.max\0";

    let mut built_in = true;
    let result = with_setup(|| {
        narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
        narf_filesystem::cgroupfs::task_released(FAKE_TASK);
        let cg = cgroup_dir(PATH)?;
        close(cg);
        if write_file(CONTROL, b"+memory").is_err() {
            built_in = false;
            let _ = call_rmdir(PATH.as_ptr() as u64);
            return Ok(());
        }
        let outcome = (|| {
            narf_filesystem::cgroupfs::attach_by_path("/t_bpfmem", FAKE_TASK)
                .map_err(|_| "moving the test task into the cgroup failed")?;
            let before = read_number(CURRENT)?;
            // An array of 512 u64 values, a ring of one page beside its two
            // control pages, and a program, which is charged in whole pages.
            let array = || create_map(BPF_MAP_TYPE_ARRAY, 4, 8, 512);
            let ring = || create_map(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096);
            let program = || load(BPF_PROG_TYPE_CGROUP_DEVICE, &ret_imm(1));
            let makers: [(&dyn Fn() -> Option<i64>, u64); 3] =
                [(&array, 4096), (&ring, 3 * 4096), (&program, 4096)];
            for (make, bytes) in makers {
                let fd = made_charged(make);
                if fd < 0 {
                    return Err("a map or program was not made below memory.max");
                }
                let held = read_number(CURRENT);
                // No task of the cgroup closes it.
                close(fd);
                if held? < before + bytes {
                    return Err("a map or program was not charged to its maker's cgroup");
                }
                if read_number(CURRENT)? != before {
                    return Err("a closed map or program did not return its charge");
                }
                write_file(MAX, b"0")?;
                let refused = made_charged(make);
                write_file(MAX, b"max")?;
                if refused != ENOMEM {
                    return Err("a map or program past memory.max was not ENOMEM");
                }
                if read_number(CURRENT)? != before {
                    return Err("a refused map or program left a charge behind");
                }
            }
            Ok(())
        })();
        narf_scheduler::install_memory_pid_provider();
        narf_filesystem::cgroupfs::task_exited(FAKE_TASK);
        narf_filesystem::cgroupfs::task_released(FAKE_TASK);
        let _ = write_file(CONTROL, b"-memory");
        let _ = call_rmdir(PATH.as_ptr() as u64);
        outcome
    });
    if built_in {
        result
    } else {
        TestResult::Skip("the memory controller is not built in")
    }
}
kernel_test_in!(
    "syscall_abi/bpf_cgroup",
    smoke_abi_bpf_memory_is_charged_to_its_maker
);

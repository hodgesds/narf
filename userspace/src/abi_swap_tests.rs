// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: mm/swapfile.c, fs/namei.c (`may_delete`),
// mm/filemap.c (`generic_write_checks`).

//! `swapon(2)`, `swapoff(2)`, `/proc/swaps`, `sysinfo(2)`'s swap fields, and
//! what the kernel refuses to do to an active swap area.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_block::BlockIoError as Error;
use narf_drivers_fs_ext2::testing;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::{AddressSpace, Region, RegionPerms, VirtAddr};

use crate::abi_test_support::*;

const PAGE: usize = 4096;
const AT_FDCWD: u64 = -100i64 as u64;
const O_RDWR: u64 = 0o2;
const O_EXCL: u64 = 0o200;
const O_TRUNC: u64 = 0o1000;
const SWAP_FLAG_PREFER: u64 = 0x8000;
const SWAP_FLAG_DISCARD: u64 = 0x10000;
/// No user address.
const BAD_PTR: u64 = 0x0001_0000_0000_0000;
/// Above every area the running kernel may have.
const HIGHEST: u64 = SWAP_FLAG_PREFER | 0x7fff;

/// A RAM disk that notes the ranges it is told to discard.
struct Disk {
    data: IrqSafeSpinLock<Vec<u8>>,
    trims: IrqSafeSpinLock<Vec<(u64, u64)>>,
}

impl Disk {
    fn new(data: Vec<u8>) -> narf_lib::tcb_arena::TcbArc<Self> {
        narf_lib::tcb_arena::TcbArc::new(Self {
            data: IrqSafeSpinLock::new(data),
            trims: IrqSafeSpinLock::new(Vec::new()),
        })
    }

    fn range(&self, lba: u64, blocks: u16, len: usize) -> Result<core::ops::Range<usize>, Error> {
        let start = lba as usize * 512;
        let end = start + usize::from(blocks) * 512;
        if end > self.data.lock().len() {
            return Err(Error::OutOfRange);
        }
        if len < end - start {
            return Err(Error::BufferTooSmall);
        }
        Ok(start..end)
    }
}

impl narf_block::BlockDeviceSync for Disk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        (self.data.lock().len() / 512) as u64
    }
    fn read(&self, lba: u64, blocks: u16, out: &mut [u8]) -> Result<(), Error> {
        let range = self.range(lba, blocks, out.len())?;
        let len = range.len();
        out[..len].copy_from_slice(&self.data.lock()[range]);
        Ok(())
    }
    fn write(&self, lba: u64, blocks: u16, data: &[u8]) -> Result<(), Error> {
        let range = self.range(lba, blocks, data.len())?;
        let len = range.len();
        self.data.lock()[range].copy_from_slice(&data[..len]);
        Ok(())
    }
    fn supports_trim(&self) -> bool {
        true
    }
    fn trim(&self, lba: u64, blocks: u64) -> Result<(), Error> {
        self.trims.lock().push((lba, blocks));
        Ok(())
    }
}

/// What `mkswap` writes for an area of `pages` pages, the header's included.
fn mkswap(pages: usize) -> Vec<u8> {
    let mut area = alloc::vec![0u8; pages * PAGE];
    area[1024..1028].copy_from_slice(&1u32.to_le_bytes());
    area[1028..1032].copy_from_slice(&(pages as u32 - 1).to_le_bytes());
    area[PAGE - 10..PAGE].copy_from_slice(b"SWAPSPACE2");
    area
}

fn cstr(text: &str) -> String {
    let mut text = String::from(text);
    text.push('\0');
    text
}

fn path_call(syscall: Syscall, path: &str, arg1: u64) -> i64 {
    let path = cstr(path);
    call(syscall.raw(), a1(path.as_ptr() as u64, arg1)).unwrap_or(i64::MIN)
}

fn swapon(path: &str, flags: u64) -> i64 {
    path_call(Syscall::Swapon, path, flags)
}

fn swapoff(path: &str) -> i64 {
    path_call(Syscall::Swapoff, path, 0)
}

fn open(path: &str, flags: u64) -> i64 {
    let path = cstr(path);
    call(
        Syscall::Openat.raw(),
        a3(AT_FDCWD, path.as_ptr() as u64, flags, 0),
    )
    .unwrap_or(i64::MIN)
}

fn close(fd: i64) {
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
}

fn pwrite(fd: i64, byte: u8, offset: u64) -> i64 {
    let data = [byte; 16];
    call(
        Syscall::Pwrite64.raw(),
        a3(fd as u64, data.as_ptr() as u64, data.len() as u64, offset),
    )
    .unwrap_or(i64::MIN)
}

/// The result of an asynchronous `pwrite` of 16 bytes at 0.
fn aio_pwrite(fd: i64) -> Result<i64, &'static str> {
    const IOCB_CMD_PWRITE: u16 = 1;
    let data = [0u8; 16];
    let mut iocb = [0u8; 64];
    iocb[16..18].copy_from_slice(&IOCB_CMD_PWRITE.to_le_bytes());
    iocb[20..24].copy_from_slice(&(fd as u32).to_le_bytes());
    iocb[24..32].copy_from_slice(&(data.as_ptr() as u64).to_le_bytes());
    iocb[32..40].copy_from_slice(&(data.len() as u64).to_le_bytes());
    let list = [iocb.as_ptr() as u64];
    let mut context = 0u64;
    let made = call(
        Syscall::IoSetup.raw(),
        a1(1, &mut context as *mut u64 as u64),
    );
    check(made == Some(0), "io_setup failed")?;
    let mut event = [0u8; 32];
    let submitted = call(
        Syscall::IoSubmit.raw(),
        a2(context, 1, list.as_ptr() as u64),
    );
    let reaped = call(
        Syscall::IoGetevents.raw(),
        a3(context, 1, 1, event.as_mut_ptr() as u64),
    );
    let _ = call(Syscall::IoDestroy.raw(), a0(context));
    check(
        submitted == Some(1) && reaped == Some(1),
        "the asynchronous write did not complete",
    )?;
    Ok(i64::from_le_bytes(event[16..24].try_into().unwrap()))
}

fn proc_swaps() -> Result<String, &'static str> {
    let fd = open("/proc/swaps", 0);
    if fd < 0 {
        return Err("open of /proc/swaps failed");
    }
    let mut buf = alloc::vec![0u8; PAGE];
    let n = call(
        Syscall::Read.raw(),
        a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
    );
    close(fd);
    buf.truncate(usize::try_from(n.unwrap_or(-1)).map_err(|_| "read of /proc/swaps failed")?);
    String::from_utf8(buf).map_err(|_| "/proc/swaps is not UTF-8")
}

/// `totalswap` and `freeswap`, in bytes.
fn swap_totals() -> Result<(u64, u64), &'static str> {
    let mut info = [0u8; 112];
    if call(Syscall::Sysinfo.raw(), a0(info.as_mut_ptr() as u64)) != Some(0) {
        return Err("sysinfo failed");
    }
    let field = |at: usize| u64::from_ne_bytes(info[at..at + 8].try_into().unwrap());
    Ok((field(64), field(72)))
}

fn check(ok: bool, message: &'static str) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err(message)
    }
}

/// Run `body` with a registered disk, which is unregistered afterwards.
fn with_disk(
    name: &'static str,
    data: Vec<u8>,
    body: impl FnOnce(&str, &Disk) -> Result<(), &'static str>,
) -> TestResult {
    with_setup(|| {
        let disk = Disk::new(data);
        narf_block::register_block_device(name, disk.clone());
        let device = alloc::format!("/dev/{name}");
        let outcome = body(&device, &disk);
        // Whatever the body left behind.
        let _ = swapoff(&device);
        narf_block::unregister_block_device(name);
        outcome
    })
}

static SPACES: IrqSafeSpinLock<Vec<Arc<AddressSpace>>> = IrqSafeSpinLock::new(Vec::new());

fn spaces() -> Vec<Arc<AddressSpace>> {
    SPACES.lock().clone()
}

/// Run `body` with an address space `swapoff` finds, holding one resident
/// private page per byte of `pages`, filled with it.
fn with_pages(
    base: u64,
    pages: &[u8],
    body: impl FnOnce(&AddressSpace) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    // SAFETY: kernel tests run with paging and the frame allocator live.
    let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no address space")?;
    let mut frames = Vec::new();
    for &byte in pages {
        let phys = narf_memory::alloc_frame()
            .map_err(|_| "no frame")?
            .start_address();
        // SAFETY: a fresh frame nothing else refers to.
        unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), byte, PAGE) };
        frames.push(phys);
    }
    space
        .map_region(Region {
            base: VirtAddr::new(base),
            len: (pages.len() * PAGE) as u64,
            perms: RegionPerms::READ | RegionPerms::WRITE,
            phys: frames.into(),
        })
        .map_err(|_| "fixture mapping")?;
    // SAFETY: the inactive root is live and owns the region just mapped.
    unsafe { space.materialize() }.map_err(|_| "materialize")?;
    let space = Arc::new(space);
    // A user, or `mmget_not_zero` takes it for one that has exited.
    space.scheduler_attach_user_task();
    SPACES.lock().push(space.clone());
    let saved = crate::handlers::__test_swap_all_address_spaces_lookup(Some(spaces));
    let outcome = body(&space);
    crate::handlers::__test_swap_all_address_spaces_lookup(saved);
    SPACES.lock().clear();
    let _ = space.scheduler_detach_user_task();
    outcome
}

/// The first byte of the page at `va`, if the page is resident.
fn resident(space: &AddressSpace, va: u64) -> Option<u8> {
    let region = space.lookup(VirtAddr::new(va))?;
    let index = ((va - region.base.as_u64()) as usize) / PAGE;
    let phys = *region.phys.get(index)?;
    // SAFETY: a frame of the fixture, read through its kernel alias.
    (phys.raw() != 0).then(|| unsafe { phys.kernel_ptr::<u8>().read() })
}

/// The checks before the area is looked at, in Linux's order.
fn smoke_abi_swapon_argument_errors() -> TestResult {
    with_setup(|| {
        check(
            swapon("/no/such/area", 0x80000) == EINVAL,
            "an unknown flag must be EINVAL before anything else",
        )?;
        check(
            swapon("/no/such/area", 0) == ENOENT,
            "a missing file must be ENOENT",
        )?;
        check(
            swapoff("/no/such/area") == ENOENT,
            "swapoff of a missing file must be ENOENT",
        )?;
        check(swapon("/proc", 0) == EISDIR, "a directory must be EISDIR")?;
        check(
            call(Syscall::Swapon.raw(), a1(BAD_PTR, 0)) == Some(EFAULT),
            "an unreadable path must be EFAULT",
        )?;
        drop_ipc_privilege(FAKE_TASK, 1000);
        let unprivileged = (
            swapon("/no/such/area", 0x80000),
            swapon("/no/such/area", 0),
            swapoff("/no/such/area"),
        );
        restore_ipc_privilege(FAKE_TASK);
        check(
            unprivileged == (EINVAL, EPERM, EPERM),
            "without CAP_SYS_ADMIN: EINVAL for the flags, then EPERM",
        )
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swapon_argument_errors);

/// A swap partition: it shows in `/proc/swaps` and `sysinfo`, takes pages,
/// and gives them back at `swapoff`.
fn smoke_abi_swap_partition_round_trip() -> TestResult {
    const BASE: u64 = 0x0000_0080_3500_0000;
    with_disk("abiswap0", mkswap(16), |device, disk| {
        let before = swap_totals()?;
        check(
            swapoff(device) == EINVAL,
            "swapoff of an inactive area must be EINVAL",
        )?;
        check(swapon(device, HIGHEST) == 0, "swapon of a partition failed")?;
        check(swapon(device, 0) == EBUSY, "a second swapon must be EBUSY")?;
        let after = swap_totals()?;
        check(
            after == (before.0 + 15 * PAGE as u64, before.1 + 15 * PAGE as u64),
            "sysinfo does not count the 15 pages of the area",
        )?;
        let row = alloc::format!("{device:<40}partition\t60\t\t0\t\t32767\n");
        check(
            proc_swaps()?.ends_with(&row),
            "/proc/swaps has no row for the area",
        )?;
        with_pages(BASE, &[0x51, 0x52, 0x53], |space| {
            // SAFETY: the fixture's live root and private resident run.
            let out = unsafe { space.swap_out_private_batch(VirtAddr::new(BASE), 3) };
            check(out == Ok(3), "nothing was swapped out")?;
            check(
                resident(space, BASE + PAGE as u64).is_none(),
                "a swapped page is still resident",
            )?;
            check(
                swap_totals()?.1 == after.1 - 3 * PAGE as u64,
                "freeswap did not go down by three pages",
            )?;
            check(
                disk.data.lock()[PAGE..]
                    .chunks_exact(PAGE)
                    .filter(|page| matches!(page[0], 0x51..=0x53))
                    .count()
                    == 3,
                "the pages are not on the disk",
            )?;
            // A signal that is blocked does not interrupt it.
            const SIG_SETMASK: u64 = 2;
            const SIGUSR1: u32 = 10;
            let blocked = 1u64 << (SIGUSR1 - 1);
            check(
                call(
                    Syscall::Sigprocmask.raw(),
                    a3(SIG_SETMASK, &blocked as *const u64 as u64, 0, 8),
                ) == Some(0)
                    && crate::handlers::__test_queue_signal(FAKE_TASK, SIGUSR1, 0, 0, 0).is_some(),
                "cannot queue a blocked signal",
            )?;
            check(swapoff(device) == 0, "swapoff failed")?;
            for (page, byte) in [0x51, 0x52, 0x53].into_iter().enumerate() {
                check(
                    resident(space, BASE + (page * PAGE) as u64) == Some(byte),
                    "swapoff lost a page",
                )?;
            }
            Ok(())
        })?;
        check(
            swap_totals()? == before,
            "sysinfo still counts the removed area",
        )?;
        check(
            !proc_swaps()?.contains(device),
            "/proc/swaps still lists the removed area",
        )
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swap_partition_round_trip);

/// The default priority, and the discard at swapon.
fn smoke_abi_swapon_flags() -> TestResult {
    with_disk("abiswap1", mkswap(8), |device, disk| {
        check(swapon(device, 0) == 0, "swapon failed")?;
        let row = alloc::format!("{device:<40}partition\t28\t\t0\t\t-1\n");
        check(
            proc_swaps()?.contains(&row),
            "the default priority must be -1",
        )?;
        check(swapoff(device) == 0, "swapoff failed")?;
        check(
            disk.trims.lock().is_empty(),
            "discarded without SWAP_FLAG_DISCARD",
        )?;
        check(
            swapon(device, SWAP_FLAG_DISCARD) == 0,
            "swapon with SWAP_FLAG_DISCARD failed",
        )?;
        check(
            *disk.trims.lock() == [(8, 56)],
            "swapon must discard all but the header page",
        )
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swapon_flags);

/// An active swap partition is claimed: no exclusive open, no write, no
/// mount. A device without a swap signature, or that is mounted, is refused.
fn smoke_abi_swap_partition_is_claimed() -> TestResult {
    let result = with_disk("abiswap2", mkswap(8), |device, disk| {
        check(swapon(device, 0) == 0, "swapon failed")?;
        check(
            open(device, O_RDWR | O_EXCL) == EBUSY,
            "O_EXCL of an active area must be EBUSY",
        )?;
        let fd = open(device, O_RDWR);
        check(fd >= 0, "an ordinary open of an active area failed")?;
        let write = pwrite(fd, 0, 0);
        let aio = aio_pwrite(fd);
        close(fd);
        check(
            write == ETXTBSY && aio == Ok(ETXTBSY),
            "a write to an active area must be ETXTBSY",
        )?;
        let target = cstr("/abi-swap-claimed");
        let (source, kind) = (cstr(device), cstr("ext2"));
        let mounted = call(
            Syscall::Mount.raw(),
            a4(
                source.as_ptr() as u64,
                target.as_ptr() as u64,
                kind.as_ptr() as u64,
                0,
                0,
            ),
        );
        check(
            mounted == Some(EBUSY),
            "a mount of an active area must be EBUSY",
        )?;
        check(swapoff(device) == 0, "swapoff failed")?;
        disk.data.lock()[PAGE - 1] = b'1';
        check(
            swapon(device, 0) == EINVAL,
            "an area without the signature must be EINVAL",
        )
    });
    if !matches!(result, TestResult::Pass) {
        return result;
    }
    with_disk(
        "abiswap3",
        testing::hard_link_image(b"mounted"),
        |device, _| {
            let target = "/abi-swap-mounted";
            mount_ext2(device, target)?;
            let refused = swapon(device, 0);
            umount(target);
            check(refused == EBUSY, "swapon of a mounted device must be EBUSY")
        },
    )
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swap_partition_is_claimed);

fn mount_ext2(device: &str, target: &str) -> Result<(), &'static str> {
    let (source, target, kind) = (cstr(device), cstr(target), cstr("ext2"));
    let mounted = call(
        Syscall::Mount.raw(),
        a4(
            source.as_ptr() as u64,
            target.as_ptr() as u64,
            kind.as_ptr() as u64,
            0,
            0,
        ),
    );
    check(mounted == Some(0), "mount of the ext2 image failed")
}

fn remount_read_only(target: &str) -> i64 {
    const MS_RDONLY: u64 = 1;
    const MS_REMOUNT: u64 = 32;
    let (none, target) = (cstr("none"), cstr(target));
    call(
        Syscall::Mount.raw(),
        a4(
            none.as_ptr() as u64,
            target.as_ptr() as u64,
            none.as_ptr() as u64,
            MS_REMOUNT | MS_RDONLY,
            0,
        ),
    )
    .unwrap_or(i64::MIN)
}

fn umount(target: &str) {
    let _ = path_call(Syscall::Umount2, target, 0);
}

/// A swap file on ext2: pages go to the file's own blocks, and until
/// `swapoff` the file can be neither changed nor removed.
fn smoke_abi_swap_file_on_ext2() -> TestResult {
    const BASE: u64 = 0x0000_0080_3510_0000;
    const TARGET: &str = "/abi-swap-file";
    let image = testing::hard_link_image(&mkswap(3));
    with_disk("abiswap4", image, |device, disk| {
        mount_ext2(device, TARGET)?;
        let file = alloc::format!("{TARGET}/data");
        let link = alloc::format!("{TARGET}/link");
        let outcome = (|| {
            check(swapon(&file, HIGHEST) == 0, "swapon of a file failed")?;
            check(
                swapon(&link, 0) == EBUSY,
                "another name of an active swap file must be EBUSY",
            )?;
            let row = alloc::format!("{file:<40}file\t\t8\t\t0\t\t32767\n");
            check(
                proc_swaps()?.ends_with(&row),
                "/proc/swaps has no row for the file",
            )?;
            for (refused, message) in [
                (
                    path_call(Syscall::Truncate, &file, 0) == ETXTBSY,
                    "shrinking an active swap file must be ETXTBSY",
                ),
                (
                    open(&file, O_RDWR | O_TRUNC) == ETXTBSY,
                    "O_TRUNC of an active swap file must be ETXTBSY",
                ),
                (
                    call_unlink(cstr(&file).as_ptr() as u64) == Some(EPERM),
                    "unlink of an active swap file must be EPERM",
                ),
                (
                    call_rename(
                        cstr(&file).as_ptr() as u64,
                        cstr(&alloc::format!("{TARGET}/other")).as_ptr() as u64,
                    ) == Some(EPERM),
                    "rename of an active swap file must be EPERM",
                ),
            ] {
                check(refused, message)?;
            }
            let fd = open(&file, O_RDWR);
            check(fd >= 0, "an ordinary open of an active swap file failed")?;
            let write = pwrite(fd, 0, 0);
            let aio = aio_pwrite(fd);
            close(fd);
            check(
                write == ETXTBSY && aio == Ok(ETXTBSY),
                "a write to an active swap file must be ETXTBSY",
            )?;
            // Without the VFS's own check the filesystem refuses.
            let ops = crate::handlers::resolve_file_absolute_ext(&file, true)
                .ok_or("cannot look the file up")?;
            check(
                crate::handlers::poll_blocking(ops.write(0, &[0; 16]))
                    == Some(Err(narf_filesystem::FsError::Busy))
                    && crate::handlers::poll_blocking(ops.truncate(0))
                        == Some(Err(narf_filesystem::FsError::Busy)),
                "the filesystem changed an active swap file",
            )?;
            // Growing it moves no block (`inode_newsize_ok`).
            check(
                path_call(Syscall::Truncate, &file, 5 * PAGE as u64) == 0,
                "an active swap file must be allowed to grow",
            )?;
            // A store through a mapping made before the swapon is a SIGBUS:
            // written back, the cached page would replace what is swapped.
            let frame = match crate::handlers::poll_blocking(ops.mmap_fault_async(0)) {
                Some(Ok(frame)) => frame,
                _ => return Err("cannot map a page of the file"),
            };
            let accepted = crate::mapped_file::shared_page_write_fault(frame);
            narf_filesystem::page_cache::release_mapped_folio(frame);
            check(
                !accepted,
                "a store to a mapped page of an active swap file was accepted",
            )?;
            check(
                remount_read_only(TARGET) == EBUSY,
                "a read-only remount under an active swap file must be EBUSY",
            )?;
            check(
                path_call(Syscall::Umount2, TARGET, 0) == EBUSY,
                "umount under an active swap file must be EBUSY",
            )?;
            check(
                open(device, O_RDWR | O_EXCL) == EBUSY,
                "O_EXCL of the device under a swap file must be EBUSY",
            )?;
            with_pages(BASE, &[0x61, 0x62], |space| {
                // SAFETY: the fixture's live root and private resident run.
                let out = unsafe { space.swap_out_private_batch(VirtAddr::new(BASE), 2) };
                check(out == Ok(2), "nothing was swapped out")?;
                // The slots follow the header page in the file's blocks.
                let at = testing::FILE_FIRST_BLOCK as usize * testing::BLOCK_SIZE + PAGE;
                let mut found = {
                    let data = disk.data.lock();
                    [data[at], data[at + PAGE]]
                };
                found.sort_unstable();
                check(found == [0x61, 0x62], "the pages are not in the file")?;
                check(swapoff(&file) == 0, "swapoff of a file failed")?;
                check(
                    resident(space, BASE) == Some(0x61)
                        && resident(space, BASE + PAGE as u64) == Some(0x62),
                    "swapoff lost a page",
                )
            })?;
            let fd = open(&file, O_RDWR);
            let write = pwrite(fd, 0, 0);
            close(fd);
            check(write == 16, "the file cannot be written after swapoff")?;
            check(
                call_unlink(cstr(&link).as_ptr() as u64) == Some(0),
                "a name of the file cannot be removed after swapoff",
            )
        })();
        let _ = swapoff(&file);
        umount(TARGET);
        outcome
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swap_file_on_ext2);

/// Swap on zram: it takes the pages in memory, compressed, and drops each as
/// soon as swap no longer needs it.
fn smoke_abi_swap_on_zram() -> TestResult {
    const BASE: u64 = 0x0000_0080_3520_0000;
    with_setup(|| {
        let number =
            narf_filesystem::devfs_zram::add().map_err(|_| "no zram device could be added")?;
        let name = alloc::format!("zram{number}");
        let device = alloc::format!("/dev/{name}");
        let outcome = (|| {
            let disk = ["devices", "virtual", "block", name.as_str()]
                .iter()
                .try_fold(narf_filesystem::sysfs::get_root(), |at, part| {
                    at.get_child(part)
                })
                .ok_or("the disk has no sysfs directory")?;
            let stored = || {
                disk.attr_show("mm_stat")
                    .and_then(|text| text.split_whitespace().next()?.parse::<u64>().ok())
                    .map(|bytes| bytes / PAGE as u64)
            };
            check(
                swapon(&device, 0) == EINVAL,
                "swapon of an unconfigured disk must be EINVAL",
            )?;
            check(
                disk.attr_store("disksize", b"64K") == Some(Ok(())),
                "disksize failed",
            )?;
            // The header alone, so that the disk holds nothing else.
            let area = &mkswap(16)[..PAGE];
            let fd = open(&device, O_RDWR);
            check(fd >= 0, "cannot open the disk")?;
            let written = call(
                Syscall::Pwrite64.raw(),
                a3(fd as u64, area.as_ptr() as u64, area.len() as u64, 0),
            );
            close(fd);
            check(written == Some(area.len() as i64), "cannot write the area")?;
            let empty = stored().ok_or("no mm_stat")?;
            check(swapon(&device, HIGHEST) == 0, "swapon of the disk failed")?;
            check(
                disk.attr_store("reset", b"1") == Some(Err(narf_filesystem::FsError::Busy)),
                "a reset under an active area must be EBUSY",
            )?;
            with_pages(BASE, &[0x71, 0x72, 0x73], |space| {
                // SAFETY: the fixture's live root and private resident run.
                let out = unsafe { space.swap_out_private_batch(VirtAddr::new(BASE), 3) };
                check(out == Ok(3), "nothing was swapped out")?;
                check(
                    stored() == Some(empty + 3),
                    "the pages are not on the zram disk",
                )?;
                check(swapoff(&device) == 0, "swapoff failed")?;
                for (page, byte) in [0x71, 0x72, 0x73].into_iter().enumerate() {
                    check(
                        resident(space, BASE + (page * PAGE) as u64) == Some(byte),
                        "swapoff lost a page",
                    )?;
                }
                check(
                    stored() == Some(empty),
                    "the disk still holds pages that swap has freed",
                )
            })
        })();
        let _ = swapoff(&device);
        let removed = narf_filesystem::devfs_zram::remove(number);
        outcome?;
        check(
            removed == Ok(()),
            "the disk cannot be removed after swapoff",
        )
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swap_on_zram);

/// A filesystem without fixed blocks cannot hold a swap file.
fn smoke_abi_swap_file_on_tmpfs() -> TestResult {
    const TARGET: &str = "/abi-swap-tmpfs";
    with_setup(|| {
        let (source, target) = (cstr("tmpfs"), cstr(TARGET));
        let mounted = call(
            Syscall::Mount.raw(),
            a4(
                source.as_ptr() as u64,
                target.as_ptr() as u64,
                source.as_ptr() as u64,
                0,
                0,
            ),
        );
        check(mounted == Some(0), "mount of a tmpfs failed")?;
        let file = alloc::format!("{TARGET}/area");
        let outcome = (|| {
            const O_CREAT: u64 = 0o100;
            let fd = open(&file, O_RDWR | O_CREAT);
            check(fd >= 0, "cannot create the file")?;
            let area = mkswap(4);
            let written = call(
                Syscall::Write.raw(),
                a2(fd as u64, area.as_ptr() as u64, area.len() as u64),
            );
            close(fd);
            check(written == Some(area.len() as i64), "cannot fill the file")?;
            check(
                swapon(&file, 0) == EINVAL,
                "a swap file on tmpfs must be EINVAL",
            )
        })();
        umount(TARGET);
        outcome
    })
}
kernel_test_in!("syscall_abi/swap", smoke_abi_swap_file_on_tmpfs);

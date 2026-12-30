// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: block/fops.c (`blkdev_dio_invalid`, `blkdev_read_iter`,
// `blkdev_write_iter`), block/ioctl.c, block/bdev.c (`bdev_statx`).

//! The node of a disk whose blocks are larger than a page: its ioctls,
//! `statx(2)`, buffered and direct transfers.

use alloc::vec::Vec;

use narf_block::BlockIoError as Error;
use narf_lib::sync::IrqSafeSpinLock;

use crate::abi_test_support::*;

const AT_FDCWD: u64 = -100i64 as u64;
const O_RDWR: u64 = 0o2;
const O_DIRECT: u64 = 0o40000;
const BLOCK: usize = 16384;
const BLOCKS: usize = 8;

/// A RAM disk with blocks of 16 KiB.
struct Disk(IrqSafeSpinLock<Vec<u8>>);

impl Disk {
    fn range(&self, lba: u64, blocks: u16, len: usize) -> Result<core::ops::Range<usize>, Error> {
        let start = lba as usize * BLOCK;
        let end = start + usize::from(blocks) * BLOCK;
        if end > BLOCKS * BLOCK {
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
        BLOCK as u32
    }
    fn capacity(&self) -> u64 {
        BLOCKS as u64
    }
    fn read(&self, lba: u64, blocks: u16, out: &mut [u8]) -> Result<(), Error> {
        let range = self.range(lba, blocks, out.len())?;
        let len = range.len();
        out[..len].copy_from_slice(&self.0.lock()[range]);
        Ok(())
    }
    fn write(&self, lba: u64, blocks: u16, data: &[u8]) -> Result<(), Error> {
        let range = self.range(lba, blocks, data.len())?;
        let len = range.len();
        self.0.lock()[range].copy_from_slice(&data[..len]);
        Ok(())
    }
}

fn check(ok: bool, message: &'static str) -> Result<(), &'static str> {
    if ok {
        Ok(())
    } else {
        Err(message)
    }
}

fn open(flags: u64) -> Result<u64, &'static str> {
    let path = c"/dev/abilbs0";
    let fd = call(
        Syscall::Openat.raw(),
        a3(AT_FDCWD, path.as_ptr() as u64, flags, 0),
    );
    fd.and_then(|fd| u64::try_from(fd).ok())
        .ok_or("open of the disk failed")
}

fn transfer(syscall: Syscall, fd: u64, at: u64, len: usize, offset: u64) -> i64 {
    call(syscall.raw(), a3(fd, at, len as u64, offset)).unwrap_or(i64::MIN)
}

/// Run `body` with the disk registered and full of 0x11.
fn with_disk(body: impl FnOnce(&Disk) -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        let disk = narf_lib::tcb_arena::TcbArc::new(Disk(IrqSafeSpinLock::new(
            alloc::vec![0x11; BLOCKS * BLOCK],
        )));
        narf_block::register_block_device("abilbs0", disk.clone());
        let outcome = body(&disk);
        narf_block::unregister_block_device("abilbs0");
        outcome
    })
}

/// Direct transfers keep to whole blocks and aligned memory; buffered ones
/// need neither, and leave the rest of a block alone.
fn smoke_abi_block_node_direct_io() -> TestResult {
    with_disk(|disk| {
        // Memory with an aligned part of two blocks.
        let mut memory = alloc::vec![0x22u8; 3 * BLOCK];
        let base = memory.as_mut_ptr() as u64;
        let at = base.next_multiple_of(BLOCK as u64);
        let end = (BLOCKS * BLOCK) as u64;
        let block = BLOCK as u64;
        let fd = open(O_RDWR | O_DIRECT)?;
        for syscall in [Syscall::Pread64, Syscall::Pwrite64] {
            for (at, len, offset) in [
                (at, BLOCK, 4096),
                (at, 4096, 0),
                (at, BLOCK + 512, 0),
                (at + 1, BLOCK, 0),
            ] {
                check(
                    transfer(syscall, fd, at, len, offset) == EINVAL,
                    "a misaligned direct transfer must be EINVAL",
                )?;
            }
            check(
                transfer(syscall, fd, at, BLOCK, block) == BLOCK as i64,
                "an aligned direct transfer failed",
            )?;
            // What reaches past the end is cut to whole blocks first.
            check(
                transfer(syscall, fd, at, BLOCK + 512, end - block) == BLOCK as i64,
                "a direct transfer up to the end failed",
            )?;
            // Two segments of half a block.
            let half = block / 2;
            let iov = [at, half, at + half, half];
            let vector = match syscall {
                Syscall::Pread64 => Syscall::Preadv,
                _ => Syscall::Pwritev,
            };
            check(
                transfer(vector, fd, iov.as_ptr() as u64, 2, 0) == EINVAL,
                "a direct segment of half a block must be EINVAL",
            )?;
        }
        check(
            transfer(Syscall::Pread64, fd, at, 100, end) == 0,
            "a direct read at the end must be 0",
        )?;
        let _ = call(Syscall::Close.raw(), a0(fd));

        disk.0.lock().fill(0x11);
        // SAFETY: inside `memory`, which nothing else uses.
        unsafe { core::ptr::write_bytes(at as *mut u8, 0x33, BLOCK) };
        let fd = open(O_RDWR)?;
        check(
            transfer(Syscall::Pwrite64, fd, at + 1, 1000, block - 500) == 1000,
            "a buffered write across a block boundary failed",
        )?;
        let _ = call(Syscall::Close.raw(), a0(fd));
        let data = disk.0.lock();
        let written = BLOCK - 500..BLOCK + 500;
        check(
            data.iter()
                .enumerate()
                .all(|(i, &b)| b == if written.contains(&i) { 0x33 } else { 0x11 }),
            "a buffered write changed more or less than it was given",
        )
    })
}
kernel_test_in!("syscall_abi/block_node", smoke_abi_block_node_direct_io);

/// What `blockdev`, `lsblk` and mkfs programs ask.
fn smoke_abi_block_node_limits() -> TestResult {
    const BLKSSZGET: u64 = 0x1268;
    const BLKIOMIN: u64 = 0x1278;
    const BLKIOOPT: u64 = 0x1279;
    const BLKALIGNOFF: u64 = 0x127a;
    const BLKPBSZGET: u64 = 0x127b;
    const BLKBSZGET: u64 = 0x8008_1270;
    const BLKBSZSET: u64 = 0x4008_1271;
    const STATX_DIOALIGN: u32 = 0x2000;
    with_disk(|_| {
        let fd = open(O_RDWR)?;
        let ioctl = |cmd, value: &mut u32| {
            call(
                Syscall::Ioctl.raw(),
                a2(fd, cmd, core::ptr::from_mut(value) as u64),
            )
        };
        let ask = |cmd| {
            let mut value = u32::MAX;
            (ioctl(cmd, &mut value) == Some(0)).then_some(value)
        };
        let block = BLOCK as u32;
        for (cmd, want) in [
            (BLKSSZGET, block),
            (BLKPBSZGET, block),
            (BLKIOMIN, block),
            (BLKIOOPT, 0),
            (BLKALIGNOFF, 0),
            (BLKBSZGET, block),
        ] {
            check(ask(cmd) == Some(want), "a size of the disk is wrong")?;
        }
        for (mut size, want) in [
            (4096, EINVAL),
            (3 * block, EINVAL),
            (1 << 17, EINVAL),
            (32768, 0),
        ] {
            check(
                ioctl(BLKBSZSET, &mut size) == Some(want),
                "BLKBSZSET takes a power of two from the logical block to 64 KiB",
            )?;
        }
        check(ask(BLKBSZGET) == Some(32768), "the block size did not stay")?;
        let _ = call(Syscall::Close.raw(), a0(fd));

        let mut statx = [0u32; 64];
        let asked = call(
            Syscall::Statx.raw(),
            a4(
                AT_FDCWD,
                c"/dev/abilbs0".as_ptr() as u64,
                0,
                u64::from(STATX_DIOALIGN),
                statx.as_mut_ptr() as u64,
            ),
        );
        check(asked == Some(0), "statx of the disk failed")?;
        // stx_mask, stx_blksize, stx_dio_mem_align and stx_dio_offset_align.
        check(
            statx[0] & STATX_DIOALIGN != 0 && statx[1] == block,
            "statx reports no direct I/O alignment, or another block size",
        )?;
        check(
            (statx[38], statx[39]) == (512, block),
            "statx reports another direct I/O alignment",
        )?;
        // The first open of the device starts over.
        let fd = open(O_RDWR)?;
        let mut value = 0u32;
        let got = call(
            Syscall::Ioctl.raw(),
            a2(fd, BLKBSZGET, core::ptr::from_mut(&mut value) as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd));
        check(
            (got, value) == (Some(0), block),
            "a block size outlived the last close",
        )
    })
}
kernel_test_in!("syscall_abi/block_node", smoke_abi_block_node_limits);

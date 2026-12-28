// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux kernel credits: fs/super.c:sget_fc / grab_super at b90c984d615e;
// see LICENSES.md#linux-kernel-credits.
// NARF source: drivers/fs/ext2/src/registry.rs at 84787f2e98da,
// https://github.com/hodgesds/narf (shared-device mount lifetime).

//! Controlled races over private images, judged by the on-disk superblock.
//!
//! - Two first mounts of one device: both constructors are let read the
//!   clean superblock before either writes. One volume must be built, and
//!   the device must stay "not clean" while it is mounted.
//! - A mount while the device's last unmount is still writing: the old
//!   volume's final superblock write is held until a new mount has written
//!   its own. The new mount must wait for that teardown, or the old
//!   volume's "clean" lands over the new mount's "not clean".
//!
//! Each hold is bounded, so a serialised (correct) driver, in which the
//! awaited peer never arrives, passes after the timeout instead of hanging.

use narf_lib::tcb_arena::TcbArc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::ThreadId;
use std::time::Duration;

use narf_block::{BlockCaps, BlockDeviceSync, BlockIoError};

use crate::{check, fixture, sb_field, ImageDev, Opts};

const HOLD: Duration = Duration::from_secs(1);

/// The teardown-race gate: who is held, and what it waits for.
#[derive(Default)]
struct Teardown {
    /// The thread whose first superblock write is held.
    holder: Option<ThreadId>,
    /// That write has arrived and is (or was) held.
    held: bool,
    /// Superblock writes by any other thread since the gate was armed.
    peer_writes: usize,
}

struct RacingDev {
    image: ImageDev,
    reads: AtomicUsize,
    arrival: Mutex<usize>,
    teardown: Mutex<Teardown>,
    changed: Condvar,
}

fn covers_superblock(lba: u64, n: u16, lba_size: u32) -> bool {
    let start = lba * u64::from(lba_size);
    let end = start + u64::from(n) * u64::from(lba_size);
    start <= 1024 && end > 1024
}

impl RacingDev {
    fn arm(&self, holder: ThreadId) {
        *self.teardown.lock().unwrap() = Teardown {
            holder: Some(holder),
            ..Teardown::default()
        };
    }

    /// Wait (bounded) until the armed holder's superblock write is held.
    fn wait_held(&self) -> bool {
        let gate = self.teardown.lock().unwrap();
        let (gate, _) = self
            .changed
            .wait_timeout_while(gate, Duration::from_secs(30), |g| !g.held)
            .unwrap();
        gate.held
    }

    fn gated_write(
        &self,
        lba: u64,
        n: u16,
        write: impl FnOnce() -> Result<(), BlockIoError>,
    ) -> Result<(), BlockIoError> {
        if !covers_superblock(lba, n, self.lba_size()) {
            return write();
        }
        let me = std::thread::current().id();
        let mut gate = self.teardown.lock().unwrap();
        if gate.holder == Some(me) && !gate.held {
            // Hold the old volume's final write until another mount has
            // written its superblock.
            gate.held = true;
            self.changed.notify_all();
            let (gate, _) = self
                .changed
                .wait_timeout_while(gate, HOLD, |g| g.peer_writes == 0)
                .unwrap();
            drop(gate);
            return write();
        }
        let peer = gate.holder.is_some() && gate.holder != Some(me);
        drop(gate);
        write()?;
        if peer {
            self.teardown.lock().unwrap().peer_writes += 1;
            self.changed.notify_all();
        }
        Ok(())
    }
}

impl BlockDeviceSync for RacingDev {
    fn lba_size(&self) -> u32 {
        self.image.lba_size()
    }
    fn capacity(&self) -> u64 {
        self.image.capacity()
    }
    fn read(&self, lba: u64, n: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        self.image.read(lba, n, out)?;
        if covers_superblock(lba, n, self.lba_size())
            && self.reads.fetch_add(1, Ordering::SeqCst) < 2
        {
            // Let both constructors read the original clean superblock
            // before either writes. A serialized constructor has no peer
            // here: release it after a bounded wait instead of deadlocking
            // the corrected implementation.
            let mut arrivals = self.arrival.lock().unwrap();
            *arrivals += 1;
            self.changed.notify_all();
            let _ = self
                .changed
                .wait_timeout_while(arrivals, HOLD, |n| *n < 2)
                .unwrap();
        }
        Ok(())
    }
    fn write(&self, lba: u64, n: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.gated_write(lba, n, || self.image.write(lba, n, data))
    }
    fn write_fua(&self, lba: u64, n: u16, data: &[u8]) -> Result<(), BlockIoError> {
        self.gated_write(lba, n, || self.image.write_fua(lba, n, data))
    }
    fn flush(&self) -> Result<(), BlockIoError> {
        self.image.flush()
    }
    fn has_real_flush(&self) -> bool {
        self.image.has_real_flush()
    }
    fn capabilities(&self) -> BlockCaps {
        self.image.capabilities()
    }
}

fn mount_count(image: &std::path::Path) -> u32 {
    sb_field(image, "Mount count").parse().unwrap()
}

fn mount(
    dev: &TcbArc<RacingDev>,
) -> Result<TcbArc<narf_drivers_fs_ext2::volume::Ext2Volume<narf_block::SyncBlock>>, String> {
    let dev: TcbArc<dyn BlockDeviceSync> = dev.clone();
    crate::host::block_on(narf_drivers_fs_ext2::registry::mount_async(dev, false))
        .map_err(|e| format!("mount: {e:?}"))
}

/// Two first mounts of one device at once.
fn racing_first_mounts(image: &std::path::Path, dev: &TcbArc<RacingDev>) -> Result<(), String> {
    let before = mount_count(image);
    let start = Arc::new(std::sync::Barrier::new(2));
    let mut threads = Vec::new();
    for _ in 0..2 {
        let dev = dev.clone();
        let start = start.clone();
        threads.push(std::thread::spawn(move || {
            start.wait();
            mount(&dev)
        }));
    }
    let mut volumes = Vec::new();
    for thread in threads {
        volumes.push(thread.join().expect("mount thread")?);
    }
    if !TcbArc::ptr_eq(&volumes[0], &volumes[1]) {
        return Err("concurrent mounts returned different volumes".into());
    }
    let mounted = sb_field(image, "Filesystem features");
    if !mounted.contains("needs_recovery") {
        return Err(format!("active shared volume was marked clean: {mounted}"));
    }
    let count = mount_count(image);
    if count != before + 1 {
        return Err(format!(
            "shared mount initialized {}/1 times",
            count - before
        ));
    }
    drop(volumes);
    Ok(())
}

/// A mount while the device's last unmount is still writing.
fn mount_during_teardown(image: &std::path::Path, dev: &TcbArc<RacingDev>) -> Result<(), String> {
    let before = mount_count(image);
    let old = mount(dev)?;
    let unmount = {
        let dev = dev.clone();
        std::thread::spawn(move || {
            dev.arm(std::thread::current().id());
            drop(old);
        })
    };
    if !dev.wait_held() {
        return Err("the last unmount never wrote the superblock".into());
    }
    let new = {
        let dev = dev.clone();
        std::thread::spawn(move || mount(&dev))
    };
    unmount.join().expect("unmount thread");
    let new = new.join().expect("mount thread")?;
    let mounted = sb_field(image, "Filesystem features");
    if !mounted.contains("needs_recovery") {
        return Err(format!(
            "the old volume's teardown marked the new mount clean: {mounted}"
        ));
    }
    let count = mount_count(image);
    if count != before + 2 {
        return Err(format!("two mounts recorded {} mount(s)", count - before));
    }
    drop(new);
    Ok(())
}

pub(crate) fn run(o: &Opts, seed: u64) -> Result<String, String> {
    let name = format!("concurrency-{seed}");
    let spec = fixture::Spec {
        size_mib: 64,
        lib_files: 8,
        packages: 2,
        ..fixture::Spec::root()
    };
    let fx = fixture::build(&o.workdir, &name, &spec, seed);
    narf_drivers_fs_ext2::registry::__reset_for_test();
    narf_block::disk_policy::__set_policy_for_test(Some(narf_block::disk_policy::DiskPolicy::All));
    let dev = TcbArc::new(RacingDev {
        image: ImageDev::open(&fx.image, 512),
        reads: AtomicUsize::new(0),
        arrival: Mutex::new(0),
        teardown: Mutex::new(Teardown::default()),
        changed: Condvar::new(),
    });
    for (what, phase) in [
        (
            "concurrent first mounts",
            racing_first_mounts as fn(_, _) -> _,
        ),
        ("mount during teardown", mount_during_teardown),
    ] {
        phase(&fx.image, &dev).map_err(|e| format!("{what}: {e}"))?;
        super::journal_left_clean(&fx.image).map_err(|e| format!("{what}: {e}"))?;
        let (code, out) = check::e2fsck(&fx.image);
        if code != 0 {
            return Err(format!("e2fsck after {what}: {out}"));
        }
    }
    if !o.keep {
        std::fs::remove_dir_all(o.workdir.join(name)).unwrap();
    }
    Ok("one volume per device; no mount built before the last unmount finished".into())
}

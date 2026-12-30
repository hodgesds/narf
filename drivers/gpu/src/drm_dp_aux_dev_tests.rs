// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/drm_dp_aux<N>` smokes over the DP helper's fake sink: the class
//! device and its links, DPCD reads and writes in 16-byte chunks, a short
//! transfer and an error, `fixed_size_llseek`, and removal.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;
use crate::drm_dp_helper::tests::FakeSink;
use crate::drm_dp_helper::{DP_AUX_NATIVE_READ, DP_AUX_NATIVE_WRITE};
use narf_lib::tcb_arena::TcbArc;

fn sys(path: &str) -> Option<TcbArc<Kobject>> {
    let mut k = get_root();
    for c in path.trim_start_matches("/sys/").split('/') {
        k = k.get_child(c)?;
    }
    Some(k)
}

fn smoke_drm_dp_aux_dev_class_device() -> TestResult {
    let sink = FakeSink::new(0x100);
    let aux = Arc::new(DpAux::new(String::from("AUX dev test"), sink, false));
    let Some(n) = register_devnode(&aux, None) else {
        return TestResult::Fail("register_devnode must hand out a minor");
    };
    let name = format!("drm_dp_aux{n}");
    let path = format!("/sys/devices/virtual/drm_dp_aux_dev/{name}");
    let r = (|| {
        let dir = sys(&path).ok_or("parentless device must be in /sys/devices/virtual")?;
        if dir.attr_show("name").as_deref() != Some("AUX dev test\n")
            || dir.attr_show("dev") != Some(format!("238:{n}\n"))
            || dir.attr_show("uevent") != Some(format!("MAJOR=238\nMINOR={n}\nDEVNAME={name}\n"))
        {
            return Err("name, dev and uevent differ from drm_dp_aux_dev's");
        }
        if dir.get_symlink("subsystem").as_deref() != Some("../../../../class/drm_dp_aux_dev")
            || dir.get_symlink("device").is_some()
        {
            return Err("subsystem link, and no device link without a parent");
        }
        let class = sys("/sys/class/drm_dp_aux_dev").ok_or("no drm_dp_aux_dev class")?;
        if class.get_symlink(&name) != Some(format!("../../devices/virtual/drm_dp_aux_dev/{name}"))
        {
            return Err("class link must point at the device");
        }
        let chr = sys("/sys/dev/char").ok_or("no /sys/dev/char")?;
        if chr.get_symlink(&format!("238:{n}"))
            != Some(format!("../../devices/virtual/drm_dp_aux_dev/{name}"))
        {
            return Err("/sys/dev/char link must point at the device");
        }
        let node = lookup(&name).ok_or("devfs must resolve the node")?;
        if node.rdev() != narf_filesystem::devfs::linux_makedev(238, n)
            || node.stat().mode.perms != 0o600
            || !enumerate().iter().any(|(e, _)| *e == name)
            || lookup(&format!("drm_dp_aux0{n}")).is_some()
        {
            return Err("node: 238:N, 0600, listed, no aliases");
        }
        Ok(())
    })();
    unregister_devnode(&aux);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    if lookup(&name).is_some()
        || sys(&path).is_some()
        || sys("/sys/class/drm_dp_aux_dev")
            .and_then(|c| c.get_symlink(&name))
            .is_some()
    {
        return TestResult::Fail("unregister must remove the node, the device and its links");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_dp_aux_dev",
    smoke_drm_dp_aux_dev_class_device
);

fn smoke_drm_dp_aux_dev_read_write() -> TestResult {
    let sink = FakeSink::new(0x100);
    let aux = Arc::new(DpAux::new(String::from("AUX rw test"), sink.clone(), false));
    let Some(n) = register_devnode(&aux, None) else {
        return TestResult::Fail("register_devnode must hand out a minor");
    };
    let Some(dev) = get_by_minor(n) else {
        return TestResult::Fail("get_by_minor must find the device");
    };
    let r = (|| {
        let mut buf = [0u8; 40];
        if narf_scheduler::block_on_spin(read(&dev, 0x10, &mut buf)) != Ok(40)
            || buf.iter().enumerate().any(|(i, b)| *b != 0x10 + i as u8)
        {
            return Err("a DPCD read returns the bytes at the file position");
        }
        let want = vec![
            (0x10, DP_AUX_NATIVE_READ, 16),
            (0x20, DP_AUX_NATIVE_READ, 16),
            (0x30, DP_AUX_NATIVE_READ, 8),
        ];
        if sink.requests() != want {
            return Err("reads go out in 16-byte chunks");
        }
        sink.log.lock().clear();
        if narf_scheduler::block_on_spin(write(&dev, 0x80, &[0xde, 0xad, 0xbe])) != Ok(3)
            || sink.dpcd.lock()[0x80..0x83] != [0xde, 0xad, 0xbe]
            || sink.requests() != vec![(0x80, DP_AUX_NATIVE_WRITE, 3)]
        {
            return Err("a DPCD write lands at the file position");
        }
        // The second chunk is past the sink's DPCD: the first one counts.
        let mut buf = [0u8; 32];
        if narf_scheduler::block_on_spin(read(&dev, 0xf0, &mut buf)) != Ok(16) {
            return Err("a failed chunk ends the read with the bytes so far");
        }
        let mut buf = [0u8; 4];
        let r = narf_scheduler::block_on_spin(read(&dev, 0x100, &mut buf));
        if r != Err(FsError::Io(narf_block::BlockError::IOError)) {
            return Err("a NACKed first chunk is -EIO");
        }
        sink.log.lock().clear();
        if narf_scheduler::block_on_spin(read(&dev, AUX_MAX_OFFSET, &mut buf)) != Ok(0)
            || !sink.requests().is_empty()
        {
            return Err("nothing to read at AUX_MAX_OFFSET");
        }
        // fixed_size_llseek over AUX_MAX_OFFSET.
        if llseek(0, 2, 7) != Ok(AUX_MAX_OFFSET)
            || llseek(-16, 2, 7) != Ok(AUX_MAX_OFFSET - 16)
            || llseek(5, 1, 10) != Ok(15)
            || llseek(0, 1, 10) != Ok(10)
            || llseek(-1, 0, 0) != Err(22)
            || llseek(AUX_MAX_OFFSET as i64 + 1, 0, 0) != Err(22)
            || llseek(1, 2, 0) != Err(22)
            || llseek(0, 3, 0) != Err(22)
        {
            return Err("llseek must be fixed_size_llseek at 1 MiB");
        }
        Ok(())
    })();
    unregister_devnode(&aux);
    if let Err(e) = r {
        return TestResult::Fail(e);
    }
    let mut buf = [0u8; 4];
    if narf_scheduler::block_on_spin(read(&dev, 0, &mut buf)) != Err(FsError::NoDevice) {
        return TestResult::Fail("an open node of a removed channel is -ENODEV");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_dp_aux_dev",
    smoke_drm_dp_aux_dev_read_write
);

fn smoke_drm_dp_aux_relative_links() -> TestResult {
    let to_parent = relative_link(
        "/sys/devices/pci0000:00/0000:00:08.1/0000:c4:00.0/drm_dp_aux_dev/drm_dp_aux0",
        "/sys/devices/pci0000:00/0000:00:08.1/0000:c4:00.0",
    );
    let sibling = relative_link(
        "/sys/devices/pci0000:00/0000:00:02.0/drm/card1/card1-HDMI-A-1",
        "/sys/devices/pci0000:00/0000:00:02.0/i2c-4",
    );
    if to_parent != "../../../0000:c4:00.0" || sibling != "../../../i2c-4" {
        return TestResult::Fail("links must be kernfs_get_target_path's");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/gpu/drm_dp_aux_dev",
    smoke_drm_dp_aux_relative_links
);

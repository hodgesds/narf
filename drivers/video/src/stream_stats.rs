// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/debug/usb/uvcvideo/<bus>-<device>-<interface>/stats` (0444): what the
//! frames of a camera's stream have come to since it started. Both camera drivers tell
//! it here, and it stays until the next start.
//!
//! Linux reference (v7.4): `drivers/media/usb/uvc/uvc_debugfs.c`; `uvc_video.c`,
//! `uvc_video_stats_start`, `uvc_video_stats_stop` and `uvc_video_stats_dump`.

use alloc::string::String;
use core::fmt;

use narf_filesystem::debugfs::{DebugDir, DebugFile};
use narf_filesystem::FsError;

use crate::devfs_bridge::get_device;
use crate::uvc::messages::Totals;

/// `uvc_streaming::stats`
#[derive(Clone, Copy, Debug, Default)]
pub struct StreamStats {
    totals: Totals,
    /// When the first packet came, and when the stream ended, by `ktime_get`.
    started: u64,
    stopped: u64,
}

impl StreamStats {
    fn start(&mut self) {
        *self = StreamStats {
            totals: Totals::new(),
            ..Default::default()
        };
    }

    pub(crate) fn stop(&mut self, now: u64) {
        self.stopped = now;
    }

    /// The stream has come to `totals`, at `now`.
    fn count(&mut self, totals: &Totals, now: u64) {
        if !self.totals.has_begun() {
            self.started = now;
        }
        self.totals = *totals;
    }
}

/// `uvc_video_stats_dump`. While the camera streams the time of the end is that of none.
impl fmt::Display for StreamStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let lasted = (self.stopped as i64).wrapping_sub(self.started as i64);
        let millis = (lasted / 1_000_000) as u32;
        let rate = self.totals.usb_frames().wrapping_mul(1000);
        let rate = rate.checked_div(millis).unwrap_or(0);
        let (whole, part) = (rate / 1000, rate % 1000);
        writeln!(f, "{}freq {whole}.{part:03} kHz", self.totals)
    }
}

/// A camera is committed to the stream of node `node`, which starts now.
pub fn start(node: usize) {
    if let Some(dev) = get_device(node) {
        dev.lock().stats.start();
    }
}

/// The stream of node `node` has come to `totals`.
pub fn count(node: usize, totals: &Totals) {
    if let Some(dev) = get_device(node) {
        dev.lock().stats.count(totals, narf_time::monotonic_ns());
    }
}

/// `uvc_debugfs_init`: the directory for the streams of all cameras, which is there with
/// the driver of the kernel, like the parameters of the module's name.
pub fn directory() -> Option<DebugDir> {
    DebugDir::root().dir("usb")?.dir("uvcvideo")
}

/// `uvc_debugfs_init_stream`: the directory `name` tells of node `node`.
pub(crate) fn publish(node: usize, name: &str) {
    let Some(streams) = directory().filter(|_| !name.is_empty()) else {
        return;
    };
    // Who reads the file is of another domain than the camera's driver.
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    let file = DebugFile::show(0o444, move |out: &mut String| {
        let dev = get_device(node).ok_or(FsError::NoDevice)?;
        let stats = dev.lock().stats;
        out.push_str(&alloc::format!("{stats}"));
        Ok(())
    });
    if let Ok(dir) = streams.create_dir(name) {
        let _ = dir.create_file("stats", file.at_open());
    }
}

/// `uvc_debugfs_cleanup_stream`
pub(crate) fn withdraw(name: &str) {
    let usb = DebugDir::root().child("usb");
    let streams = usb.and_then(|usb| usb.child("uvcvideo"));
    if let Some(streams) = streams.filter(|_| !name.is_empty()) {
        streams.remove(name);
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use crate::devfs_bridge::{register_camera, unregister_video, CameraInfo};
    use alloc::vec::Vec;
    use narf_filesystem::debugfs::DebugFs;
    use narf_filesystem::{FileOps, FsInstance};
    use narf_kernel_test::{kernel_test_in, TestResult};
    use narf_lib::tcb_arena::TcbArc;

    /// The file `stats` of the stream with the directory `name`, opened.
    fn open(name: &str) -> Option<TcbArc<dyn FileOps>> {
        let usb = DebugFs::new().root().lookup_dir("usb")?;
        let dir = usb.lookup_dir("uvcvideo")?.lookup_dir(name)?;
        let file = dir.lookup("stats")?;
        file.open_instance_checked(false).ok()?
    }

    fn text(file: &TcbArc<dyn FileOps>) -> String {
        let mut buf = alloc::vec![0u8; 1024];
        let len = narf_scheduler::block_on(file.read(0, &mut buf)).unwrap_or(0);
        String::from_utf8_lossy(&buf[..len]).into_owned()
    }

    /// `uvc_debugfs_init_stream`: a stream has a file with what its frames have come to,
    /// as it is when the file is opened, for as long as the stream has its node.
    fn the_stats_file_has_the_totals() -> TestResult {
        // No bus has so high a number.
        const NAME: &str = "255-127-3";
        let camera = CameraInfo {
            name: String::from("StatsCam"),
            stats_name: String::from(NAME),
            ..Default::default()
        };
        let node = register_camera(camera, Vec::new(), None);
        let (Some(file), Some(dev)) = (open(NAME), get_device(node)) else {
            unregister_video(node);
            return TestResult::Fail("a stream has no file for its statistics");
        };
        let never = text(&file);
        start(node);
        let words = [9, 80, 7, 6, 5, 4, 3, 2, 1, 8, 500, 0, 2, 2047, 1];
        count(node, &Totals::from_words(words));
        let begun = dev.lock().stats.started != 0;
        // Half a second.
        {
            let mut dev = dev.lock();
            (dev.stats.started, dev.stats.stopped) = (0, 500_000_000);
        }
        let (same, later) = (text(&file), open(NAME).map(|file| text(&file)));
        unregister_video(node);
        if never
            != "frames:  0\npackets: 0\nempty:   0\nerrors:  0\ninvalid: 0\n\
                pts: 0 early, 0 initial, 0 ok\nscr: 0 count ok, 0 diff ok\n\
                sof: 0 <= sof <= 0, freq 0.000 kHz\n"
        {
            return TestResult::Fail("a stream that never started has no statistics");
        }
        if !begun || same != never {
            return TestResult::Fail("an open file keeps what it said");
        }
        let expected = "frames:  9\npackets: 80\nempty:   7\nerrors:  6\ninvalid: 5\n\
                        pts: 4 early, 3 initial, 2 ok\nscr: 1 count ok, 8 diff ok\n\
                        sof: 2 <= sof <= 2047, freq 1.000 kHz\n";
        if later.as_deref() != Some(expected) {
            return TestResult::Fail("the file does not say what the stream has come to");
        }
        if open(NAME).is_some() {
            return TestResult::Fail("the file goes with the node");
        }
        TestResult::Pass
    }
    kernel_test_in!("drivers/video/uvc", the_stats_file_has_the_totals);
}

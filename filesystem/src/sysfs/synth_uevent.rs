// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: lib/kobject_uevent.c (kobject_synth_uevent),
// drivers/base/core.c (uevent_store).
// Linux kernel credits: see LICENSES.md.

//! What the log says of a write to a `uevent` file that asks for no event.

use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;

use narf_console::PriorityWriter;
use narf_lib::sync::SharedRegistryLock;

use super::Kobject;
use crate::uevent::UeventAction;

/// `DEFAULT_RATELIMIT_INTERVAL` and `DEFAULT_RATELIMIT_BURST`: ten lines in five
/// seconds.
const INTERVAL_NS: u64 = 5_000_000_000;
const BURST: u32 = 10;

/// The start of an interval and the lines in it.
#[derive(Debug)]
struct RateLimit(SharedRegistryLock<Option<(u64, u32)>>);

impl RateLimit {
    #[track_caller]
    const fn new() -> Self {
        Self(SharedRegistryLock::new(None))
    }

    /// `___ratelimit`.
    fn allows(&self, now_ns: u64) -> bool {
        let mut interval = self.0.lock();
        let (since_ns, lines) = interval
            .filter(|(since_ns, _)| now_ns.saturating_sub(*since_ns) < INTERVAL_NS)
            .unwrap_or((now_ns, 0));
        *interval = Some((since_ns, lines.saturating_add(1)));
        lines < BURST
    }
}

/// The line of `kobject_synth_uevent` for a write of `data`.
fn refusal(kobj: &Kobject, data: &[u8]) -> String {
    let path = kobj.path();
    let devpath = path.strip_prefix("/sys").unwrap_or(&path);
    let end = data
        .iter()
        .position(|byte| matches!(byte, b' ' | b'\n' | b'\0'));
    let is_action = core::str::from_utf8(&data[..end.unwrap_or(data.len())])
        .is_ok_and(|word| UeventAction::from_name(word).is_some());
    let what = if is_action && end.is_some_and(|end| data[end] == b' ') {
        "incorrect uevent action arguments"
    } else {
        "unknown uevent action string"
    };
    format!("synth uevent: {devpath}: {what}")
}

/// The line of `uevent_store` for the device `kobj`, after `dev_driver_string` and
/// `dev_name`.
fn device_refusal(kobj: &Kobject) -> String {
    let target = |link| kobj.get_symlink(link);
    let of = target("driver").or_else(|| target("subsystem"));
    let of = of.as_deref().unwrap_or_default();
    let driver = of.rsplit('/').next().unwrap_or_default();
    format!(
        "{driver} {}: uevent: failed to send synthetic uevent: -22",
        kobj.name.as_str()
    )
}

/// Log that `data` written to the `uevent` file of `kobj` was refused.
pub(super) fn log_refusal(kobj: &Kobject, data: &[u8]) {
    static LIMIT: RateLimit = RateLimit::new();
    if LIMIT.allows(narf_time::monotonic_ns()) {
        let _ = writeln!(PriorityWriter::<4>, "{}", refusal(kobj, data));
    }
}

/// [`log_refusal`] has told of a write to the file of a device.
pub(super) fn log_device_refusal(kobj: &Kobject) {
    static LIMIT: RateLimit = RateLimit::new();
    if LIMIT.allows(narf_time::monotonic_ns()) {
        let _ = writeln!(PriorityWriter::<3>, "{}", device_refusal(kobj));
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;
    use crate::sysfs::get_or_create_child;

    /// Linux: `kobject_synth_uevent` and `uevent_store` say in the log which file was
    /// written and what was wrong with it, each at most ten times in five seconds.
    fn smoke_sysfs_uevent_refusals_are_logged() -> TestResult {
        // As the mounted one, whose name is no part of a `DEVPATH`.
        let root = Kobject::new_root("");
        let dev = get_or_create_child(&get_or_create_child(&root, "devices"), "test0");
        for (data, what) in [
            (&b"chang"[..], "unknown uevent action string"),
            (b"", "unknown uevent action string"),
            (b"\n", "unknown uevent action string"),
            (b"chang KEY=value", "unknown uevent action string"),
            (b"add\n\n", "unknown uevent action string"),
            (b"add KEY=value\n", "incorrect uevent action arguments"),
            (b"add ", "incorrect uevent action arguments"),
        ] {
            if refusal(&dev, data) != format!("synth uevent: /devices/test0: {what}") {
                return TestResult::Fail("the log does not say what was wrong");
            }
        }
        dev.add_symlink("subsystem", "../../class/net");
        if device_refusal(&dev) != "net test0: uevent: failed to send synthetic uevent: -22" {
            return TestResult::Fail("the line of a device is another one");
        }
        let limit = RateLimit::new();
        let lines = (0..100).filter(|at| limit.allows(*at)).count();
        if lines != 10 || !limit.allows(INTERVAL_NS) {
            return TestResult::Fail("there are not ten lines in five seconds");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem", smoke_sysfs_uevent_refusals_are_logged);
}

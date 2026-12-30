// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The parameter `trace` of uvcvideo: which of its steps with a camera a driver tells
//! the log, at `KERN_DEBUG`. The places and their words are those of `uvc_dbg` in
//! `drivers/media/usb/uvc` of Linux v7.4, and hold for the built-in driver and the
//! module alike.

use core::fmt;

use narf_lib::sync::IrqSafeSpinLock;

use crate::devfs_bridge::VideoDevice;
pub use crate::uvc::messages::Flag;
use crate::v4l2_ioctl::parameter;

/// `KERN_DEBUG`
const LOGLEVEL_DEBUG: u32 = 7;

/// Whether the parameter of whichever driver there is has `flag`.
pub fn is_on(flag: Flag) -> bool {
    chosen() & flag as u32 != 0
}

/// `uvc_dbg_param`: the bits that the parameter of whichever driver there is has.
pub fn chosen() -> u32 {
    let chosen = parameter("trace").and_then(|text| text.trim_end().parse::<u32>().ok());
    chosen.unwrap_or(0)
}

/// One line of the log.
pub fn say(line: fmt::Arguments<'_>) {
    use fmt::Write as _;
    let _ = writeln!(
        narf_console::PriorityWriter::<LOGLEVEL_DEBUG>,
        "uvcvideo: {line}"
    );
}

/// One line of the log about the camera behind the node `dev`, whose name comes first if
/// it is `named` (`uvc_device::name`).
pub fn say_of(dev: &IrqSafeSpinLock<VideoDevice>, named: bool, line: fmt::Arguments<'_>) {
    if named {
        let name = dev.lock().name.clone();
        say(format_args!("{name}: {line}"));
    } else {
        say(line);
    }
}

/// `uvc_dbg`: tell the log, if the parameter `trace` has the flag. Not for a place that
/// holds a lock.
#[macro_export]
macro_rules! uvc_dbg {
    ($flag:ident, $($arg:tt)*) => {
        if $crate::trace::is_on($crate::trace::Flag::$flag) {
            $crate::trace::say(::core::format_args!($($arg)*));
        }
    };
}

/// The GUID of a unit as `%pUl` writes it.
#[derive(Clone, Copy, Debug)]
pub struct Guid<'a>(pub &'a [u8; 16]);

impl fmt::Display for Guid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const ORDER: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
        for (index, at) in ORDER.into_iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{:02x}", self.0[at])?;
        }
        Ok(())
    }
}

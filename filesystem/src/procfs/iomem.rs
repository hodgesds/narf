// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: kernel/resource.c (`resource_op`, v7.4).

//! `/proc/iomem`: the RAM of the machine and the register windows that a
//! driver, a PCI function or the kernel itself holds
//! ([`narf_memory::iomem`]).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::fmt::Write as _;

use super::{ProcDynFile, ProcFile};
use crate::{FileOps, FsError};

/// `CAP_SYS_ADMIN` (`include/uapi/linux/capability.h`).
const CAP_SYS_ADMIN: u32 = 21;

/// How many levels are told apart (`MAX_IORES_LEVEL`).
const MAX_LEVEL: usize = 8;

struct Line {
    start: u64,
    /// The last byte.
    last: u64,
    name: String,
}

/// Every range, by address, and an enclosing one before what lies in it.
fn lines() -> Vec<Line> {
    let mut lines: Vec<Line> = narf_memory::frame::saveable_ram_ranges()
        .into_iter()
        .map(|(start, end)| Line {
            start: start * narf_memory::PAGE_SIZE,
            last: end * narf_memory::PAGE_SIZE - 1,
            name: String::from("System RAM"),
        })
        .collect();
    lines.extend(
        narf_memory::iomem::snapshot()
            .into_iter()
            .map(|region| Line {
                start: region.start,
                last: region.last,
                name: String::from(region.name.as_str()),
            }),
    );
    lines.sort_by_key(|line| (line.start, Reverse(line.last)));
    lines
}

/// `r_show`: two spaces for each range around this one, and zeroes instead of
/// the addresses for whoever may not see them.
fn render(lines: &[Line], show_addresses: bool) -> Vec<u8> {
    let mut out = String::new();
    // The last byte of every range around the current line.
    let mut around: Vec<u64> = Vec::new();
    for line in lines {
        while around.last().is_some_and(|&last| last < line.last) {
            around.pop();
        }
        let depth = around.len().min(MAX_LEVEL);
        around.push(line.last);
        let (start, last) = if show_addresses {
            (line.start, line.last)
        } else {
            (0, 0)
        };
        let _ = writeln!(
            out,
            "{:indent$}{start:08x}-{last:08x} : {}",
            "",
            line.name,
            indent = depth * 2,
        );
    }
    out.into_bytes()
}

/// The registry entry.
#[derive(Debug)]
pub(super) struct IomemNode;

impl ProcFile for IomemNode {
    /// For a reader inside the kernel, which has no credential to ask about.
    fn read(&self) -> Vec<u8> {
        render(&lines(), false)
    }

    /// `file_ns_capable(m->file, &init_user_ns, CAP_SYS_ADMIN)`: who opened
    /// the file decides, whoever reads it.
    fn open(&self, ino: u64, _write: bool) -> Result<Option<Arc<dyn FileOps>>, FsError> {
        let file = Arc::new(OpenIomem {
            show_addresses: crate::caller_capable(CAP_SYS_ADMIN),
        });
        Ok(Some(Arc::new(ProcDynFile { file, ino })))
    }
}

#[derive(Debug)]
struct OpenIomem {
    show_addresses: bool,
}

impl ProcFile for OpenIomem {
    fn read(&self) -> Vec<u8> {
        render(&lines(), self.show_addresses)
    }
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn line(start: u64, last: u64, name: &str) -> Line {
        Line {
            start,
            last,
            name: String::from(name),
        }
    }

    /// Byte for byte what Linux prints: eight digits or as many as it takes,
    /// two spaces for each level, zeroes for an unprivileged reader.
    fn smoke_iomem_format() -> TestResult {
        let lines = [
            line(0x1000, 0x9_FFFF, "System RAM"),
            line(0xFEBD_4000, 0xFEBD_7FFF, "0000:00:04.0"),
            line(0xFEBD_5000, 0xFEBD_5FFF, "virtio"),
            line(0xFEBD_6000, 0xFEBD_6FFF, "msix"),
            line(0xFED0_0000, 0xFED0_03FF, "HPET 0"),
            line(0x1_0000_0000, 0x2_7FFF_FFFF, "System RAM"),
        ];
        let shown = concat!(
            "00001000-0009ffff : System RAM\n",
            "febd4000-febd7fff : 0000:00:04.0\n",
            "  febd5000-febd5fff : virtio\n",
            "  febd6000-febd6fff : msix\n",
            "fed00000-fed003ff : HPET 0\n",
            "100000000-27fffffff : System RAM\n",
        );
        if render(&lines, true) != shown.as_bytes() {
            return TestResult::Fail("/proc/iomem differs from r_show");
        }
        let hidden = render(&lines[1..3], false);
        if hidden
            != concat!(
                "00000000-00000000 : 0000:00:04.0\n",
                "  00000000-00000000 : virtio\n",
            )
            .as_bytes()
        {
            return TestResult::Fail("an address leaked to an unprivileged reader");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/procfs/iomem", smoke_iomem_format);

    /// A window that a driver holds is in the file under the driver's name,
    /// and gone when the driver gives it back.
    fn smoke_iomem_lists_a_held_window() -> TestResult {
        const NAME: &str = "iomem-test-window";
        // Between the 32-bit devices and where 64-bit BARs begin; only the
        // table is asked, nothing is mapped.
        let Ok(held) = narf_memory::iomem::reserve(0xF_FFE0_0000, 0x1000, NAME) else {
            return TestResult::Fail("a free range was refused");
        };
        let text = render(&lines(), true);
        let expected = b"fffe00000-fffe00fff : iomem-test-window\n";
        let listed = text
            .windows(expected.len())
            .any(|window| window == expected.as_slice());
        drop(held);
        let after = lines().iter().any(|line| line.name == NAME);
        if !listed {
            return TestResult::Fail("a held window is not in /proc/iomem");
        }
        if after {
            return TestResult::Fail("a window that was given back is still listed");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/procfs/iomem", smoke_iomem_lists_a_held_window);
}

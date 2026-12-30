// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: kernel/resource.c (`resource_op`, v7.4).

//! `/proc/iomem`: the RAM of the machine and the register windows that a
//! driver, a PCI function or the kernel itself holds
//! ([`narf_memory::iomem`]). `/proc/ioports`: the same for I/O ports
//! ([`narf_memory::ioport`]).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cmp::Reverse;
use core::fmt::Write as _;
use narf_lib::tcb_arena::TcbArc;

use narf_memory::iomem::Region;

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

/// Which of the two address spaces a file is about.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Space {
    Memory,
    Ports,
}

impl Space {
    fn lines(self) -> Vec<Line> {
        match self {
            Self::Memory => memory_lines(),
            Self::Ports => held_lines(narf_memory::ioport::snapshot()),
        }
    }

    /// The digits of an address at least (`r_show`).
    fn digits(self) -> usize {
        match self {
            Self::Memory => 8,
            Self::Ports => 4,
        }
    }
}

fn held_lines(held: Vec<Region>) -> Vec<Line> {
    held.into_iter()
        .map(|region| Line {
            start: region.start,
            last: region.last,
            name: String::from(region.name.as_str()),
        })
        .collect()
}

/// Every range, by address, and an enclosing one before what lies in it.
fn memory_lines() -> Vec<Line> {
    let mut lines: Vec<Line> = narf_memory::frame::saveable_ram_ranges()
        .into_iter()
        .map(|(start, end)| Line {
            start: start * narf_memory::PAGE_SIZE,
            last: end * narf_memory::PAGE_SIZE - 1,
            name: String::from("System RAM"),
        })
        .collect();
    lines.extend(held_lines(narf_memory::iomem::snapshot()));
    lines.sort_by_key(|line| (line.start, Reverse(line.last)));
    lines
}

/// `r_show`: two spaces for each range around this one, and zeroes instead of
/// the addresses for whoever may not see them.
fn render(space: Space, lines: &[Line], show_addresses: bool) -> Vec<u8> {
    let digits = space.digits();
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
            "{:indent$}{start:0digits$x}-{last:0digits$x} : {}",
            "",
            line.name,
            indent = depth * 2,
        );
    }
    out.into_bytes()
}

/// The registry entry of either file.
#[derive(Debug)]
pub(super) struct ResourceNode(pub(super) Space);

impl ProcFile for ResourceNode {
    /// For a reader inside the kernel, which has no credential to ask about.
    fn read(&self) -> Vec<u8> {
        render(self.0, &self.0.lines(), false)
    }

    /// `file_ns_capable(m->file, &init_user_ns, CAP_SYS_ADMIN)`: who opened
    /// the file decides, whoever reads it.
    fn open(&self, ino: u64, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        let file = Arc::new(OpenResources {
            space: self.0,
            show_addresses: crate::caller_capable(CAP_SYS_ADMIN),
        });
        Ok(Some(TcbArc::new(ProcDynFile {
            file,
            ino,
            sysctl: None,
        })))
    }
}

#[derive(Debug)]
struct OpenResources {
    space: Space,
    show_addresses: bool,
}

impl ProcFile for OpenResources {
    fn read(&self) -> Vec<u8> {
        render(self.space, &self.space.lines(), self.show_addresses)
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
        if render(Space::Memory, &lines, true) != shown.as_bytes() {
            return TestResult::Fail("/proc/iomem differs from r_show");
        }
        let hidden = render(Space::Memory, &lines[1..3], false);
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
        let text = render(Space::Memory, &memory_lines(), true);
        let expected = b"fffe00000-fffe00fff : iomem-test-window\n";
        let listed = text
            .windows(expected.len())
            .any(|window| window == expected.as_slice());
        drop(held);
        let after = memory_lines().iter().any(|line| line.name == NAME);
        if !listed {
            return TestResult::Fail("a held window is not in /proc/iomem");
        }
        if after {
            return TestResult::Fail("a window that was given back is still listed");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/procfs/iomem", smoke_iomem_lists_a_held_window);

    /// `/proc/ioports`: four digits, and what lies in a range below it.
    fn smoke_ioports_format() -> TestResult {
        let lines = [
            line(0x0, 0x1F, "dma1"),
            line(0xCF8, 0xCFF, "PCI conf1"),
            line(0xC040, 0xC05F, "0000:00:01.2"),
            line(0xC040, 0xC043, "port"),
        ];
        let shown = concat!(
            "0000-001f : dma1\n",
            "0cf8-0cff : PCI conf1\n",
            "c040-c05f : 0000:00:01.2\n",
            "  c040-c043 : port\n",
        );
        if render(Space::Ports, &lines, true) != shown.as_bytes() {
            return TestResult::Fail("/proc/ioports differs from r_show");
        }
        if render(Space::Ports, &lines[1..2], false) != b"0000-0000 : PCI conf1\n" {
            return TestResult::Fail("a port leaked to an unprivileged reader");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/procfs/iomem", smoke_ioports_format);

    /// The ports of every PC are in the file, and so are those of a driver for
    /// as long as it holds them. A machine without ports has an empty file.
    fn smoke_ioports_lists_held_ports() -> TestResult {
        const NAME: &str = "ioports-test";
        let shows = |line: &[u8]| {
            render(Space::Ports, &Space::Ports.lines(), true)
                .split(|byte| *byte == b'\n')
                .any(|shown| shown == line)
        };
        if cfg!(target_arch = "x86_64") {
            for line in [
                "0020-0021 : pic1",
                "0060-0060 : keyboard",
                "00f0-00ff : fpu",
            ] {
                if !shows(line.as_bytes()) {
                    return TestResult::Fail("a standard port range is not in /proc/ioports");
                }
            }
        }
        let Ok(held) = narf_memory::ioport::reserve(0x9390, 8, NAME) else {
            return TestResult::Fail("free ports were refused");
        };
        let listed = shows(b"9390-9397 : ioports-test");
        drop(held);
        if !listed || shows(b"9390-9397 : ioports-test") {
            return TestResult::Fail("/proc/ioports does not follow a driver's claim");
        }
        TestResult::Pass
    }
    kernel_test_in!("filesystem/procfs/iomem", smoke_ioports_lists_held_ports);
}

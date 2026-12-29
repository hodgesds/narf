// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux sources: drivers/acpi/osl.c (`acpi_reserve_resources`) and
// drivers/acpi/acpica/tbfadt.c (`acpi_tb_convert_fadt`), v7.4.

//! The fixed register blocks of ACPI are the kernel's: no driver may claim
//! the ports, or the memory, of a power management event, the PM timer or a
//! GPE block that the FADT describes.

use narf_memory::{iomem, ioport};

/// A block of the FADT: the offset of its 32-bit address, of its generic
/// address (12 bytes, ACPI 2.0 on) and of its length.
struct Field {
    legacy: usize,
    extended: usize,
    len: usize,
    name: &'static str,
}

const fn field(legacy: usize, extended: usize, len: usize, name: &'static str) -> Field {
    Field {
        legacy,
        extended,
        len,
        name,
    }
}

const FIELDS: [Field; 8] = [
    field(56, 148, 88, "ACPI PM1a_EVT_BLK"),
    field(60, 160, 88, "ACPI PM1b_EVT_BLK"),
    field(64, 172, 89, "ACPI PM1a_CNT_BLK"),
    field(68, 184, 89, "ACPI PM1b_CNT_BLK"),
    field(76, 208, PM_TIMER_LEN, "ACPI PM_TMR"),
    field(72, 196, 90, "ACPI PM2_CNT_BLK"),
    field(80, 220, GPE0_LEN, "ACPI GPE0_BLK"),
    field(84, 232, GPE1_LEN, "ACPI GPE1_BLK"),
];
const PM_TIMER_LEN: usize = 91;
const GPE0_LEN: usize = 92;
const GPE1_LEN: usize = 93;

/// Address space IDs of a generic address.
const SYSTEM_MEMORY: u8 = 0;
const SYSTEM_IO: u8 = 1;

/// One block that is there.
#[derive(Debug, PartialEq, Eq)]
struct Block {
    space: u8,
    address: u64,
    len: u8,
    name: &'static str,
}

fn bytes<const N: usize>(fadt: &[u8], at: usize) -> Option<[u8; N]> {
    fadt.get(at..at + N)?.try_into().ok()
}

/// `acpi_request_region`'s view of one block: the generic address where it is
/// set, else the 32-bit one, which is always a port.
fn block(fadt: &[u8], field: &Field) -> Option<Block> {
    let len = *fadt.get(field.len)?;
    let whole = match field.len {
        PM_TIMER_LEN => len == 4,
        // "Length of GPE blocks must be a non-negative multiple of 2".
        GPE0_LEN | GPE1_LEN => len % 2 == 0,
        _ => true,
    };
    let extended = bytes::<12>(fadt, field.extended)
        .zip(bytes::<8>(fadt, field.extended + 4))
        .map(|(gas, address)| (gas[0], u64::from_le_bytes(address)))
        .filter(|(_, address)| *address != 0);
    let (space, address) = match extended {
        Some(found) => found,
        None => (
            SYSTEM_IO,
            u64::from(u32::from_le_bytes(bytes(fadt, field.legacy)?)),
        ),
    };
    (whole && len != 0 && address != 0).then_some(Block {
        space,
        address,
        len,
        name: field.name,
    })
}

/// Record the blocks that the FADT `fadt` describes.
pub(super) fn note(fadt: &[u8]) {
    for block in FIELDS.iter().filter_map(|field| block(fadt, field)) {
        match block.space {
            SYSTEM_IO => {
                if let Ok(port) = u16::try_from(block.address) {
                    ioport::note_fixed(port, u32::from(block.len), block.name);
                }
            }
            SYSTEM_MEMORY => {
                iomem::note_fixed(block.address, u64::from(block.len), block.name);
            }
            _ => {}
        }
    }
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn blocks(fadt: &[u8]) -> alloc::vec::Vec<(u8, u64, u8, &'static str)> {
        FIELDS
            .iter()
            .filter_map(|field| block(fadt, field))
            .map(|b| (b.space, b.address, b.len, b.name))
            .collect()
    }

    /// A PC's blocks at their 32-bit addresses, one of them moved to memory by
    /// its generic address; a timer and a GPE block of a length that cannot
    /// be; and a table that ends before the generic addresses.
    fn smoke_fadt_blocks() -> TestResult {
        let mut fadt = [0u8; 276];
        for (at, address) in [
            (56, 0x600u32),
            (64, 0x604),
            (72, 0x650),
            (76, 0x608),
            (80, 0x620),
        ] {
            fadt[at..at + 4].copy_from_slice(&address.to_le_bytes());
        }
        fadt[88..94].copy_from_slice(&[4, 2, 1, 4, 16, 0]);
        let port = |address, len, name| (SYSTEM_IO, address, len, name);
        let expected = [
            port(0x600, 4, "ACPI PM1a_EVT_BLK"),
            port(0x604, 2, "ACPI PM1a_CNT_BLK"),
            port(0x608, 4, "ACPI PM_TMR"),
            port(0x650, 1, "ACPI PM2_CNT_BLK"),
            port(0x620, 16, "ACPI GPE0_BLK"),
        ];
        if blocks(&fadt) != expected || blocks(&fadt[..116]) != expected {
            return TestResult::Fail("the blocks of the FADT differ");
        }
        fadt[148] = SYSTEM_MEMORY;
        fadt[152..160].copy_from_slice(&0xFED8_0800u64.to_le_bytes());
        fadt[91] = 3;
        fadt[92] = 15;
        let changed = [
            (SYSTEM_MEMORY, 0xFED8_0800, 4, "ACPI PM1a_EVT_BLK"),
            port(0x604, 2, "ACPI PM1a_CNT_BLK"),
            port(0x650, 1, "ACPI PM2_CNT_BLK"),
        ];
        if blocks(&fadt) != changed {
            return TestResult::Fail("a generic address or a bad length was missed");
        }
        TestResult::Pass
    }
    kernel_test_in!("acpi/fixed-blocks", smoke_fadt_blocks);
}

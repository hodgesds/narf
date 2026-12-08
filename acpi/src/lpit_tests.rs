// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `drivers/acpi/acpi_lpit.c`'s counter selection and scaling.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use super::*;

/// One `struct acpi_lpit_native`.
fn native(kind: u32, len: u32, flags: u32, counter: GenericAddress, freq: u64) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend_from_slice(&kind.to_le_bytes());
    e.extend_from_slice(&len.to_le_bytes());
    e.extend_from_slice(&1u16.to_le_bytes()); // unique_id
    e.extend_from_slice(&0u16.to_le_bytes()); // reserved
    e.extend_from_slice(&flags.to_le_bytes());
    e.extend_from_slice(&[0x7f, 0, 0, 0]); // entry_trigger GAS
    e.extend_from_slice(&0x60u64.to_le_bytes());
    e.extend_from_slice(&30_000u32.to_le_bytes()); // residency
    e.extend_from_slice(&3_000u32.to_le_bytes()); // latency
    e.extend_from_slice(&[
        counter.space_id,
        counter.bit_width,
        counter.bit_offset,
        counter.access_width,
    ]);
    e.extend_from_slice(&counter.address.to_le_bytes());
    e.extend_from_slice(&freq.to_le_bytes());
    e
}

fn gas(space_id: u8, bit_width: u8, bit_offset: u8, address: u64) -> GenericAddress {
    GenericAddress {
        space_id,
        bit_width,
        bit_offset,
        access_width: 0,
        address,
    }
}

fn table(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut t = Vec::from(*b"LPIT");
    t.extend_from_slice(&[0u8; 32]);
    for e in entries {
        t.extend_from_slice(e);
    }
    t
}

/// `lpit_process`: the first enabled native entry per address space wins,
/// disabled and non-native entries are skipped, and the tick rate falls
/// back to `tsc_khz * 1000` (then 1).
fn lpit_counter_selection() -> TestResult {
    let mem = gas(ACPI_ADR_SPACE_SYSTEM_MEMORY, 32, 0, 0xfe00_013c);
    let ffh = gas(ACPI_ADR_SPACE_FIXED_HARDWARE, 64, 0, 0x632);
    let t = table(&[
        native(0, 56, 1, gas(0, 32, 0, 0xdead_0000), 0), // disabled
        native(1, 56, 0, gas(0, 32, 0, 0xdead_1000), 0), // not native
        native(0, 56, 0, mem, 0),
        native(0, 56, 0, gas(0, 32, 0, 0xdead_2000), 5), // second mem
        native(0, 56, 0, ffh, 24_000_000),
        native(0, 56, 0, gas(0x7f, 64, 0, 0x633), 1), // second FFH
    ]);
    let got = parse(&t, 3_000_000_000);
    let want = LpitCounters {
        mem: Some(Residency {
            gaddr: mem,
            frequency: 3_000_000_000,
        }),
        ffh: Some(Residency {
            gaddr: ffh,
            frequency: 24_000_000,
        }),
    };
    if got != want {
        return TestResult::Fail("the first enabled counter per space must be kept");
    }
    if parse(&t, 0).mem.map(|r| r.frequency) != Some(1) {
        return TestResult::Fail("a zero tick rate must fall back to 1");
    }
    // A short trailing entry is not read; a zero length stops the walk.
    let mut short = table(&[native(0, 0, 0, mem, 7), native(0, 56, 0, ffh, 7)]);
    if parse(&short, 1)
        != (LpitCounters {
            mem: Some(Residency {
                gaddr: mem,
                frequency: 7,
            }),
            ffh: None,
        })
    {
        return TestResult::Fail("a zero-length entry must end the walk");
    }
    short.truncate(36 + 55);
    if parse(&short, 1) != LpitCounters::default() {
        return TestResult::Fail("an entry that does not fit must not be read");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/lpit", lpit_counter_selection);

/// `lpit_read_residency_counter_us`: the FFH value is masked to its field
/// and shifted down; both scale `ticks * 1000000 / frequency`, wrapping.
fn lpit_counter_scaling() -> TestResult {
    let ffh = Residency {
        gaddr: gas(ACPI_ADR_SPACE_FIXED_HARDWARE, 32, 8, 0x632),
        frequency: 24_000_000,
    };
    let raw = 0xaabb_ccdd_eeff_1122u64;
    if ffh_us(&ffh, raw) != ((raw >> 8) & 0xffff_ffff) * 1_000_000 / 24_000_000 {
        return TestResult::Fail("the FFH field must be masked and shifted");
    }
    let whole = Residency {
        gaddr: gas(ACPI_ADR_SPACE_FIXED_HARDWARE, 64, 0, 0x632),
        frequency: 1_000,
    };
    if ffh_us(&whole, u64::MAX) != u64::MAX.wrapping_mul(1_000_000) / 1_000 {
        return TestResult::Fail("a 64-bit field must keep every bit and wrap");
    }
    let mem = Residency {
        gaddr: gas(ACPI_ADR_SPACE_SYSTEM_MEMORY, 32, 0, 0xfe00_013c),
        frequency: 10_000,
    };
    if mem_us(&mem, 25_000) != 2_500_000 {
        return TestResult::Fail("the memory counter must scale to microseconds");
    }
    TestResult::Pass
}
kernel_test_in!("acpi/lpit", lpit_counter_scaling);

/// The installed counters read through their access width; a width
/// `acpi_os_read_iomem` refuses is `-EINVAL`, a missing counter `-ENODATA`.
fn lpit_counter_reads() -> TestResult {
    static COUNTER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    COUNTER.store(0x1234_0000_0000_c350, Ordering::SeqCst); // low 32 bits: 50000
    let va = COUNTER.as_ptr() as u64;
    let mem = |bit_width| Residency {
        gaddr: gas(ACPI_ADR_SPACE_SYSTEM_MEMORY, bit_width, 0, 0xfe00_013c),
        frequency: 25_000,
    };
    let saved = __test_swap_state(
        LpitCounters {
            mem: Some(mem(32)),
            ffh: None,
        },
        va,
    );
    let r = (|| {
        if system_residency_us() != Ok(2_000_000) {
            return Err("a 32-bit counter must read its low 32 bits");
        }
        if residency_count_address() != Some(0xfe00_013c) {
            return Err("the system counter's address must be reported");
        }
        if cpu_residency_us() != Err(LpitError::NoData) {
            return Err("no FFH counter must read as ENODATA");
        }
        __test_swap_state(
            LpitCounters {
                mem: Some(mem(24)),
                ffh: None,
            },
            va,
        );
        if system_residency_us() != Err(LpitError::BadWidth) {
            return Err("a 24-bit counter must be EINVAL");
        }
        __test_swap_state(
            LpitCounters {
                mem: Some(mem(32)),
                ffh: None,
            },
            0,
        );
        if system_residency_us() != Err(LpitError::NoData) {
            return Err("an unmapped counter must not be read");
        }
        #[cfg(target_arch = "x86_64")]
        {
            // IA32_TIME_STAMP_COUNTER always reads.
            __test_swap_state(
                LpitCounters {
                    mem: None,
                    ffh: Some(Residency {
                        gaddr: gas(ACPI_ADR_SPACE_FIXED_HARDWARE, 32, 0, 0x10),
                        frequency: 1_000_000,
                    }),
                },
                0,
            );
            if cpu_residency_us().is_err() {
                return Err("an FFH counter in a readable MSR must read");
            }
        }
        Ok(())
    })();
    __test_swap_state(saved.0, saved.1);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("acpi/lpit", lpit_counter_reads);

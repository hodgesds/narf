// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! LPIT residency counters: Linux `drivers/acpi/acpi_lpit.c`
//! (`acpi_init_lpit`, `lpit_process`, `lpit_update_residency`,
//! `lpit_read_residency_counter_us`, `lpit_read_residency_count_address`).
//!
//! The Low Power Idle Table's native C-state entries (type 0) each name a
//! residency counter. As Linux does, the first enabled entry (flags 0)
//! whose counter is in system memory becomes the *system* residency
//! counter (`low_power_idle_system_residency_us`, the platform's SLP_S0
//! time), and the first enabled entry whose counter is a functional fixed
//! hardware MSR becomes the *CPU* one (`low_power_idle_cpu_residency_us`,
//! package C10 time). A counter's tick rate is the entry's
//! `ResidencyCounterFrequency`, or the TSC's (`tsc_khz * 1000`) when that
//! is zero. Reads scale ticks to microseconds.
//!
//! Linux builds this with `CONFIG_ACPI_LPIT` (`depends on X86_64`): the
//! firmware probe ([`init`]) runs on x86_64 only. [`parse`] decodes any
//! table bytes, for tests.
//!
//! [`crate::parse_lpit`] is a separate summary of the same table (the
//! state list, without the counters' address-space fields or the entry
//! flags this selection needs).

use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::sync::SharedRegistryLock;

/// `ACPI_ADR_SPACE_SYSTEM_MEMORY`.
pub const ACPI_ADR_SPACE_SYSTEM_MEMORY: u8 = 0;
/// `ACPI_ADR_SPACE_FIXED_HARDWARE`.
pub const ACPI_ADR_SPACE_FIXED_HARDWARE: u8 = 0x7f;

/// `sizeof(struct acpi_table_lpit)`: the bare table header.
const LPIT_HEADER_LEN: usize = 36;
/// `sizeof(struct acpi_lpit_native)`.
const LPIT_NATIVE_LEN: usize = 56;

/// `struct acpi_generic_address`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct GenericAddress {
    pub space_id: u8,
    pub bit_width: u8,
    pub bit_offset: u8,
    pub access_width: u8,
    pub address: u64,
}

impl GenericAddress {
    fn decode(b: &[u8]) -> Self {
        let mut address = [0u8; 8];
        address.copy_from_slice(&b[4..12]);
        Self {
            space_id: b[0],
            bit_width: b[1],
            bit_offset: b[2],
            access_width: b[3],
            address: u64::from_le_bytes(address),
        }
    }
}

/// `struct lpit_residency_info` without the mapping: one counter.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Residency {
    /// The entry's `residency_counter`.
    pub gaddr: GenericAddress,
    /// Ticks per second: `counter_frequency`, else `tsc_khz * 1000`,
    /// else 1.
    pub frequency: u64,
}

/// What `lpit_process` keeps: `residency_info_mem` and
/// `residency_info_ffh`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LpitCounters {
    /// The system-memory counter (`low_power_idle_system_residency_us`).
    pub mem: Option<Residency>,
    /// The FFH MSR counter (`low_power_idle_cpu_residency_us`).
    pub ffh: Option<Residency>,
}

/// `lpit_process` over a whole LPIT (`table`, header included; it must
/// already have passed the length and checksum checks).
/// `tsc_hz_rounded` is `tsc_khz * 1000`, the fallback tick rate.
pub fn parse(table: &[u8], tsc_hz_rounded: u64) -> LpitCounters {
    let mut out = LpitCounters::default();
    let end = table.len();
    let mut begin = LPIT_HEADER_LEN;
    // `while (begin + sizeof(struct acpi_lpit_native) <= end)`.
    while begin + LPIT_NATIVE_LEN <= end {
        let e = &table[begin..begin + LPIT_NATIVE_LEN];
        let kind = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
        let length = u32::from_le_bytes([e[4], e[5], e[6], e[7]]) as usize;
        let flags = u32::from_le_bytes([e[12], e[13], e[14], e[15]]);
        if kind == 0 && flags == 0 {
            let gaddr = GenericAddress::decode(&e[36..48]);
            let mut freq = [0u8; 8];
            freq.copy_from_slice(&e[48..56]);
            let counter_frequency = u64::from_le_bytes(freq);
            // lpit_update_residency.
            let frequency = match counter_frequency {
                0 => tsc_hz_rounded,
                f => f,
            }
            .max(1);
            let info = Residency { gaddr, frequency };
            let mem_free = out.mem.is_none_or(|r| r.gaddr.address == 0);
            let ffh_free = out.ffh.is_none_or(|r| r.gaddr.address == 0);
            if gaddr.space_id == ACPI_ADR_SPACE_SYSTEM_MEMORY && mem_free {
                out.mem = Some(info);
            } else if gaddr.space_id == ACPI_ADR_SPACE_FIXED_HARDWARE && ffh_free {
                out.ffh = Some(info);
            }
        }
        // `begin += lpit_native->header.length`. A zero length would spin
        // Linux's loop forever; stop instead.
        if length == 0 {
            break;
        }
        begin = begin.saturating_add(length);
    }
    out
}

/// Why a counter read failed (`lpit_read_residency_counter_us`'s errors).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LpitError {
    /// `acpi_os_read_iomem`'s `-EINVAL`: a bit width other than 8, 16, 32
    /// or 64.
    BadWidth,
    /// `-ENODATA`: the MSR read faulted.
    NoData,
}

/// `GENMASK_ULL(bit_offset + bit_width - 1, bit_offset)`, with an empty
/// field giving 0 and a field reaching past bit 63 ending at bit 63.
fn field_mask(gaddr: &GenericAddress) -> u64 {
    let low = u32::from(gaddr.bit_offset);
    let width = u32::from(gaddr.bit_width);
    if width == 0 || low > 63 {
        return 0;
    }
    let high = (low + width - 1).min(63);
    (u64::MAX << low) & (u64::MAX >> (63 - high))
}

/// The FFH counter's microseconds from a raw MSR value.
pub fn ffh_us(info: &Residency, raw: u64) -> u64 {
    let ticks = (raw & field_mask(&info.gaddr)) >> info.gaddr.bit_offset.min(63);
    // `div64_u64(*counter * 1000000ULL, frequency)`: the product wraps.
    ticks.wrapping_mul(1_000_000) / info.frequency
}

/// The memory counter's microseconds from the `bit_width`-wide value read.
pub fn mem_us(info: &Residency, count: u64) -> u64 {
    count.wrapping_mul(1_000_000) / info.frequency
}

/// The probed counters and the memory counter's mapping.
#[derive(Copy, Clone, Debug, Default)]
struct State {
    counters: LpitCounters,
    /// `residency_info_mem.iomem_addr`: 0 when the mapping failed.
    mem_virt: u64,
}

static STATE: SharedRegistryLock<State> = SharedRegistryLock::new(State {
    counters: LpitCounters {
        mem: None,
        ffh: None,
    },
    mem_virt: 0,
});
static INIT_DONE: AtomicBool = AtomicBool::new(false);

/// Which residency files the probe found (`lpit_update_residency`'s
/// `sysfs_add_file_to_group` calls).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct LpitFiles {
    /// `low_power_idle_system_residency_us`: a mapped memory counter.
    pub system: bool,
    /// `low_power_idle_cpu_residency_us`: an FFH counter.
    pub cpu: bool,
}

/// Install `counters` (and map the memory counter): what [`init`] does
/// with the firmware's table, open for tests with a synthetic one.
/// Returns the files to publish.
///
/// # Safety
/// A memory counter's address must be device MMIO (or firmware memory)
/// that may be mapped and read; the firmware's LPIT is trusted for this
/// as Linux trusts it.
pub unsafe fn install(counters: LpitCounters) -> LpitFiles {
    let mut mem_virt = 0;
    if let Some(mem) = counters.mem {
        // `ioremap(info->gaddr.address, info->gaddr.bit_width / 8)`.
        // Address 0 is RAM, which Linux's `ioremap` refuses.
        let len = u64::from(mem.gaddr.bit_width / 8);
        if len != 0 && mem.gaddr.address != 0 {
            // SAFETY: caller assertion: the counter is firmware-described
            // MMIO, mapped uncached and only read.
            if let Ok(m) = unsafe {
                narf_memory::ioremap::ioremap(
                    mem.gaddr.address,
                    len,
                    narf_memory::ioremap::MmioAttrs::Device,
                )
            } {
                mem_virt = m.va();
            }
        }
    }
    *STATE.lock() = State { counters, mem_virt };
    LpitFiles {
        system: counters.mem.is_some() && mem_virt != 0,
        cpu: counters.ffh.is_some(),
    }
}

/// `acpi_init_lpit`: find the LPIT through the cached RSDP and install its
/// counters, once. Nothing on a machine without one (or off x86_64).
pub fn init() -> LpitFiles {
    if INIT_DONE.swap(true, Ordering::AcqRel) {
        let s = *STATE.lock();
        return LpitFiles {
            system: s.counters.mem.is_some() && s.mem_virt != 0,
            cpu: s.counters.ffh.is_some(),
        };
    }
    #[cfg(target_arch = "x86_64")]
    {
        let Some(table) = firmware_table() else {
            return LpitFiles::default();
        };
        // `mul_u32_u32(tsc_khz, 1000U)`.
        let tsc = narf_arch::x86_64::tsc::frequency_hz() / 1000 * 1000;
        let counters = parse(&table, tsc);
        // SAFETY: the counters come from the firmware's LPIT.
        unsafe { install(counters) }
    }
    #[cfg(not(target_arch = "x86_64"))]
    LpitFiles::default()
}

/// The firmware LPIT's bytes, if the XSDT lists one with a valid checksum
/// (ACPICA does not install a table that fails it).
#[cfg(target_arch = "x86_64")]
fn firmware_table() -> Option<alloc::vec::Vec<u8>> {
    let rsdp = crate::cached_rsdp()?;
    // SAFETY: the RSDP the crate validated and cached at boot; `parse_rsdp`
    // and `walk_xsdt` bound every read against the mapped window.
    let xsdt = unsafe { crate::parse_rsdp(rsdp) }.ok()?;
    let mut found: Option<(u64, usize)> = None;
    // SAFETY: as above.
    let _ = unsafe {
        crate::walk_xsdt(xsdt, |phys, hdr| {
            if &hdr.signature == b"LPIT" && found.is_none() {
                found = Some((phys, hdr.length as usize));
            }
        })
    };
    let (phys, len) = found?;
    if len < LPIT_HEADER_LEN {
        return None;
    }
    // SAFETY: `walk_xsdt` validated the child's header and its full
    // declared length against the mapped window before reporting it.
    let bytes = unsafe {
        core::slice::from_raw_parts(narf_memory::PhysAddr::new(phys).kernel_ptr::<u8>(), len)
    };
    (crate::checksum(bytes) == 0).then(|| bytes.to_vec())
}

/// `lpit_read_residency_counter_us(&counter, true)`: the system counter.
pub fn system_residency_us() -> Result<u64, LpitError> {
    let s = *STATE.lock();
    let Some(info) = s.counters.mem.filter(|_| s.mem_virt != 0) else {
        return Err(LpitError::NoData);
    };
    let va = s.mem_virt;
    // acpi_os_read_iomem: one access of the counter's width.
    // SAFETY: `va` is the live uncached mapping [`install`] made of the
    // counter's `bit_width / 8` bytes; each read stays inside it.
    let count = unsafe {
        match info.gaddr.bit_width {
            8 => u64::from(core::ptr::read_volatile(va as *const u8)),
            16 => u64::from(core::ptr::read_volatile(va as *const u16)),
            32 => u64::from(core::ptr::read_volatile(va as *const u32)),
            64 => core::ptr::read_volatile(va as *const u64),
            _ => return Err(LpitError::BadWidth),
        }
    };
    Ok(mem_us(&info, count))
}

/// `lpit_read_residency_counter_us(&counter, false)`: the CPU counter, read
/// on the calling CPU (`rdmsrq_safe`).
pub fn cpu_residency_us() -> Result<u64, LpitError> {
    let Some(info) = STATE.lock().counters.ffh else {
        return Err(LpitError::NoData);
    };
    #[cfg(target_arch = "x86_64")]
    {
        // `rdmsrq_safe(gaddr.address)`: the index is the low 32 bits.
        let raw = narf_arch::x86_64::msr::rdmsr_or_gp(info.gaddr.address as u32)
            .map_err(|_| LpitError::NoData)?;
        Ok(ffh_us(&info, raw))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = info;
        Err(LpitError::NoData)
    }
}

/// `lpit_read_residency_count_address`: the system counter's physical
/// address (`-EINVAL`, `None`, without one).
pub fn residency_count_address() -> Option<u64> {
    STATE
        .lock()
        .counters
        .mem
        .map(|r| r.gaddr.address)
        .filter(|&a| a != 0)
}

/// Put back the state a test replaced.
#[doc(hidden)]
pub fn __test_swap_state(counters: LpitCounters, mem_virt: u64) -> (LpitCounters, u64) {
    let mut s = STATE.lock();
    let old = (s.counters, s.mem_virt);
    *s = State { counters, mem_virt };
    old
}

#[cfg(feature = "kernel-test")]
#[path = "lpit_tests.rs"]
mod tests;

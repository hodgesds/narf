// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Intel EPT (Extended Page Tables) entry encoding — pure
//! encode/decode, no hardware walk and no VMCS access.
//!
//! Sources: Intel SDM Vol. 3C, Ch. 28 (VMX support for address
//! translation): Table 28-1..28-6 (EPT paging-structure entry
//! formats), Table 24-8 in older editions (EPTP format), and
//! Table 27-7 (exit qualification for EPT violations). EPT
//! entries are NOT x86 page-table entries: there is no present
//! bit — an entry with R=W=X=0 is "not present", and permission
//! is three independent bits rather than RW/US/NX.
//!
//! This slice is foundation only: nothing here installs an EPTP
//! in a VMCS or claims a guest can run. The generic table
//! builder lives in `super::slat`.

#![allow(dead_code)]

/// EPT memory types (SDM Table 28-6 / memory-type encoding):
/// only UC, WC, WT, WP, WB are defined; 2 and 3 are reserved.
pub mod mem_type {
    pub const UC: u8 = 0;
    pub const WC: u8 = 1;
    pub const WT: u8 = 4;
    pub const WP: u8 = 5;
    pub const WB: u8 = 6;
    pub const fn is_valid(v: u8) -> bool {
        matches!(v, UC | WC | WT | WP | WB)
    }
}

pub const EPT_READ: u64 = 1 << 0;
pub const EPT_WRITE: u64 = 1 << 1;
pub const EPT_EXEC: u64 = 1 << 2;
/// Leaf only: bits 5:3 EPT memory type.
pub const EPT_MEM_TYPE_SHIFT: u32 = 3;
/// Leaf only: ignore guest PAT, use EPT memory type as-is.
pub const EPT_IGNORE_PAT: u64 = 1 << 6;
/// PDPTE/PDE leaf: 1 GiB / 2 MiB page. Must be 0 in PML4E/PTE.
pub const EPT_LARGE_PAGE: u64 = 1 << 7;
/// Set by hardware when EPTP.A/D-enable is 1 and entry is used.
pub const EPT_ACCESSED: u64 = 1 << 8;
/// Leaf only, hardware-set on write when A/D enabled. In a
/// non-leaf entry bit 9 is ignored.
pub const EPT_DIRTY: u64 = 1 << 9;
/// Mode-based execute control: execute for user-mode linear
/// addresses (bit 2 then governs supervisor execute).
pub const EPT_EXEC_USER: u64 = 1 << 10;
/// Leaf only: suppress #VE for this page.
pub const EPT_SUPPRESS_VE: u64 = 1 << 63;

/// Physical-address field mask, bits 51:12. Bits above the
/// implemented MAXPHYADDR are reserved; callers must not set
/// address bits the CPU does not implement (EPT misconfiguration
/// exit). This foundation masks to the architectural field.
pub const EPT_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct EptEntry {
    pub raw: u64,
}

impl EptEntry {
    pub const NOT_PRESENT: Self = Self { raw: 0 };

    /// Non-leaf entry pointing at the next-level table.
    pub const fn table(next_table_phys: u64, read: bool, write: bool, exec: bool) -> Self {
        let mut raw = next_table_phys & EPT_ADDR_MASK;
        if read {
            raw |= EPT_READ;
        }
        if write {
            raw |= EPT_WRITE;
        }
        if exec {
            raw |= EPT_EXEC;
        }
        Self { raw }
    }

    /// Leaf entry mapping a 4 KiB page, or a large page when
    /// `large` is set (only legal at PDPTE/PDE level; the
    /// builder enforces level). `mem_type` must be one of
    /// `mem_type::*`; invalid values are encoded as-is so the
    /// caller-visible bug is not silently rewritten — validate
    /// with `mem_type::is_valid` before installing.
    pub const fn leaf(
        page_phys: u64,
        read: bool,
        write: bool,
        exec: bool,
        mem_type: u8,
        ignore_pat: bool,
        large: bool,
    ) -> Self {
        let mut raw = page_phys & EPT_ADDR_MASK;
        if read {
            raw |= EPT_READ;
        }
        if write {
            raw |= EPT_WRITE;
        }
        if exec {
            raw |= EPT_EXEC;
        }
        raw |= ((mem_type as u64) & 0x7) << EPT_MEM_TYPE_SHIFT;
        if ignore_pat {
            raw |= EPT_IGNORE_PAT;
        }
        if large {
            raw |= EPT_LARGE_PAGE;
        }
        Self { raw }
    }

    pub const fn read(self) -> bool {
        self.raw & EPT_READ != 0
    }
    pub const fn write(self) -> bool {
        self.raw & EPT_WRITE != 0
    }
    pub const fn exec(self) -> bool {
        self.raw & EPT_EXEC != 0
    }
    /// EPT "present" is R|W|X != 0 (SDM §28.2.3). Note W-only or
    /// X-only entries are present but may be misconfigurations
    /// depending on CPU capability bits; not policed here.
    pub const fn is_present(self) -> bool {
        self.raw & (EPT_READ | EPT_WRITE | EPT_EXEC) != 0
    }
    pub const fn is_large(self) -> bool {
        self.raw & EPT_LARGE_PAGE != 0
    }
    pub const fn mem_type(self) -> u8 {
        ((self.raw >> EPT_MEM_TYPE_SHIFT) & 0x7) as u8
    }
    pub const fn ignore_pat(self) -> bool {
        self.raw & EPT_IGNORE_PAT != 0
    }
    pub const fn accessed(self) -> bool {
        self.raw & EPT_ACCESSED != 0
    }
    pub const fn dirty(self) -> bool {
        self.raw & EPT_DIRTY != 0
    }
    pub const fn phys(self) -> u64 {
        self.raw & EPT_ADDR_MASK
    }
}

/// EPTP (VMCS EPT-pointer field) construction, SDM EPTP format:
/// bits 2:0 paging-structure memory type (0=UC, 6=WB; others
/// reserved), bits 5:3 page-walk length minus one (3 = 4-level,
/// 4 = 5-level), bit 6 accessed/dirty enable, bit 7 supervisor
/// shadow-stack access-rights enforcement, bits N-1:12 root
/// table physical address. Bits 11:8 and above MAXPHYADDR are
/// reserved-zero.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Eptp {
    pub root_phys: u64,
    pub mem_type: u8,
    /// Actual walk length in levels (4 or 5), not the encoded
    /// minus-one value.
    pub walk_length: u8,
    pub accessed_dirty_enable: bool,
    pub shadow_stack_enforce: bool,
}

impl Eptp {
    pub const fn encode(self) -> u64 {
        let mut raw = self.root_phys & EPT_ADDR_MASK;
        raw |= (self.mem_type as u64) & 0x7;
        raw |= (((self.walk_length as u64).wrapping_sub(1)) & 0x7) << 3;
        if self.accessed_dirty_enable {
            raw |= 1 << 6;
        }
        if self.shadow_stack_enforce {
            raw |= 1 << 7;
        }
        raw
    }

    pub const fn decode(raw: u64) -> Self {
        Self {
            root_phys: raw & EPT_ADDR_MASK,
            mem_type: (raw & 0x7) as u8,
            walk_length: (((raw >> 3) & 0x7) as u8).wrapping_add(1),
            accessed_dirty_enable: raw & (1 << 6) != 0,
            shadow_stack_enforce: raw & (1 << 7) != 0,
        }
    }

    /// Architectural sanity for the common case: WB paging
    /// structures, 4- or 5-level walk, page-aligned root.
    pub const fn is_well_formed(self) -> bool {
        (self.mem_type == mem_type::UC || self.mem_type == mem_type::WB)
            && (self.walk_length == 4 || self.walk_length == 5)
            && self.root_phys & 0xFFF == 0
    }
}

/// Exit qualification for an EPT violation (VM-exit reason 48),
/// SDM Table 27-7. Bits 3:5 are the logical AND of the R/W/X
/// bits of every EPT entry used in the translation, and are
/// cleared if any entry was not present. Bit 6 is the AND of
/// the user-execute bits under mode-based execute control
/// (reserved-zero otherwise). Bit 8 is meaningful only when
/// bit 7 is set; bits 9:11 describe the guest linear address
/// (user-mode / readable-writable / execute-disable page) and
/// are valid only when bit 7 is set.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct EptViolationQual {
    pub data_read: bool,
    pub data_write: bool,
    pub instr_fetch: bool,
    pub ept_readable: bool,
    pub ept_writable: bool,
    pub ept_executable: bool,
    pub ept_executable_user: bool,
    pub guest_linear_valid: bool,
    pub caused_by_translation: bool,
    pub user_mode_linear: bool,
    pub readable_writable_page: bool,
    pub execute_disable_page: bool,
    /// Bit 12: NMI unblocking due to IRET (newer SDM revisions).
    pub nmi_unblocking: bool,
}

impl EptViolationQual {
    pub const fn decode(raw: u64) -> Self {
        Self {
            data_read: raw & (1u64 << 0) != 0,
            data_write: raw & (1u64 << 1) != 0,
            instr_fetch: raw & (1u64 << 2) != 0,
            ept_readable: raw & (1u64 << 3) != 0,
            ept_writable: raw & (1u64 << 4) != 0,
            ept_executable: raw & (1u64 << 5) != 0,
            ept_executable_user: raw & (1u64 << 6) != 0,
            guest_linear_valid: raw & (1u64 << 7) != 0,
            caused_by_translation: raw & (1u64 << 8) != 0,
            user_mode_linear: raw & (1u64 << 9) != 0,
            readable_writable_page: raw & (1u64 << 10) != 0,
            execute_disable_page: raw & (1u64 << 11) != 0,
            nmi_unblocking: raw & (1u64 << 12) != 0,
        }
    }
}

pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_ept_entry_encode() -> TestResult {
        let leaf = EptEntry::leaf(0x20_0000, true, true, false, mem_type::WB, true, false);
        // 0x200000 | R|W | (6<<3) | ignore-PAT(1<<6) = 0x200073.
        if leaf.raw != 0x20_0073 || !leaf.is_present() || leaf.exec() || leaf.is_large() {
            return TestResult::Fail("EPT leaf encoding mismatch");
        }
        if leaf.mem_type() != mem_type::WB || !leaf.ignore_pat() || leaf.phys() != 0x20_0000 {
            return TestResult::Fail("EPT leaf decode mismatch");
        }
        let large = EptEntry::leaf(0x4000_0000, true, false, true, mem_type::UC, false, true);
        if large.raw != 0x4000_0085 || !large.is_large() {
            return TestResult::Fail("EPT large leaf encoding mismatch");
        }
        if EptEntry::NOT_PRESENT.is_present() {
            return TestResult::Fail("EPT zero entry must be not-present");
        }
        let tbl = EptEntry::table(0x30_0000, true, true, true);
        if tbl.raw != 0x30_0007 {
            return TestResult::Fail("EPT table entry encoding mismatch");
        }
        TestResult::Pass
    }

    fn smoke_eptp_round_trip() -> TestResult {
        let eptp = Eptp {
            root_phys: 0x10_0000,
            mem_type: mem_type::WB,
            walk_length: 4,
            accessed_dirty_enable: true,
            shadow_stack_enforce: false,
        };
        // 0x100000 | WB(6) | (3<<3) | A/D(1<<6) = 0x10005E.
        if eptp.encode() != 0x10_005E || !eptp.is_well_formed() {
            return TestResult::Fail("EPTP encode mismatch");
        }
        if Eptp::decode(eptp.encode()) != eptp {
            return TestResult::Fail("EPTP round-trip mismatch");
        }
        let bad = Eptp {
            walk_length: 3,
            ..eptp
        };
        if bad.is_well_formed() {
            return TestResult::Fail("3-level EPTP must not be well-formed");
        }
        TestResult::Pass
    }

    fn smoke_ept_violation_decode() -> TestResult {
        // Write to a read+exec-only translation, linear valid,
        // caused by translation of a user RW page: bits
        // 1 | 3 | 5 | 7 | 8 | 9 | 10.
        let raw = (1 << 1) | (1 << 3) | (1 << 5) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10);
        let q = EptViolationQual::decode(raw);
        if !q.data_write
            || q.data_read
            || !q.ept_readable
            || q.ept_writable
            || !q.ept_executable
            || !q.guest_linear_valid
            || !q.caused_by_translation
            || !q.user_mode_linear
        {
            return TestResult::Fail("EPT violation qualification decode mismatch");
        }
        TestResult::Pass
    }

    kernel_test_in!("arch/ept", smoke_ept_entry_encode);
    kernel_test_in!("arch/ept", smoke_eptp_round_trip);
    kernel_test_in!("arch/ept", smoke_ept_violation_decode);
}

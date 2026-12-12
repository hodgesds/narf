// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AMD NPT (Nested Page Tables) entry encoding — pure
//! encode/decode, no hardware walk and no VMCB access.
//!
//! Sources: AMD64 Architecture Programmer's Manual Vol. 2
//! (24593), Ch. 5 (page translation) and §15.25 (nested
//! paging). Unlike EPT, NPT entries REUSE the regular x86-64
//! paging formats: PML4E/PDPTE/PDE/PTE bit positions are the
//! ordinary ones (P, R/W, U/S, PWT, PCD, A, D, PS, G, PAT, NX).
//! The differences are semantic, not structural:
//!
//! * The tables translate guest-physical to host-physical; the
//!   root is VMCB.N_CR3, and every guest access — including
//!   guest page-table walks — is checked against them.
//! * U/S must be 1 for guest accesses to be permitted at all
//!   (guest CPL is not the host privilege check); KVM sets U/S
//!   on every NPT entry. Clearing U/S is how GMET-style execute
//!   trapping distinguishes supervisor fetches, not a general
//!   protection mechanism here.
//! * There is no read bit: present implies readable. Write is
//!   R/W, execute is !NX (NX requires EFER.NXE in the host).
//! * A/D bits behave as in ordinary paging.
//!
//! Foundation only: nothing here programs VMCB.N_CR3 or claims
//! a guest can run. The generic builder is in `super::slat`.

#![allow(dead_code)]

pub const NPT_PRESENT: u64 = 1 << 0;
pub const NPT_WRITE: u64 = 1 << 1;
pub const NPT_USER: u64 = 1 << 2;
pub const NPT_PWT: u64 = 1 << 3;
pub const NPT_PCD: u64 = 1 << 4;
pub const NPT_ACCESSED: u64 = 1 << 5;
pub const NPT_DIRTY: u64 = 1 << 6;
/// PDE/PDPTE leaf: large page. In a 4 KiB PTE, bit 7 is PAT.
pub const NPT_LARGE_PAGE: u64 = 1 << 7;
pub const NPT_GLOBAL: u64 = 1 << 8;
/// PAT bit position in a large-page leaf (bit 7 is PS there).
pub const NPT_PAT_LARGE: u64 = 1 << 12;
pub const NPT_NX: u64 = 1 << 63;

/// Physical-address field, bits 51:12 (same field as ordinary
/// paging; bits above MAXPHYADDR are reserved).
pub const NPT_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NptEntry {
    pub raw: u64,
}

impl NptEntry {
    pub const NOT_PRESENT: Self = Self { raw: 0 };

    /// Non-leaf entry. U/S is always set (see module docs);
    /// write/execute are the AND-accumulated permissions, so a
    /// restrictive non-leaf entry restricts the whole subtree.
    pub const fn table(next_table_phys: u64, write: bool, exec: bool) -> Self {
        let mut raw = (next_table_phys & NPT_ADDR_MASK) | NPT_PRESENT | NPT_USER;
        if write {
            raw |= NPT_WRITE;
        }
        if !exec {
            raw |= NPT_NX;
        }
        Self { raw }
    }

    /// Leaf entry. `cache_bits` is a mask of NPT_PWT/NPT_PCD
    /// plus NPT_PAT_LARGE-requested-as-bit-7 semantics: pass
    /// `pat = true` and the encoder places PAT at bit 7 for a
    /// 4 KiB leaf or bit 12 for a large leaf, exactly as in
    /// ordinary paging. Present implies readable — there is no
    /// read-only-by-absence encoding; a no-access page is
    /// NOT_PRESENT and faults as not-present.
    pub const fn leaf(
        page_phys: u64,
        write: bool,
        exec: bool,
        cache_bits: u64,
        pat: bool,
        large: bool,
    ) -> Self {
        let mut raw = (page_phys & NPT_ADDR_MASK) | NPT_PRESENT | NPT_USER;
        raw |= cache_bits & (NPT_PWT | NPT_PCD);
        if write {
            raw |= NPT_WRITE;
        }
        if !exec {
            raw |= NPT_NX;
        }
        if large {
            raw |= NPT_LARGE_PAGE;
            if pat {
                raw |= NPT_PAT_LARGE;
            }
        } else if pat {
            raw |= 1 << 7;
        }
        Self { raw }
    }

    pub const fn is_present(self) -> bool {
        self.raw & NPT_PRESENT != 0
    }
    pub const fn write(self) -> bool {
        self.raw & NPT_WRITE != 0
    }
    pub const fn user(self) -> bool {
        self.raw & NPT_USER != 0
    }
    pub const fn exec(self) -> bool {
        self.raw & NPT_NX == 0
    }
    pub const fn is_large(self) -> bool {
        self.raw & NPT_LARGE_PAGE != 0
    }
    pub const fn accessed(self) -> bool {
        self.raw & NPT_ACCESSED != 0
    }
    pub const fn dirty(self) -> bool {
        self.raw & NPT_DIRTY != 0
    }
    pub const fn phys(self) -> u64 {
        self.raw & NPT_ADDR_MASK
    }
}

/// Nested page fault (#NPF, VMEXIT_NPF = 0x400) error code from
/// VMCB.EXITINFO1; EXITINFO2 carries the faulting guest-physical
/// address. APM Vol. 2 §15.25.6: the low bits mirror the #PF
/// error code (P, W/R, U/S, RSVD, I/D), bit 5 is the
/// protection-key violation bit, and AMD adds bit 32 (fault on
/// the final guest-physical address) and bit 33 (fault while
/// translating guest page tables). SNP-era bits 31/34/35/36
/// (RMP / encryption / page-size-mismatch / VMPL) are decoded
/// for completeness but nothing here acts on them.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct NpfErrorCode {
    /// Bit 0: protection violation (clear = not-present).
    pub present: bool,
    /// Bit 1: write access.
    pub write: bool,
    /// Bit 2: user-mode access.
    pub user: bool,
    /// Bit 3: reserved bit set in an NPT entry.
    pub reserved: bool,
    /// Bit 4: instruction fetch.
    pub instr_fetch: bool,
    /// Bit 5: protection-key violation.
    pub protection_key: bool,
    /// Bit 31: RMP violation (SEV-SNP).
    pub rmp: bool,
    /// Bit 32: fault translating the final GPA.
    pub guest_final: bool,
    /// Bit 33: fault translating guest page tables.
    pub guest_page_walk: bool,
    /// Bit 34: encryption bit mismatch (SEV).
    pub encryption: bool,
    /// Bit 35: page-size mismatch (SEV-SNP).
    pub size_mismatch: bool,
    /// Bit 36: VMPL violation (SEV-SNP).
    pub vmpl: bool,
}

impl NpfErrorCode {
    pub const fn decode(raw: u64) -> Self {
        Self {
            present: raw & (1u64 << 0) != 0,
            write: raw & (1u64 << 1) != 0,
            user: raw & (1u64 << 2) != 0,
            reserved: raw & (1u64 << 3) != 0,
            instr_fetch: raw & (1u64 << 4) != 0,
            protection_key: raw & (1u64 << 5) != 0,
            rmp: raw & (1u64 << 31) != 0,
            guest_final: raw & (1u64 << 32) != 0,
            guest_page_walk: raw & (1u64 << 33) != 0,
            encryption: raw & (1u64 << 34) != 0,
            size_mismatch: raw & (1u64 << 35) != 0,
            vmpl: raw & (1u64 << 36) != 0,
        }
    }
}

pub mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_npt_entry_encode() -> TestResult {
        // RWX 4 KiB leaf: P|RW|US = 0x7, no NX.
        let leaf = NptEntry::leaf(0x20_0000, true, true, 0, false, false);
        if leaf.raw != 0x20_0007 || !leaf.is_present() || !leaf.exec() || leaf.is_large() {
            return TestResult::Fail("NPT leaf encoding mismatch");
        }
        // RO + NX + PAT 4 KiB leaf: P|US|PAT(1<<7)|NX.
        let ro = NptEntry::leaf(0x20_0000, false, false, 0, true, false);
        if ro.raw != (0x20_0000 | 0x85 | NPT_NX) || ro.write() || ro.exec() {
            return TestResult::Fail("NPT RO/NX/PAT leaf mismatch");
        }
        // Large leaf: PAT moves to bit 12, PS at bit 7.
        let large = NptEntry::leaf(0x4000_0000, true, true, NPT_PCD, true, true);
        if large.raw != (0x4000_0000 | 0x17 | NPT_LARGE_PAGE | NPT_PAT_LARGE) {
            return TestResult::Fail("NPT large leaf encoding mismatch");
        }
        if NptEntry::NOT_PRESENT.is_present() {
            return TestResult::Fail("NPT zero entry must be not-present");
        }
        TestResult::Pass
    }

    fn smoke_npf_decode() -> TestResult {
        // Not-present write during guest page walk: W(1) | U(2)
        // | guest-page(33). The kvm-unit-tests svm_npt case
        // observes EXITINFO1 = 0x2_0000_0007 for a present RW
        // user walk fault; check both shapes.
        let q = NpfErrorCode::decode((1 << 1) | (1 << 2) | (1u64 << 33));
        if q.present || !q.write || !q.user || !q.guest_page_walk || q.guest_final {
            return TestResult::Fail("NPF decode mismatch (walk fault)");
        }
        let q2 = NpfErrorCode::decode(0x2_0000_0007);
        if !q2.present || !q2.write || !q2.user || !q2.guest_page_walk {
            return TestResult::Fail("NPF decode mismatch (0x200000007)");
        }
        TestResult::Pass
    }

    kernel_test_in!("arch/npt", smoke_npt_entry_encode);
    kernel_test_in!("arch/npt", smoke_npf_decode);
}

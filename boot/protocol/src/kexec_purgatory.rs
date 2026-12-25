// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Purgatory image construction for kexec execute (#4274).
//!
//! Linux's purgatory (`arch/x86/purgatory/purgatory.c`) is a
//! freestanding blob that copies each staged segment to its
//! destination after the loader has parked APs and quiesced
//! devices, then jumps to the new kernel's entry with `%rsi`
//! naming the zero page. NARF's purgatory is generated here as
//! position-independent x86_64 machine code plus its copy list,
//! in one page the loader owns: no stack, no calls, interrupts
//! masked by the execute path before entry, and every address
//! an identity physical address under the page tables
//! [`build_identity_tables`] installs (the loader's own tables
//! identity-map only the low 1 GiB, NX outside the kernel
//! image, so purgatory cannot run under them).
//!
//! The copy list lives after the code in the same page. Each
//! entry is `(src, dst, len)`; the builder refuses a list that
//! does not fit, a zero-length entry, an entry whose source
//! overlaps a later entry's destination (the copy would
//! overwrite a source not yet read — staging placement is
//! responsible for keeping sources clear of every destination,
//! and this is the last check before the point of no return),
//! and any address at or above the identity window.

use crate::Error;

/// Identity window the purgatory tables cover: PML4[0] with
/// 512 1-GiB leaves.
pub const IDENTITY_LIMIT: u64 = 512 << 30;

/// One staging copy purgatory performs, in list order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CopyEntry {
    pub src: u64,
    pub dst: u64,
    pub len: u64,
}

/// Copy-list capacity of one purgatory page (code + list).
pub const MAX_COPY_ENTRIES: usize = 96;

/// Offset of the copy list inside the purgatory page.
pub const COPY_LIST_OFFSET: usize = 512;
/// Bytes per copy-list entry (`src`, `dst`, `len` as u64s).
pub const COPY_ENTRY_SIZE: usize = 24;

fn overlaps(a: u64, a_len: u64, b: u64, b_len: u64) -> bool {
    a < b + b_len && b < a + a_len
}

/// Validate a copy list against the purgatory contract.
pub fn validate_copy_list(entries: &[CopyEntry]) -> Result<(), Error> {
    if entries.is_empty() || entries.len() > MAX_COPY_ENTRIES {
        return Err(Error::InvalidSegment);
    }
    for (i, e) in entries.iter().enumerate() {
        if e.len == 0
            || e.src
                .checked_add(e.len)
                .is_none_or(|end| end > IDENTITY_LIMIT)
            || e.dst
                .checked_add(e.len)
                .is_none_or(|end| end > IDENTITY_LIMIT)
        {
            return Err(Error::InvalidSegment);
        }
        // A destination may overwrite the loader, but never a
        // staging source that a later (or this) copy still
        // reads. Same-entry src == dst is an in-place segment
        // (initramfs staged at its final address): `rep movsb`
        // forward over itself is exact.
        for later in &entries[i..] {
            if later.src == e.dst && later.len == e.len && core::ptr::eq(later, e) {
                continue;
            }
            if overlaps(e.dst, e.len, later.src, later.len) {
                return Err(Error::Overlap);
            }
        }
    }
    Ok(())
}

/// Build the purgatory page at physical `page_phys` (the code
/// is position-independent; the address only names the copy
/// list it reads). On entry the CPU is in long mode with
/// interrupts masked and the identity tables live; purgatory
/// copies every entry, loads `%rsi` with `zero_page`, zeroes
/// `%rbp`/`%rbx`/`%rdi` (the bzImage 64-bit entry contract:
/// `code32_start + 0x200`, `%rsi` = boot_params), and jumps to
/// `entry`. It never returns.
pub fn build_purgatory(
    page: &mut [u8],
    page_phys: u64,
    entry: u64,
    zero_page: u64,
    entries: &[CopyEntry],
) -> Result<usize, Error> {
    if page.len() != crate::PAGE_SIZE as usize
        || page_phys % crate::PAGE_SIZE != 0
        || page_phys >= IDENTITY_LIMIT
        || entry == 0
        || entry >= IDENTITY_LIMIT
        || zero_page % crate::PAGE_SIZE != 0
        || zero_page >= IDENTITY_LIMIT
    {
        return Err(Error::InvalidSegment);
    }
    validate_copy_list(entries)?;
    // Purgatory itself must survive its own copies.
    for e in entries {
        if overlaps(e.dst, e.len, page_phys, crate::PAGE_SIZE)
            || (zero_page != 0 && overlaps(e.dst, e.len, zero_page, crate::PAGE_SIZE))
        {
            return Err(Error::Overlap);
        }
    }
    page.fill(0);
    let list_phys = page_phys + COPY_LIST_OFFSET as u64;
    let mut code: [u8; COPY_LIST_OFFSET] = [0; COPY_LIST_OFFSET];
    let mut n = 0usize;
    macro_rules! emit {
        ($bytes:expr) => {{
            let bytes: &[u8] = $bytes;
            code[n..n + bytes.len()].copy_from_slice(bytes);
            n += bytes.len();
        }};
    }
    emit!(&[0xFA]); // cli
    emit!(&[0xFC]); // cld
    emit!(&[0x48, 0xBB]); // mov rbx, list_phys
    emit!(&list_phys.to_le_bytes());
    emit!(&[0x41, 0xB8]); // mov r8d, count
    emit!(&(entries.len() as u32).to_le_bytes());
    // loop:
    let loop_at = n;
    emit!(&[0x45, 0x85, 0xC0]); // test r8d, r8d
    emit!(&[0x74, 0x00]); // jz done (patched below)
    let jz_at = n - 1;
    emit!(&[0x48, 0x8B, 0x33]); // mov rsi, [rbx]
    emit!(&[0x48, 0x8B, 0x7B, 0x08]); // mov rdi, [rbx+8]
    emit!(&[0x48, 0x8B, 0x4B, 0x10]); // mov rcx, [rbx+16]
    emit!(&[0xF3, 0xA4]); // rep movsb
    emit!(&[0x48, 0x83, 0xC3, 0x18]); // add rbx, 24
    emit!(&[0x41, 0xFF, 0xC8]); // dec r8d
    emit!(&[0xEB, 0x00]); // jmp loop (patched below)
    let back = (loop_at as i32) - (n as i32);
    code[n - 1] = back as i8 as u8;
    code[jz_at] = (n - (jz_at + 1)) as u8;
    // done:
    emit!(&[0x48, 0xBE]); // mov rsi, zero_page
    emit!(&zero_page.to_le_bytes());
    emit!(&[0x31, 0xED]); // xor ebp, ebp
    emit!(&[0x31, 0xDB]); // xor ebx, ebx
    emit!(&[0x31, 0xFF]); // xor edi, edi
    emit!(&[0x48, 0xB8]); // mov rax, entry
    emit!(&entry.to_le_bytes());
    emit!(&[0xFF, 0xE0]); // jmp rax
    page[..n].copy_from_slice(&code[..n]);
    for (i, e) in entries.iter().enumerate() {
        let at = COPY_LIST_OFFSET + i * COPY_ENTRY_SIZE;
        page[at..at + 8].copy_from_slice(&e.src.to_le_bytes());
        page[at + 8..at + 16].copy_from_slice(&e.dst.to_le_bytes());
        page[at + 16..at + 24].copy_from_slice(&e.len.to_le_bytes());
    }
    Ok(n)
}

/// Build purgatory's page tables: `pml4` and `pdpt` are the
/// physical addresses of two owned pages; the tables are
/// written through `write(phys, bytes)`. PML4[0] points at the
/// PDPT; every PDPT entry is a 1-GiB leaf (present, writable,
/// executable) identity-mapping `[0, IDENTITY_LIMIT)`. The
/// execute path loads `pml4` into CR3 and jumps to purgatory
/// in one asm sequence, so no loader virtual address is ever
/// dereferenced under these tables.
pub fn build_identity_tables(
    pml4: u64,
    pdpt: u64,
    write: &mut dyn FnMut(u64, &[u8]),
) -> Result<(), Error> {
    if pml4 % crate::PAGE_SIZE != 0
        || pdpt % crate::PAGE_SIZE != 0
        || pml4 >= IDENTITY_LIMIT
        || pdpt >= IDENTITY_LIMIT
        || pml4 == pdpt
    {
        return Err(Error::InvalidSegment);
    }
    let mut page = [0u8; 4096];
    // PML4[0]: present + writable, pointing at the PDPT.
    page[0..8].copy_from_slice(&(pdpt | 0x3).to_le_bytes());
    write(pml4, &page);
    page.fill(0);
    for i in 0..512u64 {
        // 1-GiB leaf: present + writable + page-size, NX clear
        // so purgatory and the new kernel's entry execute at
        // their identity addresses.
        let entry = (i << 30) | 0x83;
        let at = (i * 8) as usize;
        page[at..at + 8].copy_from_slice(&entry.to_le_bytes());
    }
    write(pdpt, &page);
    Ok(())
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    fn entries() -> [CopyEntry; 2] {
        [
            CopyEntry {
                src: 0x4000_0000,
                dst: 0x1000_0000,
                len: 0x20_0000,
            },
            CopyEntry {
                src: 0x5000_0000,
                dst: 0x5000_0000,
                len: 0x10_0000,
            },
        ]
    }

    #[test]
    fn purgatory_page_carries_code_and_list() {
        let mut page = [0xA5u8; 4096];
        let code_len =
            build_purgatory(&mut page, 0x6000_0000, 0x1000_0200, 0x6000_1000, &entries()).unwrap();
        assert!(code_len <= COPY_LIST_OFFSET);
        assert_eq!(page[0], 0xFA); // cli
        assert_eq!(page[1], 0xFC); // cld
                                   // Copy list round-trips.
        let at = COPY_LIST_OFFSET;
        assert_eq!(
            u64::from_le_bytes(page[at..at + 8].try_into().unwrap()),
            0x4000_0000
        );
        assert_eq!(
            u64::from_le_bytes(page[at + 24 + 8..at + 24 + 16].try_into().unwrap()),
            0x5000_0000
        );
        // Entry immediate is in the code.
        assert!(page[..code_len]
            .windows(8)
            .any(|w| w == 0x1000_0200u64.to_le_bytes()));
    }

    #[test]
    fn copy_list_refuses_source_overwrite_and_overflow() {
        // Destination overwrites a later source.
        let bad = [
            CopyEntry {
                src: 0x4000_0000,
                dst: 0x5000_0000,
                len: 0x1000,
            },
            CopyEntry {
                src: 0x5000_0000,
                dst: 0x1000_0000,
                len: 0x1000,
            },
        ];
        assert_eq!(validate_copy_list(&bad), Err(Error::Overlap));
        // Past the identity window.
        let bad = [CopyEntry {
            src: IDENTITY_LIMIT - 0x1000,
            dst: 0x1000_0000,
            len: 0x2000,
        }];
        assert!(validate_copy_list(&bad).is_err());
        assert!(validate_copy_list(&[]).is_err());
        // Purgatory page inside a destination.
        let mut page = [0u8; 4096];
        assert!(build_purgatory(&mut page, 0x1000_0000, 0x1000_0200, 0, &entries()).is_err());
    }

    #[test]
    fn identity_tables_cover_window_executable() {
        let mut written: Vec<(u64, Vec<u8>)> = Vec::new();
        build_identity_tables(0x7000_0000, 0x7000_1000, &mut |phys, bytes| {
            written.push((phys, bytes.to_vec()));
        })
        .unwrap();
        assert_eq!(written.len(), 2);
        assert_eq!(
            u64::from_le_bytes(written[0].1[0..8].try_into().unwrap()),
            0x7000_1000 | 0x3
        );
        for i in [0usize, 1, 511] {
            let entry = u64::from_le_bytes(written[1].1[i * 8..i * 8 + 8].try_into().unwrap());
            assert_eq!(entry, ((i as u64) << 30) | 0x83);
            assert_eq!(entry & (1 << 63), 0, "NX must be clear");
        }
        assert!(build_identity_tables(0x1001, 0x2000, &mut |_, _| {}).is_err());
    }
}

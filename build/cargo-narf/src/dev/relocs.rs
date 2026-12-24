// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel relocation-table extraction for KASLR.
//!
//! The kernel is linked at a fixed virtual address with
//! `relocation-model=static`, so its absolute addresses are baked in. To slide
//! the image at boot we keep the linker's relocation records (`--emit-relocs`)
//! and recover them here, exactly as Linux does with `arch/x86/tools/relocs.c`
//! — and for the same reason it does not simply build PIC: the 32-bit entry in
//! `boot.S` needs absolute `R_X86_64_32` relocations that a PIC link rejects.
//!
//! ## What gets slid, and what must not
//!
//! Only relocations whose target section lives in the kernel half move. The
//! first LOAD segment is the identity-mapped boot stub at `0x100_0000`: its
//! absolute references are physical addresses that the kernel-half slide does
//! not affect, and adding the delta to them would corrupt the entry path.
//! Selection is therefore by `sh_addr`, not by section name.
//!
//! ## Why two lists
//!
//! `R_X86_64_64` patches a full 64-bit word. `R_X86_64_32S` patches a 32-bit
//! sign-extended field — what `code-model=kernel` emits — which can only
//! address the top 2 GiB. That is the hard cap on how far the image may slide,
//! and the apply pass has to know which width it is writing.

use anyhow::{bail, Context, Result};
use std::path::Path;

/// `SHT_RELA`.
const SHT_RELA: u32 = 4;
/// `SHT_REL`. x86_64 NARF currently has only RELA sections, but a direct-GRUB
/// artifact must reject either linker relocation encoding.
const SHT_REL: u32 = 9;
/// `SHF_ALLOC` — the section is part of the loaded image.
const SHF_ALLOC: u64 = 0x2;

const R_X86_64_64: u32 = 1;
const R_X86_64_32: u32 = 10;
const R_X86_64_32S: u32 = 11;
const R_X86_64_PC32: u32 = 2;
const R_X86_64_PLT32: u32 = 4;

/// `R_AARCH64_ABS64` — a full 64-bit word. The only aarch64 class a slide has
/// to touch: under `code-model=small` every other absolute reference is an
/// ADRP+ADD pair, and those are PC-relative, so field and target move together.
const R_AARCH64_ABS64: u32 = 257;
/// `R_AARCH64_ABS32` — cannot hold a kernel-half address at all, so one
/// encoding a value that moves is refused rather than truncated.
const R_AARCH64_ABS32: u32 = 258;
/// Branch relocations. Slide-invariant within one half; across halves they mean
/// LLD inserted a thunk, which this table cannot see — refused, see below.
const R_AARCH64_JUMP26: u32 = 282;
const R_AARCH64_CALL26: u32 = 283;

/// `e_machine` values, for picking the kernel-half base out of a linked image
/// instead of being told which arch it is.
const EM_X86_64: u16 = 0x3E;
const EM_AARCH64: u16 = 0xB7;

/// Kernel-half base. Sections at or above this slide; the boot stub below it,
/// linked at `KERNEL_LOAD_BASE` so it can run before the MMU, does not.
pub const KERNEL_VIRT_BASE: u64 = 0xFFFF_FFFF_8000_0000;
/// aarch64's kernel IMAGE offset — `KIMAGE_VOFFSET` in
/// `build/linker/aarch64.ld`, NOT its `KERNEL_VIRT_BASE`.
///
/// What this constant has to be is the base the image is linked against, since
/// it decides both which fields move and what the encoded offsets are relative
/// to. On aarch64 those differ: `KERNEL_VIRT_BASE` is the linear map of RAM and
/// the image sits below it at its own offset, so using the linear base here
/// classified every single image site as belonging to the boot stub —
/// `0 abs64 ... 606237 low left alone` — and the slide was applied to the page
/// tables while no absolute address was patched.
pub const KIMAGE_VOFFSET_AARCH64: u64 = 0xFFFF_FF7F_8000_0000;

/// Relocation sites to patch, split by the width of the field each one writes.
#[derive(Debug, Default)]
pub struct RelocTable {
    /// Virtual addresses of 64-bit absolute fields.
    pub abs64: Vec<u64>,
    /// Virtual addresses of 32-bit sign-extended absolute fields.
    pub abs32s: Vec<u64>,
    /// 32-bit PC-relative fields whose TARGET moves but whose own location
    /// does not — the identity-mapped boot stub referring into the kernel
    /// half. The displacement has to grow by the same delta.
    ///
    /// These are easy to miss: a PC-relative relocation is slide-invariant
    /// only when source and target move together. `boot.S`'s
    /// `call _start_rust` is one of them, and it reaches the kernel half only
    /// by 64-bit wraparound of a truncated `rel32`, so getting it wrong sends
    /// the first call into nothing.
    pub pcrel32_into_kernel: Vec<u64>,
    /// 64-bit absolute fields in the LOW half encoding a kernel-half value.
    ///
    /// aarch64's boot stub reaches the kernel half through literal pools
    /// (`ldr x16, =_start_rust`), so the field sits at a physical address while
    /// the value it holds slides. Stored as physical addresses, like
    /// [`Self::pcrel32_into_kernel`].
    ///
    /// x86_64 has none: its boot stub is 32-bit code using `R_X86_64_32` and
    /// PC32. `extract` refuses a nonzero count there rather than emit a list
    /// the apply pass would ignore.
    pub abs64_low: Vec<u64>,
    /// Kernel-half base this table's offsets are relative to — which arch's,
    /// decided by the image's `e_machine`.
    pub base: u64,
}

impl RelocTable {
    pub fn total(&self) -> usize {
        self.abs64.len() + self.abs32s.len() + self.pcrel32_into_kernel.len() + self.abs64_low.len()
    }

    /// Encoded size in bytes: a header plus one `u32` per site.
    ///
    /// Kernel-half offsets are stored relative to [`KERNEL_VIRT_BASE`]; the
    /// cross-half entries are physical/identity addresses below 4 GiB and are
    /// stored as-is. Either way four bytes is enough.
    pub fn encoded_len(&self) -> usize {
        20 + self.total() * 4
    }

    /// Encode for the boot-time apply pass. Little-endian throughout, as the
    /// only consumers are x86_64 and aarch64.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(&RELOC_MAGIC.to_le_bytes());
        out.extend_from_slice(&(self.abs64.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.abs32s.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.pcrel32_into_kernel.len() as u32).to_le_bytes());
        // Was reserved. x86_64's apply pass reads the three counts above and
        // never this word, so giving it a meaning is backwards compatible.
        out.extend_from_slice(&(self.abs64_low.len() as u32).to_le_bytes());
        for list in [&self.abs64, &self.abs32s] {
            for va in list {
                out.extend_from_slice(&((va - self.base) as u32).to_le_bytes());
            }
        }
        // Already physical: the boot stub runs at its load address.
        for pa in &self.pcrel32_into_kernel {
            out.extend_from_slice(&(*pa as u32).to_le_bytes());
        }
        for pa in &self.abs64_low {
            out.extend_from_slice(&(*pa as u32).to_le_bytes());
        }
        out
    }
}

/// Header magic, so the apply pass can refuse a table that was never filled in
/// rather than sliding by garbage.
pub const RELOC_MAGIC: u32 = 0x4B41_534C; // "KASL"

/// Refuse an ELF that still exposes ordinary linker relocation sections.
///
/// NARF's loadable `.kaslr_relocs` section is deliberately *not* an ELF REL or
/// RELA section: `cargo narf build relocs --patch` has already materialized the compact
/// table consumed by the early boot stub. GRUB's Multiboot2 ELF loader rejects
/// ELFs carrying the original linker REL/RELA sections, even when they are not
/// loadable, so the direct-GRUB compatibility artifact removes them only after
/// that compact table is patched.
pub fn assert_no_linker_relocation_sections(elf_path: &Path) -> Result<()> {
    let bytes = std::fs::read(elf_path)
        .with_context(|| format!("reading direct-GRUB ELF {}", elf_path.display()))?;
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[4] != 2 {
        bail!("{} is not an ELF64 image", elf_path.display());
    }

    let shoff = u64_at(&bytes, 0x28) as usize;
    let shentsize = u16_at(&bytes, 0x3A) as usize;
    let shnum = u16_at(&bytes, 0x3C) as usize;
    let table_end = shoff.saturating_add(shnum.saturating_mul(shentsize));
    if shoff == 0 || shentsize < 64 || table_end > bytes.len() {
        bail!(
            "{} has an invalid section-header table while validating the direct-GRUB artifact",
            elf_path.display()
        );
    }

    let remaining = (0..shnum)
        .filter(|index| {
            let section = shoff + index * shentsize;
            matches!(u32_at(&bytes, section + 0x04), SHT_RELA | SHT_REL)
        })
        .count();
    if remaining != 0 {
        bail!(
            "{} still has {remaining} ELF linker relocation section(s); refusing a GRUB artifact",
            elf_path.display()
        );
    }
    Ok(())
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn u64_at(b: &[u8], off: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(v)
}

/// Parse a linked kernel ELF and collect every relocation the slide must
/// patch.
pub fn extract(elf_path: &Path) -> Result<RelocTable> {
    let bytes = std::fs::read(elf_path)
        .with_context(|| format!("reading kernel ELF {}", elf_path.display()))?;
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" || bytes[4] != 2 {
        bail!("{} is not an ELF64 image", elf_path.display());
    }

    // The image says which arch it is; nothing has to pass it in, and a
    // mismatch between the caller's idea and the file's is impossible.
    let e_machine = u16_at(&bytes, 0x12);
    let base = match e_machine {
        EM_X86_64 => KERNEL_VIRT_BASE,
        EM_AARCH64 => KIMAGE_VOFFSET_AARCH64,
        other => bail!("unsupported e_machine {other:#x} for a KASLR relocation table"),
    };

    let shoff = u64_at(&bytes, 0x28) as usize;
    let shentsize = u16_at(&bytes, 0x3A) as usize;
    let shnum = u16_at(&bytes, 0x3C) as usize;
    if shoff == 0 || shnum == 0 {
        bail!("{} has no section headers", elf_path.display());
    }
    // Validate the table fits before indexing into it. Without this a short
    // read panics inside `u64_at` with a slice-index message naming neither the
    // file nor the cause — which is what happened when this ran against an ELF
    // the linker was still writing: the header already carried the final
    // `e_shoff`, so it pointed past the truncated end.
    let table_end = shoff.saturating_add(shnum.saturating_mul(shentsize));
    if shentsize < 64 || table_end > bytes.len() {
        bail!(
            "{}: section header table ({shnum} x {shentsize} at {shoff}) runs past the \
             end of a {} byte file — a truncated or concurrently-written image",
            elf_path.display(),
            bytes.len()
        );
    }

    // Image VA extent, so `value_moves` can ask whether a value points INTO the
    // image rather than merely at-or-above its base. See the use site.
    let mut img_lo = u64::MAX;
    let mut img_hi = 0u64;
    for i in 0..shnum {
        let sh = shoff + i * shentsize;
        let flags = u64_at(&bytes, sh + 0x08);
        let addr = u64_at(&bytes, sh + 0x10);
        let size = u64_at(&bytes, sh + 0x20);
        if flags & SHF_ALLOC != 0 && addr >= base {
            img_lo = img_lo.min(addr);
            img_hi = img_hi.max(addr + size);
        }
    }
    if img_lo >= img_hi {
        bail!("no kernel-half sections found; cannot bound the image extent");
    }

    // (sh_addr, sh_flags) per section, for deciding whether a relocation's
    // target moves with the kernel half.
    let mut sections = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let sh = shoff + i * shentsize;
        sections.push((
            u32_at(&bytes, sh + 0x04), // sh_type
            u64_at(&bytes, sh + 0x08), // sh_flags
            u64_at(&bytes, sh + 0x10), // sh_addr
            u64_at(&bytes, sh + 0x18), // sh_offset
            u64_at(&bytes, sh + 0x20), // sh_size
            u32_at(&bytes, sh + 0x28), // sh_link
            u32_at(&bytes, sh + 0x2C), // sh_info
            u64_at(&bytes, sh + 0x38), // sh_entsize
        ));
    }

    // Symbol values, for resolving what each relocation POINTS AT. A
    // relocation's own section decides whether the patched field moves; the
    // symbol decides whether the value being encoded moves. Both matter, and
    // they differ exactly where the boot stub reaches into the kernel half.
    let symtab = symbol_values(&bytes, &sections)?;

    let mut table = RelocTable::default();
    let mut skipped_low = 0usize;
    // Kernel-half absolute fields deliberately left unpatched because the
    // value they encode does not move (a physical address or a constant).
    // Counted separately: a site that is neither patched nor reported is
    // indistinguishable from one the parser never saw.
    let mut skipped_static = 0usize;

    for &(sh_type, _, _, sh_offset, sh_size, sh_link, sh_info, sh_entsize) in &sections {
        if sh_type != SHT_RELA {
            continue;
        }
        let target = match sections.get(sh_info as usize) {
            Some(t) => t,
            None => continue,
        };
        let (_, t_flags, t_addr, _, _, _, _, _) = *target;
        // Debug and other non-allocated sections never reach memory.
        if t_flags & SHF_ALLOC == 0 {
            continue;
        }
        let field_moves = t_addr >= base;

        let entsize = if sh_entsize == 0 {
            24
        } else {
            sh_entsize as usize
        };
        let count = (sh_size as usize) / entsize;
        for i in 0..count {
            let rela = sh_offset as usize + i * entsize;
            if rela + 24 > bytes.len() {
                bail!("relocation entry runs past the end of the file");
            }
            let r_offset = u64_at(&bytes, rela);
            let r_info = u64_at(&bytes, rela + 8);
            let r_type = (r_info & 0xFFFF_FFFF) as u32;
            let r_sym = (r_info >> 32) as usize;
            let addend = u64_at(&bytes, rela + 16);

            // Where the encoded value points. `sh_link` names the symbol table
            // this relocation section indexes.
            let sym_value = symtab.get(&(sh_link, r_sym)).copied().unwrap_or(0);
            // In the image, not merely at-or-above its base. A linker symbol
            // can hold a value above the image and not be an image address at
            // all: aarch64's `KERNEL_VIRT_BASE` is the RAM linear map, which
            // sits ABOVE the image. Treating it as moving adds the slide to a
            // base that must not move — the mirror of the `__kernel_start` /
            // `__kernel_end` case below, where a physical-valued symbol sits
            // BELOW the image and must not move either. Bounding by the extent
            // covers both directions.
            let in_image = |v: u64| v >= img_lo && v < img_hi;
            let value_moves = in_image(sym_value.wrapping_add(addend)) || in_image(sym_value);

            if e_machine == EM_AARCH64 {
                match (r_type, field_moves, value_moves) {
                    // The only class a slide has to touch. Under
                    // `code-model=small` every other absolute reference is an
                    // ADRP+ADD pair: PC-relative, so field and target move
                    // together and the encoding is unchanged.
                    (R_AARCH64_ABS64, true, true) => table.abs64.push(r_offset),
                    // The boot stub's literal pools — `ldr x16, =_start_rust`.
                    // The field is at a physical address in `.boot`; the value
                    // it holds is in the kernel half and slides.
                    (R_AARCH64_ABS64, false, true) => table.abs64_low.push(r_offset),
                    // 32 bits cannot hold a kernel-half address. Refuse rather
                    // than truncate.
                    (R_AARCH64_ABS32, _, true) => bail!(
                        "R_AARCH64_ABS32 at {r_offset:#x} encodes a kernel-half value; \
                         a slide cannot patch it safely"
                    ),
                    // A branch out of the low half into the kernel half is
                    // ~512 GiB, far outside CALL26/JUMP26 range, so LLD
                    // silently inserts a range-extension thunk:
                    //
                    //     ldr x16, [pc+8] ; br x16 ; .quad <far target>
                    //
                    // That `.quad` holds a kernel-half address and carries NO
                    // relocation record — LLD resolves it at link time, so
                    // `--emit-relocs` reports nothing and this table cannot
                    // see it. Under a slide the branch would still reach the
                    // thunk and the thunk would jump to the unslid address.
                    //
                    // `boot.S` avoids it by calling indirectly through a
                    // literal (`ldr x16, =sym ; blr x16`), which produces an
                    // ABS64 record the table does carry. Refusing here is what
                    // stops that being undone: the failure mode is a kernel
                    // that boots fine with the slide disabled and jumps into
                    // nothing with it enabled.
                    (R_AARCH64_CALL26 | R_AARCH64_JUMP26, false, true) => bail!(
                        "{} at {r_offset:#x} branches from the boot stub into the kernel half; \
                         LLD will insert a thunk whose literal no relocation record covers. \
                         Call indirectly through a literal instead (see boot.S).",
                        if r_type == R_AARCH64_CALL26 {
                            "R_AARCH64_CALL26"
                        } else {
                            "R_AARCH64_JUMP26"
                        }
                    ),
                    (R_AARCH64_ABS64, true, false) => skipped_static += 1,
                    _ => {
                        if !field_moves {
                            skipped_low += 1;
                        }
                    }
                }
            } else {
                match (r_type, field_moves, value_moves) {
                    // Absolute fields in the kernel half encoding a kernel-half
                    // value: the ordinary case.
                    //
                    // `value_moves` is load-bearing, not decoration. A kernel-half
                    // field can encode a value that does NOT move, and sliding it
                    // corrupts it. The linker script defines `__kernel_start` and
                    // `__kernel_end` as PHYSICAL addresses (before/minus
                    // `KERNEL_VIRT_BASE`), yet emits them with a real section
                    // index rather than SHN_ABS — so they look like any other
                    // symbol here. Adding the slide to them made the frame
                    // allocator reserve `[start + slide, end + slide)`, leaving the
                    // image's first `slide` bytes free for the buddy to hand out,
                    // and made `kernel_exec_phys_range` mark the corresponding
                    // kernel text NX. Matching on the value, not just the field,
                    // is what distinguishes a pointer from a physical constant.
                    (R_X86_64_64, true, true) => table.abs64.push(r_offset),
                    (R_X86_64_32S, true, true) => table.abs32s.push(r_offset),
                    // A plain 32-bit absolute encoding a kernel-half value cannot
                    // survive a slide; `code-model=kernel` does not emit these, so
                    // refuse rather than silently truncate.
                    (R_X86_64_32, _, true) => bail!(
                        "R_X86_64_32 at {r_offset:#x} encodes a kernel-half value; \
                         a slide cannot patch it safely"
                    ),
                    // The boot stub reaching into the kernel half. PC-relative,
                    // but only the TARGET moves, so the displacement must grow.
                    (R_X86_64_PC32 | R_X86_64_PLT32, false, true) => {
                        table.pcrel32_into_kernel.push(r_offset)
                    }
                    // Absolute field in the boot stub encoding a low value, or
                    // PC-relative within one half: nothing to do.
                    (R_X86_64_64 | R_X86_64_32S, true, false) => skipped_static += 1,
                    _ => {
                        if !field_moves {
                            skipped_low += 1;
                        }
                    }
                }
            }
        }
    }

    // LLD's aarch64 long-branch thunks carry no relocation record at all
    // (see `aarch64_abs_long_thunk_sites`), so the loop above cannot see
    // the absolute literals they jump through. Collect them explicitly:
    // once `.text` outgrows CALL26's +/-128 MiB, the kernel-test image
    // has hundreds, including the thunk `_start_rust`'s first call
    // (`select_console`) goes through — unpatched, a nonzero slide sends
    // that call to the unslid address before the console exists, and the
    // boot faults with zero serial output.
    let mut thunk_sites = 0usize;
    if e_machine == EM_AARCH64 {
        let sites = aarch64_abs_long_thunk_sites(&bytes, &sections, img_lo, img_hi)?;
        thunk_sites = sites.len();
        if !sites.is_empty() {
            let existing: std::collections::HashSet<u64> = table.abs64.iter().copied().collect();
            table
                .abs64
                .extend(sites.into_iter().filter(|site| !existing.contains(site)));
        }
    }

    table.base = base;

    // x86_64's apply pass in `boot.S` reads three counts and stops; a fourth
    // list would be silently ignored rather than applied. Nothing should
    // produce one there — the 32-bit boot stub uses R_X86_64_32 and PC32 — so
    // refuse instead of emitting something that looks handled.
    if e_machine == EM_X86_64 && !table.abs64_low.is_empty() {
        bail!(
            "{} low-half R_X86_64_64 sites encode kernel-half values; the x86_64 \
             apply pass has no list for them",
            table.abs64_low.len()
        );
    }

    if table.total() == 0 {
        bail!("no absolute relocations found — was the kernel linked with --emit-relocs?");
    }
    eprintln!(
        "cargo narf build relocs: {} abs64 (incl. {thunk_sites} long-branch thunk literals) \
         + {} abs32s + {} cross-half pcrel + {} low abs64 \
         = {} sites ({} bytes), {skipped_low} low + {skipped_static} non-moving left alone",
        table.abs64.len(),
        table.abs32s.len(),
        table.pcrel32_into_kernel.len(),
        table.abs64_low.len(),
        table.total(),
        table.encoded_len(),
    );
    Ok(table)
}

/// Section that holds the table in the linked image.
const RELOC_SECTION: &str = ".kaslr_relocs";

/// Extract the table and write it into the image's reserved section.
///
/// The table is computed from the SAME file it is written back into, which is
/// what keeps it valid: filling a pre-reserved, fixed-size section moves no
/// addresses, so every offset recorded stays correct. Growing the section
/// after extraction would invalidate the whole table, which is why the
/// reservation is a link-time constant and this fails loudly when a table
/// outgrows it.
pub fn patch(elf_path: &Path) -> Result<RelocTable> {
    let table = extract(elf_path)?;
    let encoded = table.encode();

    let bytes = std::fs::read(elf_path)?;
    let (offset, size) = section_by_name(&bytes, RELOC_SECTION)?.ok_or_else(|| {
        anyhow::anyhow!(
            "{} has no {RELOC_SECTION} section — is the kernel linked with the \
             KASLR-aware linker script?",
            elf_path.display()
        )
    })?;
    if encoded.len() > size as usize {
        bail!(
            "relocation table is {} bytes but {RELOC_SECTION} reserves only {size}; \
             raise KASLR_RELOC_RESERVE in the linker script",
            encoded.len()
        );
    }

    let mut out = bytes;
    out[offset as usize..offset as usize + encoded.len()].copy_from_slice(&encoded);
    std::fs::write(elf_path, &out)?;
    Ok(table)
}

/// File offset and size of a named section.
fn section_by_name(bytes: &[u8], want: &str) -> Result<Option<(u64, u64)>> {
    if bytes.len() < 64 || &bytes[..4] != b"\x7fELF" {
        bail!("not an ELF image");
    }
    let shoff = u64_at(bytes, 0x28) as usize;
    let shentsize = u16_at(bytes, 0x3A) as usize;
    let shnum = u16_at(bytes, 0x3C) as usize;
    let shstrndx = u16_at(bytes, 0x3E) as usize;

    let strtab_hdr = shoff + shstrndx * shentsize;
    let strtab_off = u64_at(bytes, strtab_hdr + 0x18) as usize;

    for i in 0..shnum {
        let sh = shoff + i * shentsize;
        let name_off = u32_at(bytes, sh) as usize;
        let start = strtab_off + name_off;
        let end = bytes[start..].iter().position(|b| *b == 0).unwrap_or(0) + start;
        if &bytes[start..end] == want.as_bytes() {
            return Ok(Some((u64_at(bytes, sh + 0x18), u64_at(bytes, sh + 0x20))));
        }
    }
    Ok(None)
}

/// `SHT_SYMTAB` / `SHT_DYNSYM`.
const SHT_SYMTAB: u32 = 2;
const SHT_DYNSYM: u32 = 11;

/// One section header, as `(sh_type, sh_flags, sh_addr, sh_offset,
/// sh_size, sh_link, sh_info, sh_entsize)`.
type Section = (u32, u64, u64, u64, u64, u32, u32, u64);

/// Map `(symtab section index, symbol index) -> st_value`.
///
/// Keyed by the owning table because a relocation section names its symbol
/// table through `sh_link`; assuming a single global table silently resolves
/// against the wrong one when an image carries both `.symtab` and `.dynsym`.
fn symbol_values(
    bytes: &[u8],
    sections: &[Section],
) -> Result<std::collections::HashMap<(u32, usize), u64>> {
    let mut out = std::collections::HashMap::new();
    for (idx, &(sh_type, _, _, sh_offset, sh_size, _, _, sh_entsize)) in sections.iter().enumerate()
    {
        if sh_type != SHT_SYMTAB && sh_type != SHT_DYNSYM {
            continue;
        }
        let entsize = if sh_entsize == 0 {
            24
        } else {
            sh_entsize as usize
        };
        let count = (sh_size as usize) / entsize;
        for i in 0..count {
            let sym = sh_offset as usize + i * entsize;
            if sym + 16 > bytes.len() {
                bail!("symbol entry runs past the end of the file");
            }
            // Elf64_Sym: name u32, info u8, other u8, shndx u16, value u64
            out.insert((idx as u32, i), u64_at(bytes, sym + 8));
        }
    }
    Ok(out)
}

/// Virtual addresses of the absolute literals inside LLD's aarch64
/// long-branch thunks (`__AArch64AbsLongThunk_*`).
///
/// A `bl`/`b` reaches +/-128 MiB (CALL26/JUMP26). Once `.text` outgrows
/// that, LLD redirects far branches through a thunk it synthesizes:
///
/// ```text
///     ldr x16, [pc, #8]   ; 0x58000050
///     br  x16             ; 0xd61f0200
///     .quad <target>      ; link-time kernel-half VA
/// ```
///
/// The `.quad` is resolved by the linker itself and carries NO
/// relocation record — `--emit-relocs` reports nothing for it — so the
/// relocation loop in [`extract`] never sees it and the slide pass
/// leaves it pointing at the unslid image. That is the same invisibility
/// the boot-stub cross-half branch refusal above guards, except inside
/// the kernel half there is no branch record to refuse on either: the
/// CALL26 that reaches the thunk is an ordinary in-range branch. The
/// only evidence the literal exists is the thunk symbol, so collect the
/// sites from the symbol table and verify each thunk's shape before
/// trusting it. A 4-byte thunk is a plain PC-relative `b` (the target
/// was in range from the thunk's placement) and slides with the image;
/// any other size or shape is refused rather than guessed at.
fn aarch64_abs_long_thunk_sites(
    bytes: &[u8],
    sections: &[Section],
    img_lo: u64,
    img_hi: u64,
) -> Result<Vec<u64>> {
    const PREFIX: &[u8] = b"__AArch64AbsLongThunk_";
    // `ldr x16, [pc, #8]` then `br x16`, little-endian instruction words.
    const LDR_X16_PC8: u32 = 0x5800_0050;
    const BR_X16: u32 = 0xd61f_0200;

    let mut sites = std::collections::BTreeSet::new();
    for &(sh_type, _, _, sh_offset, sh_size, sh_link, _, sh_entsize) in sections {
        if sh_type != SHT_SYMTAB && sh_type != SHT_DYNSYM {
            continue;
        }
        let Some(&(_, _, _, str_offset, str_size, _, _, _)) = sections.get(sh_link as usize) else {
            bail!("symbol table links to missing string table section {sh_link}");
        };
        let strtab = bytes
            .get(str_offset as usize..(str_offset + str_size) as usize)
            .ok_or_else(|| anyhow::anyhow!("symbol string table runs past the end of the file"))?;
        let entsize = if sh_entsize == 0 {
            24
        } else {
            sh_entsize as usize
        };
        for i in 0..(sh_size as usize) / entsize {
            let sym = sh_offset as usize + i * entsize;
            if sym + 24 > bytes.len() {
                bail!("symbol entry runs past the end of the file");
            }
            // Elf64_Sym: name u32, info u8, other u8, shndx u16,
            // value u64, size u64.
            let name_off = u32_at(bytes, sym) as usize;
            let Some(name_tail) = strtab.get(name_off..) else {
                continue;
            };
            if !name_tail.starts_with(PREFIX) {
                continue;
            }
            let shndx = u16_at(bytes, sym + 6) as usize;
            let value = u64_at(bytes, sym + 8);
            let size = u64_at(bytes, sym + 16);
            let Some(&(_, t_flags, t_addr, t_offset, t_size, _, _, _)) = sections.get(shndx) else {
                bail!("long-branch thunk at {value:#x} names missing section {shndx}");
            };
            if t_flags & SHF_ALLOC == 0 || value < t_addr || value + size > t_addr + t_size {
                bail!("long-branch thunk at {value:#x} (+{size}) is outside its section");
            }
            let file_off = (t_offset + (value - t_addr)) as usize;
            match size {
                // Plain `b <target>`: PC-relative, slides with the image.
                4 => {
                    if u32_at(bytes, file_off) & 0x7c00_0000 != 0x1400_0000 {
                        bail!("4-byte long-branch thunk at {value:#x} is not a plain branch");
                    }
                }
                16 => {
                    if u32_at(bytes, file_off) != LDR_X16_PC8
                        || u32_at(bytes, file_off + 4) != BR_X16
                    {
                        bail!(
                            "16-byte long-branch thunk at {value:#x} is not \
                             `ldr x16, [pc, #8]; br x16; .quad target`"
                        );
                    }
                    let target = u64_at(bytes, file_off + 8);
                    if !(img_lo..img_hi).contains(&target) {
                        bail!(
                            "long-branch thunk at {value:#x} jumps to {target:#x}, \
                             outside the kernel image"
                        );
                    }
                    sites.insert(value + 8);
                }
                other => bail!(
                    "long-branch thunk at {value:#x} has unexpected size {other}; \
                     the slide cannot patch a shape it does not model"
                ),
            }
        }
    }
    Ok(sites.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic image: one 16-byte absolute thunk and one 4-byte branch
    /// thunk in `.text`, named through a minimal symtab/strtab pair.
    fn fixture(thunk_size: u64, first_insn: u32) -> (Vec<u8>, Vec<Section>, u64, u64) {
        let img_lo = KIMAGE_VOFFSET_AARCH64;
        let img_hi = img_lo + 0x1_0000;
        let text_va = img_lo + 0x1000;
        let mut bytes = vec![0u8; 0x2200];
        // Thunk at text+0: `ldr x16, [pc, #8]; br x16; .quad img_lo+0x2000`.
        bytes[0x1000..0x1004].copy_from_slice(&first_insn.to_le_bytes());
        bytes[0x1004..0x1008].copy_from_slice(&0xd61f_0200u32.to_le_bytes());
        bytes[0x1008..0x1010].copy_from_slice(&(img_lo + 0x2000).to_le_bytes());
        // Branch thunk at text+0x10: `b .+4`.
        bytes[0x1010..0x1014].copy_from_slice(&0x1400_0001u32.to_le_bytes());
        let names: &[u8] = b"\0__AArch64AbsLongThunk_far\0__AArch64AbsLongThunk_near\0";
        bytes[0x2000..0x2000 + names.len()].copy_from_slice(names);
        let near_name = 1 + b"__AArch64AbsLongThunk_far\0".len();
        for (i, (name_off, value, size)) in [
            (0usize, 0u64, 0u64),
            (1, text_va, thunk_size),
            (near_name, text_va + 0x10, 4),
        ]
        .into_iter()
        .enumerate()
        {
            let sym = 0x2100 + i * 24;
            bytes[sym..sym + 4].copy_from_slice(&(name_off as u32).to_le_bytes());
            bytes[sym + 6..sym + 8].copy_from_slice(&1u16.to_le_bytes()); // shndx = .text
            bytes[sym + 8..sym + 16].copy_from_slice(&value.to_le_bytes());
            bytes[sym + 16..sym + 24].copy_from_slice(&size.to_le_bytes());
        }
        let sections = vec![
            (0, 0, 0, 0, 0, 0, 0, 0),
            // .text
            (1, SHF_ALLOC, text_va, 0x1000, 0x20, 0, 0, 0),
            // .strtab
            (3, 0, 0, 0x2000, names.len() as u64, 0, 0, 0),
            // .symtab, linked to .strtab
            (SHT_SYMTAB, 0, 0, 0x2100, 72, 2, 0, 24),
        ];
        (bytes, sections, img_lo, img_hi)
    }

    #[test]
    fn absolute_thunk_literal_is_a_slide_site_branch_thunk_is_not() {
        let (bytes, sections, img_lo, img_hi) = fixture(16, 0x5800_0050);
        let sites = aarch64_abs_long_thunk_sites(&bytes, &sections, img_lo, img_hi).unwrap();
        assert_eq!(sites, vec![img_lo + 0x1008]);
    }

    #[test]
    fn unmodelled_thunk_shapes_are_refused() {
        let (bytes, sections, img_lo, img_hi) = fixture(8, 0x5800_0050);
        assert!(aarch64_abs_long_thunk_sites(&bytes, &sections, img_lo, img_hi).is_err());
        let (bytes, sections, img_lo, img_hi) = fixture(16, 0xd503_201f); // nop, not the load
        assert!(aarch64_abs_long_thunk_sites(&bytes, &sections, img_lo, img_hi).is_err());
    }
}

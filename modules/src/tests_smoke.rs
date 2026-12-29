// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Module-loader smoke tests.
//!
//! These run under `cargo narf test test`'s in-tree QEMU smoke suite.
//! They synthesize minimal Elf64 byte sequences in memory so we can
//! exercise the parser, the relocator, the manifest, the symbol
//! table, the lifecycle state machine, and the /proc + /sys
//! adapters without needing a real .ko build pipeline.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use narf_capabilities::CapKind;
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::elf::header::{
    Elf64Header, EM_AARCH64, EM_X86_64, ET_REL, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS,
    SHT_PROGBITS, SHT_RELA, SHT_STRTAB, SHT_SYMTAB,
};
use crate::elf::{
    apply_aarch64, apply_x86_64, parse_header, parse_section, section_name, RelocError,
};
use crate::lifecycle::ModuleState;
use crate::manifest::{Manifest, ManifestError};

// ───────────────────────────────────────────────────────────────────
// Tiny Elf64 builder. Section layout:
//   sec 0: SHN_UNDEF (zero header)
//   sec 1: .shstrtab
//   sec 2: .strtab
//   sec 3: .symtab
//   sec 4: .modinfo
//   sec 5: .text (always-present, holds optional init/exit bytes)
//   sec 6: .rela.text (optional)
//   sec 7: .narf_kparams (optional)
//   sec 8: second .modinfo (optional)
//   sec 9: .narf_versions (always present unless omitted, so images
//          going through `load_image` pass the fail-closed versions
//          gate; empty when the image imports no symbols)
// ───────────────────────────────────────────────────────────────────

#[derive(Default)]
struct ElfBuilder {
    machine: u16,
    modinfo: Vec<u8>,
    text: Vec<u8>,
    // (name, value_offset_in_text, st_info, st_shndx)
    locals: Vec<(String, u64, u8, u16)>,
    // (name, info_byte)
    undefs: Vec<(String, u8)>,
    // (target_section_idx, r_offset, sym_idx, ty, addend)
    relas: Vec<(u32, u64, u32, u32, i64)>,
    kparams: Vec<u8>,
    /// `.narf_versions` entries: (symbol name, expected CRC).
    versions: Vec<(String, u32)>,
    /// Omit the `.narf_versions` section entirely (negative tests).
    omit_versions: bool,
    /// A SECOND `.modinfo` section. rustc emits one section per
    /// `#[link_section = ".modinfo"]` static — seven for the reference
    /// module — and they are merged only by `ld -r`. This lets a smoke
    /// build the un-merged shape.
    modinfo2: Vec<u8>,
}

impl ElfBuilder {
    fn new_x86_64() -> Self {
        Self {
            machine: EM_X86_64,
            ..Default::default()
        }
    }
    fn new_aarch64() -> Self {
        Self {
            machine: EM_AARCH64,
            ..Default::default()
        }
    }
    /// A builder targeting the running architecture.
    ///
    /// Required by any smoke that goes through `load_image`, which rejects a
    /// foreign `e_machine` before it looks at anything else — so a
    /// hardcoded-x86_64 image asserting some *later* failure would pass on
    /// x86_64 and fail on aarch64 for an unrelated reason.
    fn new_native() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Self::new_aarch64()
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Self::new_x86_64()
        }
    }
    fn modinfo(mut self, raw: &[u8]) -> Self {
        self.modinfo = raw.to_vec();
        self
    }
    fn text(mut self, raw: &[u8]) -> Self {
        self.text = raw.to_vec();
        self
    }
    fn local_sym(mut self, name: &str, off: u64, info: u8, shndx: u16) -> Self {
        self.locals.push((name.into(), off, info, shndx));
        self
    }
    fn undef_sym(mut self, name: &str, info: u8) -> Self {
        self.undefs.push((name.into(), info));
        self
    }
    fn add_rela(
        mut self,
        target_section_idx: u32,
        r_offset: u64,
        sym_idx: u32,
        ty: u32,
        addend: i64,
    ) -> Self {
        self.relas
            .push((target_section_idx, r_offset, sym_idx, ty, addend));
        self
    }
    fn kparams(mut self, raw: &[u8]) -> Self {
        self.kparams = raw.to_vec();
        self
    }
    /// One `.narf_versions` entry: the CRC the module expects for
    /// this imported symbol.
    fn version_entry(mut self, name: &str, crc: u32) -> Self {
        self.versions.push((name.into(), crc));
        self
    }
    /// Omit the `.narf_versions` section entirely. The loader rejects
    /// such an image with `MissingVersions` before any relocation.
    fn omit_versions(mut self) -> Self {
        self.omit_versions = true;
        self
    }
    /// Split the manifest across a second `.modinfo` section.
    fn modinfo2(mut self, raw: &[u8]) -> Self {
        self.modinfo2 = raw.to_vec();
        self
    }

    fn build(self) -> Vec<u8> {
        // We'll write the header (64), then sections, then section
        // header table at the end.
        let mut out = vec![0u8; 64];

        // ─ Section content cursor ────────────────────────────────────
        // Layout offsets in the file:
        //   0..64           — header
        //   64..             — section content
        // After all section content is appended, we record the offset
        // at which the section header table starts.

        // .shstrtab content (interleaved NUL terminator).
        let mut shstrtab = Vec::<u8>::new();
        shstrtab.push(0);
        let off_name_shstrtab = shstrtab.len();
        shstrtab.extend_from_slice(b".shstrtab\0");
        let off_name_strtab = shstrtab.len();
        shstrtab.extend_from_slice(b".strtab\0");
        let off_name_symtab = shstrtab.len();
        shstrtab.extend_from_slice(b".symtab\0");
        let off_name_modinfo = shstrtab.len();
        shstrtab.extend_from_slice(b".modinfo\0");
        let off_name_text = shstrtab.len();
        shstrtab.extend_from_slice(b".text\0");
        let off_name_relatext = shstrtab.len();
        shstrtab.extend_from_slice(b".rela.text\0");
        let off_name_kparams = shstrtab.len();
        shstrtab.extend_from_slice(b".narf_kparams\0");
        let off_name_versions = shstrtab.len();
        shstrtab.extend_from_slice(b".narf_versions\0");

        // .strtab content. Index 0 is the empty name; we append every
        // symbol name with a NUL terminator and remember its offset.
        let mut strtab = Vec::<u8>::new();
        strtab.push(0);
        let mut sym_name_offs: Vec<u32> = Vec::new();
        // Index 0 of symtab is reserved/empty.
        sym_name_offs.push(0);

        // Build the symbol table content.
        let mut symtab = Vec::<u8>::new();
        // Empty entry.
        symtab.extend_from_slice(&[0u8; 24]);
        // Local definitions land first, then UND.
        let text_section_index: u16 = 5; // see header layout
        for (name, off_in_text, info, shndx) in &self.locals {
            let name_off = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            sym_name_offs.push(name_off);
            push_sym(&mut symtab, name_off, *info, *shndx, *off_in_text, 0);
            let _ = text_section_index;
        }
        for (name, info) in &self.undefs {
            let name_off = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            sym_name_offs.push(name_off);
            push_sym(&mut symtab, name_off, *info, 0, 0, 0);
        }

        // Build the rela.text section.
        let mut rela = Vec::<u8>::new();
        for (_target, r_offset, sym_idx, ty, addend) in &self.relas {
            let info = ((*sym_idx as u64) << 32) | (*ty as u64);
            rela.extend_from_slice(&r_offset.to_le_bytes());
            rela.extend_from_slice(&info.to_le_bytes());
            rela.extend_from_slice(&(*addend as u64).to_le_bytes());
        }

        // Build the .narf_versions section: one `{ u32 crc; char
        // name[64]; }` entry per imported symbol. Empty by default —
        // an image with no imports needs no entries, but the section
        // itself must be present or the loader rejects the load.
        let version_refs: Vec<(&str, u32)> = self
            .versions
            .iter()
            .map(|(n, c)| (n.as_str(), *c))
            .collect();
        let versions = if self.omit_versions {
            Vec::new()
        } else {
            crate::versions::encode_table(&version_refs)
                .expect("test versions entry name does not fit the section format")
        };

        // Append section contents in order so we can record offsets.
        let off_shstrtab = out.len();
        out.extend_from_slice(&shstrtab);
        let off_strtab = out.len();
        out.extend_from_slice(&strtab);
        let off_symtab = out.len();
        out.extend_from_slice(&symtab);
        let off_modinfo = out.len();
        out.extend_from_slice(&self.modinfo);
        let off_text = out.len();
        out.extend_from_slice(&self.text);
        let off_rela = out.len();
        out.extend_from_slice(&rela);
        let off_kparams = out.len();
        out.extend_from_slice(&self.kparams);
        let off_modinfo2 = out.len();
        out.extend_from_slice(&self.modinfo2);
        let off_versions = out.len();
        out.extend_from_slice(&versions);

        // Align to 8 before section header table.
        while out.len() % 8 != 0 {
            out.push(0);
        }
        let off_sht = out.len();

        // ─ Section header table ──────────────────────────────────────
        // sec 0: SHN_UNDEF
        push_shdr(&mut out, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        // sec 1: .shstrtab
        push_shdr(
            &mut out,
            off_name_shstrtab as u32,
            SHT_STRTAB,
            0,
            0,
            off_shstrtab as u64,
            shstrtab.len() as u64,
            0,
            0,
            1,
            0,
        );
        // sec 2: .strtab
        push_shdr(
            &mut out,
            off_name_strtab as u32,
            SHT_STRTAB,
            0,
            0,
            off_strtab as u64,
            strtab.len() as u64,
            0,
            0,
            1,
            0,
        );
        // sec 3: .symtab. sh_link = strtab idx (2), sh_entsize = 24.
        push_shdr(
            &mut out,
            off_name_symtab as u32,
            SHT_SYMTAB,
            0,
            0,
            off_symtab as u64,
            symtab.len() as u64,
            2,
            (1 + self.locals.len()) as u32,
            8,
            24,
        );
        // sec 4: .modinfo (PROGBITS, ALLOC).
        push_shdr(
            &mut out,
            off_name_modinfo as u32,
            SHT_PROGBITS,
            SHF_ALLOC,
            0,
            off_modinfo as u64,
            self.modinfo.len() as u64,
            0,
            0,
            1,
            0,
        );
        // sec 5: .text (PROGBITS, ALLOC+EXEC).
        push_shdr(
            &mut out,
            off_name_text as u32,
            SHT_PROGBITS,
            SHF_ALLOC | SHF_EXECINSTR,
            0,
            off_text as u64,
            self.text.len() as u64,
            0,
            0,
            16,
            0,
        );
        // sec 6: .rela.text. sh_link = symtab idx (3), sh_info = .text idx (5).
        push_shdr(
            &mut out,
            off_name_relatext as u32,
            SHT_RELA,
            0,
            0,
            off_rela as u64,
            rela.len() as u64,
            3,
            5,
            8,
            24,
        );
        // sec 7: .narf_kparams (PROGBITS, ALLOC).
        push_shdr(
            &mut out,
            off_name_kparams as u32,
            SHT_PROGBITS,
            SHF_ALLOC,
            0,
            off_kparams as u64,
            self.kparams.len() as u64,
            0,
            0,
            1,
            0,
        );

        // sec 8: a second `.modinfo`, sharing the first's name string.
        push_shdr(
            &mut out,
            off_name_modinfo as u32,
            SHT_PROGBITS,
            SHF_ALLOC,
            0,
            off_modinfo2 as u64,
            self.modinfo2.len() as u64,
            0,
            0,
            1,
            0,
        );

        // sec 9: `.narf_versions` (PROGBITS, non-ALLOC: the loader
        // reads it from the file bytes and never maps it). Omitted
        // entirely when `omit_versions` is set, so the loader must
        // reject the image with `MissingVersions`.
        if !self.omit_versions {
            push_shdr(
                &mut out,
                off_name_versions as u32,
                SHT_PROGBITS,
                0,
                0,
                off_versions as u64,
                versions.len() as u64,
                0,
                0,
                1,
                0,
            );
        }

        let shnum: u16 = if self.omit_versions { 9 } else { 10 };
        let shentsize: u16 = 64;
        let shstrndx: u16 = 1;

        write_header(
            &mut out,
            ET_REL,
            self.machine,
            off_sht as u64,
            shentsize,
            shnum,
            shstrndx,
        );
        out
    }
}

fn write_header(
    out: &mut [u8],
    e_type: u16,
    e_machine: u16,
    e_shoff: u64,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
) {
    out[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
                // e_type
    out[0x10..0x12].copy_from_slice(&e_type.to_le_bytes());
    // e_machine
    out[0x12..0x14].copy_from_slice(&e_machine.to_le_bytes());
    // e_version
    out[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
    // e_shoff
    out[0x28..0x30].copy_from_slice(&e_shoff.to_le_bytes());
    // e_ehsize
    out[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
    // e_phentsize / e_phnum left zero (relocatable)
    out[0x3A..0x3C].copy_from_slice(&e_shentsize.to_le_bytes());
    out[0x3C..0x3E].copy_from_slice(&e_shnum.to_le_bytes());
    out[0x3E..0x40].copy_from_slice(&e_shstrndx.to_le_bytes());
}

fn push_sym(buf: &mut Vec<u8>, name: u32, info: u8, shndx: u16, value: u64, size: u64) {
    buf.extend_from_slice(&name.to_le_bytes());
    buf.push(info);
    buf.push(0); // st_other
    buf.extend_from_slice(&shndx.to_le_bytes());
    buf.extend_from_slice(&value.to_le_bytes());
    buf.extend_from_slice(&size.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn push_shdr(
    out: &mut Vec<u8>,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
) {
    out.extend_from_slice(&sh_name.to_le_bytes());
    out.extend_from_slice(&sh_type.to_le_bytes());
    out.extend_from_slice(&sh_flags.to_le_bytes());
    out.extend_from_slice(&sh_addr.to_le_bytes());
    out.extend_from_slice(&sh_offset.to_le_bytes());
    out.extend_from_slice(&sh_size.to_le_bytes());
    out.extend_from_slice(&sh_link.to_le_bytes());
    out.extend_from_slice(&sh_info.to_le_bytes());
    out.extend_from_slice(&sh_addralign.to_le_bytes());
    out.extend_from_slice(&sh_entsize.to_le_bytes());
}

// ───────────────────────────────────────────────────────────────────
// Tests
// ───────────────────────────────────────────────────────────────────

fn modinfo_text(name: &str, abi: u32) -> Vec<u8> {
    let s = format!(
        "name={}\nversion=0.1.0\nlicense=GPL-2.0-or-later\nauthor=test\ndescription=t\ntarget_domain=scratch\nkernel_abi=0x{:08x}\n",
        name, abi
    );
    s.into_bytes()
}

fn smoke_elf_parse_valid_header() -> TestResult {
    let bytes = ElfBuilder::new_x86_64()
        .modinfo(&modinfo_text("a", 0xCAFE))
        .text(&[0x90u8; 16])
        .local_sym("narf_module_init", 0, (1 << 4) | 2, 5)
        .build();
    match parse_header(&bytes) {
        Ok(h) => {
            if h.e_machine == EM_X86_64 && h.e_type == ET_REL {
                TestResult::Pass
            } else {
                TestResult::Fail("parsed but fields wrong")
            }
        }
        Err(_) => TestResult::Fail("parse_header rejected a valid ELF"),
    }
}
kernel_test_in!("modules/elf", smoke_elf_parse_valid_header);

/// Tagging the place must not change any displacement a relocation computes.
///
/// This is the step-6 addressing contract stated as a property: relocating a
/// module image at a VA carrying its MTE domain tag must produce byte-identical
/// output to relocating it untagged, for every PC-relative form. If the tag
/// leaks into a subtraction it does not shift the result slightly — it moves it
/// by `(15 - tag) << 56`, so a `CALL26` overflows its ±128 MiB bound, takes a
/// PLT veneer it does not need, and the PLT exhausts. That is precisely how the
/// first attempt at tagged module images failed to load a real `.ko`.
///
/// Written as a direct call into `apply_aarch64` rather than through a module
/// load because the reference `.ko` emits only `CALL26` and `JUMP26` of the
/// five affected forms. `PREL32`, `PREL64` and `ADR_PREL_PG_HI21` are not in it
/// at all, so a load-driven test would leave three of the five fixes unexercised
/// while looking like coverage.
#[cfg(target_arch = "aarch64")]
fn smoke_reloc_displacements_ignore_the_place_tag() -> TestResult {
    use crate::elf::reloc::{
        apply_aarch64, R_AARCH64_ABS64, R_AARCH64_ADR_PREL_PG_HI21, R_AARCH64_CALL26,
        R_AARCH64_JUMP26, R_AARCH64_PREL32, R_AARCH64_PREL64,
    };

    // A plausible module VA and a kernel symbol a short, encodable distance
    // away — inside ±128 MiB so `CALL26` is representable without a veneer.
    const PLAIN: u64 = 0xFFFF_FF7F_F800_0000;
    const SYM: u64 = PLAIN + 0x10_0000;
    // Domain 3's tag under the `D - 1` mapping, in bits 59:56.
    const TAGGED: u64 = (PLAIN & !(0xF << 56)) | (2u64 << 56);

    for ty in [
        R_AARCH64_PREL64,
        R_AARCH64_PREL32,
        R_AARCH64_CALL26,
        R_AARCH64_JUMP26,
        R_AARCH64_ADR_PREL_PG_HI21,
    ] {
        let mut plain = [0u8; 16];
        let mut tagged = [0u8; 16];
        let a = apply_aarch64(&mut plain, 0, PLAIN, SYM, 0, ty);
        let b = apply_aarch64(&mut tagged, 0, TAGGED, SYM, 0, ty);
        // The untagged run must succeed, or both could fail identically and
        // this would pass while proving nothing.
        if a.is_err() {
            return TestResult::Fail("the untagged relocation did not apply");
        }
        if b.is_err() {
            return TestResult::Fail("the tagged relocation overflowed");
        }
        if plain != tagged {
            return TestResult::Fail("a displacement changed when the place was tagged");
        }
    }

    // Control: an ABSOLUTE form must NOT be tag-invariant. `ABS64` writing the
    // symbol's address is how an in-module pointer acquires the domain tag, so
    // a blanket untagging that also stripped it would break the mechanism
    // while making every assertion above pass.
    let mut plain = [0u8; 16];
    let mut tagged = [0u8; 16];
    let tagged_sym = (SYM & !(0xF << 56)) | (2u64 << 56);
    if apply_aarch64(&mut plain, 0, PLAIN, SYM, 0, R_AARCH64_ABS64).is_err()
        || apply_aarch64(&mut tagged, 0, TAGGED, tagged_sym, 0, R_AARCH64_ABS64).is_err()
    {
        return TestResult::Fail("ABS64 did not apply");
    }
    if plain == tagged {
        return TestResult::Fail("ABS64 dropped the symbol's tag");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!(
    "modules/elf",
    smoke_reloc_displacements_ignore_the_place_tag
);

/// The enforcement: inside a module's domain scope, a pointer to that domain's
/// heap memory that does not carry its tag faults; one that does, works.
///
/// This is what "driver domains are isolated on aarch64" has to mean. Without
/// the in-scope fault the tagging is bookkeeping — pages marked Tagged Normal,
/// granules carrying a tag, and nothing ever checking either.
///
/// It used to make this assertion against the module IMAGE, which was tagged
/// too. That could not survive PC-relative code generation: a module derives
/// pointers to its own text and rodata from the PC, a branch does not carry an
/// MTE tag into the PC, so the module faulted on its own rodata. Image pages
/// are plain Normal now and the domain's *data* carries the tag, which is
/// where a pointer comes from an allocator that can apply one. Linux draws the
/// line in the same place: `KASAN_HW_TAGS` tags allocations, not module text.
///
/// The out-of-scope half matters as much: it shows the enforcement is
/// *scoped*. A test that only proved the fault would pass equally on a system
/// where tag checking was simply always on, which is a different and far more
/// dangerous machine than the one being built.
#[cfg(target_arch = "aarch64")]
fn smoke_module_domain_untagged_access_faults_in_scope() -> TestResult {
    use core::alloc::Layout;
    use core::arch::asm;
    use narf_arch::aarch64::{mte, probe};
    use narf_lib::id::DomainId;
    use narf_memory::domain_heap;

    if !mte::supported() {
        return TestResult::Skip("no MTE on this CPU");
    }
    // A domain-heap allocation, not a module image. Image pages are no longer
    // MTE-tagged — a module derives pointers to its own text and rodata from
    // the PC, and a branch does not carry a tag into the PC, so a tagged image
    // faulted on its own rodata under PC-relative codegen. The enforcement
    // this case exists for is intact, on the memory where pointers do carry
    // the tag: the allocator hands them out.
    let layout = match Layout::from_size_align(64, 16) {
        Ok(l) => l,
        Err(_) => return TestResult::Fail("bad layout"),
    };
    let p = match domain_heap::alloc(layout, DomainId::SCRATCH) {
        Some(p) => p,
        None => return TestResult::Skip("the domain heap declined a SCRATCH allocation"),
    };
    let tagged = p as u64;
    let plain = mte::with_tag(tagged, mte::UNTAGGED_KERNEL_TAG);
    if tagged == plain {
        // SAFETY: from `domain_heap::alloc` with this layout.
        unsafe { domain_heap::free(p, layout) };
        return TestResult::Skip("the domain heap returned an untagged pointer");
    }

    // Control: the untagged pointer works with TCF at Ignore. If it faults
    // here the page is simply not mapped and the rest proves nothing.
    // SAFETY: byte 0 of a page `alloc` just mapped RW at EL1.
    let before = unsafe { core::ptr::read_volatile(plain as *const u64) };

    // Control: the TAGGED pointer works inside the scope. That is the path
    // relocated module code takes, so a fault here is a regression rather
    // than enforcement.
    let inside_tagged = {
        let scope = crate::domain::enter(DomainId::SCRATCH);
        // SAFETY: same page, addressed with the tag its granules carry.
        let v = unsafe { core::ptr::read_volatile(tagged as *const u64) };
        crate::domain::exit(scope);
        v
    };

    // The enforcement: untagged pointer, in scope, expected to fault.
    let caught = {
        let scope = crate::domain::enter(DomainId::SCRATCH);
        let recovery: u64;
        // SAFETY: ADR of a local label, resolved forward into the block below.
        unsafe {
            asm!("adr {r}, 99f", r = out(reg) recovery, options(nostack, preserves_flags));
        }
        probe::arm(recovery);
        // SAFETY: the load is expected to raise a synchronous tag check fault;
        // the armed probe redirects ELR_EL1 to `99:` instead of taking the
        // fatal path. Module code has no exception-table entry, so without the
        // probe this would be fatal rather than reported.
        unsafe {
            asm!(
                "ldr {t}, [{p}]",
                "99:",
                p = in(reg) plain,
                t = out(reg) _,
                options(nostack),
            );
        }
        let c = probe::disarm();
        crate::domain::exit(scope);
        c
    };

    // Control: still fine outside the scope, and TCF was restored.
    // SAFETY: as the first read.
    let after = unsafe { core::ptr::read_volatile(plain as *const u64) };
    // SAFETY: MRS SCTLR_EL1.
    let tcf_after = unsafe { mte::tcf_mode() };

    // SAFETY: from `domain_heap::alloc` with this layout, and no longer read.
    unsafe { domain_heap::free(p, layout) };

    if inside_tagged != before {
        return TestResult::Fail("the tagged pointer read a different value inside the scope");
    }
    if !caught.fired {
        return TestResult::Fail("untagged access to domain memory inside the scope did not fault");
    }
    // DFSC 0b010001 is a Synchronous Tag Check Fault specifically. A
    // translation or permission fault here would mean the mapping is wrong,
    // not that tag checking works.
    const DFSC_TAG_CHECK: u64 = 0b01_0001;
    if caught.esr & 0x3F != DFSC_TAG_CHECK {
        return TestResult::Fail("the fault was not a synchronous tag check fault");
    }
    if after != before {
        return TestResult::Fail("the untagged read outside the scope changed value");
    }
    if tcf_after != mte::TCF_IGNORE {
        return TestResult::Fail("TCF was left Sync after the scope exited");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!(
    "modules/domain",
    smoke_module_domain_untagged_access_faults_in_scope
);

/// `domain::enter` must enforce even when `PSTATE.TCO` arrives set.
///
/// TCO (Tag Check Override) suppresses EVERY tag check at the current
/// exception level, and it is invisible to the two registers a reader would
/// check: `SCTLR_EL1.TCF` still reads `Synchronous` and `TCR_EL1.TCMA` still
/// reads 0. The architecture sets TCO on exception entry and only `eret`
/// restores it, so the user-task preemption and park paths — which enter EL1
/// through an exception and then divert into kernel code rather than returning
/// through `eret` — used to leave it set for the rest of the boot.
///
/// The effect was silent and total: after one EL0 excursion, `domain::enter`
/// still armed `TCF=Sync`, `domain_heap` still handed out tagged pointers, and
/// every cross-domain access that should have faulted just succeeded. The
/// sibling `*_untagged_access_faults_in_scope` smokes caught it, but only when
/// something had already been to EL0 in the same boot — so they reported it as
/// an ordering flake rather than as a live hole in domain isolation.
///
/// This case sets TCO itself, so it pins the invariant regardless of what ran
/// before it.
#[cfg(target_arch = "aarch64")]
fn smoke_module_domain_enter_clears_tag_check_override() -> TestResult {
    use core::alloc::Layout;
    use core::arch::asm;
    use narf_arch::aarch64::{mte, probe};
    use narf_lib::id::DomainId;
    use narf_memory::domain_heap;

    if !mte::supported() {
        return TestResult::Skip("no MTE on this CPU");
    }
    let layout = match Layout::from_size_align(64, 16) {
        Ok(l) => l,
        Err(_) => return TestResult::Fail("bad layout"),
    };
    let p = match domain_heap::alloc(layout, DomainId::SCRATCH) {
        Some(p) => p,
        None => return TestResult::Skip("the domain heap declined a SCRATCH allocation"),
    };
    let tagged = p as u64;
    let plain = mte::with_tag(tagged, mte::UNTAGGED_KERNEL_TAG);
    if tagged == plain {
        // SAFETY: from `domain_heap::alloc` with this layout.
        unsafe { domain_heap::free(p, layout) };
        return TestResult::Skip("the domain heap returned an untagged pointer");
    }

    // Reproduce the leak: arrive at `domain::enter` with checks overridden,
    // exactly as a return-from-EL0 that skipped `eret` leaves the CPU.
    // SAFETY: MTE is present, so MSR TCO is legal at EL1.
    unsafe { mte::set_tco(true) };
    // SAFETY: MRS TCO, same precondition.
    if !unsafe { mte::tco() } {
        // SAFETY: allocated above.
        unsafe { domain_heap::free(p, layout) };
        return TestResult::Fail("could not set PSTATE.TCO — the premise does not hold");
    }

    let caught = {
        let scope = crate::domain::enter(DomainId::SCRATCH);
        // SAFETY: MRS TCO; `enter` is expected to have cleared it.
        let tco_in_scope = unsafe { mte::tco() };
        let recovery: u64;
        // SAFETY: ADR of a local label, resolved forward into the block below.
        unsafe {
            asm!("adr {r}, 98f", r = out(reg) recovery, options(nostack, preserves_flags));
        }
        probe::arm(recovery);
        // SAFETY: expected to raise a synchronous tag check fault; the armed
        // probe redirects ELR_EL1 to `98:` instead of taking the fatal path.
        unsafe {
            asm!(
                "ldr {t}, [{p}]",
                "98:",
                p = in(reg) plain,
                t = out(reg) _,
                options(nostack),
            );
        }
        let c = probe::disarm();
        crate::domain::exit(scope);
        (c, tco_in_scope)
    };

    // SAFETY: allocated above and no longer read.
    unsafe { domain_heap::free(p, layout) };
    // Leave the CPU the way kernel code expects to find it.
    // SAFETY: MTE is present.
    unsafe { mte::set_tco(false) };

    if caught.1 {
        return TestResult::Fail("domain::enter left PSTATE.TCO set");
    }
    if !caught.0.fired {
        return TestResult::Fail("tag check did not fault with TCO set on entry");
    }
    const DFSC_TAG_CHECK: u64 = 0b01_0001;
    if caught.0.esr & 0x3F != DFSC_TAG_CHECK {
        return TestResult::Fail("the fault was not a synchronous tag check fault");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!(
    "modules/domain",
    smoke_module_domain_enter_clears_tag_check_override
);

fn smoke_elf_rejects_class32() -> TestResult {
    let mut bytes = ElfBuilder::new_x86_64()
        .modinfo(&modinfo_text("a", 0))
        .text(&[0u8; 4])
        .local_sym("narf_module_init", 0, (1 << 4) | 2, 5)
        .build();
    bytes[4] = 1; // ELFCLASS32
    match parse_header(&bytes) {
        Err(crate::elf::HeaderError::InvalidClass) => TestResult::Pass,
        _ => TestResult::Fail("32-bit ELF should be rejected"),
    }
}
kernel_test_in!("modules/elf", smoke_elf_rejects_class32);

fn smoke_elf_rejects_missing_modinfo() -> TestResult {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::symbols::set_kernel_abi(0);
    let bytes = ElfBuilder::new_native()
        .modinfo(b"") // empty .modinfo
        .text(&[0xC3u8])
        .local_sym("narf_module_init", 0, (1 << 4) | 2, 5)
        .build();
    match crate::loader::load_image(&bytes) {
        Err(crate::loader::LoadError::Manifest(ManifestError::Missing)) => TestResult::Pass,
        Err(crate::loader::LoadError::Manifest(_)) => TestResult::Pass,
        other => {
            let _ = other;
            TestResult::Fail("missing .modinfo should fail manifest parse")
        }
    }
}
kernel_test_in!("modules/elf", smoke_elf_rejects_missing_modinfo);

/// A `.ko` without a `.narf_versions` section is rejected before any
/// relocation, fail closed — even when it imports no symbols.
fn smoke_loader_rejects_missing_versions_section() -> TestResult {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::AcceptAll));
    let abi = crate::symbols::kernel_abi();
    let bytes = ElfBuilder::new_native()
        .modinfo(&modinfo_text("noversions", abi))
        .text(&[0xC3u8])
        .local_sym("narf_module_init", 0, (1 << 4) | 2, 5)
        .omit_versions()
        .build();
    match crate::loader::load_image(&bytes) {
        Err(crate::loader::LoadError::MissingVersions) => TestResult::Pass,
        Err(_) => TestResult::Fail("image without .narf_versions failed with the wrong error"),
        Ok(_) => TestResult::Fail("image without .narf_versions loaded"),
    }
}
kernel_test_in!(
    "modules/versions",
    smoke_loader_rejects_missing_versions_section
);

/// The `.narf_versions` table parser: a valid section parses and
/// looks up, an empty section is an empty table, and each malformed
/// shape is rejected with the reason the loader surfaces as
/// `LoadError::BadVersions`.
fn smoke_versions_table_parses_and_rejects() -> TestResult {
    use crate::versions::{parse_versions_section, VersionsError, VERSION_NAME_LEN};

    let bytes =
        match crate::versions::encode_table(&[("narf_printk", 0xABCD), ("narf_kmalloc", 0x1234)]) {
            Some(b) => b,
            None => return TestResult::Fail("test versions fixture did not encode"),
        };
    let table = match parse_versions_section(&bytes) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("valid versions section did not parse"),
    };
    if table.len() != 2
        || table.lookup("narf_printk") != Some(0xABCD)
        || table.lookup("narf_kmalloc") != Some(0x1234)
        || table.lookup("narf_absent").is_some()
    {
        return TestResult::Fail("versions table lookup returned the wrong entries");
    }

    if !parse_versions_section(&[])
        .map(|t| t.is_empty())
        .unwrap_or(false)
    {
        return TestResult::Fail("empty versions section should parse as an empty table");
    }

    // Size not a multiple of the entry size.
    let mut bad = bytes.clone();
    bad.push(0);
    if !matches!(
        parse_versions_section(&bad),
        Err(VersionsError::Malformed(_))
    ) {
        return TestResult::Fail("versions section with a partial entry was accepted");
    }

    // Name with no NUL terminator inside its 64 bytes.
    let mut unterminated = Vec::new();
    unterminated.extend_from_slice(&0xABCDu32.to_le_bytes());
    unterminated.extend(core::iter::repeat_n(b'x', VERSION_NAME_LEN));
    if !matches!(
        parse_versions_section(&unterminated),
        Err(VersionsError::Malformed(_))
    ) {
        return TestResult::Fail("versions entry without a NUL terminator was accepted");
    }

    // Duplicate name with a different CRC.
    let dup =
        match crate::versions::encode_table(&[("narf_printk", 0xABCD), ("narf_printk", 0x9999)]) {
            Some(b) => b,
            None => return TestResult::Fail("duplicate-name fixture did not encode"),
        };
    if !matches!(
        parse_versions_section(&dup),
        Err(VersionsError::Malformed(_))
    ) {
        return TestResult::Fail("duplicate name in versions section was accepted");
    }

    // Entry count above the bound.
    let mut many: Vec<(&str, u32)> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    for i in 0..(crate::versions::MAX_VERSION_ENTRIES + 1) {
        names.push(format!("narf_v{i:05}"));
    }
    for (i, name) in names.iter().enumerate() {
        many.push((name.as_str(), i as u32));
    }
    let over = match crate::versions::encode_table(&many) {
        Some(b) => b,
        None => return TestResult::Fail("over-bound fixture did not encode"),
    };
    if !matches!(
        parse_versions_section(&over),
        Err(VersionsError::Malformed(_))
    ) {
        return TestResult::Fail("versions section above the entry bound was accepted");
    }

    TestResult::Pass
}
kernel_test_in!("modules/versions", smoke_versions_table_parses_and_rejects);

fn smoke_manifest_parse_well_formed() -> TestResult {
    let raw = b"name=hello\nversion=0.2.0\nlicense=GPL-2.0-or-later\nauthor=Test\ndescription=A test module\ntarget_domain=net\nkernel_abi=0x12345678\nrequired_caps=NetIface:Write,DmaBuffer:Invoke\n";
    let m = match Manifest::parse(raw, 0x12345678) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("manifest parse"),
    };
    if m.name != "hello" || m.version != "0.2.0" || m.target_domain != "net" {
        return TestResult::Fail("manifest fields wrong");
    }
    if m.required_caps.len() != 2 {
        return TestResult::Fail("required_caps not parsed");
    }
    let has_net = m
        .required_caps
        .iter()
        .any(|rc| rc.kind == CapKind::NetIface && rc.right == 0b0_0010);
    let has_dma = m
        .required_caps
        .iter()
        .any(|rc| rc.kind == CapKind::DmaBuffer && rc.right == 0b1_0000);
    if !has_net || !has_dma {
        return TestResult::Fail("required_caps content wrong");
    }
    TestResult::Pass
}
kernel_test_in!("modules/manifest", smoke_manifest_parse_well_formed);

fn smoke_manifest_rejects_abi_mismatch() -> TestResult {
    let raw = b"name=q\nversion=0.1\nlicense=g\nauthor=a\ndescription=d\nkernel_abi=0xDEADBEEF\ntarget_domain=scratch\n";
    match Manifest::parse(raw, 0x12345678) {
        Err(ManifestError::AbiMismatch { .. }) => TestResult::Pass,
        _ => TestResult::Fail("abi mismatch must be rejected"),
    }
}
kernel_test_in!("modules/manifest", smoke_manifest_rejects_abi_mismatch);

fn smoke_manifest_depends_parsed() -> TestResult {
    let raw = b"name=m\ndepends=a,b\nkernel_abi=0x12345678\n";
    let m = match Manifest::parse(raw, 0x12345678) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("manifest parse"),
    };
    if m.depends.iter().map(|d| d.as_str()).collect::<Vec<_>>() != vec!["a", "b"] {
        return TestResult::Fail("depends=a,b not parsed");
    }
    // Empty entries are dropped.
    let raw = b"name=m\ndepends=a,,b,\nkernel_abi=0x12345678\n";
    let m = match Manifest::parse(raw, 0x12345678) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("manifest parse with empty entries"),
    };
    if m.depends.iter().map(|d| d.as_str()).collect::<Vec<_>>() != vec!["a", "b"] {
        return TestResult::Fail("empty depends entries must be dropped");
    }
    // A quoted value unwraps before splitting.
    let raw = b"name=m\ndepends=\"a,b\"\nkernel_abi=0x12345678\n";
    let m = match Manifest::parse(raw, 0x12345678) {
        Ok(m) => m,
        Err(_) => return TestResult::Fail("manifest parse with quoted depends"),
    };
    if m.depends.iter().map(|d| d.as_str()).collect::<Vec<_>>() != vec!["a", "b"] {
        return TestResult::Fail("quoted depends not unwrapped");
    }
    TestResult::Pass
}
kernel_test_in!("modules/manifest", smoke_manifest_depends_parsed);

fn smoke_manifest_depends_rejects_bad() -> TestResult {
    for bad in ["foo>=1.2", "foo=1.2", "foo bar", "foo/bar", "foo.ko"] {
        let raw = format!("name=m\ndepends={bad}\nkernel_abi=0x12345678\n");
        match Manifest::parse(raw.as_bytes(), 0x12345678) {
            Err(ManifestError::BadDepends(entry)) if entry == bad => {}
            _ => return TestResult::Fail("bad depends entry must fail with BadDepends"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("modules/manifest", smoke_manifest_depends_rejects_bad);

fn smoke_kernel_symbol_lookup_round_trip() -> TestResult {
    crate::symbols::__reset_for_test();
    crate::symbols::export("narf_io_alloc_coherent", 0xDEAD_BEEF_CAFEusize, 0xABCD);
    let mf = Manifest::default();
    match crate::symbols::resolve("narf_io_alloc_coherent", None, &mf) {
        Ok(r) if r.addr == 0xDEAD_BEEF_CAFEusize => TestResult::Pass,
        _ => TestResult::Fail("ksymtab lookup failed"),
    }
}
kernel_test_in!("modules/symbols", smoke_kernel_symbol_lookup_round_trip);

fn smoke_x86_pc32_roundtrip() -> TestResult {
    // text bytes laid out as: 32-bit zero at offset 0 will be patched.
    let mut buf = vec![0u8; 16];
    // Place buffer "at" 0x1000, symbol at 0x2010, addend = -4 (call-site convention).
    let target_addr = 0x1000u64;
    let sym = 0x2010u64;
    let addend = -4i64;
    apply_x86_64(
        &mut buf,
        0,
        target_addr,
        sym,
        addend,
        crate::elf::reloc::R_X86_64_PC32,
    )
    .expect("pc32 apply");
    let decoded = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as i32;
    let want = (sym as i64 + addend - target_addr as i64) as i32;
    if decoded == want {
        TestResult::Pass
    } else {
        TestResult::Fail("PC32 round-trip math")
    }
}
kernel_test_in!("modules/reloc", smoke_x86_pc32_roundtrip);

fn smoke_x86_plt32_overflow_caught() -> TestResult {
    let mut buf = vec![0u8; 8];
    // sym address 5 GiB above target — outside i32 range.
    let r = apply_x86_64(
        &mut buf,
        0,
        0u64,
        0x1_4000_0000u64,
        0,
        crate::elf::reloc::R_X86_64_PLT32,
    );
    match r {
        Err(RelocError::Overflow) => TestResult::Pass,
        _ => TestResult::Fail("PLT32 overflow should be caught"),
    }
}
kernel_test_in!("modules/reloc", smoke_x86_plt32_overflow_caught);

fn smoke_aarch64_call26_encoding() -> TestResult {
    let mut buf = vec![0u8; 8];
    // 4-byte aligned branch from 0x1000 to 0x1004 → displacement = 4
    // imm = 4 >> 2 = 1.
    apply_aarch64(
        &mut buf,
        0,
        0x1000u64,
        0x1004u64,
        0,
        crate::elf::reloc::R_AARCH64_CALL26,
    )
    .expect("call26 apply");
    let cur = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    if (cur & 0x03FF_FFFF) == 1 {
        TestResult::Pass
    } else {
        TestResult::Fail("CALL26 imm bits wrong")
    }
}
kernel_test_in!("modules/reloc", smoke_aarch64_call26_encoding);

fn smoke_aarch64_scaled_lo12_encoding() -> TestResult {
    use crate::elf::reloc::{
        R_AARCH64_ADD_ABS_LO12_NC, R_AARCH64_LDST128_ABS_LO12_NC, R_AARCH64_LDST16_ABS_LO12_NC,
        R_AARCH64_LDST32_ABS_LO12_NC, R_AARCH64_LDST64_ABS_LO12_NC, R_AARCH64_LDST8_ABS_LO12_NC,
    };
    // S + A crosses a page and ends in 0xabc. Use nonzero initial imm12
    // bits to verify the relocation replaces the entire field.
    for (ty, instruction, immediate) in [
        (R_AARCH64_ADD_ABS_LO12_NC, 0x9100_0021u32, 0xabc),
        // ldrb w1, [x1] / ldrh w1, [x1]: byte loads are unscaled, halfword
        // loads scale by two. A real rustc `.ko` emits both (a `static`
        // `AtomicBool` is read with `ldrb`).
        (R_AARCH64_LDST8_ABS_LO12_NC, 0x3940_0021, 0xabc),
        (R_AARCH64_LDST16_ABS_LO12_NC, 0x7940_0021, 0x55e),
        (R_AARCH64_LDST32_ABS_LO12_NC, 0xb940_0021, 0x2af),
        (R_AARCH64_LDST64_ABS_LO12_NC, 0xf940_0021, 0x157),
        (R_AARCH64_LDST128_ABS_LO12_NC, 0x3dc0_0021, 0xab),
    ] {
        let mut buf = (instruction | (0xfff << 10)).to_le_bytes();
        if apply_aarch64(&mut buf, 0, 0, 0xffff_0000_1234_0ffc, 0xac0, ty).is_err()
            || u32::from_le_bytes(buf) != (instruction | (immediate << 10))
        {
            return TestResult::Fail(
                "AArch64 low-12 relocation changed the opcode or encoded the wrong offset",
            );
        }
    }
    TestResult::Pass
}
kernel_test_in!("modules/reloc", smoke_aarch64_scaled_lo12_encoding);

fn smoke_cap_typed_export_blocks_missing_cap() -> TestResult {
    crate::symbols::__reset_for_test();
    crate::symbols::export_with_cap(
        "block_write_admit",
        0x1234usize,
        0x9999,
        CapKind::BlockDevice,
    );
    // Manifest without required_caps mentioning BlockDevice.
    let mf = Manifest::default();
    match crate::symbols::resolve("block_write_admit", None, &mf) {
        Err(crate::symbols::ResolveError::CapMissing(CapKind::BlockDevice)) => TestResult::Pass,
        _ => TestResult::Fail("cap-gated export should reject"),
    }
}
kernel_test_in!("modules/symbols", smoke_cap_typed_export_blocks_missing_cap);

/// #4018 item 5: the manifest *right* is enforced, not just the kind.
/// `BlockDevice:Read` must not resolve a write export; `Write` resolves
/// both write and read exports (Read \u{2282} Write in the lattice).
fn smoke_cap_right_is_enforced() -> TestResult {
    crate::symbols::__reset_for_test();
    crate::symbols::export_with_cap_right(
        "block_write_right",
        0x1234usize,
        0x9999,
        CapKind::BlockDevice,
        0b0_0010, // Write
    );
    crate::symbols::export_with_cap_right(
        "block_read_right",
        0x5678usize,
        0x8888,
        CapKind::BlockDevice,
        0b0_0001, // Read
    );
    let manifest = |right: u32| Manifest {
        required_caps: alloc::vec![crate::manifest::RequiredCap {
            kind: CapKind::BlockDevice,
            right,
        }]
        .into(),
        ..Default::default()
    };
    if crate::symbols::resolve("block_write_right", None, &manifest(0b0_0001)).is_ok() {
        return TestResult::Fail("Read manifest resolved a Write export");
    }
    if crate::symbols::resolve("block_write_right", None, &manifest(0b0_0010)).is_err() {
        return TestResult::Fail("Write manifest did not resolve a Write export");
    }
    if crate::symbols::resolve("block_read_right", None, &manifest(0b0_0010)).is_err() {
        return TestResult::Fail("Write manifest did not resolve a Read export");
    }
    if crate::symbols::resolve("block_read_right", None, &manifest(0b0_0001)).is_err() {
        return TestResult::Fail("Read manifest did not resolve a Read export");
    }
    TestResult::Pass
}
kernel_test_in!("modules/symbols", smoke_cap_right_is_enforced);

/// #4018 item 7: a module-owned registration may not shadow an existing
/// kernel (or other-module) export; same-owner re-registration is fine.
fn smoke_export_shadowing_refused() -> TestResult {
    crate::symbols::__reset_for_test();
    let kernel_name = crate::kabi::NAMES[0];
    let before = crate::symbols::resolve(kernel_name, None, &Manifest::default());
    let module = crate::symbols::alloc_module_id();
    let shadowed = crate::symbols::register_export_owned_by(
        module,
        crate::symbols::KernelExport {
            name: kernel_name,
            addr: 0xDEAD,
            crc: 0,
            required_cap: None,
            owner: module,
        },
    );
    if shadowed {
        return TestResult::Fail("module shadowed a kernel export");
    }
    let after = crate::symbols::resolve(kernel_name, None, &Manifest::default());
    match (before, after) {
        (Ok(a), Ok(b)) if a.addr == b.addr && b.owner == crate::symbols::KERNEL_MODULE_ID => {}
        _ => return TestResult::Fail("kernel export changed under a shadow attempt"),
    }
    // Same owner replacing its own entry still works.
    let own = crate::symbols::KernelExport {
        name: "narf_smoke_shadow_own",
        addr: 0x1000,
        crc: 1,
        required_cap: None,
        owner: module,
    };
    if !crate::symbols::register_export_owned_by(module, own)
        || !crate::symbols::register_export_owned_by(
            module,
            crate::symbols::KernelExport {
                addr: 0x2000,
                ..own
            },
        )
    {
        return TestResult::Fail("same-owner re-registration refused");
    }
    crate::symbols::unregister_exports_of(module);
    TestResult::Pass
}
kernel_test_in!("modules/symbols", smoke_export_shadowing_refused);

/// #4018 ambient census: every KABI export either resolves only with a
/// manifest cap or is on the reviewed AMBIENT_EXPORTS allowlist. A new
/// ungated export fails here until it is gated or allowlisted.
fn smoke_kabi_ambient_exports_are_pinned() -> TestResult {
    crate::symbols::__reset_for_test();
    let empty = Manifest::default();
    for name in crate::kabi::NAMES {
        let ambient = crate::kabi::AMBIENT_EXPORTS.contains(name);
        match crate::symbols::resolve(name, None, &empty) {
            Ok(_) if !ambient => {
                return TestResult::Fail("ungated KABI export not on the ambient allowlist");
            }
            Err(crate::symbols::ResolveError::CapMissing(_)) if ambient => {
                return TestResult::Fail("allowlisted ambient export is cap-gated");
            }
            _ => {}
        }
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_ambient_exports_are_pinned);

/// #4018 items 6-7 pin: driver-registration exports are cap-gated
/// (an empty manifest must not resolve them), and there is no
/// module-export KABI — a `.ko` cannot register its own exports,
/// so `register_export*` stays an in-kernel-only path and the
/// shadowing refusal in `smoke_export_shadowing_refused` is the
/// whole module-to-module story (DESIGN.md §2 census closure).
fn smoke_kabi_registration_exports_are_gated() -> TestResult {
    crate::symbols::__reset_for_test();
    let empty = Manifest::default();
    for name in [
        "narf_register_pci_driver",
        "narf_register_pci_class_driver",
        "narf_register_usb_driver",
        "narf_register_sdio_driver",
        "narf_register_dt_driver",
    ] {
        match crate::symbols::resolve(name, None, &empty) {
            Err(crate::symbols::ResolveError::CapMissing(_)) => {}
            _ => return TestResult::Fail("registration export resolved without a cap"),
        }
    }
    for name in crate::kabi::NAMES {
        if *name == "narf_register_export" || *name == "narf_export" {
            return TestResult::Fail("module-export KABI exists; DESIGN.md census is stale");
        }
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_registration_exports_are_gated);

/// #4165 slice 1: `narf_kmalloc` has no shared-heap fallback. Called
/// in FRAME context (this smoke's context) it returns null and counts
/// a `frame-context` refusal instead of handing back shared memory;
/// `narf_kfree` of a pointer the domain heap does not own is refused
/// by name and freed nowhere. Before this slice both silently used
/// the ordinary kernel heap.
fn smoke_kabi_kmalloc_refuses_without_fallback() -> TestResult {
    use narf_lib::assert::current_domain;
    use narf_lib::id::DomainId;
    use narf_memory::domain_heap::{refusal_count, AllocRefusal};

    if current_domain() != DomainId::FRAME {
        return TestResult::Skip("smoke is not running in FRAME context");
    }
    let before = refusal_count(AllocRefusal::FrameContext);
    // SAFETY: the export's blanket contract; invalid/FRAME requests
    // return null rather than allocating.
    let p = unsafe { crate::kabi::narf_kmalloc(64, 8) };
    if !p.is_null() {
        return TestResult::Fail("FRAME-context narf_kmalloc returned a pointer");
    }
    if refusal_count(AllocRefusal::FrameContext) != before + 1 {
        return TestResult::Fail("FRAME-context refusal was not counted by name");
    }

    // A stack address is foreign to the domain heap: refused, counted,
    // and — the assertion that matters — not forwarded to any
    // allocator's dealloc, which would corrupt it.
    let mut foreign = 0u64;
    let foreign_before = refusal_count(AllocRefusal::ForeignPointer);
    // SAFETY: deliberately foreign pointer; the export must refuse it
    // without dereferencing or freeing it.
    unsafe {
        crate::kabi::narf_kfree(core::ptr::addr_of_mut!(foreign) as *mut u8, 8, 8);
    }
    if refusal_count(AllocRefusal::ForeignPointer) != foreign_before + 1 {
        return TestResult::Fail("foreign-pointer free was not refused by name");
    }
    if foreign != 0 {
        return TestResult::Fail("foreign-pointer free touched the memory");
    }
    TestResult::Pass
}
kernel_test_in!("modules/kabi", smoke_kabi_kmalloc_refuses_without_fallback);

fn smoke_domain_placement_resolves_text_domain() -> TestResult {
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    let id = crate::domain::resolve("net").expect("net domain present");
    if id == narf_lib::id::DomainId::DRIVER_0 {
        TestResult::Pass
    } else {
        TestResult::Fail("net should map to DRIVER_0")
    }
}
kernel_test_in!(
    "modules/domain",
    smoke_domain_placement_resolves_text_domain
);

fn smoke_frame_confinement_reclaims_scratch_key() -> TestResult {
    // #4011 S5 slice 1: gate off keeps today's SCRATCH fallback;
    // gate on refuses undeclared, explicit-scratch, and aliased
    // key-15 placements, while a declared domain still resolves.
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::domain::register_domain("tcb_alias", narf_lib::id::DomainId::FRAME_TCB);
    use crate::domain::DomainError;
    if crate::domain::resolve_module_gated("", false) != Ok(narf_lib::id::DomainId::SCRATCH) {
        return TestResult::Fail("gate off: undeclared should fall back to SCRATCH");
    }
    if crate::domain::resolve_module_gated("", true) != Err(DomainError::ScratchReclaimed) {
        return TestResult::Fail("gate on: undeclared module must be refused");
    }
    if crate::domain::resolve_module_gated("scratch", true) != Err(DomainError::ScratchReclaimed) {
        return TestResult::Fail("gate on: explicit scratch must be refused");
    }
    if crate::domain::resolve_module_gated("tcb_alias", true) != Err(DomainError::ScratchReclaimed)
    {
        return TestResult::Fail("gate on: key-15 alias must be refused");
    }
    if crate::domain::resolve_module_gated("net", true) != Ok(narf_lib::id::DomainId::DRIVER_0) {
        return TestResult::Fail("gate on: declared domain must still resolve");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/domain",
    smoke_frame_confinement_reclaims_scratch_key
);

fn smoke_operator_grant_default_denies_beyond_allowlist() -> TestResult {
    use crate::manifest::RequiredCap;
    use crate::operator_grant::{effective_caps, RIGHT_GRANT, RIGHT_READ, RIGHT_WRITE};
    use narf_capabilities::CapKind;
    let declared = [
        // Ambient: ordinary driver caps at Read/Write.
        RequiredCap {
            kind: CapKind::BusDevice,
            right: RIGHT_WRITE,
        },
        RequiredCap {
            kind: CapKind::Firmware,
            right: RIGHT_READ,
        },
        // Not ambient: Firmware at Write, a sensitive kind, and
        // Grant at any kind (Grant satisfies every export gate).
        RequiredCap {
            kind: CapKind::Firmware,
            right: RIGHT_WRITE,
        },
        RequiredCap {
            kind: CapKind::Key,
            right: RIGHT_READ,
        },
        RequiredCap {
            kind: CapKind::BusDevice,
            right: RIGHT_GRANT,
        },
    ];
    let (effective, denied) = effective_caps(&declared, &[]);
    if effective.len() != 2 || denied.len() != 3 {
        return TestResult::Fail("self-declared caps beyond allowlist were not denied");
    }
    // An operator grant covers exactly what it names: Key:Read now
    // effective, Firmware:Write and BusDevice:Grant still denied.
    let grant = [RequiredCap {
        kind: CapKind::Key,
        right: RIGHT_READ,
    }];
    let (effective, denied) = effective_caps(&declared, &grant);
    if effective.len() != 3 || denied.len() != 2 {
        return TestResult::Fail("operator grant did not cover exactly the named cap");
    }
    // Grant parsing: load-param and name-keyed cmdline forms.
    let parsed = crate::operator_grant::parse_grant("Key:Read,Domain:Invoke");
    if parsed.map(|v| v.len()) != Ok(2) {
        return TestResult::Fail("caps= grant did not parse");
    }
    if crate::operator_grant::parse_grant("Nope:Read").is_ok() {
        return TestResult::Fail("bad caps= grant was accepted");
    }
    let cmdline = "other:Key:Grant;mine:Key:Read;*:Rng:Read";
    match crate::operator_grant::cmdline_grant(cmdline, "mine") {
        Ok(v) if v.len() == 2 => {}
        _ => return TestResult::Fail("modules_caps= name matching wrong"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/operator_grant",
    smoke_operator_grant_default_denies_beyond_allowlist
);

fn smoke_cross_module_refusal_policy() -> TestResult {
    use crate::operator_grant::cross_module_refused;
    use narf_lib::id::DomainId;
    let resident = [DomainId::DRIVER_0];
    // Unconfining backend + different-domain resident: refuse.
    if !cross_module_refused(false, false, &resident, DomainId::DRIVER_1) {
        return TestResult::Fail("cross-domain coexistence on unconfining backend allowed");
    }
    // Operator acceptance, separating backend, same domain, and no
    // resident module all allow.
    if cross_module_refused(false, true, &resident, DomainId::DRIVER_1)
        || cross_module_refused(true, false, &resident, DomainId::DRIVER_1)
        || cross_module_refused(false, false, &resident, DomainId::DRIVER_0)
        || cross_module_refused(false, false, &[], DomainId::DRIVER_1)
    {
        return TestResult::Fail("cross-module policy refused an allowed load");
    }
    TestResult::Pass
}
kernel_test_in!("modules/operator_grant", smoke_cross_module_refusal_policy);

fn smoke_lifecycle_loading_to_live() -> TestResult {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::symbols::set_kernel_abi(0xAAAA);
    let m = arc_test_module("lc_live", 0xAAAA);
    // SAFETY: `arc_test_module` sets `init_addr` to `noop_init`, a real
    // `extern "C" fn() -> i32`, and the module is freshly built in state
    // `Loading`, satisfying `invoke_init`'s contract.
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { crate::loader::invoke_init(&m) };
    if r.is_err() {
        return TestResult::Fail("invoke_init failed");
    }
    let state = *m.state.lock();
    if state == ModuleState::Live {
        TestResult::Pass
    } else {
        TestResult::Fail("module didn't reach Live")
    }
}
kernel_test_in!("modules/lifecycle", smoke_lifecycle_loading_to_live);

static EXIT_OWNER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
extern "C" fn record_exit_owner() {
    EXIT_OWNER.store(
        crate::symbols::current_execution_id().0,
        core::sync::atomic::Ordering::Release,
    );
}

fn smoke_lifecycle_rmmod_clean_unload() -> TestResult {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::symbols::set_kernel_abi(0xBEEF);
    let mut m = arc_test_module("lc_unload", 0xBEEF);
    narf_lib::tcb_arena::TcbArc::get_mut(&mut m)
        .unwrap()
        .exit_addr = Some(record_exit_owner as usize);
    // SAFETY: freshly built module in state `Loading` with `init_addr` =
    // `noop_init` (a real `extern "C"` fn), satisfying `invoke_init`.
    // SAFETY: Valid memory or trusted environment
    unsafe { crate::loader::invoke_init(&m) }.expect("init");
    // SAFETY: the module is now `Live` (init succeeded above) with refcount
    // zero, and `exit_addr` is a real `extern "C"` owner-recording callback, so
    // `invoke_exit`'s Live-state contract is met.
    // SAFETY: Valid memory or trusted environment
    EXIT_OWNER.store(0, core::sync::atomic::Ordering::Release);
    let enclosing = crate::symbols::ModuleId(0xffff_ffff_7311);
    let previous = crate::symbols::swap_execution_context(enclosing);
    // SAFETY: same real exit callback and Live/zero-refcount contract above.
    let r = unsafe { crate::loader::invoke_exit(&m) };
    let restored = crate::symbols::current_execution_id();
    crate::symbols::swap_execution_context(previous);
    if r.is_err() {
        return TestResult::Fail("invoke_exit failed");
    }
    if EXIT_OWNER.load(core::sync::atomic::Ordering::Acquire) != m.id.0 || restored != enclosing {
        return TestResult::Fail(
            "module exit cleanup used a foreign owner or failed to restore enclosing owner",
        );
    }
    let state = *m.state.lock();
    if state == ModuleState::Dead {
        TestResult::Pass
    } else {
        TestResult::Fail("module didn't reach Dead")
    }
}
kernel_test_in!("modules/lifecycle", smoke_lifecycle_rmmod_clean_unload);

fn smoke_lifecycle_rmmod_blocks_on_refcount() -> TestResult {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::symbols::set_kernel_abi(0xCC);
    let m = arc_test_module("lc_busy", 0xCC);
    // SAFETY: freshly built module in state `Loading` with `init_addr` =
    // `noop_init` (a real `extern "C"` fn), satisfying `invoke_init`.
    // SAFETY: Valid memory or trusted environment
    unsafe { crate::loader::invoke_init(&m) }.expect("init");
    // Hold a ref so exit will refuse.
    m.refcount.get();
    // SAFETY: the module is `Live` (init succeeded) and `exit_addr` =
    // `noop_exit`; `invoke_exit` short-circuits on the non-zero refcount
    // before calling exit, but its Live-state contract is met regardless.
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { crate::loader::invoke_exit(&m) };
    match r {
        Err(crate::lifecycle::LifecycleError::Busy(1)) => TestResult::Pass,
        _ => TestResult::Fail("exit must block on refcount > 0"),
    }
}
kernel_test_in!(
    "modules/lifecycle",
    smoke_lifecycle_rmmod_blocks_on_refcount
);

fn smoke_proc_modules_format() -> TestResult {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::symbols::set_kernel_abi(0xD0);
    let m = arc_test_module("pm_fmt", 0xD0);
    let _ = crate::registry::insert_unique(m.clone());
    let line = crate::proc_modules::render_one(&m, true);
    if line.contains("pm_fmt") && line.contains("0x") && line.contains("Loading") {
        TestResult::Pass
    } else {
        TestResult::Fail("/proc/modules line missing fields")
    }
}
kernel_test_in!("modules/procfs", smoke_proc_modules_format);

/// The address column follows `/proc/kallsyms`' rule (Linux
/// `modules_open`): a reader `kallsyms_show_value` refuses sees
/// `0x0000000000000000`, an allowed reader sees the real base. The
/// test module's base is whatever the loader assigned, so the allowed
/// line is checked against `base_addr` itself rather than a literal.
fn smoke_proc_modules_address_follows_kallsyms_policy() -> TestResult {
    crate::registry::__reset_for_test();
    let m = arc_test_module("pm_addr", 0);
    let shown = crate::proc_modules::render_one(&m, true);
    let hidden = crate::proc_modules::render_one(&m, false);
    crate::registry::__reset_for_test();
    if !hidden.ends_with("0x0000000000000000") {
        return TestResult::Fail("/proc/modules showed a base to a refused reader");
    }
    let expect = alloc::format!("0x{:016x}", m.base_addr());
    if m.base_addr() != 0 && !shown.ends_with(&expect) {
        return TestResult::Fail("/proc/modules hid the base from an allowed reader");
    }
    // Everything but the address column is identical either way.
    if shown[..shown.len() - 18] != hidden[..hidden.len() - 18] {
        return TestResult::Fail("/proc/modules lines differ beyond the address");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/procfs",
    smoke_proc_modules_address_follows_kallsyms_policy
);

fn smoke_sysfs_refcnt_reads_count() -> TestResult {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::symbols::set_kernel_abi(0xE0);
    let m = arc_test_module("sf_ref", 0xE0);
    let _ = crate::registry::insert_unique(m.clone());
    let kobj = crate::sysfs_module::install_module(&m);
    m.refcount.get();
    m.refcount.get();
    let out = kobj.attr_show("refcnt").unwrap_or_default();
    if out.trim() == "2" {
        TestResult::Pass
    } else {
        TestResult::Fail("/sys refcnt didn't reflect counter")
    }
}
kernel_test_in!("modules/sysfs", smoke_sysfs_refcnt_reads_count);

fn smoke_param_sysfs_rw_round_trip() -> TestResult {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::symbols::set_kernel_abi(0xF0);
    let m = arc_test_module_with_params("sf_param", 0xF0, b"debug=1\nname=hi\n");
    let _ = crate::registry::insert_unique(m.clone());
    let kobj = crate::sysfs_module::install_module(&m);
    let params_kobj = kobj.get_child("parameters").expect("parameters dir");
    let initial = params_kobj.attr_show("debug").unwrap_or_default();
    if initial.trim() != "1" {
        return TestResult::Fail("initial param read mismatch");
    }
    let st = params_kobj.attr_store("debug", b"7");
    if st.is_none() {
        return TestResult::Fail("debug should be writable");
    }
    let after = params_kobj.attr_show("debug").unwrap_or_default();
    if after.trim() != "7" {
        return TestResult::Fail("write didn't persist");
    }
    TestResult::Pass
}
kernel_test_in!("modules/params", smoke_param_sysfs_rw_round_trip);

fn smoke_two_modules_dep_refcount() -> TestResult {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::symbols::set_kernel_abi(0xFF);
    // Module A loads + registers an exported symbol.
    let a = arc_test_module("a_dep", 0xFF);
    let _ = crate::registry::insert_unique(a.clone());
    // Only a Live module can be unloaded (a Loading one is still running
    // init), so bring A up first.
    // SAFETY: freshly built module in state `Loading` with `init_addr` =
    // `noop_init` (a real `extern "C"` fn), satisfying `invoke_init`.
    if unsafe { crate::loader::invoke_init(&a) }.is_err() {
        return TestResult::Fail("fixture init");
    }
    // Simulate B holding a reference to A via the refcount.
    a.refcount.get();
    // SAFETY: module `a` is Live with `exit_addr` = `noop_exit` (a real
    // `extern "C"` fn); `invoke_exit` returns Busy on the held refcount
    // before invoking exit, meeting its state contract.
    // SAFETY: Valid memory or trusted environment
    let unload = unsafe { crate::loader::invoke_exit(&a) };
    match unload {
        Err(crate::lifecycle::LifecycleError::Busy(1)) => {
            // Drop B's reference and retry — must succeed now.
            a.refcount.put();
            // SAFETY: refcount is now zero and `exit_addr` = `noop_exit`
            // (a real `extern "C"` fn); the module is still Live, so
            // `invoke_exit` may now run the exit routine soundly.
            // SAFETY: Valid memory or trusted environment
            match unsafe { crate::loader::invoke_exit(&a) } {
                Ok(_) => TestResult::Pass,
                Err(_) => TestResult::Fail("second rmmod after refcount=0 failed"),
            }
        }
        _ => TestResult::Fail("first rmmod with refcount=1 should have been Busy"),
    }
}
kernel_test_in!("modules/lifecycle", smoke_two_modules_dep_refcount);

fn smoke_signature_accept_all_policy() -> TestResult {
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::AcceptAll));
    match crate::sign::verify(&[0u8; 32]) {
        crate::sign::VerifyDecision::Allow => TestResult::Pass,
        _ => TestResult::Fail("default verifier should allow"),
    }
}
kernel_test_in!("modules/sign", smoke_signature_accept_all_policy);

fn smoke_signature_install_rejecter() -> TestResult {
    #[derive(Debug)]
    struct AlwaysReject;
    impl crate::sign::ModuleVerifier for AlwaysReject {
        fn verify(&self, _: &[u8]) -> crate::sign::VerifyDecision {
            crate::sign::VerifyDecision::Reject("test")
        }
    }
    crate::sign::install_verifier(alloc::boxed::Box::new(AlwaysReject));
    let outcome = crate::sign::verify(&[0u8; 4]);
    // Restore default for downstream tests.
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::AcceptAll));
    match outcome {
        crate::sign::VerifyDecision::Reject(_) => TestResult::Pass,
        _ => TestResult::Fail("rejecter should fire"),
    }
}
kernel_test_in!("modules/sign", smoke_signature_install_rejecter);

fn smoke_loader_rejects_recognized_module_signature() -> TestResult {
    #[derive(Debug)]
    struct AlwaysReject;
    impl crate::sign::ModuleVerifier for AlwaysReject {
        fn verify(&self, _: &[u8]) -> crate::sign::VerifyDecision {
            crate::sign::VerifyDecision::Reject("test")
        }
    }

    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    let abi = crate::symbols::compute_abi_hash();
    crate::symbols::set_kernel_abi(abi);
    let modinfo = format!(
        "name=signed_gate\nversion=0.1\nlicense=GPL-2.0-or-later\nauthor=t\ndescription=d\ntarget_domain=scratch\nkernel_abi=0x{abi:08x}\n"
    );
    let image = ElfBuilder::new_native()
        .modinfo(modinfo.as_bytes())
        .text(&[0u8; 16])
        .local_sym("narf_module_init", 0, (1 << 4) | 2, 5)
        .build();
    crate::sign::install_verifier(alloc::boxed::Box::new(AlwaysReject));
    let outcome = crate::loader::load_image(&image);
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::AcceptAll));
    match outcome {
        Err(crate::loader::LoadError::SignatureRejected("test")) => TestResult::Pass,
        _ => TestResult::Fail("recognized NARF module bypassed signature policy"),
    }
}
kernel_test_in!(
    "modules/sign",
    smoke_loader_rejects_recognized_module_signature
);

fn smoke_ed25519_module_signature_and_tamper() -> TestResult {
    // Public test vector shared with the firmware verifier: Ed25519 over the
    // BLAKE3 digest of "abc". No production private key is embedded.
    const PUBLIC: [u8; 32] = [
        33, 82, 248, 209, 155, 121, 29, 36, 69, 50, 66, 225, 95, 46, 171, 108, 183, 207, 250, 123,
        106, 94, 211, 0, 151, 150, 14, 6, 152, 129, 219, 18,
    ];
    const FINGERPRINT: [u8; 32] = [
        48, 151, 226, 222, 226, 203, 74, 52, 181, 56, 64, 205, 183, 5, 174, 215, 16, 103, 195, 111,
        104, 219, 14, 15, 85, 156, 63, 63, 160, 67, 49, 95,
    ];
    const SIGNATURE: [u8; 64] = [
        218, 183, 132, 15, 164, 211, 68, 93, 89, 43, 166, 255, 251, 82, 232, 95, 148, 136, 165,
        219, 224, 227, 24, 245, 89, 32, 211, 5, 171, 3, 54, 144, 22, 197, 138, 230, 208, 224, 203,
        63, 194, 149, 40, 212, 190, 124, 167, 128, 84, 171, 136, 65, 229, 190, 29, 78, 226, 91,
        129, 50, 133, 165, 24, 15,
    ];

    crate::sign::__reset_for_test();
    crate::sign::install_build_trusted_signers();
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::SignatureVerifier::new(
        crate::sign::SignaturePolicy::Any,
    )));
    let mut image = b"abc".to_vec();
    image.extend_from_slice(&SIGNATURE);
    image.extend_from_slice(&FINGERPRINT);
    image.extend_from_slice(&crate::sign::MODULE_TRAILER_VERSION.to_le_bytes());
    image.extend_from_slice(&crate::sign::MODULE_TRAILER_ALG_ED25519_BLAKE3.to_le_bytes());
    image.extend_from_slice(&crate::sign::MODULE_TRAILER_MAGIC);

    if !matches!(
        crate::sign::verify(&image),
        crate::sign::VerifyDecision::Reject(_)
    ) {
        return TestResult::Fail("untrusted module signer was accepted");
    }
    crate::sign::register_trusted_signer(FINGERPRINT, PUBLIC);
    if crate::sign::verify(&image) != crate::sign::VerifyDecision::Allow {
        return TestResult::Fail("trusted independent module signature was rejected");
    }
    image[0] ^= 1;
    let tamper = crate::sign::verify(&image);
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::AcceptAll));
    match tamper {
        crate::sign::VerifyDecision::Reject(_) => TestResult::Pass,
        crate::sign::VerifyDecision::Allow => {
            TestResult::Fail("tampered signed module was accepted")
        }
    }
}
kernel_test_in!("modules/sign", smoke_ed25519_module_signature_and_tamper);

fn smoke_signed_compressed_envelope_authenticates_exact_bytes() -> TestResult {
    // Public vector generated from a deterministic test-only signer over the
    // exact NRFCMOD v1 envelope for the literal-only LZ4 block "abc".
    const PUBLIC: [u8; 32] = [
        248, 12, 204, 220, 228, 174, 28, 7, 174, 32, 138, 42, 223, 153, 163, 16, 174, 66, 7, 224,
        48, 111, 160, 35, 97, 16, 176, 104, 39, 187, 184, 208,
    ];
    const FINGERPRINT: [u8; 32] = [
        249, 147, 191, 38, 97, 200, 168, 13, 30, 192, 152, 164, 159, 111, 176, 29, 57, 67, 154, 29,
        93, 98, 149, 169, 174, 67, 89, 80, 2, 101, 54, 218,
    ];
    const SIGNATURE: [u8; 64] = [
        50, 136, 107, 90, 101, 16, 50, 109, 187, 193, 82, 89, 70, 72, 40, 174, 208, 159, 133, 58,
        217, 126, 241, 252, 135, 226, 160, 141, 104, 5, 229, 116, 89, 255, 53, 31, 190, 40, 124,
        251, 65, 52, 96, 168, 148, 174, 69, 14, 167, 206, 0, 198, 182, 220, 99, 158, 4, 191, 226,
        171, 14, 135, 21, 15,
    ];

    let mut image = match crate::compression::envelope_lz4(3, &[0x30, b'a', b'b', b'c']) {
        Ok(image) => image,
        Err(_) => return TestResult::Fail("could not construct signed compression vector"),
    };
    image.extend_from_slice(&SIGNATURE);
    image.extend_from_slice(&FINGERPRINT);
    image.extend_from_slice(&crate::sign::MODULE_TRAILER_VERSION.to_le_bytes());
    image.extend_from_slice(&crate::sign::MODULE_TRAILER_ALG_ED25519_BLAKE3.to_le_bytes());
    image.extend_from_slice(&crate::sign::MODULE_TRAILER_MAGIC);

    crate::sign::__reset_for_test();
    crate::sign::install_build_trusted_signers();
    crate::sign::register_trusted_signer(FINGERPRINT, PUBLIC);
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::SignatureVerifier::new(
        crate::sign::SignaturePolicy::Any,
    )));
    if crate::sign::verify(&image) != crate::sign::VerifyDecision::Allow {
        return TestResult::Fail("signed compressed envelope was rejected");
    }

    // The declared decompressed length is inside the signature. Altering it
    // must fail authentication before the loader could allocate that length.
    image[16] ^= 1;
    let tamper = crate::sign::verify(&image);
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::AcceptAll));
    match tamper {
        crate::sign::VerifyDecision::Reject(_) => TestResult::Pass,
        crate::sign::VerifyDecision::Allow => {
            TestResult::Fail("tampered compressed-module header was accepted")
        }
    }
}
kernel_test_in!(
    "modules/sign",
    smoke_signed_compressed_envelope_authenticates_exact_bytes
);

fn smoke_compressed_module_round_trip_is_bounded() -> TestResult {
    let plain = vec![0x5au8; 96 * 1024];
    let mut compressed = vec![0u8; narf_memory::compress::lz4_max_compressed_len(plain.len())];
    let written = match narf_memory::compress::lz4_encode(&plain, &mut compressed) {
        Ok(written) => written,
        Err(_) => return TestResult::Fail("LZ4 encode failed"),
    };
    compressed.truncate(written);
    let envelope = match crate::compression::envelope_lz4(plain.len(), &compressed) {
        Ok(envelope) => envelope,
        Err(_) => return TestResult::Fail("module compression envelope rejected valid lengths"),
    };
    let decoded = match crate::compression::decompress(&envelope) {
        Ok(decoded) => decoded,
        Err(_) => return TestResult::Fail("module compression envelope failed to decode"),
    };
    if decoded != plain {
        return TestResult::Fail("compressed module payload did not round-trip");
    }

    let mut oversized = envelope;
    oversized[16..20]
        .copy_from_slice(&((crate::compression::MAX_MODULE_FILE_BYTES as u32) + 1).to_le_bytes());
    match crate::compression::decompress(&oversized) {
        Err(crate::compression::CompressionError::TooLarge) => TestResult::Pass,
        _ => TestResult::Fail("oversized decompressed length was not rejected before allocation"),
    }
}
kernel_test_in!(
    "modules/compression",
    smoke_compressed_module_round_trip_is_bounded
);

fn smoke_compressed_module_authenticates_before_decompression() -> TestResult {
    #[derive(Debug)]
    struct AlwaysReject;
    impl crate::sign::ModuleVerifier for AlwaysReject {
        fn verify(&self, _: &[u8]) -> crate::sign::VerifyDecision {
            crate::sign::VerifyDecision::Reject("compression ordering")
        }
    }

    // This is a correctly-framed envelope containing a deliberately invalid
    // LZ4 stream. Signature rejection must win; observing Compression here
    // would mean untrusted bytes reached the decoder first.
    let envelope = match crate::compression::envelope_lz4(64, &[0xff]) {
        Ok(envelope) => envelope,
        Err(_) => return TestResult::Fail("could not construct compression ordering fixture"),
    };
    crate::sign::install_verifier(alloc::boxed::Box::new(AlwaysReject));
    let outcome = crate::loader::load_image(&envelope);
    crate::sign::install_verifier(alloc::boxed::Box::new(crate::sign::AcceptAll));
    match outcome {
        Err(crate::loader::LoadError::SignatureRejected("compression ordering")) => {
            TestResult::Pass
        }
        _ => TestResult::Fail("compressed module reached decoder before authentication"),
    }
}
kernel_test_in!(
    "modules/compression",
    smoke_compressed_module_authenticates_before_decompression
);

// ───────────────────────────────────────────────────────────────────
// Helpers
// ───────────────────────────────────────────────────────────────────

/// Build a tiny module manually (not via the ELF loader) so lifecycle
/// tests don't need a real init function pointer.
fn arc_test_module(name: &str, abi: u32) -> narf_lib::tcb_arena::TcbArc<crate::loader::Module> {
    let raw = format!(
        "name={}\nversion=0.1\nlicense=GPL-2.0-or-later\nauthor=t\ndescription=d\nkernel_abi=0x{:08x}\ntarget_domain=scratch\n",
        name, abi
    );
    let mf = Manifest::parse(raw.as_bytes(), abi).expect("manifest");
    narf_lib::tcb_arena::TcbArc::new(crate::loader::Module {
        id: crate::symbols::alloc_module_id(),
        manifest: mf,
        domain: narf_lib::id::DomainId::SCRATCH,
        image_size: 0,
        // No mapped image: these helpers exercise the lifecycle, registry and
        // param paths, not the loader, so there is nothing to map. Every
        // consumer treats `None` as "already released".
        image: narf_lib::sync::IrqSafeSpinLock::new(None),
        placements: narf_lib::tcb_arena::TcbVec::new(),
        kallsyms: narf_lib::tcb_arena::TcbVec::new(),
        init_addr: noop_init as usize,
        exit_addr: Some(noop_exit as usize),
        params: narf_lib::tcb_arena::TcbVec::new(),
        deps: narf_lib::tcb_arena::TcbVec::new(),
        refcount: crate::refcount::RefCount::new(),
        state: narf_lib::sync::IrqSafeSpinLock::new(crate::lifecycle::ModuleState::Loading),
    })
}

#[allow(dead_code)] // TODO(narf): unused — reserved for a not-yet-wired path
fn arc_test_module_with_params(
    name: &str,
    abi: u32,
    params_bytes: &[u8],
) -> narf_lib::tcb_arena::TcbArc<crate::loader::Module> {
    let m = arc_test_module(name, abi);
    let slots = crate::params::parse_section(params_bytes);
    // We can't mutate the TcbArc<Module>'s `params` Vec directly because
    // it's behind Arc; rebuild a fresh Arc with the same fields.
    let new = crate::loader::Module {
        id: crate::symbols::alloc_module_id(),
        manifest: m.manifest.clone(),
        domain: m.domain,
        image_size: m.image_size,
        image: narf_lib::sync::IrqSafeSpinLock::new(None),
        placements: narf_lib::tcb_arena::TcbVec::new(),
        kallsyms: narf_lib::tcb_arena::TcbVec::new(),
        init_addr: m.init_addr,
        exit_addr: m.exit_addr,
        params: slots,
        deps: narf_lib::tcb_arena::TcbVec::new(),
        refcount: crate::refcount::RefCount::new(),
        state: narf_lib::sync::IrqSafeSpinLock::new(crate::lifecycle::ModuleState::Loading),
    };
    narf_lib::tcb_arena::TcbArc::new(new)
}

extern "C" fn noop_init() -> i32 {
    0
}
extern "C" fn noop_exit() {}

// Avoid unused-import warnings for the elf builder + types used only
// in one branch.
#[allow(dead_code)]
fn _ensure_builder_compiles() -> Vec<u8> {
    ElfBuilder::new_aarch64()
        .modinfo(&modinfo_text("x", 0))
        .text(&[0u8; 4])
        .local_sym("narf_module_init", 0, (1 << 4) | 2, 5)
        .undef_sym("printk", 1u8 << 4)
        .add_rela(5, 0, 2, 1, 0)
        .kparams(b"a=b\n")
        .build()
}

// Suppress dead-code warnings on imports only used in the test build.
#[allow(dead_code)]
fn _force_elf_imports(_h: Elf64Header) {
    let _ = (SHT_PROGBITS, SHT_NOBITS, SHT_RELA, SHT_SYMTAB, SHT_STRTAB);
    let _ = (SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE);
    let _ = parse_section;
    let _ = section_name;
}

// ── Foreign-image classification (systemd modprobe fast-succeed) ─────
//
// A foreign Linux `.ko` (or any non-NARF ELF) that reaches
// `finit_module`/`init_module` must be classified as "not one of ours"
// so the userspace shim can answer with a success no-op. That keeps
// `systemd-modules-load` and `modprobe@.service` from failing the unit
// (and blocking dependents) on a kernel that is monolithic by design.

fn smoke_foreign_image_missing_modinfo_is_foreign() -> TestResult {
    use crate::loader::LoadError;
    use crate::manifest::ManifestError;
    use crate::syscalls::ModuleSyscallError;
    // A Linux `.ko` lacks NARF's `.modinfo` → Manifest(Missing).
    let e = ModuleSyscallError::Load(LoadError::Manifest(ManifestError::Missing));
    if e.is_foreign_image() {
        TestResult::Pass
    } else {
        TestResult::Fail("missing-modinfo image must classify as foreign")
    }
}
kernel_test_in!(
    "modules/compat",
    smoke_foreign_image_missing_modinfo_is_foreign
);

fn smoke_foreign_image_no_symbols_is_foreign() -> TestResult {
    use crate::loader::LoadError;
    use crate::syscalls::ModuleSyscallError;
    let e = ModuleSyscallError::Load(LoadError::NoSymbols);
    if e.is_foreign_image() {
        TestResult::Pass
    } else {
        TestResult::Fail("no-symbols image must classify as foreign")
    }
}
kernel_test_in!("modules/compat", smoke_foreign_image_no_symbols_is_foreign);

fn smoke_real_module_failures_are_not_foreign() -> TestResult {
    use crate::loader::LoadError;
    use crate::syscalls::ModuleSyscallError;
    // Failures that happen only *after* an image is recognised as a
    // NARF module must NOT be swallowed as success.
    let already = ModuleSyscallError::Load(LoadError::AlreadyLoaded(String::from("dup")));
    let signature = ModuleSyscallError::Load(LoadError::SignatureRejected("test"));
    let compression = ModuleSyscallError::Load(LoadError::Compression(
        crate::compression::CompressionError::Truncated,
    ));
    let missing_versions = ModuleSyscallError::Load(LoadError::MissingVersions);
    let bad_versions = ModuleSyscallError::Load(LoadError::BadVersions("test"));
    let not_found = ModuleSyscallError::NotFound;
    if already.is_foreign_image() {
        return TestResult::Fail("AlreadyLoaded must not classify as foreign");
    }
    if signature.is_foreign_image() || signature.to_errno() != -129 {
        return TestResult::Fail("signature rejection must surface as EKEYREJECTED");
    }
    if compression.is_foreign_image() || compression.to_errno() != -8 {
        return TestResult::Fail("claimed compressed module failure must surface as ENOEXEC");
    }
    // A recognised NARF module that fails version checks is a real
    // failure, not a foreign image: it must surface -ENOEXEC, never
    // the success no-op.
    if missing_versions.is_foreign_image() || missing_versions.to_errno() != -8 {
        return TestResult::Fail("missing versions section must surface as ENOEXEC");
    }
    if bad_versions.is_foreign_image() || bad_versions.to_errno() != -8 {
        return TestResult::Fail("malformed versions section must surface as ENOEXEC");
    }
    if not_found.is_foreign_image() {
        return TestResult::Fail("NotFound must not classify as foreign");
    }
    TestResult::Pass
}
kernel_test_in!("modules/compat", smoke_real_module_failures_are_not_foreign);

fn smoke_depends_errors_map_to_errno() -> TestResult {
    use crate::loader::LoadError;
    use crate::syscalls::ModuleSyscallError;
    let missing = ModuleSyscallError::Load(LoadError::MissingDependency {
        module: String::from("consumer"),
        dep: String::from("provider"),
    });
    if missing.is_foreign_image() || missing.to_errno() != -2 {
        return TestResult::Fail("missing dependency must surface as ENOENT");
    }
    let cycle = ModuleSyscallError::Load(LoadError::CircularDependency {
        cycle: String::from("a -> b -> a"),
    });
    if cycle.is_foreign_image() || cycle.to_errno() != -40 {
        return TestResult::Fail("circular dependency must surface as ELOOP");
    }
    let bad = ModuleSyscallError::Load(LoadError::Manifest(ManifestError::BadDepends(
        String::from("foo>=1.2"),
    )));
    if bad.to_errno() != -22 {
        return TestResult::Fail("BadDepends must surface as EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("modules/compat", smoke_depends_errors_map_to_errno);

fn smoke_load_foreign_ko_shape_is_foreign() -> TestResult {
    use crate::syscalls::{sys_init_module, ModuleSyscallError};
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    crate::symbols::set_kernel_abi(0);
    // Well-formed Elf64 REL shell with no `.modinfo` — the shape a
    // stripped Linux `.ko` presents to `finit_module`.
    let bytes = ElfBuilder::new_native()
        .modinfo(b"")
        .text(&[0xC3u8])
        .local_sym("narf_module_init", 0, (1 << 4) | 2, 5)
        .build();
    match sys_init_module(&bytes) {
        Err(ref e) if e.is_foreign_image() => TestResult::Pass,
        Err(_) => {
            TestResult::Fail("foreign .ko shell should classify as foreign, not a hard error")
        }
        Ok(_) => {
            let _ = ModuleSyscallError::NotFound; // keep the import used
            TestResult::Fail("foreign .ko shell must not load as a NARF module")
        }
    }
}
kernel_test_in!("modules/compat", smoke_load_foreign_ko_shape_is_foreign);

// ── Inter-module dependencies ──────────────────────────────────────────

/// Absolute 64-bit relocation for the running arch. Range-unlimited on both,
/// so these smokes exercise the dependency edge and not the veneer path.
#[cfg(target_arch = "aarch64")]
const ABS64_RELOC: u32 = crate::elf::reloc::R_AARCH64_ABS64;
#[cfg(not(target_arch = "aarch64"))]
const ABS64_RELOC: u32 = crate::elf::reloc::R_X86_64_64;

/// Resolving a symbol owned by another module must record a dependency edge.
///
/// Without one, `rmmod provider` succeeds while a consumer still holds a
/// relocated pointer into the provider's text — the use-after-free DESIGN.md
/// §6 lists under "deferred items". The edge is what lets `delete_module`
/// answer EBUSY instead.
fn smoke_load_records_dependency_on_provider() -> TestResult {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    let abi = crate::symbols::kernel_abi();

    // Stand in for a symbol another module exported during its init. The
    // relocator pins the provider when it resolves the symbol, and a pin
    // needs a live module in the registry, so register one.
    let provider_module = arc_test_module("provider", abi);
    *provider_module.state.lock() = ModuleState::Live;
    let provider = provider_module.id;
    if !crate::registry::insert_unique(provider_module.clone()) {
        return TestResult::Fail("could not register the providing module");
    }
    crate::symbols::register_export_owned_by(
        provider,
        crate::symbols::KernelExport {
            name: "narf_smoke_provided",
            addr: 0x1000,
            crc: 0,
            required_cap: None,
            owner: provider,
        },
    );

    // symtab: 0 reserved, 1 = the local init, 2 = the undef reference.
    let bytes = ElfBuilder::new_native()
        .modinfo(&modinfo_text("consumer", abi))
        .text(&[0u8; 16])
        .local_sym("narf_module_init", 0, (1 << 4) | 2, 5)
        .undef_sym("narf_smoke_provided", 1u8 << 4)
        .version_entry("narf_smoke_provided", 0)
        .add_rela(5, 8, 2, ABS64_RELOC, 0)
        .build();

    match crate::loader::load_image(&bytes) {
        Ok(m) => {
            let recorded = m.deps.len() == 1 && m.deps[0] == provider;
            // SAFETY: the module never entered the registry and its init
            // never ran, so nothing references its image.
            unsafe { crate::loader::release_image(&m) };
            // Drop the pin the load took on the provider.
            provider_module.refcount.put();
            crate::registry::__reset_for_test();
            if recorded {
                TestResult::Pass
            } else {
                TestResult::Fail("load did not record a dependency on the providing module")
            }
        }
        Err(_) => {
            crate::registry::__reset_for_test();
            TestResult::Fail("load_image rejected a reference to a module-owned export")
        }
    }
}
kernel_test_in!("modules/deps", smoke_load_records_dependency_on_provider);

/// Symbols owned by the kernel itself must NOT create an edge — the kernel
/// never unloads, and pinning it would be meaningless bookkeeping on every
/// relocation a module makes.
fn smoke_kernel_owned_symbols_create_no_dependency() -> TestResult {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    let abi = crate::symbols::kernel_abi();

    // `__reset_for_test` restores the kernel ABI surface, so this resolves
    // against a genuinely kernel-owned export.
    let name = crate::kabi::NAMES[0];
    // The fixture must carry the export's real CRC, or the loader's
    // version check — not the dependency edge — decides this load.
    let crc = match crate::symbols::resolve(name, None, &crate::manifest::Manifest::default()) {
        Ok(r) => r.crc,
        Err(_) => {
            return TestResult::Fail("could not read the kernel export's CRC for the fixture");
        }
    };
    let bytes = ElfBuilder::new_native()
        .modinfo(&modinfo_text("kernel-only", abi))
        .text(&[0u8; 16])
        .local_sym("narf_module_init", 0, (1 << 4) | 2, 5)
        .undef_sym(name, 1u8 << 4)
        .version_entry(name, crc)
        .add_rela(5, 8, 2, ABS64_RELOC, 0)
        .build();

    match crate::loader::load_image(&bytes) {
        Ok(m) => {
            let empty = m.deps.is_empty();
            // SAFETY: never registered, never initialised.
            unsafe { crate::loader::release_image(&m) };
            if empty {
                TestResult::Pass
            } else {
                TestResult::Fail("a kernel-owned export created a dependency edge")
            }
        }
        Err(_) => TestResult::Fail("load_image rejected a reference to a kernel export"),
    }
}
kernel_test_in!(
    "modules/deps",
    smoke_kernel_owned_symbols_create_no_dependency
);

/// #4018 item 3: a relocation against an imported export with a
/// non-canonical addend (`export + 0x1000`) must not load — the addend
/// would move the address off the symbol the cap/CRC gate authorised.
fn smoke_imported_addend_escape_rejected() -> TestResult {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    let abi = crate::symbols::kernel_abi();
    let name = crate::kabi::NAMES[0];
    let crc = match crate::symbols::resolve(name, None, &Manifest::default()) {
        Ok(r) => r.crc,
        Err(_) => return TestResult::Fail("could not read the kernel export CRC"),
    };
    let bytes = ElfBuilder::new_native()
        .modinfo(&modinfo_text("addend-escape", abi))
        .text(&[0u8; 16])
        .local_sym("narf_module_init", 0, (1 << 4) | 2, 5)
        .undef_sym(name, 1u8 << 4)
        .version_entry(name, crc)
        .add_rela(5, 8, 2, ABS64_RELOC, 0x1000)
        .build();
    match crate::loader::load_image(&bytes) {
        Err(crate::loader::LoadError::Relocator(crate::relocator::RelocatorError::BadAddend(
            symbol,
        ))) if symbol == name => TestResult::Pass,
        Ok(m) => {
            // SAFETY: never registered or initialised.
            unsafe { crate::loader::release_image(&m) };
            TestResult::Fail("addend escape loaded")
        }
        Err(_) => TestResult::Fail("addend escape rejected for the wrong reason"),
    }
}
kernel_test_in!("modules/deps", smoke_imported_addend_escape_rejected);

/// A module-local x86_64 PC32 reference whose instruction ends in a
/// 32-bit immediate (`movq $-1, sym(%rip)`) carries addend -8 against a
/// symbol at section offset 0; rustc emits it for a store of a constant
/// to a static. The local addend gate must load it, and must still
/// refuse an addend that reaches before the section.
#[cfg(target_arch = "x86_64")]
fn smoke_local_pc32_immediate_addend_loads() -> TestResult {
    use crate::elf::reloc::R_X86_64_PC32;
    let image = |addend: i64| {
        ElfBuilder::new_native()
            .modinfo(&modinfo_text("pc32-imm", crate::symbols::kernel_abi()))
            .text(&[0u8; 16])
            .local_sym("narf_module_init", 0, (1 << 4) | 2, 5)
            .local_sym("state", 0, (1 << 4) | 1, 5)
            .add_rela(5, 8, 2, R_X86_64_PC32, addend)
            .build()
    };
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    match crate::loader::load_image(&image(-8)) {
        Ok(m) => {
            // SAFETY: never registered or initialised.
            unsafe { crate::loader::release_image(&m) };
        }
        Err(_) => return TestResult::Fail("PC32 with an imm32 after the field (-8) refused"),
    }
    match crate::loader::load_image(&image(-9)) {
        Err(crate::loader::LoadError::Relocator(crate::relocator::RelocatorError::BadAddend(
            _,
        ))) => TestResult::Pass,
        Ok(m) => {
            // SAFETY: never registered or initialised.
            unsafe { crate::loader::release_image(&m) };
            TestResult::Fail("PC32 reaching before its section (-9) loaded")
        }
        Err(_) => TestResult::Fail("PC32 at -9 refused for the wrong reason"),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("modules/deps", smoke_local_pc32_immediate_addend_loads);

/// `insert_unique` must be the only way in, and must refuse a duplicate name.
fn smoke_registry_insert_unique_refuses_duplicate() -> TestResult {
    crate::registry::__reset_for_test();
    let a = arc_test_module("dup", 0);
    let b = arc_test_module("dup", 0);
    let first = crate::registry::insert_unique(a);
    let second = crate::registry::insert_unique(b);
    let n = crate::registry::len();
    crate::registry::__reset_for_test();
    if first && !second && n == 1 {
        TestResult::Pass
    } else {
        TestResult::Fail("insert_unique admitted a duplicate module name")
    }
}
kernel_test_in!(
    "modules/deps",
    smoke_registry_insert_unique_refuses_duplicate
);

/// `/proc/modules`' holders column is now derived from the dependency edges
/// rather than being a hardcoded dash.
fn smoke_proc_modules_holders_reflect_dependencies() -> TestResult {
    crate::registry::__reset_for_test();
    let provider = arc_test_module("provider", 0);
    let provider_id = provider.id;

    // A consumer that links against it.
    let mut consumer = arc_test_module("consumer", 0);
    match narf_lib::tcb_arena::TcbArc::get_mut(&mut consumer) {
        Some(m) => m.deps.push(provider_id),
        None => return TestResult::Fail("test module Arc was unexpectedly shared"),
    }

    let _ = crate::registry::insert_unique(provider.clone());
    let _ = crate::registry::insert_unique(consumer);

    let holders = crate::registry::holders_of(provider_id);
    let line = crate::proc_modules::render_one(&provider, true);
    crate::registry::__reset_for_test();

    if holders.len() != 1 || holders[0] != "consumer" {
        return TestResult::Fail("holders_of did not report the consuming module");
    }
    if !line.contains("consumer,") {
        return TestResult::Fail("/proc/modules line does not list the holder");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/deps",
    smoke_proc_modules_holders_reflect_dependencies
);

/// rustc emits one `.modinfo` section per `#[link_section]` static — the
/// reference module produces seven — and they are merged into one only when
/// the object is passed through `ld -r`. The loader must not depend on that
/// having happened.
///
/// Reading only the first section meant a real module's manifest was whatever
/// its first `MODULE_INFO` line happened to be, so `kernel_abi=` and
/// `target_domain=` went missing and the load failed with a manifest error
/// pointing nowhere near the cause.
fn smoke_manifest_spans_multiple_modinfo_sections() -> TestResult {
    crate::registry::__reset_for_test();
    crate::symbols::__reset_for_test();
    crate::domain::__reset_for_test();
    crate::domain::install_standard_domains();
    let abi = crate::symbols::kernel_abi();

    // Split exactly where rustc would: one static per line, NUL-terminated,
    // with the fields the parser needs spread across both sections.
    let first = b"name=split\0version=0.1.0\0license=GPL-2.0-or-later\0";
    let second = format!(
        "author=test\0description=d\0target_domain=scratch\0kernel_abi=0x{:08x}\0",
        abi
    );

    let bytes = ElfBuilder::new_native()
        .modinfo(first)
        .modinfo2(second.as_bytes())
        .text(&[0u8; 16])
        .local_sym("narf_module_init", 0, (1 << 4) | 2, 5)
        .build();

    match crate::loader::load_image(&bytes) {
        Ok(m) => {
            let name_ok = m.name() == "split";
            // SAFETY: never registered, never initialised.
            unsafe { crate::loader::release_image(&m) };
            if name_ok {
                TestResult::Pass
            } else {
                TestResult::Fail("manifest parsed but carries the wrong name")
            }
        }
        Err(_) => TestResult::Fail("load_image could not read a manifest split across sections"),
    }
}
kernel_test_in!(
    "modules/manifest",
    smoke_manifest_spans_multiple_modinfo_sections
);

/// `current_domain()` reports the domain whose scope is open, and restores
/// the previous one on exit — including through nesting.
///
/// The hook behind it returned a hardcoded 0 until domain scopes started
/// recording themselves, so every caller read `FRAME` regardless of what was
/// running. That is not a harmless stub: `block::encrypted` asserts it runs
/// as `KEYS`, and the assertion passed by comparing FRAME against FRAME.
///
/// Arch-neutral, and deliberately so. The tracking is not derived from
/// `IA32_PKRS` or `SCTLR_EL1.TCF` — those say what is permitted, and on a CPU
/// with no active backend they say nothing — so it must hold on x86 without
/// PKS and on aarch64 without MTE just as it does with them.
fn smoke_domain_scope_tracks_the_current_domain() -> TestResult {
    use narf_lib::assert::current_domain;
    use narf_lib::id::DomainId;

    if current_domain() != DomainId::FRAME {
        return TestResult::Fail("not in FRAME before any scope was entered");
    }

    let outer = crate::domain::enter(DomainId::SCRATCH);
    if current_domain() != DomainId::SCRATCH {
        crate::domain::exit(outer);
        return TestResult::Fail("current_domain did not follow the scope");
    }

    // Nested: a BPF program can run from inside a module's init(), so the
    // inner scope must restore the outer domain rather than reset to FRAME.
    let inner = crate::domain::enter(DomainId::KEYS);
    let nested_ok = current_domain() == DomainId::KEYS;
    crate::domain::exit(inner);
    let restored_to_outer = current_domain() == DomainId::SCRATCH;

    crate::domain::exit(outer);
    let restored_to_frame = current_domain() == DomainId::FRAME;

    if !nested_ok {
        return TestResult::Fail("a nested scope did not report its own domain");
    }
    if !restored_to_outer {
        return TestResult::Fail("leaving a nested scope did not restore the outer domain");
    }
    if !restored_to_frame {
        return TestResult::Fail("leaving the outer scope did not restore FRAME");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/domain",
    smoke_domain_scope_tracks_the_current_domain
);

/// #4011 S2: a domain-enforcement fault inside armed module code is
/// contained by the entry trampoline instead of panicking, and the
/// classifier refuses everything that is not an enforcement refusal.
///
/// The fault is real: loading the base of DRIVER_0's private slot
/// (PML4 265) from inside a SCRATCH scope is not-present in every
/// table this runner has — under PCID because only DRIVER_0's clone
/// carries the slot, unenforced because nothing maps it — so the
/// trap handler, classifier, entry scan and trampoline resume all
/// execute. The armed image range is the page holding the faulting
/// function, standing in for a module image.
#[cfg(target_arch = "x86_64")]
fn smoke_domain_fault_contained_by_trampoline() -> TestResult {
    use narf_arch::x86_64::domain_fault::{
        classify, contained_count, run_guarded, DomainFaultKind,
    };
    use narf_lib::id::DomainId;

    // Classifier: only enforcement refusals qualify.
    let private_base = 0xFFFF_0000_0000_0000u64 | ((256 + 9) << 39);
    let cases = [
        // PF_PK present supervisor: contained.
        (
            (1 << 5) | 1,
            0xFFFF_8000_0000_0000,
            15,
            Some(DomainFaultKind::ProtectionKey),
        ),
        // PF_PK from user: signal surface, not containment.
        ((1 << 5) | 1 | (1 << 2), 0x1000, 15, None),
        // Other domain's private slot, not-present: contained.
        (0, private_base, 15, Some(DomainFaultKind::PrivateSlot)),
        // Own private slot: a bug in the owner, not a fence refusal.
        (0, private_base, 9, None),
        // Confined BPF slot from a driver domain: contained. From BPF it
        // is an unpopulated page of its own window, which the BPF entry
        // trampoline contains.
        (
            0,
            0xFFFF_0000_0000_0000 | (273 << 39),
            15,
            Some(DomainFaultKind::ConfinedSlot),
        ),
        (
            0,
            0xFFFF_0000_0000_0000 | (273 << 39),
            14,
            Some(DomainFaultKind::ConfinedSlot),
        ),
        // FRAME faults are kernel bugs, never containment.
        (0, private_base, 0, None),
        // Ordinary not-present kernel address: panic surface.
        (0, 0xFFFF_8000_0000_1000, 15, None),
        // Present-page violation without PF_PK (read-only text): no.
        (1 | (1 << 1), 0xFFFF_8000_0000_1000, 15, None),
    ];
    for (ec, addr, domain, want) in cases {
        if classify(ec, addr, domain) != want {
            return TestResult::Fail("domain fault classifier verdict drifted");
        }
    }

    #[inline(never)]
    extern "C" fn load_foreign_private_slot() -> u8 {
        // SAFETY: deliberately faulting load; the trampoline below is
        // armed for exactly this address and range.
        unsafe { core::ptr::read_volatile(private_base_addr() as *const u8) }
    }
    #[inline(never)]
    fn private_base_addr() -> u64 {
        0xFFFF_0000_0000_0000u64 | ((256 + 9) << 39)
    }

    let owner = narf_scheduler::current_task_id().raw();
    let rip = load_foreign_private_slot as usize as u64;
    let (lo, hi) = (rip & !0xFFF, (rip & !0xFFF) + 0x1000);

    // Normal return passes through untouched.
    match run_guarded(owner, DomainId::SCRATCH.raw(), lo, hi, || 7u8) {
        Ok(7) => {}
        _ => return TestResult::Fail("guarded call did not return its value"),
    }

    let before = contained_count();
    let scope = crate::domain::enter(DomainId::SCRATCH);
    let outcome = run_guarded(owner, DomainId::SCRATCH.raw(), lo, hi, || {
        load_foreign_private_slot()
    });
    crate::domain::exit(scope);
    match outcome {
        Err(fault)
            if fault.kind == DomainFaultKind::PrivateSlot
                && fault.addr == private_base
                && fault.domain == DomainId::SCRATCH.raw() => {}
        Err(_) => return TestResult::Fail("contained fault misclassified"),
        Ok(_) => return TestResult::Fail("foreign private-slot load did not fault"),
    }
    if contained_count() != before + 1 {
        return TestResult::Fail("contained fault was not counted");
    }

    // Quarantine is one-way from Live and refuses re-entry by state.
    let module = arc_test_module("fault_quarantine", 0x1225);
    *module.state.lock() = crate::lifecycle::ModuleState::Live;
    if !crate::fault_guard::quarantine(&module)
        || *module.state.lock() != crate::lifecycle::ModuleState::Quarantined
        || crate::fault_guard::quarantine(&module)
    {
        return TestResult::Fail("quarantine transition is not one-way from Live");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("modules/domain", smoke_domain_fault_contained_by_trampoline);

/// PKS hardware verification, CI arm: the same opt-in instrument
/// the `pks_verify` boot flag runs on real silicon
/// (`modules/src/pks_verify.rs`, `docs/PKS_VERIFICATION.md`),
/// executed here so the fixture itself cannot rot, perf harness
/// included (its TCG cycle counts measure the emulator and claim
/// nothing). Under QEMU TCG `-cpu max` PKS is emulated and every
/// executed step must pass — including the `PF_PK`/`PF_W`
/// error-code bits, WD-only versus AD semantics, the per-CPU CR4
/// cache and the live per-AP dispatch, none of which the older
/// cross-domain smokes assert. Steps TCG cannot execute (VMX
/// without nested virtualisation, CET the kernel has not
/// enabled, FRAME-close while the gate refuses) print SKIP with
/// the reason and are counted in the verdict line, never as
/// passes. On a runner without PKS (KVM on AMD /
/// pre-Sapphire-Rapids Intel) the verdict is Skip, which is
/// honest about the backend and is not a pass. A TCG pass still
/// proves nothing about silicon errata, firmware CPUID masking,
/// AP ordering against a live IDT, S3 resume, or VMX PKRS
/// loading; that is what the hardware run is for.
#[cfg(target_arch = "x86_64")]
fn smoke_pks_verify() -> TestResult {
    match crate::pks_verify::run_with_perf() {
        crate::pks_verify::Verdict::Pass => TestResult::Pass,
        crate::pks_verify::Verdict::Skip => {
            TestResult::Skip("no PKS backend on this CPU: nothing verified")
        }
        crate::pks_verify::Verdict::Fail => {
            TestResult::Fail("pks-verify step failed; see pks-verify: lines above")
        }
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("modules/domain", smoke_pks_verify);

/// #4011 S2 aarch64 parity: a synchronous MTE tag-check fault inside
/// armed module code is contained by the entry trampoline instead of
/// panicking, and the classifier refuses everything that is not the
/// enforcement refusal — FRAME/builtin and non-enforcement faults
/// keep the panic surface. A BPF scope is contained like a module's.
///
/// The fault is real: an untagged pointer into SCRATCH domain-heap
/// memory, loaded from inside a SCRATCH scope, raises DFSC
/// `0b010001` — so the trap handler, classifier, entry scan and
/// trampoline resume all execute. The armed image range is the page
/// holding the faulting function, standing in for a module image.
/// Without MTE there is no enforcement fault to contain, so the
/// live half skips (the classifier half still runs).
#[cfg(target_arch = "aarch64")]
fn smoke_aarch64_domain_fault_contained_by_trampoline() -> TestResult {
    use core::alloc::Layout;
    use narf_arch::aarch64::domain_fault::{
        classify, contained_count, run_guarded, DomainFaultKind,
    };
    use narf_arch::aarch64::mte;
    use narf_lib::id::DomainId;
    use narf_memory::domain_heap;

    // Classifier: only the tag-check refusal qualifies. ESR builder:
    // EC in bits [31:26], DFSC in bits [5:0].
    let esr = |ec: u64, dfsc: u64| (ec << 26) | dfsc;
    let tag = Some(DomainFaultKind::TagCheck);
    let cases = [
        // Current-EL data abort, tag check, driver domain: contained.
        (esr(0b10_0101, 0b01_0001), 15, tag),
        (esr(0b10_0101, 0b01_0001), 9, tag),
        // FRAME / unscoped builtin: kernel bug, never containment.
        (esr(0b10_0101, 0b01_0001), 0, None),
        // BPF domain: the extable is asked first, then the BPF entry
        // trampoline contains what is left (interpreter, kfunc shim).
        (esr(0b10_0101, 0b01_0001), 14, tag),
        // Lower-EL (EL0) data abort: signal surface.
        (esr(0b10_0100, 0b01_0001), 15, None),
        // Instruction abort from current EL: not a data fence.
        (esr(0b10_0001, 0b01_0001), 15, None),
        // Translation fault (null / unmapped): non-enforcement.
        (esr(0b10_0101, 0b00_0111), 15, None),
        // Permission fault (sealed text write): non-enforcement.
        (esr(0b10_0101, 0b00_1111), 15, None),
        // Alignment fault: non-enforcement.
        (esr(0b10_0101, 0b10_0001), 15, None),
    ];
    for (esr, domain, want) in cases {
        if classify(esr, domain) != want {
            return TestResult::Fail("aarch64 domain fault classifier verdict drifted");
        }
    }

    // Quarantine is one-way from Live and refuses re-entry by state:
    // terminal, so the call gate's Live check turns every later
    // entry away (and reports -EIO for the faulting one).
    let module = arc_test_module("fault_quarantine_aarch64", 0x1226);
    *module.state.lock() = crate::lifecycle::ModuleState::Live;
    if !crate::fault_guard::quarantine(&module)
        || *module.state.lock() != crate::lifecycle::ModuleState::Quarantined
        || crate::fault_guard::quarantine(&module)
    {
        return TestResult::Fail("quarantine transition is not one-way from Live");
    }

    if !mte::supported() {
        return TestResult::Skip("no MTE on this CPU: no enforcement fault to contain");
    }
    let layout = match Layout::from_size_align(64, 16) {
        Ok(l) => l,
        Err(_) => return TestResult::Fail("bad layout"),
    };
    let p = match domain_heap::alloc(layout, DomainId::SCRATCH) {
        Some(p) => p,
        None => return TestResult::Skip("the domain heap declined a SCRATCH allocation"),
    };
    let tagged = p as u64;
    let plain = mte::with_tag(tagged, mte::UNTAGGED_KERNEL_TAG);
    if tagged == plain {
        // SAFETY: from `domain_heap::alloc` with this layout.
        unsafe { domain_heap::free(p, layout) };
        return TestResult::Skip("the domain heap returned an untagged pointer");
    }

    #[inline(never)]
    extern "C" fn load_plain(ptr: u64) -> u64 {
        // SAFETY: deliberately faulting load under the scope below;
        // the trampoline is armed for exactly this page.
        unsafe { core::ptr::read_volatile(ptr as *const u64) }
    }

    let owner = narf_scheduler::current_task_id().raw();
    let pc = load_plain as usize as u64;
    let (lo, hi) = (pc & !0xFFF, (pc & !0xFFF) + 0x1000);

    // Normal return passes through untouched (tagged pointer, in
    // scope: the access the fence permits).
    let scope = crate::domain::enter(DomainId::SCRATCH);
    let ok = run_guarded(owner, DomainId::SCRATCH.raw(), lo, hi, || {
        load_plain(tagged)
    });
    crate::domain::exit(scope);
    if ok.is_err() {
        // SAFETY: from `domain_heap::alloc` with this layout.
        unsafe { domain_heap::free(p, layout) };
        return TestResult::Fail("guarded tagged load did not return");
    }

    // A module's scope, then the BPF scope that
    // `narf_bpf::domain::run_guarded` arms.
    let before = contained_count();
    let outcomes = [DomainId::SCRATCH, DomainId::BPF].map(|domain| {
        let scope = crate::domain::enter(domain);
        let outcome = run_guarded(owner, domain.raw(), lo, hi, || load_plain(plain));
        crate::domain::exit(scope);
        (domain, outcome)
    });
    // SAFETY: MRS SCTLR_EL1.
    let tcf_after = unsafe { mte::tcf_mode() };
    // SAFETY: from `domain_heap::alloc` with this layout, and no
    // longer read.
    unsafe { domain_heap::free(p, layout) };
    for (domain, outcome) in outcomes {
        match outcome {
            Err(fault)
                if fault.kind == DomainFaultKind::TagCheck
                    && mte::with_tag(fault.addr, mte::UNTAGGED_KERNEL_TAG) == plain
                    && fault.pc >= lo
                    && fault.pc < hi
                    && fault.domain == domain.raw() => {}
            Err(_) => return TestResult::Fail("contained aarch64 fault misclassified"),
            Ok(_) => return TestResult::Fail("untagged in-scope load did not fault"),
        }
    }
    if contained_count() != before + 2 {
        return TestResult::Fail("contained aarch64 fault was not counted");
    }
    if tcf_after != mte::TCF_IGNORE {
        return TestResult::Fail("TCF was left Sync after the contained fault");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!(
    "modules/domain",
    smoke_aarch64_domain_fault_contained_by_trampoline
);

/// Measurement for `domain-stacks.md`: what scrubbing the kernel stack on
/// domain-scope exit would cost.
///
/// Reports cycles for `write_bytes` over the sizes a scrub would plausibly
/// cover, up to `DEFAULT_KERNEL_STACK_BYTES` (32 KiB) for the worst case of
/// scrubbing a whole task stack. Median of 65 runs after a warm pass, because
/// the first touch of a fresh buffer pays for faults and cache misses that a
/// real scrub of a live stack would not.
///
/// Prints rather than asserts. The question it answers is a design one — is
/// scrub-on-exit cheap enough to prefer over per-domain stacks — and a
/// threshold baked in here would be a guess hardened into a test.
fn smoke_measure_stack_scrub_cost() -> TestResult {
    use alloc::vec;
    use core::fmt::Write as _;

    #[inline(always)]
    fn cycles() -> u64 {
        #[cfg(target_arch = "x86_64")]
        {
            narf_arch::x86_64::tsc::rdtsc()
        }
        #[cfg(target_arch = "aarch64")]
        {
            narf_arch::aarch64::timer::read_cntpct()
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            0
        }
    }

    const RUNS: usize = 65;
    let mut buf = vec![0u8; 32 * 1024];

    let _ = writeln!(
        narf_console::Writer,
        "  scrub-cost: size_bytes median_cycles (median of {RUNS} runs)"
    );

    for size in [512usize, 1024, 2048, 4096, 8192, 16384, 32768] {
        // Warm: first touch pays faults and misses a live stack would not.
        // SAFETY: `buf` is at least `size` bytes.
        unsafe { core::ptr::write_bytes(buf.as_mut_ptr(), 0, size) };

        let mut samples = [0u64; RUNS];
        for s in samples.iter_mut() {
            let t0 = cycles();
            // SAFETY: as above; volatile-free on purpose — this is the same
            // call a real scrub would make.
            unsafe { core::ptr::write_bytes(buf.as_mut_ptr(), 0xA5, size) };
            let t1 = cycles();
            *s = t1.wrapping_sub(t0);
        }
        samples.sort_unstable();
        let median = samples[RUNS / 2];
        // Keep the compiler from eliding the writes.
        core::hint::black_box(&buf);
        let _ = writeln!(narf_console::Writer, "  scrub-cost: {size} {median}");
    }

    // Anchor the cycle counter so the numbers above can be read as time. On
    // aarch64 CNTPCT ticks at CNTFRQ_EL0; on x86 the TSC's rate is reported
    // separately, and QEMU's TCG makes both approximate anyway.
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: CNTFRQ_EL0 is always readable.
        let hz = unsafe { narf_arch::aarch64::cpuid::generic_timer_hz() };
        let _ = writeln!(narf_console::Writer, "  scrub-cost: counter_hz {hz}");
    }
    TestResult::Pass
}
kernel_test_in!("modules/domain", smoke_measure_stack_scrub_cost);

/// A module domain scope erases the dead stack beneath it on exit.
///
/// Plants a pattern *below* the live SP — memory a deeper call would have
/// used — runs a scope, and requires every byte to be gone. That is the leak
/// being closed: frames left by one domain and readable by whatever runs on
/// the stack next.
fn smoke_module_scope_scrubs_dead_stack_on_exit() -> TestResult {
    use core::sync::atomic::{AtomicU8, Ordering};
    use narf_lib::id::DomainId;

    const PATTERN: u8 = 0x5A;
    // Deep enough to sit inside the erased extent, shallow enough to stay
    // clear of what the scope itself uses on the way down.
    const PROBE_DEPTH: usize = 2048;
    const PROBE_LEN: usize = 256;
    /// 0 pass, 1 could not plant, 2 pattern survived, 3 no stackful stack,
    /// 4 stack too shallow, 5 SP outside the reported stack.
    static VERDICT: AtomicU8 = AtomicU8::new(0xFF);

    /// Reads SP directly.
    ///
    /// `&0u8 as *const u8` looks like a stack address and is not: Rust
    /// const-promotes the literal to a `'static`, yielding `.rodata` in the
    /// kernel image. Two rounds of this test compared that against the task's
    /// stack bounds and read the mismatch as the scheduler disagreeing with
    /// itself. The giveaway was the address being byte-identical across
    /// rewrites that should have moved it.
    #[inline(never)]
    fn probe_scrub() -> u8 {
        let here: usize;
        #[cfg(target_arch = "x86_64")]
        // SAFETY: reading RSP into a register clobbers nothing.
        unsafe {
            core::arch::asm!("mov {}, rsp", out(reg) here, options(nomem, nostack, preserves_flags));
        }
        #[cfg(target_arch = "aarch64")]
        // SAFETY: reading SP into a register clobbers nothing.
        unsafe {
            core::arch::asm!("mov {}, sp", out(reg) here, options(nomem, nostack, preserves_flags));
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            return 3;
        }

        let Some((bottom, top)) = narf_scheduler::stackful::current_stack_range() else {
            return 3;
        };
        if here <= bottom || here > top {
            return 5;
        }
        if here <= bottom + PROBE_DEPTH + PROBE_LEN {
            return 4;
        }
        let probe = here - PROBE_DEPTH;

        // Plant with interrupts masked, for the same reason the scrub masks
        // them: a CPL0 interrupt pushes into this exact region.
        let irqs = narf_arch::interrupts_enabled();
        if irqs {
            // SAFETY: re-enabled immediately after the plant.
            unsafe { narf_arch::disable_interrupts() };
        }
        // SAFETY: inside this task's stack, strictly below the live SP.
        unsafe { core::ptr::write_bytes(probe as *mut u8, PATTERN, PROBE_LEN) };
        // SAFETY: same region, just written.
        let planted = unsafe { core::ptr::read_volatile(probe as *const u8) };
        if irqs {
            // SAFETY: restoring the observed state.
            unsafe { narf_arch::enable_interrupts() };
        }
        if planted != PATTERN {
            return 1;
        }

        let scope = crate::domain::enter(DomainId::SCRATCH);
        crate::domain::exit(scope);

        let mut survived = 0usize;
        for i in 0..PROBE_LEN {
            // SAFETY: inside this task's stack, below the live SP.
            if unsafe { core::ptr::read_volatile((probe + i) as *const u8) } == PATTERN {
                survived += 1;
            }
        }
        u8::from(survived != 0) * 2
    }

    // A real `KernelTask`: `block_on` polls inline on the caller's stack,
    // where `current_stack_range()` is `None` and the scrub declines, so a
    // test reaching for it would prove nothing.
    VERDICT.store(0xFF, Ordering::Release);
    let ran = narf_scheduler::stackful::run_on_stackful_task(async {
        VERDICT.store(probe_scrub(), Ordering::Release);
    });
    if !ran {
        return TestResult::Fail("the scrub task did not run to completion");
    }

    match VERDICT.load(Ordering::Acquire) {
        0 => TestResult::Pass,
        1 => TestResult::Fail("could not plant a pattern in the dead stack"),
        2 => TestResult::Fail("the dead stack still held the planted pattern after exit"),
        3 => TestResult::Fail("no stackful stack: current_stack_range() was None"),
        4 => TestResult::Fail("too little dead stack below SP to probe"),
        5 => TestResult::Fail("SP outside the reported task stack"),
        _ => TestResult::Fail("the test body never ran"),
    }
}
kernel_test_in!(
    "modules/domain",
    smoke_module_scope_scrubs_dead_stack_on_exit
);

fn smoke_lifecycle_exit_preserves_device_kabi_owner() -> TestResult {
    use core::sync::atomic::{AtomicU64, Ordering};
    static OBSERVED: AtomicU64 = AtomicU64::new(0);
    extern "C" fn exit() {
        OBSERVED.store(crate::symbols::current_execution_id().0, Ordering::Relaxed);
    }
    let mut module = arc_test_module("exit_device_owner", 0x1225);
    narf_lib::tcb_arena::TcbArc::get_mut(&mut module)
        .unwrap()
        .exit_addr = Some(exit as usize);
    // SAFETY: fixture init and exit addresses are real resident C functions.
    if unsafe { crate::loader::invoke_init(&module) }.is_err() {
        return TestResult::Fail("fixture init");
    }
    let previous = crate::symbols::swap_execution_context(crate::symbols::ModuleId(0xdead));
    // SAFETY: module is live, has no refs and exit points to the resident fixture.
    let result = unsafe { crate::loader::invoke_exit(&module) };
    let restored = crate::symbols::swap_execution_context(previous);
    if result.is_err() || OBSERVED.load(Ordering::Relaxed) != module.id.0 || restored.0 != 0xdead {
        return TestResult::Fail("module exit lost/restored wrong KABI owner");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/lifecycle",
    smoke_lifecycle_exit_preserves_device_kabi_owner
);

/// `<module>.<param>=` on the kernel command line, then the load string,
/// override declared parameters only: another module's prefix, a bare
/// prefix match (`ath11kx.`), an undeclared name and `domain=` change
/// nothing, and the load string wins over the command line.
fn smoke_param_overrides_follow_cmdline_then_load_string() -> TestResult {
    use crate::params::ParamSlot;
    let slots = alloc::vec![
        ParamSlot::new("ssid", ""),
        ParamSlot::new("passphrase", ""),
        ParamSlot::new("scan", "0"),
    ];
    let cmdline = [
        "console=ttyS0",
        "ath11k.ssid=narf%20lab",
        "ath11kx.scan=9",
        "ath10k.scan=8",
        "ath11k.unknown=1",
        "ath11k.passphrase=from-cmdline",
        "ath11k.scan",
    ];
    crate::syscalls::apply_param_overrides(
        "ath11k",
        &slots,
        cmdline.into_iter(),
        "domain=net passphrase=from-load ssid",
    );
    let got = |name: &str| crate::params::find(&slots, name).map(|slot| slot.read());
    if got("ssid").as_deref() != Some("narf%20lab")
        || got("passphrase").as_deref() != Some("from-load")
        || got("scan").as_deref() != Some("0")
    {
        return TestResult::Fail("module parameter overrides applied in the wrong order or scope");
    }
    TestResult::Pass
}
kernel_test_in!(
    "modules/params",
    smoke_param_overrides_follow_cmdline_then_load_string
);

#[path = "tests_sign_pq.rs"]
mod sign_pq;

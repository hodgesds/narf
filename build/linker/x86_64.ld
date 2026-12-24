/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

/*
 * NARF kernel linker script — x86_64.
 */

ENTRY(_start)

/* 256 MiB. Keep the complete image, including .bss, clear of low UEFI
 * reservations. The Gigabyte B650I AORUS ULTRA reserves
 * [0x099ff000, 0x0a000000): a production image starting at 32 MiB now
 * extends into that range, so Limine cannot load its final PT_LOAD.
 * Secure Boot OVMF also reserves memory below 26 MiB. The PVH direct-boot
 * path (QEMU `-kernel`) honours the same ELF p_paddr. This is still a fixed
 * load address, not a guarantee for every firmware memory map: the ThinkPad
 * P14s Gen 5 AMD holds ACPI NVS and tables at 0x179ec000-0x1f46bfff. There
 * NARF's EFI loader places the image a multiple of 2 MiB higher, and boot.S
 * `_start` runs it where it lands. */
KERNEL_LOAD_BASE = 0x10000000;
KERNEL_VIRT_BASE = 0xFFFFFFFF80000000;

/* VA span reserved for the kernel image. The module text window begins
 * exactly where this ends, which is how Linux places its own:
 * `MODULES_VADDR = __START_KERNEL_map + KERNEL_IMAGE_SIZE`
 * (arch/x86/include/asm/pgtable_64_types.h). `module_text.rs` derives
 * `MODULE_VA_BASE` from the same relationship rather than repeating the
 * address, so the two cannot drift.
 *
 * Also the bound on how far the image may slide: the ASSERT at the end of
 * this file ties `KASLR_SLIDE_MASK` to it and to `__kernel_end`, so a mask
 * that would push the image into the module window fails the build instead
 * of corrupting module text at run time. */
KERNEL_IMAGE_SIZE = 0x40000000;   /* 1 GiB. LLD takes K/M, not G. */

/* Space reserved for the KASLR relocation table. The full debug kernel
 * needed ~6 MiB (1.56M sites x 4 bytes + header); the x86_64 kernel-test
 * image (every kernel test linked in) reached 8.02 MiB in December 2026
 * (2.10M sites), so 12 MiB leaves room to grow before the reservation has
 * to be revisited. `cargo narf build relocs` errors out if a table does not
 * fit rather than writing a short one. */
KASLR_RELOC_RESERVE = 12M;

/* Space reserved for the kernel symbol table (`/proc/kallsyms`). Filled after
 * linking by `cargo narf build kallsyms`, the same reserve-then-patch scheme as the
 * relocation table: the table is computed from the linked image, so its size
 * has to be fixed before the link or every address it records would move —
 * the reason Linux links vmlinux two or three times. Measured tables: the
 * x86_64 `cargo narf test test` image (every kernel test linked in) 4.4 MiB for 384k
 * symbols, a native x86_64 release image 2.4 MiB for 195k, aarch64 release
 * 4.0 MiB for 351k, debug builds ~1.8 MiB. 8 MiB leaves ~1.8x over the
 * largest, the same margin `KASLR_RELOC_RESERVE` keeps. `cargo narf` fails the
 * build rather than truncating if a table outgrows it. */
KALLSYMS_RESERVE = 8M;

/* Largest slide the kernel window may take, as a mask of the low bits.
 *
 * The module text window begins 1 GiB above the link base, so the image plus
 * its slide has to stay below that. 256 MiB leaves the ~78 MiB image well
 * clear of it with room to grow, and is a single mask the 32-bit entry can
 * apply with one AND. `KERNEL_RANDOM_BITS = 30` in kaslr.rs describes the
 * 1 GiB kernel slot, NOT how far the image may move inside it. */

/* Debug: pin the slide to a fixed value instead of drawing entropy, so a
 * slide-dependent failure is reproducible and bisectable. The random path
 * gives every boot a different slide, which makes a failure look like it
 * moves between unrelated tests. Still masked and 2 MiB aligned by the same
 * code as the random value, so an out-of-range value here cannot widen the
 * window. 0 = draw entropy as normal. */
KASLR_SLIDE_FIXED = 0x00000000;

/* Physical relocation: how far the boot stub copies the image before running
 * it. The slide randomizes where the image APPEARS; this randomizes where it
 * IS, which a VA slide cannot do because the loader places the image.
 *
 * Pinned for now, and 0 disables relocation entirely. A real value must be
 *   - 2 MiB aligned, so the kernel window's 2 MiB pages still describe it;
 *   - at least the image size, so the copy cannot overlap its own source
 *     (the stub copies forward);
 *   - inside RAM the identity map covers (PDPT[0..3] = the low 4 GiB) and
 *     clear of anything the loader marked reserved — which is why choosing it
 *     needs the memory map, and why this is pinned until the stub can parse
 *     one. */
/* Master switch for physical relocation. The target is chosen from the
 * bootloader's memory map at boot (see `.Lphys_pick` in boot.S); only the Xen
 * PVH handoff is parsed, so a multiboot2 boot simply does not relocate. */
KASLR_PHYS_ENABLE = 1;

/* Pin the delta to a specific value for reproducing a layout. Unvalidated, like
 * KASLR_SLIDE_FIXED. 0 = choose one from the memory map. */
KASLR_PHYS_FIXED = 0;

PHDRS
{
    boot   PT_LOAD FLAGS(5); /* R-X */
    text   PT_LOAD FLAGS(5); /* R-X */
    rodata PT_LOAD FLAGS(4); /* R-- */
    data   PT_LOAD FLAGS(6); /* RW- */
    note   PT_NOTE FLAGS(4); /* R-- : PVH / Xen entry note (see boot.S) */
}

SECTIONS
{
    . = KERNEL_LOAD_BASE;

    __kernel_start = .;

    .boot : ALIGN(4K) {
        __boot_start = .;
        /* bzImage entries (#4008/#4158): the Linux boot protocol's
         * 32-bit entry is the protected-mode payload base itself
         * (code32_start), entered in 32-bit protected mode with
         * ESI = boot_params — the entry kexec-tools' userspace
         * bzImage loader uses for an image without
         * XLF_CAN_BE_LOADED_ABOVE_4G. Its stub sits at image offset
         * 0. The 64-bit entry is code32_start + 0x200, so the long
         * -mode shim sits exactly there. The ASSERTs at the end of
         * this file pin both offsets so a layout change cannot
         * silently move either entry; the `. =` assignment also
         * fails the link if the 32-bit stub outgrows its 512-byte
         * slot. */
        __bzimage_entry32 = .;
        KEEP(*(.boot.bzimage32))
        . = __kernel_start + 0x200;
        __bzimage_entry = .;
        KEEP(*(.boot.bzimage))
        /* Multiboot2 header must live in the first 32 KiB of the
         * file; it follows the ~140-byte shim in the first PT_LOAD
         * section, still well inside that window. */
        KEEP(*(.multiboot2_header))
        KEEP(*(.boot .boot.*))
        __boot_end = .;
    } :boot

    .boot.data : ALIGN(4K) {
        __boot_data_start = .;
        *(.boot.data)
        __boot_data_end = .;
    } :boot

    .note.Xen : ALIGN(4) {
        KEEP(*(.note.Xen))
    } :note

    . += KERNEL_VIRT_BASE;

    .text : AT(ADDR(.text) - KERNEL_VIRT_BASE) ALIGN(4K) {
        __text_start = .;
        /* Linux's image markers. perf locates the running kernel by `_text`
         * (or `_stext`) in /proc/kallsyms and bounds its map with `_etext` /
         * `_edata` (tools/perf/util/machine.c::machine__get_running_kernel_start);
         * crash and bpftrace read the same names. Every kallsyms offset is
         * relative to `_text`, so it has to be the lowest kernel-half symbol. */
        _text = .;
        _stext = .;
        *(.text .text.*)
        _etext = .;
        __text_end = .;
    } :text

    /* KASLR relocation table.
     *
     * Reserved here, filled after linking by `cargo narf build relocs --patch`: the
     * table's contents are computed FROM the linked image, so its size has to
     * be fixed before the link or every address it records would move. The
     * build fails rather than truncating if the table outgrows the window.
     *
     * It lives in the kernel half so the boot-time apply pass can find it by
     * the same slid addressing it is patching, and it is PROGBITS (not .bss)
     * because a NOBITS section has no file bytes to write into.
     *
     * Linux keeps its table appended after the compressed payload instead;
     * that is not available here because the multiboot2/PVH loader maps only
     * PT_LOAD segments, so anything outside one never reaches memory. */
    .kaslr_relocs : AT(ADDR(.kaslr_relocs) - KERNEL_VIRT_BASE) ALIGN(4K) {
        __kaslr_relocs_start = .;
        QUAD(0);
        . = __kaslr_relocs_start + KASLR_RELOC_RESERVE;
        __kaslr_relocs_end = .;
    } :rodata

    /* Kernel symbol table, read by `/proc/kallsyms`.
     *
     * Reserved here and filled after linking by `cargo narf build kallsyms` (see
     * `KALLSYMS_RESERVE`). The table holds symbol offsets from `_text`, never
     * absolute addresses, so it carries no relocation records and the KASLR
     * pass leaves it alone; the kernel adds the runtime `_text` when it reads
     * it, as Linux adds `kallsyms_relative_base`. PROGBITS for the same reason
     * as `.kaslr_relocs`: NOBITS has no file bytes to write into. The leading
     * QUAD(0) is the magic slot an unpatched image is recognised by. */
    .kallsyms : AT(ADDR(.kallsyms) - KERNEL_VIRT_BASE) ALIGN(4K) {
        __kallsyms_start = .;
        QUAD(0);
        . = __kallsyms_start + KALLSYMS_RESERVE;
        __kallsyms_end = .;
    } :rodata

    /* Physical alias of the table, for the 32-bit apply pass in boot.S.
     * Before paging there is no kernel-half addressing, and a 32-bit absolute
     * cannot hold the high VA, so the pass needs the low address as a
     * link-time constant. */
    __kaslr_relocs_phys = __kaslr_relocs_start - KERNEL_VIRT_BASE;

    /* Physical alias of `kaslr::KERNEL_SLIDE`, so the 32-bit pass can record
     * the slide it applied for the Rust conversions to read later. */
    __kernel_slide_phys = KERNEL_SLIDE - KERNEL_VIRT_BASE;

    /* Physical alias of `kaslr::IMAGE_PHYS_DELTA`, so the 32-bit stub can
     * record how far it moved the image. Link-time address; the stub adds the
     * delta to reach the copy's. */
    __image_phys_delta_phys = IMAGE_PHYS_DELTA - KERNEL_VIRT_BASE;

    /* `_start_rust`'s offset within the image, as a link-time constant.
     *
     * The stub calls it by ABSOLUTE address (`KERNEL_VIRT_BASE + slide + this`)
     * rather than with the `call rel32` that used to be there. A rel32 reaches
     * +/-2 GiB from the instruction, and the stub executes at whatever physical
     * address the image was relocated to while the target is in the kernel half
     * -- so the call only reached while the physical target happened to be below
     * the slide. Above it, the displacement overflowed and the 32-bit truncation
     * jumped into nothing: a boot that hangs for one random pair of a slide and
     * a delta and works for the next.
     *
     * It has to be an absolute linker symbol, not `_start_rust - KERNEL_VIRT_BASE`
     * written in the asm: that expression leaves a relocation whose symbol value
     * IS in the image, so `cargo narf build relocs` would classify it as moving and add the
     * slide a second time. This symbol's value is a small offset, so the
     * classifier leaves it alone -- which is the whole point. */
    __start_rust_off = _start_rust - KERNEL_VIRT_BASE;

    .rodata : AT(ADDR(.rodata) - KERNEL_VIRT_BASE) ALIGN(4K) {
        __rodata_start = .;
        *(.rodata .rodata.*)
        . = ALIGN(4);
        __build_id_note_start = .;
        KEEP(*(.note.gnu.build-id))
        __build_id_note_end = .;
        . = ALIGN(8);
        __narf_probes_start = .;
        KEEP(*(.note.narf.probes))
        __narf_probes_end   = .;
        . = ALIGN(8);
        __narf_tests_start = .;
        KEEP(*(narf.tests))
        __narf_tests_end   = .;
        . = ALIGN(8);
        __narf_kfuncs_start = .;
        KEEP(*(narf.kfuncs))
        __narf_kfuncs_end   = .;
        . = ALIGN(8);
        __narf_structops_start = .;
        KEEP(*(narf.structops))
        __narf_structops_end   = .;
        . = ALIGN(8);
        /* Dynamic debug callsites (console/src/dynamic_debug.rs; Linux
         * `__dyndbg`). Read-only: each descriptor points at its flags. */
        __narf_dyndbg_start = .;
        KEEP(*(narf.dyndbg))
        __narf_dyndbg_end   = .;
        __rodata_end = .;
    } :rodata

    .data : AT(ADDR(.data) - KERNEL_VIRT_BASE) ALIGN(4K) {
        __data_start = .;
        _sdata = .;
        *(.data .data.*)
        _edata = .;
        __data_end = .;
    } :data



    /* Physical bounds of the loaded image, as VALUES in a high-half word.
     *
     * `__kernel_start` / `__kernel_end` are physical addresses, because `.boot`
     * is linked at `KERNEL_LOAD_BASE` rather than in the kernel half. Kernel
     * code must not reference them directly: `addr_of!(sym)` compiles to a
     * PC-relative page reference (ADRP+ADD on aarch64, a 32-bit signed
     * absolute on x86_64), and the distance from kernel-half code to a low
     * symbol is ~512 GiB — beyond ADRP's +/-4 GiB. That is what pins aarch64
     * to `code-model=large`, and the large model materialises every absolute
     * address as four MOVZ/MOVK immediates, which a slide cannot patch without
     * carrying the full target value for ~967k sites.
     *
     * Linux has the same split and the same answer: the value lives in a
     * runtime word (`kimage_voffset`, stored by `head.S`), and `__pa_symbol()`
     * reads it. Populating the word at link time gets there without the store.
     *
     * The values are physical, so they are below `KERNEL_VIRT_BASE` and the
     * KASLR pass leaves them alone — `relocs.rs` matches on whether the
     * encoded VALUE moves, not just the field.
     */
    .kernel_bounds : AT(ADDR(.kernel_bounds) - KERNEL_VIRT_BASE) ALIGN(8) {
        __kernel_phys_bounds = .;
        QUAD(__kernel_start);
        QUAD(__kernel_end);
    } :data
    /* Physical bounds of the boot CPU's stack and its painted
     * guard (#4036), as values the kernel half can read (same
     * reason as `.kernel_bounds`): guard base, stack bottom,
     * stack top. `frame/src/x86_64/boot_stack.rs` reads them. */
    .boot_stack_bounds : AT(ADDR(.boot_stack_bounds) - KERNEL_VIRT_BASE) ALIGN(8) {
        __boot_stack_bounds = .;
        QUAD(stack_guard_bottom);
        QUAD(stack_bottom);
        QUAD(stack_top);
    } :data
    /*
     * The GOT holds runtime-resolved function pointers (e.g. the
     * compiler-builtins `memcpy`/`memset` reached via `call *GOT(%rip)`).
     * LLD synthesizes `.got` and places it AFTER .bss regardless of where
     * an explicit section is written, so it MUST be declared here — after
     * .bss but BEFORE __kernel_end — and __kernel_end taken past it. Left
     * implicit, the GOT lands past __kernel_end: the frame allocator (which
     * reserves only [__kernel_start, __kernel_end)) then hands out the frame
     * holding live GOT entries and zeroes it on allocation, nulling the
     * memcpy pointer. The next `call *GOT` from FifoScheduler::pick_next
     * jumps to 0x0 — the weston/SMP #UD heisenbug (rip=0x3, etc.).
     */
    .got : AT(ADDR(.got) - KERNEL_VIRT_BASE) ALIGN(8) {
        __got_start = .;
        *(.got)
        *(.got.plt)
        *(.data.rel.ro .data.rel.ro.*)
        __got_end = .;
    } :data

    /* `.bss` is LAST in this segment, deliberately.
     *
     * It is NOBITS, so it costs no file bytes — but only while nothing with file
     * bytes follows it in the same PT_LOAD. A segment's file image has to be
     * contiguous, so a PROGBITS section after `.bss` forces the ELF to pad
     * across the whole hole and `p_filesz` comes out equal to `p_memsz`.
     *
     * That is not cosmetic: it disables the UEFI loader's headroom strategy,
     * which only allocates up to `file_backed_end` and claims the `.bss` tail
     * after ExitBootServices so the image can outgrow the conventional-memory
     * block it loads into. The aarch64 script had `.kernel_bounds` and
     * `.ap_boot_syms` after `.bss` and its UEFI boot died with `Allocation`
     * once the padded span reached a BOOT_SERVICES_DATA block (fixed in
     * 57ecddee). x86_64 had the same ordering and was dormant only because its
     * firmware happens to lay memory out differently. */
    .bss : AT(ADDR(.bss) - KERNEL_VIRT_BASE) ALIGN(4K) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        __bss_end = .;
        _end = .;
    } :data

    /* Physical aliases of the GOT, for the 32-bit slide pass.
     *
     * The GOT needs fixing up and carries NO relocation records: LLD resolves
     * each slot at link time to an absolute kernel-half address, so
     * `--emit-relocs` has nothing to report and the table cannot see them. An
     * unslid GOT is an immediate instruction-fetch fault on the first indirect
     * call through it. Linux fixes its own GOT explicitly in head_64.S for the
     * same reason. */
    __got_phys_start = __got_start - KERNEL_VIRT_BASE;
    __got_phys_end   = __got_end   - KERNEL_VIRT_BASE;

    . = ALIGN(4K);
    __kernel_end = . - KERNEL_VIRT_BASE;

    /* Compiler frame sizes (-Z emit-stack-sizes) for the stack-frame
     * budget gate. Non-alloc and pinned at address 0: not part of the
     * loaded image, and its absolute relocations stay out of the KASLR
     * slide classification (which selects by section address). */
    .stack_sizes 0 : {
        KEEP(*(.stack_sizes .stack_sizes.*))
    }

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment)
        *(.dynamic)
        *(.interp)
        *(.gcc_except_table*)
    }
}

/* ── KASLR slide bound ────────────────────────────────────────────────────
 *
 * Derived from the image, not hand-picked. This was 0x0FE00000 (254 MiB) with
 * a comment admitting it was a guess that had to be revisited as the image
 * grew; the real constraint is that the image plus its slide stays below the
 * module text window at `KERNEL_IMAGE_SIZE`.
 *
 * Masks are contiguous and 2 MiB aligned, `m(k) = 2^k - 2 MiB`, because the
 * slide is chosen with a single AND: `entropy & MASK`. That yields a submask
 * of MASK, so a NON-contiguous mask would silently cost entropy — the gaps
 * are bits the slide can never set. Deriving `align_down(slack, 2 MiB)`
 * directly is the obvious approach and is exactly that mistake: for today's
 * image it gives 0x3A000000, whose four set bits allow 16 positions where a
 * contiguous mask allows 256.
 *
 * Picking the largest `m(k) <= slack` needs no log2 and no ternary (LLD has
 * neither): since `m(k) - m(k-1) == 2^(k-1)`, summing `2^(k-1)` over every
 * `m(k)` that fits telescopes to the largest one that does.
 *
 * `KASLR_ENABLE = 0` turns the slide off wholesale — the mask reaching 0 is
 * how `smoke_kaslr_kernel_image_is_slid` decides to Skip rather than Pass. */
KASLR_ENABLE = 1;
KASLR_SLIDE_SLACK = KERNEL_IMAGE_SIZE - __kernel_end;
KASLR_SLIDE_MASK = KASLR_ENABLE * (
      (KASLR_SLIDE_SLACK >= 0x3FE00000) * 0x20000000
    + (KASLR_SLIDE_SLACK >= 0x1FE00000) * 0x10000000
    + (KASLR_SLIDE_SLACK >= 0x0FE00000) * 0x08000000
    + (KASLR_SLIDE_SLACK >= 0x07E00000) * 0x04000000
    + (KASLR_SLIDE_SLACK >= 0x03E00000) * 0x02000000
    + (KASLR_SLIDE_SLACK >= 0x01E00000) * 0x01000000
    + (KASLR_SLIDE_SLACK >= 0x00E00000) * 0x00800000
    + (KASLR_SLIDE_SLACK >= 0x00600000) * 0x00400000
    + (KASLR_SLIDE_SLACK >= 0x00200000) * 0x00200000);

ASSERT(__bzimage_entry32 - __kernel_start == 0,
       "bzImage 32-bit entry must sit at image offset 0")
ASSERT(__bzimage_entry - __kernel_start == 0x200,
       "bzImage entry shim must sit at image offset 0x200")
ASSERT(__boot_end <= __text_start - KERNEL_VIRT_BASE,
       "linker: .boot section must come before .text — see build/ §4")

/* The image plus the widest slide the mask allows must stay clear of the
 * module text window. `__kernel_end` is the image's physical end, and the
 * image occupies VA [KERNEL_VIRT_BASE + slide, + __kernel_end), so this is
 * the real constraint that 0x0FE00000 was hand-picked to satisfy. Deriving
 * it keeps the bound honest as the image grows. */
ASSERT(__kernel_end + KASLR_SLIDE_MASK <= KERNEL_IMAGE_SIZE,
       "linker: image + KASLR_SLIDE_MASK reaches the module text window — lower KASLR_SLIDE_MASK or raise KERNEL_IMAGE_SIZE (and MODULE_VA_BASE with it)")

/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

/*
 * AP trampoline: 16-bit real mode → 32-bit protected → 64-bit long.
 *
 * The BSP copies this blob to TRAMPOLINE_PHYS = 0x8000 at boot, patches
 * a few parameters into the parameter block, then sends INIT-SIPI-SIPI
 * with vector-page = 0x08 (CS:IP = 0x800:0x0000 → linear 0x8000).
 *
 * Reaches the same address space the BSP set up: CR3 is patched in
 * by Rust before SIPI, and the BSP's identity mapping of the first
 * 1 GiB covers both the trampoline and the kernel high half.
 *
 * Memory access pattern: LLVM IAS rejects symbol arithmetic in
 * memory operands (`[sym - sym]`), so all in-trampoline data accesses
 * route through register-indirect form. `.equ`-defined offset
 * constants need the `offset` keyword to be loaded as immediates
 * rather than treated as memory addresses.
 *
 * The 32-bit GDT base is patched by Rust to TRAMPOLINE_PHYS+offset.
 * The kernel GDT base passed in `ap_param_gdt_base` is the *physical*
 * address (virt − KERNEL_VIRT_BASE), so the lgdt-then-far-jump
 * sequence works after CR0.PG=1 — the new PML4's identity map covers
 * the kernel image's phys range.
 */

.section .text.ap_trampoline, "ax"
.global _ap_trampoline_start
.global _ap_trampoline_end
.global ap_param_cr3
.global ap_param_gdt_limit
.global ap_param_gdt_base
.global ap_param_stacks
.global ap_param_apic_ids
.global ap_param_ncpus
.global ap_param_rust_entry
.global ap_param_gdt32_base

.equ TRAMPOLINE_PHYS, 0x8000

/* ─── 16-bit real-mode entry ─────────────────────────────────────── */
.code16
_ap_trampoline_start:
    cli
    cld

    /* CS = 0x800 (post-SIPI). Mirror to DS/ES/SS so absolute symbol
     * references resolve correctly in real mode. */
    mov ax, cs
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x0FF0          /* tiny stack inside trampoline page */

    /* Load 32-bit GDT — the GDTR pseudo-descriptor lives at offset
     * GDT32_PTR_OFF inside the trampoline page. With DS=CS=0x800,
     * absolute offset = TRAMPOLINE_PHYS + GDT32_PTR_OFF; the lgdt
     * memory operand resolves via DS:offset. The 0x66 operand-size
     * override forces LGDT m16&32 (full 32-bit base) — without it,
     * real-mode LGDT defaults to m16&24 and silently zeros the high
     * byte of base. */
    mov bx, offset GDT32_PTR_OFF
    .byte 0x66
    lgdt [bx]

    /* CR0.PE = 1 → protected mode. */
    mov eax, cr0
    or  eax, 1
    mov cr0, eax

    /* Far jump to 32-bit code segment. Encode `ljmp imm32, imm16`
     * manually because LLVM IAS rejects two-symbol arithmetic in
     * the offset field of an `ljmp` mnemonic. */
    .byte 0x66, 0xEA            /* operand-size override + ljmp */
    .long _ap_protected_start - _ap_trampoline_start + TRAMPOLINE_PHYS
    .word 0x18

/* ─── 32-bit protected mode ──────────────────────────────────────── */
.code32
_ap_protected_start:
    /* Reload data segment with the 32-bit data selector (0x10). */
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax

    /* Load CR3 = patched PML4 phys. */
    mov ebx, offset AP_PARAM_CR3_OFF
    mov eax, [ebx + TRAMPOLINE_PHYS]
    mov cr3, eax

    /* CR4.PAE = 1 (bit 5). */
    mov eax, cr4
    or  eax, 0x20
    mov cr4, eax

    /* IA32_EFER.LME = 1 (bit 8) and IA32_EFER.NXE = 1 (bit 11).
     *
     * NXE must be set HERE, before CR0.PG, not in `_ap_start_rust`.
     * The BSP's PML4 — which this AP is about to load — marks almost
     * every leaf NO_EXEC (PTE bit 63) so that no kernel data has an
     * executable alias. With NXE clear, bit 63 is a RESERVED bit, and
     * the very first instruction fetch after `mov cr0` takes a
     * reserved-bit #PF with no IDT loaded: a triple fault at a point
     * where the AP has no console. `enable_nxe()` in `_ap_start_rust`
     * is far too late — the AP has to survive the walk to get there.
     *
     * Unconditional because the BSP already hard-failed the boot if
     * CPUID did not report NX (`bare_main.rs`, "EFER.NXE not enabled"),
     * so by the time any AP runs, NX is known present. */
    mov ecx, 0xC0000080
    rdmsr
    or  eax, 0x900
    wrmsr

    /* CR0.PG = 1 (bit 31). PE is already set. */
    mov eax, cr0
    or  eax, 0x80000000
    mov cr0, eax

    /* Long-mode-compat now active. Load the kernel GDT — the param
     * block holds a 6-byte m16&32 descriptor (limit + 32-bit phys
     * base). */

    /* Far jump to selector 0x08 (kernel 64-bit code). LLVM IAS rejects
     * two-symbol arithmetic in the `ljmp imm32, imm16` operand, so we
     * encode the instruction by hand. */
    .byte 0xEA                  /* ljmp ptr16:32 — 32-bit operand size */
    .long _ap_long_mode_start - _ap_trampoline_start + TRAMPOLINE_PHYS
    .word 0x08

/* ─── 64-bit long mode ───────────────────────────────────────────── */
.code64
_ap_long_mode_start:
    /* Zero data-segment selectors per long-mode convention. */
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax

    /* This AP's APIC ID: the 32-bit x2APIC ID from CPUID leaf 0xB (EDX)
     * where that leaf exists, else the 8-bit initial APIC ID from leaf 1
     * EBX[31:24]. Leaf 1 alone would fold x2APIC IDs 0x100 and 0x000
     * onto one CPU's stack. Linux reads it the same way for parallel
     * bring-up (`STARTUP_APICID_CPUID_0B`, arch/x86/kernel/head_64.S). */
    xor eax, eax
    cpuid
    cmp eax, 0xB
    jb 2f
    mov eax, 0xB
    xor ecx, ecx
    cpuid
    test ebx, ebx                       /* EBX = 0: leaf 0xB not implemented */
    jz 2f
    mov edi, edx
    jmp 3f
2:  mov eax, 1
    cpuid
    shr ebx, 24
    mov edi, ebx
3:
    /* The logical id is this APIC ID's index in AP_APIC_IDS, as Linux
     * searches `cpuid_to_apicid[]`. RIP-relative loads: the offset
     * between an instruction and the parameter block is preserved when
     * the trampoline is copied to TRAMPOLINE_PHYS. */
    mov rsi, qword ptr [rip + ap_param_apic_ids]
    mov r8d, dword ptr [rip + ap_param_ncpus]
    xor ecx, ecx
4:  cmp ecx, r8d
    jae 1f                              /* not listed: halt */
    cmp dword ptr [rsi + rcx * 4], edi
    je 5f
    inc ecx
    jmp 4b
5:
    /* rsp = AP_STACKS[logical]; an AP given no stack halts. */
    mov rsi, qword ptr [rip + ap_param_stacks]
    mov rsp, qword ptr [rsi + rcx * 8]
    test rsp, rsp
    jz 1f

    /* Tail-call into Rust with rdi = logical id. */
    mov edi, ecx
    mov rax, qword ptr [rip + ap_param_rust_entry]
    jmp rax

    /* Unreachable — rust entry is `-> !`. */
1:  hlt
    jmp 1b

/* ─── Parameter block ────────────────────────────────────────────── */
.balign 8
ap_param_cr3:
    .quad 0                         /* CR3 = PML4 phys */


.balign 8
ap_param_stacks:
    .quad 0                         /* absolute virt &AP_STACKS[0] */

ap_param_apic_ids:
    .quad 0                         /* absolute virt &AP_APIC_IDS[0] */

ap_param_ncpus:
    .long 0                         /* entries in AP_APIC_IDS */
    .long 0

ap_param_rust_entry:
    .quad 0                         /* absolute virt &_ap_start_rust */

/* ─── Trampoline-local GDT ────────────────────────────────────────
 * Carries its own 64-bit code descriptor so the AP never has to reach
 * the kernel image's GDT through the low identity map — that mapping
 * no longer exists. (Linux's realmode trampoline keeps its own
 * `tr_gdt` for the same reason.)
 *
 * Selector 0x08 is the 64-bit code descriptor so it matches the
 * kernel GDT layout: `gdt::init_ap` reloads the data segments but
 * NOT CS, so whatever CS the long-mode jump installs has to stay
 * valid across that LGDT. The 32-bit code descriptor moves to 0x18
 * and is used only for the 16→32 hop.
 */
.balign 8
gdt32_start:
    .quad 0                                 /* null                      */
    .quad 0x00AF9A000000FFFF                /* 0x08 64-bit code: L=1     */
    .quad 0x00CF92000000FFFF                /* 0x10 32-bit data: type=0x2 */
    .quad 0x00CF9A000000FFFF                /* 0x18 32-bit code: G=1 D=1 */
gdt32_end:

.balign 4
gdt32_ptr:
    .word gdt32_end - gdt32_start - 1
ap_param_gdt32_base:
    /* Intra-section arithmetic folds to an integer at assembly time
     * (same trick as the ljmp targets below), so Rust neither patches
     * this nor hardcodes the table's size in order to find it. */
    .long gdt32_start - _ap_trampoline_start + TRAMPOLINE_PHYS

_ap_trampoline_end:
.size _ap_trampoline_start, _ap_trampoline_end - _ap_trampoline_start

/* ─── Pre-computed offsets (intra-section, foldable to integers) ── */
.equ GDT32_PTR_OFF,           gdt32_ptr           - _ap_trampoline_start
.equ AP_PARAM_CR3_OFF,        ap_param_cr3        - _ap_trampoline_start

/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

/*
 * NARF aarch64 AP entry stub.
 *
 * Each AP enters here from PSCI CPU_ON with:
 *   x0 = context id (logical CPU id encoded by the BSP)
 *   PC = phys address of `_ap_start`
 *   MMU off, IRQs masked, GIC unconfigured.
 *
 * The trampoline:
 *   1. Loads the per-CPU stack from AP_STACKS[x0].
 *   2. Replays the BSP's MMU bring-up using the ap_idmap/hi_L0
 *      tables boot.S populated.
 *   3. Enables the MMU and branches to a virtual-address Rust
 *      entry point — `_ap_start_rust(logical_id)`.
 */

.section .boot, "ax"

.global _ap_start
.type _ap_start, @function
_ap_start:
    /* Save logical CPU id (passed in x0 by PSCI as context id). */
    mov  x19, x0

    /* PSCI CPU_ON enters the AP at the caller's highest EL, which is EL2
     * when the firmware runs NARF under a hypervisor-capable boot (QEMU
     * virt with virtualization=on). Drop to EL1 the same way the BSP does
     * (el2.S); at EL1 this is a plain return. Clobbers x0-x2, no stack. */
    bl   narf_el2_to_el1

    /* Enable FP/SIMD at EL1 (CPACR_EL1.FPEN). Without this Rust's
     * SIMD-emitting code traps. The whole register, as boot.S writes it. */
    mov  x0, #(3 << 20)
    msr  cpacr_el1, x0
    isb

    /* Compute per-CPU stack base from AP_STACKS[logical_id].
     * Each entry is 8 bytes (a u64 holding the stack-top
     * physical address). */
    adrp x0, AP_STACKS
    add  x0, x0, #:lo12:AP_STACKS
    ldr  x1, [x0, x19, lsl #3]   /* x1 = stack_top phys */
    mov  sp, x1

    /* MAIR / TCR / TTBR0 / TTBR1 — same setup as the BSP, using
     * the page tables BSP already populated. */
    /* Same MAIR as the BSP: Attr0 Normal, Attr1 Device-nGnRE, Attr2
     * Normal-Tagged, Attr3 Normal-NC, Attr4 Device-nGnRnE (0x44F004FF,
     * `narf_arch::aarch64::mair::MAIR_EL1_VALUE`). MAIR is per-CPU, so an
     * AP that skipped it would read different attributes from the
     * identical descriptors -- a write-combined user leaf would decode as
     * Device-nGnRnE here and Normal-NC on the BSP. */
    movz x0, #0x04FF
    movk x0, #0x44F0, lsl #16
    msr  mair_el1, x0

    mov  x0, #16
    orr  x0, x0, #(16 << 16)
    orr  x0, x0, #(3 << 12)
    orr  x0, x0, #(3 << 28)
    orr  x0, x0, #(1 << 10)
    orr  x0, x0, #(1 << 26)
    orr  x0, x0, #(1 << 8)
    orr  x0, x0, #(1 << 24)
    orr  x0, x0, #(2 << 30)
    mov  x1, #0x72              /* IPS=40-bit, AS=1, TBI0=1, TBI1=1 */
    orr  x0, x0, x1, lsl #32
    /* HA: a CPU that can set the access flag of a page itself does so
     * (ID_AA64MMFR1_EL1.HAFDBS), as Linux `__cpu_setup` has it. On the others the
     * first use of a page whose flag was cleared faults
     * (`AddressSpace::serve_present_leaf`). */
    mrs  x1, id_aa64mmfr1_el1
    ubfx x1, x1, #0, #4
    cbz  x1, 77f
    orr  x0, x0, #(1 << 39)
77:
    msr  tcr_el1, x0
    isb

    /* The identity map is for this code only: `_ap_start_rust` goes on with
     * `l0_lo`, which after boot maps nothing. */
    adrp x0, ap_idmap
    add  x0, x0, #:lo12:ap_idmap
    msr  ttbr0_el1, x0
    adrp x0, l0_hi
    add  x0, x0, #:lo12:l0_hi
    msr  ttbr1_el1, x0

    ic   ialluis
    dsb  sy
    isb

    /* This CPU's TLB starts out UNKNOWN (Linux `__cpu_setup`). */
    tlbi vmalle1
    dsb  nsh
    isb

    /* Enable the MMU and caches with the value boot.S wrote (0x80030d5183d,
     * see there): kernel contexts carry SCTLR_EL1 between CPUs. */
    movz x0, #0x183d
    movk x0, #0x30d5, lsl #16
    movk x0, #0x0800, lsl #32
    msr  sctlr_el1, x0
    isb
    ic   iallu
    dsb  nsh
    isb

    /* Jump to virtual entry. The stack pointer set above is a
     * physical address inside lo_L1[1]'s identity map, so it
     * stays valid post-MMU. We pass logical_id in x0 per AAPCS64. */
    /* Rebase SP onto the high half.
     *
     * SP was set to the stack's *physical* top above, which is what the AP
     * needs while the MMU is off. Once TTBR1 is live the kernel reaches that
     * memory at `phys | KERNEL_PHYS_OFFSET`, and the low identity window is
     * dropped after bring-up -- leaving the AP running on a stack nothing
     * maps. The fault that follows cannot even be reported, because the
     * exception handler needs the stack it just lost.
     *
     * Safe here: the stack is empty (nothing pushed since `mov sp, x1`), and
     * the rebase names the same physical memory through the kernel window.
     * The x86_64 boot path does the same thing after enabling paging. */
    mov  x1, #0xFFFFFF8000000000 >> 32
    lsl  x1, x1, #32            /* KERNEL_PHYS_OFFSET */
    mov  x2, sp
    add  x2, x2, x1
    mov  sp, x2

    mov  x0, x19
    ldr  x1, =_ap_start_rust
    br   x1

.size _ap_start, . - _ap_start

/*
 * Spin-table entry. Firmware that parks its secondaries in a spin table
 * (the Raspberry Pi 3 and 4 have no PSCI) jumps here, MMU off, at whatever
 * EL it parked them in, with no argument: `Documentation/arch/arm64/
 * booting.rst` defines none. The BSP releases one CPU at a time and waits
 * for it to come online, so it writes that CPU's logical id to
 * `ap_spin_logical` before writing the release address, and the id is
 * read back here and passed on as `_ap_start` expects it in x0.
 */
.global _ap_spin_start
.type _ap_spin_start, @function
_ap_spin_start:
    adrp x0, ap_spin_logical
    ldr  x0, [x0, #:lo12:ap_spin_logical]
    b    _ap_start
.size _ap_spin_start, . - _ap_spin_start

/* Per-CPU stack-top table. Populated by Rust (smp::reserve_ap_stacks)
 * before psci::cpu_on is issued for the corresponding AP. One u64
 * (stack-top phys) per CPU; index = logical_id; index 0 (BSP) is
 * unused but kept for indexing simplicity. */
.section .boot.data, "aw"
.align 8
.global AP_STACKS
AP_STACKS:
    .skip 8 * {max_cpus}    /* MAX_CPUS u64 entries */

/* Logical id of the CPU being released from the spin table (see
 * `_ap_spin_start`). Written by Rust (`smp::start_aps`) before the release. */
.align 3
.global ap_spin_logical
ap_spin_logical:
    .quad 0

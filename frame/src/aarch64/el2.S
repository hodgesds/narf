/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 1994-2002 Russell King */
/* Copyright (C) 2003-2012 ARM Ltd. */
/* Copyright (C) 2012,2013 - ARM Ltd, Marc Zyngier <marc.zyngier@arm.com> */
/* Linux sources for portions of this file:
 * - arch/arm64/kernel/head.S (GPL-2.0-only)
 *   Derived work from Linux: https://github.com/torvalds/linux/blob/c7e6e95444f8ce006354c276220cbcf1948d086a/arch/arm64/kernel/head.S
 *   Original authors: Catalin Marinas, Will Deacon (based on arch/arm/kernel/head.S by Russell King)
 * - arch/arm64/include/asm/el2_setup.h (GPL-2.0-only)
 *   Derived work from Linux: https://github.com/torvalds/linux/blob/c7e6e95444f8ce006354c276220cbcf1948d086a/arch/arm64/include/asm/el2_setup.h
 *   Original authors: Marc Zyngier
 * Modified for NARF. Attribution updated 2026-12-12.
 */

/*
 * EL2 -> EL1 drop for CPUs the loader enters at EL2.
 *
 * The arm64 boot protocol lets the loader enter the kernel at EL2 (the
 * Raspberry Pi firmware does, and so does QEMU with `virtualization=on` or on
 * a board with EL2). NARF runs at EL1, so `narf_el2_to_el1` does what Linux
 * `init_kernel_el` / `init_el2` do for an nVHE kernel: give EL1 a sane
 * SCTLR, stop EL2 from trapping anything EL1 and EL0 use, park a stub vector
 * table at VBAR_EL2, and ERET to the caller at EL1h with DAIF masked.
 *
 * Calling convention: `bl narf_el2_to_el1`. It returns to the caller at EL1
 * in every case; entered at EL1 it is a plain `ret` and touches nothing,
 * because the UEFI path arrives at EL1 with the firmware's MMU still on
 * (Linux `init_el1` resets SCTLR_EL1 there, which NARF's stub cannot do
 * until it has built its own tables). Entered at EL2 the EL2 MMU must be
 * off. Clobbers x0-x2 only, and uses no stack.
 *
 * Not handled, and documented as such rather than half-done:
 *  - Entry at EL2 with the EL2 MMU on (Linux cleans its EL2 text to the PoC
 *    first). Nothing NARF boots on does this; the CPU parks in WFE.
 *  - VHE-only CPUs (HCR_EL2.E2H RES1), and the MPAM, GCS, SME and GICv5
 *    controls Linux finalises later. NARF uses none of those at EL1, so they
 *    keep whatever traps the firmware left.
 *  - FEAT_FGT2 traps for PMUv3p9 and SPE FDS registers stay set (Linux clears
 *    them only when the feature is present); NARF does not use them.
 */

/* SCTLR_EL2 RES1 bits, MMU and caches off (Linux INIT_SCTLR_EL2_MMU_OFF). */
.equ NARF_SCTLR_EL2_MMU_OFF,  0x30c50830
/* SCTLR_EL1 with the MMU off. Not Linux's INIT_SCTLR_EL1_MMU_OFF: an EL1
 * entry hands NARF the CPU's reset value, and the rest of boot (and EL0) has
 * only ever run under that, so an EL2 entry reproduces it. That is the
 * Cortex-A57/A72 reset value QEMU presents, 0x00c50838 (SA, SA0, CP15BEN,
 * EOS, nTWI, nTWE, EIS, SPAN), plus the ARMv8.0 RES1 bits LSMAOE, nTLSMD
 * and TSCXT that Linux also sets. Little-endian, MMU and caches off. Keep in
 * step with the copy in boot.S `_start`, and with the value boot.S and
 * smp_entry.S turn the MMU on with, which is this one plus M, C, I and ATA. */
.equ NARF_SCTLR_EL1_MMU_OFF,  0x30d50838
/* HCR_EL2: RW (EL1 is AArch64) | APK | API (no pointer-auth traps) | ATA
 * (no MTE tag-access traps). Linux HCR_HOST_NVHE_FLAGS | HCR_EL2_ATA. */
.equ NARF_HCR_EL2_NVHE,       (1 << 31) | (1 << 40) | (1 << 41) | (1 << 56)
/* SPSR_EL2 for the ERET: EL1h, D, A, I, F masked (Linux INIT_PSTATE_EL1). */
.equ NARF_PSTATE_EL1,         0x3c5

.section .boot, "ax"

.global narf_el2_to_el1
.type narf_el2_to_el1, @function
narf_el2_to_el1:
    mrs  x0, CurrentEL
    cmp  x0, #(2 << 2)
    b.eq .Linit_el2
    ret                                 /* already at EL1 */

.Linit_el2:
    msr  elr_el2, x30

    mrs  x0, sctlr_el2
    tbz  x0, #0, 0f
1:  wfe                                 /* EL2 MMU on: unsupported, see above */
    b    1b
0:
    /* __init_el2_sctlr */
    ldr  x0, =NARF_SCTLR_EL2_MMU_OFF
    msr  sctlr_el2, x0
    isb

    /* init_el2_hcr (nVHE) */
    ldr  x0, =NARF_HCR_EL2_NVHE
    msr  hcr_el2, x0
    isb

    /* __init_el2_hcrx: ID_AA64MMFR1_EL1.HCX */
    mrs  x0, id_aa64mmfr1_el1
    ubfx x0, x0, #40, #4
    cbz  x0, .Lskip_hcrx
    ldr  x0, =((1 << 11) | (1 << 14) | (1 << 23))    /* MSCEn | TCR2En | EnFPM */
    mrs  x1, id_aa64pfr1_el1
    ubfx x1, x1, #44, #4                            /* GCS */
    cbz  x1, 2f
    orr  x0, x0, #(1 << 22)                         /* GCSEn */
2:  mrs  x1, id_aa64isar1_el1
    ubfx x1, x1, #60, #4                            /* LS64 */
    cbz  x1, 3f
    orr  x0, x0, #(1 << 1)                          /* EnALS */
    cmp  x1, #2                                     /* LS64_V */
    b.lt 3f
    orr  x0, x0, #(1 << 2)                          /* EnASR */
3:  msr  S3_4_C1_C2_2, x0                           /* HCRX_EL2 */
.Lskip_hcrx:

    /* __init_el2_timers: EL1 may use the physical timer and counter. */
    mov  x0, #3
    msr  cnthctl_el2, x0
    msr  cntvoff_el2, xzr

    /* __init_el2_debug */
    mrs  x1, id_aa64dfr0_el1
    ubfx x0, x1, #8, #4                             /* PMUVer */
    cmp  x0, #0                                     /* NI */
    ccmp x0, #0xf, #4, ne                           /* IMP_DEF */
    b.eq 4f
    mrs  x0, pmcr_el0                               /* HPMN = PMCR_EL0.N: */
    ubfx x0, x0, #11, #5                            /* EL1 owns every counter */
4:  csel x2, xzr, x0, eq
    ubfx x0, x1, #32, #4                            /* PMSVer */
    cbz  x0, .Lskip_spe
    mrs  x0, S3_0_C9_C10_7                          /* PMBIDR_EL1 */
    and  x0, x0, #(1 << 4)                          /* P: owned by EL2 */
    cbnz x0, 5f
    mov  x0, #((1 << 6) | (1 << 4))                 /* PMSCR_EL2.PCT | PA */
    msr  S3_4_C9_C9_0, x0
5:  orr  x2, x2, #(3 << 12)                         /* MDCR_EL2.E2PB */
.Lskip_spe:
    ubfx x0, x1, #44, #4                            /* TraceBuffer */
    cbz  x0, .Lskip_trace
    mrs  x0, S3_0_C9_C11_7                          /* TRBIDR_EL1 */
    and  x0, x0, #(1 << 4)
    cbnz x0, .Lskip_trace
    orr  x2, x2, #(3 << 24)                         /* MDCR_EL2.E2TB */
.Lskip_trace:
    msr  mdcr_el2, x2

    /* __init_el2_brbe */
    mrs  x1, id_aa64dfr0_el1
    ubfx x1, x1, #52, #4
    cbz  x1, .Lskip_brbe
    mov  x0, #((1 << 3) | (1 << 4))                 /* BRBCR_EL2.CC | MPRED */
    msr  S2_4_C9_C0_0, x0
.Lskip_brbe:

    /* __init_el2_lor */
    mrs  x1, id_aa64mmfr1_el1
    ubfx x0, x1, #16, #4
    cbz  x0, .Lskip_lor
    msr  S3_0_C10_C4_3, xzr                         /* LORC_EL1 */
.Lskip_lor:

    /* __init_el2_stage2 */
    msr  vttbr_el2, xzr

    /* __init_el2_gicv3: let EL1 use the GICv3 system registers. */
    mrs  x0, id_aa64pfr0_el1
    ubfx x0, x0, #24, #4
    cbz  x0, .Lskip_gicv3
    mrs  x0, S3_4_C12_C9_5                          /* ICC_SRE_EL2 */
    orr  x0, x0, #(1 << 0)                          /* SRE */
    orr  x0, x0, #(1 << 3)                          /* Enable */
    msr  S3_4_C12_C9_5, x0
    isb
    mrs  x0, S3_4_C12_C9_5
    tbz  x0, #0, .Lskip_gicv3
    msr  S3_4_C12_C11_0, xzr                        /* ICH_HCR_EL2 */
.Lskip_gicv3:

    /* __init_el2_hstr */
    msr  hstr_el2, xzr

    /* __init_el2_nvhe_idregs */
    mrs  x0, midr_el1
    mrs  x1, mpidr_el1
    msr  vpidr_el2, x0
    msr  vmpidr_el2, x1

    /* __init_el2_cptr, plus the SVE part of finalise_el2_state */
    mov  x0, #0x33ff
    mrs  x1, id_aa64pfr0_el1
    ubfx x1, x1, #32, #4                            /* SVE */
    cbz  x1, 6f
    bic  x0, x0, #(1 << 8)                          /* CPTR_EL2.TZ */
    msr  cptr_el2, x0
    isb
    mov  x1, #0x1ff                                 /* ZCR_ELx.LEN: full VL */
    msr  S3_4_C1_C2_0, x1                           /* ZCR_EL2 */
6:  msr  cptr_el2, x0
    isb

    /* __init_el2_fgt: ID_AA64MMFR0_EL1.FGT */
    mrs  x1, id_aa64mmfr0_el1
    ubfx x1, x1, #56, #4
    cbz  x1, .Lskip_fgt
    mov  x0, xzr
    mov  x2, xzr
    mrs  x1, id_aa64dfr0_el1
    ubfx x1, x1, #32, #4                            /* PMSVer >= V1P2 */
    cmp  x1, #3
    b.lt 7f
    orr  x0, x0, #(1 << 62)                         /* nPMSNEVFR_EL1 */
    orr  x2, x2, #(1 << 62)
7:  mrs  x1, id_aa64dfr0_el1
    ubfx x1, x1, #52, #4                            /* BRBE */
    cbz  x1, 8f
    orr  x0, x0, #(1 << 61)                         /* nBRBDATA */
    orr  x2, x2, #(1 << 61)
    orr  x0, x0, #(1 << 60)                         /* nBRBCTL */
    orr  x2, x2, #(1 << 60)
    orr  x0, x0, #(1 << 59)                         /* nBRBIDR (read only) */
8:  msr  S3_4_C3_C1_4, x0                           /* HDFGRTR_EL2 */
    msr  S3_4_C3_C1_5, x2                           /* HDFGWTR_EL2 */

    mov  x0, xzr
    mov  x2, xzr
    mrs  x1, id_aa64dfr0_el1
    ubfx x1, x1, #52, #4                            /* BRBE */
    cbz  x1, 9f
    orr  x2, x2, #(1 << 56)                         /* nBRBIALL */
    orr  x2, x2, #(1 << 55)                         /* nBRBINJ */
9:  mrs  x1, id_aa64pfr1_el1
    ubfx x1, x1, #24, #4                            /* SME */
    cbz  x1, 10f
    orr  x0, x0, #(1 << 54)                         /* nSMPRI_EL1 */
    orr  x0, x0, #(1 << 55)                         /* nTPIDR2_EL0 */
10: mrs  x1, S3_0_C0_C7_3                           /* ID_AA64MMFR3_EL1 */
    ubfx x1, x1, #8, #4                             /* S1PIE */
    cbz  x1, 11f
    orr  x0, x0, #(1 << 58)                         /* nPIR_EL1 */
    orr  x0, x0, #(1 << 57)                         /* nPIRE0_EL1 */
11: mrs  x1, S3_0_C0_C7_3
    ubfx x1, x1, #16, #4                            /* S1POE */
    cbz  x1, 12f
    orr  x0, x0, #(1 << 59)                         /* nPOR_EL0 */
12: mrs  x1, id_aa64pfr1_el1
    ubfx x1, x1, #44, #4                            /* GCS */
    cbz  x1, 13f
    orr  x0, x0, #(1 << 53)                         /* nGCS_EL1 */
    orr  x0, x0, #(1 << 52)                         /* nGCS_EL0 */
13: msr  S3_4_C1_C1_4, x0                           /* HFGRTR_EL2 */
    msr  S3_4_C1_C1_5, x0                           /* HFGWTR_EL2 */
    msr  S3_4_C1_C1_6, x2                           /* HFGITR_EL2 */
    mrs  x1, id_aa64pfr0_el1
    ubfx x1, x1, #44, #4                            /* AMU */
    cbz  x1, 14f
    msr  S3_4_C3_C1_6, xzr                          /* HAFGRTR_EL2 */
14:
    /* __init_el2_fgt2: FGT >= FGT2 */
    mrs  x1, id_aa64mmfr0_el1
    ubfx x1, x1, #56, #4
    cmp  x1, #2
    b.lt .Lskip_fgt
    msr  S3_4_C3_C1_0, xzr                          /* HDFGRTR2_EL2 */
    msr  S3_4_C3_C1_1, xzr                          /* HDFGWTR2_EL2 */
    msr  S3_4_C3_C1_2, xzr                          /* HFGRTR2_EL2 */
    msr  S3_4_C3_C1_3, xzr                          /* HFGWTR2_EL2 */
    msr  S3_4_C3_C1_7, xzr                          /* HFGITR2_EL2 */
.Lskip_fgt:

    /* Hypervisor stub: anything that reaches EL2 from now on gets an answer
     * instead of jumping through whatever VBAR_EL2 the firmware left. */
    adr  x0, narf_el2_stub_vectors
    msr  vbar_el2, x0
    isb

    ldr  x0, =NARF_SCTLR_EL1_MMU_OFF
    msr  sctlr_el1, x0
    mov  x0, #NARF_PSTATE_EL1
    msr  spsr_el2, x0
    isb
    eret
    dsb  nsh                                        /* no speculation past */
    isb                                             /* the ERET */
.size narf_el2_to_el1, . - narf_el2_to_el1
.ltorg

/*
 * EL2 stub vectors (after Linux `__hyp_stub_vectors`, without its
 * soft-restart and VHE-upgrade calls, which NARF does not make).
 *
 * A synchronous exception from EL1 is an HVC that nothing at EL2 serves:
 * typically PSCI or an SMCCC query on a board whose firmware has no PSCI
 * (the Raspberry Pi 4 uses a spin table). It returns -1, SMCCC/PSCI
 * NOT_SUPPORTED, so the caller sees "absent" instead of hanging. Every other
 * vector parks the CPU: an IRQ or SError routed to EL2 means the EL2 setup
 * above is wrong, and returning would loop on it.
 */
.macro narf_el2_park
    .balign 0x80
    b    .
.endm

    .balign 2048
narf_el2_stub_vectors:
    narf_el2_park                                   /* current EL, SP0 */
    narf_el2_park
    narf_el2_park
    narf_el2_park
    narf_el2_park                                   /* current EL, SPx */
    narf_el2_park
    narf_el2_park
    narf_el2_park
    .balign 0x80                                    /* lower EL, AArch64: sync */
    mov  x0, #-1
    eret
    narf_el2_park                                   /* IRQ */
    narf_el2_park                                   /* FIQ */
    narf_el2_park                                   /* SError */
    narf_el2_park                                   /* lower EL, AArch32 */
    narf_el2_park
    narf_el2_park
    narf_el2_park

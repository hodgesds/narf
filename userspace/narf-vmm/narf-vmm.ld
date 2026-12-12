/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

/* Linker script for narf-vmm, same shape as the other
 * userspace tools (getty, coreutils): program at user vaddr
 * 0x0000_0080_0000_1000, everything in a single R+W+X PT_LOAD
 * so the Stage-4 one-segment loader suffices.
 */

ENTRY(_start)

PHDRS {
    image PT_LOAD FLAGS(7);   /* R + W + X */
}

SECTIONS {
    . = 0x0000008000001000;

    .text : ALIGN(4096) {
        *(.text._start)
        *(.text .text.*)
        *(.ltext .ltext.*)
        *(.rodata .rodata.*)
        *(.lrodata .lrodata.*)
        *(.data .data.*)
        *(.bss .bss.*)
    } :image

    /DISCARD/ : {
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.comment)
        *(.note.*)
        *(.gnu.hash)
        *(.dynamic)
        *(.dynsym)
        *(.dynstr)
    }
}

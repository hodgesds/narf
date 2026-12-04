// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux `drivers/of/of_net.c` `of_get_mac_address_nvmem` for a
//! Devicetree node: the node's `mac-address` NVMEM cell
//! (`of_nvmem_cell_get(np, "mac-address")` + `nvmem_cell_read`), which
//! `of_get_mac_address` tries after the `mac-address`, `local-mac-address`
//! and `address` properties (`of_get_mac_addr`).
//!
//! The providers are those `narf_firmware_fdt::nvmem` resolves: an enabled
//! `/reserved-memory` `nvmem-rmem` region's `fixed-layout` cells
//! (`drivers/nvmem/rmem.c`, `layouts/fixed-layout.c`); any other provider is
//! `-EPROBE_DEFER`, as for a Linux provider whose driver never probed. The
//! read follows `__nvmem_cell_read`: `rmem_read` (-EIO past the region), then
//! `nvmem_shift_read_buffer_in_place` for a bit-field cell, whose length is
//! `DIV_ROUND_UP(nbits + bit_offset, 8)`. A node with a platform device
//! (`of_find_device_by_node`) would use its `nvmem_cell_lookup` instead; the
//! nodes asked about here (PCI functions) have none.

use alloc::vec::Vec;

use narf_firmware_fdt::nvmem::{NvmemError, RmemCell};
use narf_firmware_fdt::PropIter;

/// Positive errnos.
const ENOENT: i32 = 2;
const EIO: i32 = 5;
const ENOMEM: i32 = 12;
const EINVAL: i32 = 22;
const EPROBE_DEFER: i32 = 517;

/// `is_valid_ether_addr`: not multicast, not all-zero.
const fn is_valid_ether_addr(a: &[u8; 6]) -> bool {
    (a[0] & 1) == 0 && (a[0] | a[1] | a[2] | a[3] | a[4] | a[5]) != 0
}

/// `nvmem_shift_read_buffer_in_place(cell, buf)` for a cell of `bytes`
/// bytes with `(bit_offset, nbits)`.
pub fn nvmem_shift_read_buffer_in_place(buf: &mut [u8], bytes: usize, bit_offset: u32, nbits: u32) {
    if bytes == 0 || buf.len() < bytes {
        return;
    }
    let bytes_offset = (bit_offset / 8) as usize;
    let bit_offset = bit_offset % 8;
    let mut p;
    if bit_offset != 0 {
        // First shift, then the bits of each next byte towards the msb.
        let mut b = bytes_offset;
        p = 0;
        buf[p] = buf[b] >> bit_offset;
        b += 1;
        for _ in 1..bytes.saturating_sub(bytes_offset) {
            buf[p] |= buf[b] << (8 - bit_offset);
            p += 1;
            buf[p] = buf[b] >> bit_offset;
            b += 1;
        }
        p = bytes - 1;
    } else if bytes_offset != 0 {
        buf.copy_within(bytes_offset..bytes, 0);
        p = bytes - 1;
    } else {
        p = bytes - 1;
    }
    // The result fits in fewer bytes.
    let extra = bytes as i64 - i64::from(nbits.div_ceil(8));
    for _ in 0..extra.max(0) {
        buf[p] = 0;
        p = p.saturating_sub(1);
    }
    // Clear the msb bits left over in the last byte.
    if nbits % 8 != 0 {
        buf[p] &= (1u8 << (nbits % 8)) - 1;
    }
}

/// `nvmem_cell_read(cell, &len)` for a registered `nvmem-rmem` cell: the
/// cell's bytes (`len` = `cell->bytes`). `-EIO` past the reserved region
/// (`rmem_read`), `-ENOMEM` when it cannot be mapped.
pub fn nvmem_cell_read(cell: &RmemCell) -> Result<Vec<u8>, i32> {
    use narf_memory::ioremap::{ioremap, MmioAttrs};
    let bytes = match cell.bits {
        Some((bit_offset, nbits)) => (nbits + bit_offset).div_ceil(8),
        None => cell.bytes,
    } as usize;
    // `rmem_read(priv, cell->offset, buf, cell->raw_len)`.
    if u64::from(cell.offset) + bytes as u64 > cell.size {
        return Err(EIO);
    }
    let mut buf = Vec::new();
    buf.try_reserve_exact(bytes).map_err(|_| ENOMEM)?;
    if bytes != 0 {
        let phys = cell.base.checked_add(u64::from(cell.offset)).ok_or(EIO)?;
        // SAFETY: `rmem_cell` only returns an enabled static
        // `/reserved-memory` `nvmem-rmem` region, which boot removed from
        // the RAM map and nothing else owns; the range lies inside it
        // (checked above). The mapping is only read, write-back as Linux's
        // `memremap(MEMREMAP_WB)`, and kept: the ioremap cache hands the
        // same range to every caller without a reference count.
        let mapping =
            unsafe { ioremap(phys, bytes as u64, MmioAttrs::WriteBack) }.map_err(|_| ENOMEM)?;
        // SAFETY: the mapping covers `bytes` bytes from `va()`.
        let src = unsafe { core::slice::from_raw_parts(mapping.va() as *const u8, bytes) };
        buf.extend_from_slice(src);
    }
    if let Some((bit_offset, nbits)) = cell.bits {
        nvmem_shift_read_buffer_in_place(&mut buf, bytes, bit_offset, nbits);
    }
    Ok(buf)
}

/// Linux `of_get_mac_address_nvmem(np, addr)` for the node whose
/// properties are `props` in the flattened Devicetree `blob`: `-ENOENT`
/// without a `mac-address` cell, `-EPROBE_DEFER` for a provider this kernel
/// does not register, `-EINVAL` for a malformed reference or a read that
/// is not a valid `ETH_ALEN` unicast address, or the read's error.
/// Positive errnos.
pub fn of_get_mac_address_nvmem(blob: &[u8], props: PropIter<'_>) -> Result<[u8; 6], i32> {
    let cell =
        narf_firmware_fdt::nvmem::rmem_cell(blob, props, "mac-address").map_err(|e| match e {
            NvmemError::NotFound => ENOENT,
            NvmemError::Invalid => EINVAL,
            NvmemError::ProviderUnavailable => EPROBE_DEFER,
        })?;
    let mac = nvmem_cell_read(&cell)?;
    match <[u8; 6]>::try_from(mac.as_slice()) {
        Ok(addr) if is_valid_ether_addr(&addr) => Ok(addr),
        _ => Err(EINVAL),
    }
}

#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
mod tests {
    use alloc::vec::Vec;

    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A flattened Devicetree: `(name, props, children)` nodes under `/`.
    struct Node<'a>(&'a str, &'a [(&'a str, &'a [u8])], &'a [Node<'a>]);

    fn blob(root: &[Node<'_>]) -> Vec<u8> {
        use narf_firmware_fdt as fdt;
        fn pad(s: &mut Vec<u8>) {
            while s.len() % 4 != 0 {
                s.push(0);
            }
        }
        fn emit(s: &mut Vec<u8>, strings: &mut Vec<u8>, n: &Node<'_>) {
            s.extend_from_slice(&fdt::FDT_BEGIN_NODE.to_be_bytes());
            s.extend_from_slice(n.0.as_bytes());
            s.push(0);
            pad(s);
            for (name, value) in n.1 {
                let off = strings.len() as u32;
                strings.extend_from_slice(name.as_bytes());
                strings.push(0);
                s.extend_from_slice(&fdt::FDT_PROP.to_be_bytes());
                s.extend_from_slice(&(value.len() as u32).to_be_bytes());
                s.extend_from_slice(&off.to_be_bytes());
                s.extend_from_slice(value);
                pad(s);
            }
            for c in n.2 {
                emit(s, strings, c);
            }
            s.extend_from_slice(&fdt::FDT_END_NODE.to_be_bytes());
        }
        let (mut s, mut strings) = (Vec::new(), Vec::new());
        emit(&mut s, &mut strings, &Node("", &[], root));
        s.extend_from_slice(&fdt::FDT_END.to_be_bytes());
        let off_struct = 56u32;
        let off_strings = off_struct + s.len() as u32;
        let total = off_strings + strings.len() as u32;
        let mut out = Vec::new();
        for v in [
            fdt::FDT_MAGIC,
            total,
            off_struct,
            off_strings,
            40,
            17,
            16,
            0,
            strings.len() as u32,
            s.len() as u32,
        ] {
            out.extend_from_slice(&v.to_be_bytes());
        }
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&s);
        out.extend_from_slice(&strings);
        out
    }

    /// `nvmem_shift_read_buffer_in_place` as Linux (`drivers/nvmem/core.c`),
    /// whose bit order is little-endian: byte 0 holds bits 0-7 of the
    /// cell. A 12-bit field at bit 4 of `0xab 0xcd` (0xcdab) is 0xcda, so
    /// `0xda 0x0c`; a byte-aligned field at bit 8 moves down a byte and the
    /// byte left over is zeroed; a field at bit 12 shifts by a byte and four
    /// bits and its two spare bytes are zeroed; leftover high bits of the
    /// last byte are cleared. `of_get_mac_address_nvmem` is -ENOENT without
    /// a `mac-address` cell and -EPROBE_DEFER for a cell of a provider NARF
    /// does not register (an EEPROM, not `nvmem-rmem`).
    fn smoke_of_net_nvmem_cell_and_errors() -> TestResult {
        let mut a = [0xab, 0xcd];
        super::nvmem_shift_read_buffer_in_place(&mut a, 2, 4, 12);
        let mut b = [0x11, 0x22, 0x33];
        super::nvmem_shift_read_buffer_in_place(&mut b, 3, 8, 16);
        let mut c = [0xff];
        super::nvmem_shift_read_buffer_in_place(&mut c, 1, 0, 5);
        let mut d = [0xab, 0xcd, 0xef];
        super::nvmem_shift_read_buffer_in_place(&mut d, 3, 12, 8);
        if a != [0xda, 0x0c] || b != [0x22, 0x33, 0x00] || c != [0x1f] || d != [0xfc, 0, 0] {
            return TestResult::Fail("nvmem_shift_read_buffer_in_place is not Linux's");
        }
        let (ph, reg) = (5u32.to_be_bytes(), [0u8, 0, 0, 0, 0, 0, 0, 6]);
        let tree = blob(&[
            Node(
                "eeprom@50",
                &[("compatible", b"atmel,24c02\0")],
                &[Node(
                    "nvmem-layout",
                    &[("compatible", b"fixed-layout\0")],
                    &[Node("mac@0", &[("reg", &reg), ("phandle", &ph)], &[])],
                )],
            ),
            Node(
                "ethernet@0",
                &[("nvmem-cells", &ph), ("nvmem-cell-names", b"mac-address\0")],
                &[],
            ),
            Node("bare@1", &[], &[]),
        ]);
        let lookup = |want: &str| {
            let mut out = None;
            narf_firmware_fdt::walk_nodes(&tree, |path, props| {
                if path.last_segment() == want {
                    out = Some(super::of_get_mac_address_nvmem(&tree, props));
                }
            });
            out
        };
        if lookup("bare@1") != Some(Err(super::ENOENT))
            || lookup("ethernet@0") != Some(Err(super::EPROBE_DEFER))
        {
            return TestResult::Fail("of_get_mac_address_nvmem errors are not Linux's");
        }
        TestResult::Pass
    }
    kernel_test_in!("bus/of_net", smoke_of_net_nvmem_cell_and_errors);
}

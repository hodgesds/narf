// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// Firmware-side ACPI table census for QEMU `virt` + AAVMF (aarch64),
// run by packaging/test-aarch64-acpi-tables.sh as the ESP fallback
// \EFI\BOOT\BOOTAA64.EFI. It walks the EFI configuration table to the
// ACPI 2.0 RSDP, follows the XSDT, and prints one anchored line per
// table:
//
//   NARF_ACPI_TABLE <SIG> addr=0x.. len=.. rev=.. checksum=ok|bad
//
// plus NARF_ACPI_DUMP_START / NARF_ACPI_DUMP_DONE markers, then powers
// the guest off. The DSDT is not an XSDT entry; it is reached through
// the FACP (X_DSDT, falling back to the 32-bit DSDT field) and printed
// the same way.
//
// This replaces the UEFI-shell `acpiview` census: `acpiview` is not
// part of any UEFI shell profile, so the packaged Ubuntu
// efi-shell-aa64 shell does not provide it (main run 49724435291:
// every `acpiview` line in startup.nsh was "not recognized"). The
// anchored output also cannot false-positive on echoed command lines
// the way the old bare signature grep could.
//
// Deliberately kernel-free, like the script that runs it: it never
// loads the NARF loader and never calls ExitBootServices, so the
// #2099 loader window is not involved. Table lengths are bounded
// before any checksum read; a malformed table prints
// NARF_ACPI_DUMP_ERROR and no table line, so the script verdict fails
// honestly instead of reporting a table that was never validated.

#![cfg_attr(target_os = "uefi", no_main)]
#![cfg_attr(target_os = "uefi", no_std)]

#[cfg(target_os = "uefi")]
use core::panic::PanicInfo;

/// Standard ACPI table header size (signature through creator revision).
const HEADER_SIZE: usize = 36;
/// RSDP revision 2 size; also the minimum accepted `length` field.
const RSDP_SIZE: usize = 36;
/// Bounds applied before trusting a firmware-supplied length. The
/// QEMU `virt` tables are all well under these; the caps exist so a
/// corrupt length cannot walk the checksum read across unmapped
/// memory, not to second-guess a legitimate large DSDT.
const MAX_RSDP_SIZE: usize = 4096;
const MAX_XSDT_SIZE: usize = 64 * 1024;
const MAX_TABLE_SIZE: usize = 16 * 1024 * 1024;
const MAX_XSDT_ENTRIES: usize = 256;

/// One validated table header, ready to print.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TableInfo {
    signature: [u8; 4],
    length: u32,
    revision: u8,
    checksum_ok: bool,
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let field = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes(field.try_into().ok()?))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let field = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes(field.try_into().ok()?))
}

/// ACPI checksum: all bytes of the structure sum to zero modulo 256.
fn checksum_ok(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) == 0
}

/// Parse an RSDP (revision >= 2) from its first `RSDP_SIZE` bytes.
/// Returns the XSDT address. The caller re-reads `length` bytes for
/// the extended checksum; this only validates shape.
fn parse_rsdp(bytes: &[u8]) -> Option<(u32, u64)> {
    if bytes.len() < RSDP_SIZE || &bytes[0..8] != b"RSD PTR " {
        return None;
    }
    if bytes[15] < 2 {
        return None;
    }
    let length = read_u32(bytes, 20)?;
    if length < RSDP_SIZE as u32 || length as usize > MAX_RSDP_SIZE {
        return None;
    }
    let xsdt = read_u64(bytes, 24)?;
    if xsdt == 0 {
        return None;
    }
    Some((length, xsdt))
}

/// Parse a standard table header. `bytes` must cover the whole table
/// (the caller slices exactly `length` bytes after a header probe);
/// the checksum verdict is reported, not enforced, so the script can
/// distinguish "present but corrupt" from "absent".
fn parse_table(bytes: &[u8]) -> Option<TableInfo> {
    if bytes.len() < HEADER_SIZE {
        return None;
    }
    let length = read_u32(bytes, 4)?;
    if length < HEADER_SIZE as u32 || length as usize > MAX_TABLE_SIZE {
        return None;
    }
    if bytes.len() < length as usize {
        return None;
    }
    let mut signature = [0u8; 4];
    signature.copy_from_slice(&bytes[0..4]);
    Some(TableInfo {
        signature,
        length,
        revision: bytes[8],
        checksum_ok: checksum_ok(&bytes[..length as usize]),
    })
}

/// XSDT entry addresses, after validating the XSDT header shape.
fn xsdt_entries(bytes: &[u8]) -> Option<impl Iterator<Item = u64> + '_> {
    let info = parse_table(bytes)?;
    if &info.signature != b"XSDT" || info.length as usize > MAX_XSDT_SIZE {
        return None;
    }
    let body = &bytes[HEADER_SIZE..info.length as usize];
    if !body.len().is_multiple_of(8) || body.len() / 8 > MAX_XSDT_ENTRIES {
        return None;
    }
    Some(
        body.chunks_exact(8)
            .map(|chunk| u64::from_le_bytes(chunk.try_into().unwrap_or([0; 8]))),
    )
}

/// DSDT address from a FACP body: X_DSDT (offset 140) when present,
/// else the 32-bit DSDT field (offset 40).
fn facp_dsdt(bytes: &[u8]) -> Option<u64> {
    if let Some(x_dsdt) = read_u64(bytes, 140) {
        if x_dsdt != 0 {
            return Some(x_dsdt);
        }
    }
    match read_u32(bytes, 40) {
        Some(dsdt) if dsdt != 0 => Some(u64::from(dsdt)),
        _ => None,
    }
}

/// Printable rendering of a 4-byte signature; non-printable bytes
/// become `?` so a corrupt signature cannot inject control codes
/// into the serial log the script greps.
fn signature_text(signature: &[u8; 4]) -> [u8; 4] {
    let mut text = [b'?'; 4];
    for (dst, src) in text.iter_mut().zip(signature.iter()) {
        if src.is_ascii_graphic() {
            *dst = *src;
        }
    }
    text
}

#[cfg(target_os = "uefi")]
mod uefi_main {
    use super::{
        facp_dsdt, parse_rsdp, parse_table, read_u32, signature_text, xsdt_entries, TableInfo,
        HEADER_SIZE, MAX_TABLE_SIZE, MAX_XSDT_SIZE, RSDP_SIZE,
    };
    use core::slice;
    use uefi::prelude::Status;
    use uefi::runtime::ResetType;
    use uefi::table::cfg::ConfigTableEntry;
    use uefi::{entry, system};

    #[entry]
    fn main() -> Status {
        if uefi::helpers::init().is_err() {
            return Status::ABORTED;
        }
        uefi::println!("NARF_ACPI_DUMP_START");
        if let Err(reason) = census() {
            uefi::println!("NARF_ACPI_DUMP_ERROR {reason}");
        }
        uefi::println!("NARF_ACPI_DUMP_DONE");
        // Power off so QEMU exits promptly; the script timeout is
        // only a backstop. Never returns.
        uefi::runtime::reset(ResetType::SHUTDOWN, Status::SUCCESS, None)
    }

    /// Borrow `len` bytes at a firmware-supplied address.
    ///
    /// # Safety
    /// The caller passes addresses taken from the EFI configuration
    /// table / RSDP / XSDT / FACP chain, which firmware owns and
    /// keeps mapped until ExitBootServices (never called here), and
    /// lengths already bounded by the parse helpers. A corrupt chain
    /// can still fault; that fails the census loudly rather than
    /// fabricating a table line.
    unsafe fn firmware_bytes(address: u64, len: usize) -> Option<&'static [u8]> {
        if address == 0 || len == 0 {
            return None;
        }
        // SAFETY: see the function contract above.
        Some(unsafe { slice::from_raw_parts(address as *const u8, len) })
    }

    fn print_table(address: u64, info: &TableInfo) {
        let signature = signature_text(&info.signature);
        let signature = core::str::from_utf8(&signature).unwrap_or("????");
        let checksum = if info.checksum_ok { "ok" } else { "bad" };
        uefi::println!(
            "NARF_ACPI_TABLE {signature} addr={address:#x} len={} rev={} checksum={checksum}",
            info.length,
            info.revision
        );
    }

    /// Read and print the table at `address`; returns its full bytes
    /// for callers that need a body field (XSDT entries, FACP DSDT).
    fn dump_table(address: u64, max_len: usize) -> Result<&'static [u8], &'static str> {
        // SAFETY: firmware chain address, header-sized probe first.
        let header = unsafe { firmware_bytes(address, HEADER_SIZE) }.ok_or("null table")?;
        let length = read_u32(header, 4).ok_or("short header")? as usize;
        if length < HEADER_SIZE || length > max_len {
            return Err("table length out of bounds");
        }
        // SAFETY: length bounded above; same firmware chain.
        let bytes = unsafe { firmware_bytes(address, length) }.ok_or("null table")?;
        let info = parse_table(bytes).ok_or("malformed table header")?;
        print_table(address, &info);
        Ok(bytes)
    }

    fn census() -> Result<(), &'static str> {
        let rsdp_address = system::with_config_table(|tables| {
            tables
                .iter()
                .find(|entry| entry.guid == ConfigTableEntry::ACPI2_GUID)
                .map(|entry| entry.address as u64)
        })
        .filter(|address| *address != 0)
        .ok_or("no ACPI 2.0 configuration table entry")?;

        // SAFETY: configuration-table address, fixed-size probe.
        let probe = unsafe { firmware_bytes(rsdp_address, RSDP_SIZE) }.ok_or("null RSDP")?;
        let (rsdp_length, xsdt_address) = parse_rsdp(probe).ok_or("malformed RSDP")?;
        // SAFETY: length bounded by parse_rsdp; same firmware chain.
        let rsdp =
            unsafe { firmware_bytes(rsdp_address, rsdp_length as usize) }.ok_or("null RSDP")?;
        // RSDP has no standard header: report revision and the
        // extended checksum over its full length.
        print_table(
            rsdp_address,
            &TableInfo {
                signature: *b"RSDP",
                length: rsdp_length,
                revision: rsdp[15],
                checksum_ok: super::checksum_ok(rsdp) && super::checksum_ok(&rsdp[..20]),
            },
        );

        let xsdt = dump_table(xsdt_address, MAX_XSDT_SIZE)?;
        let entries = xsdt_entries(xsdt).ok_or("malformed XSDT")?;
        let mut dsdt_address = None;
        for entry in entries {
            let bytes = dump_table(entry, MAX_TABLE_SIZE)?;
            if &bytes[0..4] == b"FACP" {
                dsdt_address = facp_dsdt(bytes);
            }
        }
        match dsdt_address {
            Some(address) => {
                dump_table(address, MAX_TABLE_SIZE)?;
                Ok(())
            }
            None => Err("FACP carries no DSDT address"),
        }
    }
}

#[cfg(target_os = "uefi")]
#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Host stub: this binary only does anything as a UEFI application.
/// The pure parse helpers above are what `cargo test` exercises.
#[cfg(not(target_os = "uefi"))]
fn main() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn fix_checksum(bytes: &mut [u8], checksum_offset: usize) {
        bytes[checksum_offset] = 0;
        let sum = bytes.iter().fold(0u8, |acc, byte| acc.wrapping_add(*byte));
        bytes[checksum_offset] = 0u8.wrapping_sub(sum);
    }

    fn table(signature: &[u8; 4], length: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; length];
        bytes[0..4].copy_from_slice(signature);
        bytes[4..8].copy_from_slice(&(length as u32).to_le_bytes());
        bytes[8] = 1;
        fix_checksum(&mut bytes, 9);
        bytes
    }

    #[test]
    fn rsdp_requires_rev2_shape() {
        let mut rsdp = vec![0u8; RSDP_SIZE];
        rsdp[0..8].copy_from_slice(b"RSD PTR ");
        rsdp[15] = 2;
        rsdp[20..24].copy_from_slice(&(RSDP_SIZE as u32).to_le_bytes());
        rsdp[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        assert_eq!(parse_rsdp(&rsdp), Some((RSDP_SIZE as u32, 0x1000)));
        rsdp[15] = 0;
        assert_eq!(parse_rsdp(&rsdp), None);
        rsdp[15] = 2;
        rsdp[24..32].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(parse_rsdp(&rsdp), None);
    }

    #[test]
    fn table_checksum_is_reported_not_assumed() {
        let mut apic = table(b"APIC", 64);
        let info = parse_table(&apic).expect("valid table");
        assert_eq!(info.signature, *b"APIC");
        assert!(info.checksum_ok);
        apic[40] ^= 0xff;
        assert!(!parse_table(&apic).expect("still shaped").checksum_ok);
        assert_eq!(parse_table(&apic[..20]), None);
    }

    #[test]
    fn xsdt_entries_are_bounded() {
        let mut xsdt = table(b"XSDT", HEADER_SIZE + 16);
        xsdt[HEADER_SIZE..HEADER_SIZE + 8].copy_from_slice(&0x2000u64.to_le_bytes());
        xsdt[HEADER_SIZE + 8..HEADER_SIZE + 16].copy_from_slice(&0x3000u64.to_le_bytes());
        fix_checksum(&mut xsdt, 9);
        let entries: Vec<u64> = xsdt_entries(&xsdt).expect("valid XSDT").collect();
        assert_eq!(entries, vec![0x2000, 0x3000]);
        let odd = table(b"XSDT", HEADER_SIZE + 4);
        assert!(xsdt_entries(&odd).is_none());
        let wrong = table(b"RSDT", HEADER_SIZE + 8);
        assert!(xsdt_entries(&wrong).is_none());
    }

    #[test]
    fn facp_prefers_x_dsdt() {
        let mut facp = table(b"FACP", 244);
        facp[40..44].copy_from_slice(&0x4000u32.to_le_bytes());
        assert_eq!(facp_dsdt(&facp), Some(0x4000));
        facp[140..148].copy_from_slice(&0x5000u64.to_le_bytes());
        assert_eq!(facp_dsdt(&facp), Some(0x5000));
        assert_eq!(facp_dsdt(&table(b"FACP", 64)), None);
    }

    #[test]
    fn signature_text_sanitizes() {
        assert_eq!(signature_text(b"APIC"), *b"APIC");
        assert_eq!(signature_text(&[0x1b, b'[', 0, b'X']), *b"?[?X");
    }
}

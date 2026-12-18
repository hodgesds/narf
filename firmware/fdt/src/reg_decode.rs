// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DT reg decoding (issue #1048).
//!
//! Every DT device describes its MMIO through `reg`, whose
//! entry shape depends on the parent bus's #address-cells and
//! #size-cells. Decoding that correctly — including refusing
//! truncated entries instead of inventing addresses — is the
//! step between parsing the tree and creating devices.

/// One decoded reg entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RegEntry {
    pub address: u64,
    pub size: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RegError {
    /// Cell counts outside the supported 1..=2 range.
    UnsupportedCells,
    /// Property length is not a whole number of entries.
    Truncated,
    /// An entry with zero size describes nothing.
    ZeroSize,
}

fn cells_to_u64(cells: &[u32]) -> u64 {
    cells
        .iter()
        .fold(0u64, |acc, cell| (acc << 32) | *cell as u64)
}

/// Decode a `reg` property (big-endian cells already read as
/// u32s by the FDT walker) into entries.
pub fn decode_reg(
    cells: &[u32],
    address_cells: u32,
    size_cells: u32,
    out: &mut [RegEntry],
) -> Result<usize, RegError> {
    if !(1..=2).contains(&address_cells) || size_cells > 2 {
        return Err(RegError::UnsupportedCells);
    }
    let entry_cells = (address_cells + size_cells) as usize;
    if entry_cells == 0 || !cells.len().is_multiple_of(entry_cells) {
        return Err(RegError::Truncated);
    }
    let count = cells.len() / entry_cells;
    if count > out.len() {
        return Err(RegError::Truncated);
    }
    for i in 0..count {
        let entry = &cells[i * entry_cells..(i + 1) * entry_cells];
        let address = cells_to_u64(&entry[..address_cells as usize]);
        let size = if size_cells == 0 {
            0
        } else {
            cells_to_u64(&entry[address_cells as usize..])
        };
        if size_cells > 0 && size == 0 {
            return Err(RegError::ZeroSize);
        }
        out[i] = RegEntry { address, size };
    }
    Ok(count)
}

/// Whether two reg entries overlap (a board description bug
/// the enumerator should report, not silently double-map).
pub fn overlaps(a: RegEntry, b: RegEntry) -> bool {
    a.address < b.address.saturating_add(b.size) && b.address < a.address.saturating_add(a.size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_shapes() {
        let mut out = [RegEntry {
            address: 0,
            size: 0,
        }; 4];
        // 2 address cells, 1 size cell (typical 64-bit SoC bus).
        let n = decode_reg(&[0, 0x0900_0000, 0x1000], 2, 1, &mut out).expect("decode");
        assert_eq!(n, 1);
        assert_eq!(
            out[0],
            RegEntry {
                address: 0x0900_0000,
                size: 0x1000
            }
        );
        // 1/1 cells, two entries.
        let n = decode_reg(&[0x1000, 0x100, 0x2000, 0x100], 1, 1, &mut out).expect("decode");
        assert_eq!(n, 2);
        assert!(overlaps(
            out[0],
            RegEntry {
                address: 0x1080,
                size: 0x100
            }
        ));
        assert!(!overlaps(out[0], out[1]));
    }

    #[test]
    fn malformed_refused() {
        let mut out = [RegEntry {
            address: 0,
            size: 0,
        }; 4];
        assert_eq!(
            decode_reg(&[0x1000], 1, 1, &mut out),
            Err(RegError::Truncated)
        );
        assert_eq!(
            decode_reg(&[0x1000, 0], 1, 1, &mut out),
            Err(RegError::ZeroSize)
        );
        assert_eq!(
            decode_reg(&[0, 0, 0], 3, 1, &mut out),
            Err(RegError::UnsupportedCells)
        );
    }
}

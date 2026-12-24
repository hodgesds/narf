// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! DT compatible matching (issue #1048).
//!
//! DT enumeration needs the analogue of PCI ID matching: a
//! node lists compatibles from most to least specific, drivers
//! register the strings they support, and the earliest (most
//! specific) node entry with a driver wins. This decision is
//! that rule, including the generic-fallback shape.

/// One driver's registered compatible.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CompatibleEntry {
    pub compatible: &'static str,
    /// Driver identifier the match binds.
    pub driver: u32,
}

/// A compatible string is well-formed when it is
/// `vendor,device` or a bare generic name, non-empty, and
/// lowercase ASCII with `-`, `_`, `.` separators.
pub fn well_formed(compatible: &str) -> bool {
    if compatible.is_empty() || compatible.len() > 128 {
        return false;
    }
    let mut commas = 0;
    for b in compatible.bytes() {
        match b {
            b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'+' => {}
            b',' => commas += 1,
            _ => return false,
        }
    }
    commas <= 1 && !compatible.starts_with(',') && !compatible.ends_with(',')
}

/// Find the driver for a node's compatible list (most specific
/// first). The node's order decides, not the table's: a node
/// listing `vendor,part` before `generic,family` binds the
/// part driver even if the family entry appears first in the
/// table.
pub fn match_compatible(node_compatibles: &[&str], table: &[CompatibleEntry]) -> Option<u32> {
    for compatible in node_compatibles {
        if !well_formed(compatible) {
            continue;
        }
        for entry in table {
            if entry.compatible == *compatible {
                return Some(entry.driver);
            }
        }
    }
    None
}

/// Specificity rank of a match within the node list: 0 is the
/// exact part, higher is a more generic fallback. Used to
/// prefer an exact driver over a fallback when two buses
/// claim the same node.
pub fn match_rank(node_compatibles: &[&str], matched: &str) -> Option<usize> {
    node_compatibles.iter().position(|c| *c == matched)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &[CompatibleEntry] = &[
        CompatibleEntry {
            compatible: "arm,pl011",
            driver: 1,
        },
        CompatibleEntry {
            compatible: "arm,primecell",
            driver: 2,
        },
        CompatibleEntry {
            compatible: "ns16550a",
            driver: 3,
        },
    ];

    #[test]
    fn most_specific_node_entry_wins() {
        assert_eq!(
            match_compatible(&["arm,pl011", "arm,primecell"], TABLE),
            Some(1)
        );
        assert_eq!(
            match_compatible(&["vendor,unknown-uart", "ns16550a"], TABLE),
            Some(3)
        );
        assert_eq!(match_compatible(&["vendor,nope"], TABLE), None);
        assert_eq!(match_compatible(&[], TABLE), None);
    }

    #[test]
    fn malformed_strings_never_match() {
        assert!(well_formed("arm,pl011"));
        assert!(well_formed("ns16550a"));
        assert!(!well_formed("ARM,PL011"));
        assert!(!well_formed(",pl011"));
        assert!(!well_formed("a,b,c"));
        assert!(!well_formed(""));
        assert_eq!(match_rank(&["a,b", "c,d"], "c,d"), Some(1));
    }
}

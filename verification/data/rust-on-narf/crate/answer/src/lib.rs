// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A library crate for `hello` to link.

/// The sum of the even squares below 20, through generic library code.
pub fn answer() -> u32 {
    (0..20u32).map(|n| n * n).filter(|n| n % 2 == 0).sum()
}

#[cfg(test)]
mod tests {
    #[test]
    fn answer_is_right() {
        assert_eq!(super::answer(), 1140);
    }
}

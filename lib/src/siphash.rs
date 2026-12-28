// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SipHash-2-4, the keyed hash for data that somebody without the key may
//! try to forge (Linux `lib/siphash.c`).

/// SipHash-2-4 over `words` (little-endian 64-bit message words), as
/// `lib/siphash.c` computes it.
#[must_use]
pub fn siphash24(key: &[u64; 2], words: &[u64]) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ key[0];
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ key[1];
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ key[0];
    let mut v3 = 0x7465_6462_7974_6573u64 ^ key[1];
    macro_rules! round {
        () => {
            v0 = v0.wrapping_add(v1);
            v1 = v1.rotate_left(13);
            v1 ^= v0;
            v0 = v0.rotate_left(32);
            v2 = v2.wrapping_add(v3);
            v3 = v3.rotate_left(16);
            v3 ^= v2;
            v0 = v0.wrapping_add(v3);
            v3 = v3.rotate_left(21);
            v3 ^= v0;
            v2 = v2.wrapping_add(v1);
            v1 = v1.rotate_left(17);
            v1 ^= v2;
            v2 = v2.rotate_left(32);
        };
    }
    for &m in words {
        v3 ^= m;
        round!();
        round!();
        v0 ^= m;
    }
    let b = ((words.len() as u64 * 8) & 0xff) << 56;
    v3 ^= b;
    round!();
    round!();
    v0 ^= b;
    v2 ^= 0xff;
    round!();
    round!();
    round!();
    round!();
    v0 ^ v1 ^ v2 ^ v3
}

#[cfg(test)]
mod tests {
    use super::siphash24;

    /// The reference vectors of the SipHash paper for messages of 0, 8 and 16
    /// bytes: key 00..0f, message 00, 01, 02, ...
    #[test]
    fn reference_vectors() {
        let key = [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908];
        let words = [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908];
        assert_eq!(siphash24(&key, &[]), 0x726f_db47_dd0e_0e31);
        assert_eq!(siphash24(&key, &words[..1]), 0x93f5_f579_9a93_2462);
        assert_eq!(siphash24(&key, &words), 0x3f2a_cc7f_57c2_9bdb);
    }
}

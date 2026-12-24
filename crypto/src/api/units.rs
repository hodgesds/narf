// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): crypto/testmgr.c, drivers/md/dm-crypt.c.
//   https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/md/dm-crypt.c
// Linux kernel credits: see LICENSES.md.

//! Registration check for [`SkcipherImpl::crypt_units`]: a skcipher
//! that offers the synchronous multi-unit path must give, unit for
//! unit, what one [`SkcipherImpl::crypt`] request per unit gives —
//! dm-crypt switches between the two (a batch when the CPU path has
//! one, a request per sector otherwise) and the disk contents must not
//! depend on which ran. Linux has no such path, so `testmgr` has no
//! counterpart; this runs next to it on every registration.

use alloc::vec::Vec;

use super::{run_sync, AlgInfo, Dir, Imp, Kind, SkcipherImpl};

/// Units per shape: enough that a per-unit IV or key-schedule mix-up
/// shows.
const UNITS: usize = 3;

/// True if `imp` has no multi-unit path, or its multi-unit path agrees
/// with its per-request path in both directions for every accepted
/// key length.
pub(super) fn consistent(info: &AlgInfo, imp: &Imp) -> bool {
    let Imp::Skcipher(s) = imp else {
        return true;
    };
    if info.kind != Kind::Skcipher {
        return true;
    }
    let block = info.block_size.max(1);
    // Two unit shapes: a few blocks (a stream mode gets an odd length),
    // and a 512-byte disk sector.
    let short = if block == 1 { 37 } else { block * 4 };
    for &key_len in &info.key_sizes {
        let key: Vec<u8> = (0..key_len)
            .map(|i| (i as u8).wrapping_mul(29) ^ 0x5a)
            .collect();
        for unit in [short, 512] {
            if unit % block != 0 {
                continue;
            }
            if !agrees(s.as_ref(), &key, info.iv_size, unit) {
                return false;
            }
        }
    }
    true
}

fn agrees(s: &dyn SkcipherImpl, key: &[u8], iv_size: usize, unit: usize) -> bool {
    let ivs: Vec<u8> = (0..UNITS * iv_size)
        .map(|i| (i as u8).wrapping_mul(13).wrapping_add(1))
        .collect();
    let plain: Vec<u8> = (0..UNITS * unit)
        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(3))
        .collect();
    for dir in [Dir::Encrypt, Dir::Decrypt] {
        let mut batch = plain.clone();
        let Some(done) = s.crypt_units(key, &ivs, unit, &mut batch, dir) else {
            return true;
        };
        if done.is_err() {
            return false;
        }
        for (index, chunk) in plain.chunks_exact(unit).enumerate() {
            let iv = &ivs[index * iv_size..(index + 1) * iv_size];
            match run_sync(s.crypt(key, iv, chunk.to_vec(), dir)) {
                Ok(one) if one == batch[index * unit..(index + 1) * unit] => {}
                _ => return false,
            }
        }
    }
    true
}

// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2019 Google LLC
// Linux sources for portions of this file:
// - block/blk-crypto.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/block/blk-crypto.c
//   Original authors: Google LLC
// - include/uapi/linux/blk-crypto.h (GPL-2.0 WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/blk-crypto.h
//   Original authors: Google LLC (the header names none)
// Related Linux source (v7.3-rc4): block/ioctl.c,
// Documentation/block/inline-encryption.rst ("Hardware-wrapped keys").
// Modified for NARF. Attribution updated 2026-12-16.
// Linux kernel credits: see LICENSES.md.

//! The block device ioctls for hardware-wrapped keys
//! (`include/uapi/linux/blk-crypto.h`): `BLKCRYPTOIMPORTKEY` wraps a raw
//! key into a long-term wrapped key, `BLKCRYPTOGENERATEKEY` has the
//! hardware make one, `BLKCRYPTOPREPAREKEY` turns a long-term wrapped key
//! into the ephemerally-wrapped key fscrypt is given. Every key buffer is
//! zeroed before returning.

use zeroize::Zeroizing;

use super::{BlkCryptoError, CryptoProfile, MAX_HW_WRAPPED_KEY_SIZE, MAX_RAW_KEY_SIZE};

/// `_IOWR(0x12, 137, struct blk_crypto_import_key_arg)`.
pub const BLKCRYPTOIMPORTKEY: u32 = 0xc040_1289;
/// `_IOWR(0x12, 138, struct blk_crypto_generate_key_arg)`.
pub const BLKCRYPTOGENERATEKEY: u32 = 0xc030_128a;
/// `_IOWR(0x12, 139, struct blk_crypto_prepare_key_arg)`.
pub const BLKCRYPTOPREPAREKEY: u32 = 0xc040_128b;

/// `sizeof(struct blk_crypto_import_key_arg)`: raw_key_ptr, raw_key_size,
/// lt_key_ptr, lt_key_size, reserved[4], all `__u64`.
pub const IMPORT_KEY_ARG_SIZE: usize = 64;
/// `sizeof(struct blk_crypto_generate_key_arg)`: lt_key_ptr, lt_key_size,
/// reserved[4].
pub const GENERATE_KEY_ARG_SIZE: usize = 48;
/// `sizeof(struct blk_crypto_prepare_key_arg)`: lt_key_ptr, lt_key_size,
/// eph_key_ptr, eph_key_size, reserved[4].
pub const PREPARE_KEY_ARG_SIZE: usize = 64;

/// The caller's memory, as the ioctl reaches it (`copy_from_user` /
/// `copy_to_user`); a failed access is [`BlkCryptoError::Fault`].
pub trait UserMemory {
    fn read(&self, address: u64, destination: &mut [u8]) -> Result<(), BlkCryptoError>;
    fn write(&self, address: u64, source: &[u8]) -> Result<(), BlkCryptoError>;
}

fn word(arg: &[u8], index: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&arg[index * 8..index * 8 + 8]);
    u64::from_ne_bytes(b)
}

fn set_word(arg: &mut [u8], index: usize, value: u64) {
    arg[index * 8..index * 8 + 8].copy_from_slice(&value.to_ne_bytes());
}

/// `memchr_inv(arg.reserved, 0, ..)`: the four reserved words from
/// `first`.
fn reserved_clear(arg: &[u8], first: usize) -> Result<(), BlkCryptoError> {
    if arg[first * 8..(first + 4) * 8].iter().any(|&b| b != 0) {
        return Err(BlkCryptoError::InvalidArgument);
    }
    Ok(())
}

/// Copy `key[..len]` to the output buffer at `arg` word `ptr` whose size
/// is word `ptr + 1` (`EOVERFLOW` when it is smaller), then the argument
/// with that size set to `len`.
fn return_key(
    user: &dyn UserMemory,
    address: u64,
    arg: &mut [u8],
    ptr: usize,
    key: &[u8],
) -> Result<(), BlkCryptoError> {
    if key.len() as u64 > word(arg, ptr + 1) {
        return Err(BlkCryptoError::Overflow);
    }
    set_word(arg, ptr + 1, key.len() as u64);
    user.write(word(arg, ptr), key)?;
    user.write(address, arg)
}

fn import_key(
    profile: &CryptoProfile,
    address: u64,
    user: &dyn UserMemory,
) -> Result<(), BlkCryptoError> {
    let mut arg = [0u8; IMPORT_KEY_ARG_SIZE];
    user.read(address, &mut arg)?;
    reserved_clear(&arg, 4)?;
    let raw_size = word(&arg, 1);
    if !(16..=MAX_RAW_KEY_SIZE as u64).contains(&raw_size) {
        return Err(BlkCryptoError::InvalidArgument);
    }
    let mut raw = Zeroizing::new([0u8; MAX_RAW_KEY_SIZE]);
    user.read(word(&arg, 0), &mut raw[..raw_size as usize])?;
    let mut lt = Zeroizing::new([0u8; MAX_HW_WRAPPED_KEY_SIZE]);
    let len = profile.import_key(&raw[..raw_size as usize], &mut lt)?;
    return_key(user, address, &mut arg, 2, &lt[..len.min(lt.len())])
}

fn generate_key(
    profile: &CryptoProfile,
    address: u64,
    user: &dyn UserMemory,
) -> Result<(), BlkCryptoError> {
    let mut arg = [0u8; GENERATE_KEY_ARG_SIZE];
    user.read(address, &mut arg)?;
    reserved_clear(&arg, 2)?;
    let mut lt = Zeroizing::new([0u8; MAX_HW_WRAPPED_KEY_SIZE]);
    let len = profile.generate_key(&mut lt)?;
    return_key(user, address, &mut arg, 0, &lt[..len.min(lt.len())])
}

fn prepare_key(
    profile: &CryptoProfile,
    address: u64,
    user: &dyn UserMemory,
) -> Result<(), BlkCryptoError> {
    let mut arg = [0u8; PREPARE_KEY_ARG_SIZE];
    user.read(address, &mut arg)?;
    reserved_clear(&arg, 4)?;
    let lt_size = word(&arg, 1);
    if lt_size > MAX_HW_WRAPPED_KEY_SIZE as u64 {
        return Err(BlkCryptoError::InvalidArgument);
    }
    let mut lt = Zeroizing::new([0u8; MAX_HW_WRAPPED_KEY_SIZE]);
    user.read(word(&arg, 0), &mut lt[..lt_size as usize])?;
    let mut eph = Zeroizing::new([0u8; MAX_HW_WRAPPED_KEY_SIZE]);
    let len = profile.prepare_key(&lt[..lt_size as usize], &mut eph)?;
    return_key(user, address, &mut arg, 2, &eph[..len.min(eph.len())])
}

/// `blk_crypto_ioctl`: run `cmd` against the device's `profile`. `None`
/// when `cmd` is not a blk-crypto ioctl; `EOPNOTSUPP` without a profile.
pub fn ioctl(
    profile: Option<&CryptoProfile>,
    cmd: u32,
    address: u64,
    user: &dyn UserMemory,
) -> Option<Result<(), BlkCryptoError>> {
    let run: fn(&CryptoProfile, u64, &dyn UserMemory) -> Result<(), BlkCryptoError> = match cmd {
        BLKCRYPTOIMPORTKEY => import_key,
        BLKCRYPTOGENERATEKEY => generate_key,
        BLKCRYPTOPREPAREKEY => prepare_key,
        _ => return None,
    };
    Some(match profile {
        Some(profile) => run(profile, address, user),
        None => Err(BlkCryptoError::NotSupported),
    })
}

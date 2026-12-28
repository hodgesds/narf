// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/md/dm-crypt.c,
//   Documentation/admin-guide/device-mapper/dm-crypt.rst.
// Linux kernel credits: see LICENSES.md.

//! dm-crypt on the crypto API: cipher specifications in both syntaxes, every
//! IV generator against known answers, Linux's table errors and their order,
//! the table status, driver selection, and LUKS keyslots and payloads under
//! ciphers other than AES-XTS.
//!
//! Vectors: NARF generated them with a Python reference model of dm-crypt's
//! sector transforms (Python `cryptography` 50.0.2 for AES, `hashlib` for
//! the hashes and PBKDF2; the Elephant diffusers were checked against
//! Linux's C compiled in userspace). Each vector is the SHA-256 of the
//! ciphertext of `(i * 17 + 3) as u8` under the key `(i * 7 + 1) as u8`.
//! The LUKS fixtures are rebuilt here byte for byte as the model built
//! them; cryptsetup 2.8.8 opened the model's images (`luksOpen
//! --test-passphrase`), and the digests below are of those images.

use alloc::format;
use narf_lib::tcb_arena::{TcbArc};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(not(test))]
use core::fmt::Write as _;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_crypto::api::{self, AlgInfo, CryptoFuture, Dir, Imp, Kind, SkcipherImpl};
use narf_crypto::sha256::Sha256;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::*;
use crate::encrypted::EncryptedBlockDevice;
use crate::luks1::{af_merge, pbkdf2, Luks1Error, Luks1Hash};
use crate::luks2::Luks2Error;
use crate::registry::{BlockDeviceSync, BlockIoError};

/// A RAM disk of 512-byte blocks.
struct Disk {
    bytes: IrqSafeSpinLock<Vec<u8>>,
}

impl Disk {
    fn with(bytes: Vec<u8>) -> TcbArc<Self> {
        TcbArc::new(Self {
            bytes: IrqSafeSpinLock::new(bytes),
        })
    }
    fn zeroed(len: usize) -> TcbArc<Self> {
        Self::with(alloc::vec![0u8; len])
    }
}

impl BlockDeviceSync for Disk {
    fn lba_size(&self) -> u32 {
        512
    }
    fn capacity(&self) -> u64 {
        (self.bytes.lock().len() / 512) as u64
    }
    fn read(&self, lba: u64, n: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let start = lba as usize * 512;
        let len = usize::from(n) * 512;
        let bytes = self.bytes.lock();
        let source = bytes
            .get(start..start + len)
            .ok_or(BlockIoError::OutOfRange)?;
        out.get_mut(..len)
            .ok_or(BlockIoError::BufferTooSmall)?
            .copy_from_slice(source);
        Ok(())
    }
    fn write(&self, lba: u64, n: u16, input: &[u8]) -> Result<(), BlockIoError> {
        let start = lba as usize * 512;
        let len = usize::from(n) * 512;
        let mut bytes = self.bytes.lock();
        let target = bytes
            .get_mut(start..start + len)
            .ok_or(BlockIoError::OutOfRange)?;
        target.copy_from_slice(input.get(..len).ok_or(BlockIoError::BufferTooSmall)?);
        Ok(())
    }
}

fn fail(context: &str, what: &'static str) -> TestResult {
    #[cfg(not(test))]
    let _ = writeln!(narf_console::Writer, "block/dm_crypt: {context}: {what}");
    #[cfg(test)]
    let _ = context;
    TestResult::Fail(what)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(bytes);
    hex(&hash.finalize())
}

fn test_key(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + 1) as u8).collect()
}

fn test_plain(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 17 + 3) as u8).collect()
}

/// The feature group of a table for these options, as `crypt_status`
/// prints it.
fn feature_args(sector_size: u32, large: bool) -> String {
    match (sector_size, large) {
        (512, false) => String::new(),
        (512, true) => String::from(" 1 iv_large_sectors"),
        (size, false) => format!(" 1 sector_size:{size}"),
        (size, true) => format!(" 2 sector_size:{size} iv_large_sectors"),
    }
}

fn on_disk<'a>(
    disk: &'a TcbArc<Disk>,
) -> impl FnOnce(&str) -> Result<(TcbArc<dyn BlockDeviceSync>, ()), CtrError> + 'a {
    move |_| Ok((disk.clone() as TcbArc<dyn BlockDeviceSync>, ()))
}

/// `(spec, key bytes, sector size, iv_large_sectors, cc_sector of the first
/// sector, sectors, SHA-256 of the ciphertext)`.
type Kat = (&'static str, usize, u32, bool, u64, usize, &'static str);

const KATS: &[Kat] = &[
    (
        "aes-cbc-plain",
        32,
        512,
        false,
        0x1_0000_1230,
        3,
        "2f881fcf0a1507302b164743e861a237f337457b512a81e2a639053a6225547f",
    ),
    (
        "aes-cbc-plain64",
        32,
        512,
        false,
        0x1_0000_1230,
        3,
        "15945b2b2af5b950ca1910e266dab9104310de860a52fc1278a8c961d8c48076",
    ),
    (
        "aes-cbc-plain64be",
        32,
        512,
        false,
        0x1230,
        3,
        "a1397457d0f8a796f8651246d4c97394b857a8913e5b5a2a256fd919cd8d160d",
    ),
    (
        "aes-cbc-essiv:sha256",
        32,
        512,
        false,
        0x1230,
        3,
        "8df850358dc31b2670b8d45b7a849b3d4bae0707c4d1cdea89b517eb6c999d9e",
    ),
    (
        "aes-xts-essiv:sha256",
        64,
        512,
        false,
        0x1230,
        3,
        "db33d8a8f888a1c3816444391cd11a5b067f5914effd5509503121322878c39e",
    ),
    (
        "capi:cbc(aes)-essiv:sha256",
        16,
        512,
        false,
        0x1230,
        3,
        "61503e8ad2775f458b18360aac6b8c5c93c1c718d19fc60377128cd34da4ab05",
    ),
    (
        "aes-cbc-benbi",
        32,
        512,
        false,
        0x1230,
        3,
        "004551f4f5bed763949c9cafe4788f5d25452ddf2b755f9f57e38780b0718911",
    ),
    (
        "aes-ctr-benbi",
        16,
        512,
        false,
        0x1230,
        3,
        "7559e23d77a52462017cc57fc151d2b5e1cff94146358c00b16f3e9c9e7ac6be",
    ),
    (
        "aes-cbc-null",
        16,
        512,
        false,
        0x1230,
        3,
        "4ac65201e8fd5f65f67201c8bb922d0cf4d81b9959ba4ad683f9e3e562ced059",
    ),
    (
        "aes-ecb",
        16,
        512,
        false,
        0x1230,
        3,
        "d9c36ac0e6521739dbbf52836acc716d29baf64c60d8b0130b77d701fa12105a",
    ),
    (
        "aes-cbc-eboiv",
        32,
        4096,
        true,
        0x9180,
        2,
        "4c5bf3e93ba002a8c138379c277e61ae411f86454c2265d901d8a9372ca03ede",
    ),
    (
        "capi:xts(aes)-eboiv",
        32,
        4096,
        true,
        0x9180,
        2,
        "863c88ccfe478a7b96c69abb859e99e109ba9d96b0aa90041a4c165c75ae54cc",
    ),
    (
        "aes-cbc-elephant",
        64,
        512,
        false,
        0x1230,
        3,
        "e8004755e1041fb1115276bcaea661b4aa2419fc803f1531748eab0322e5feeb",
    ),
    (
        "aes-cbc-elephant",
        32,
        4096,
        true,
        0x9180,
        2,
        "6bfd854a80617bb7d13a38d6bea32095e15434723321b85c085b9e7e009356dd",
    ),
    (
        "aes:64-cbc-lmk",
        1024,
        512,
        false,
        0x1_0000_1230,
        3,
        "c7144f6548bd97993a2ddd350f225dc1e5b2003f57488a504756a44021f77077",
    ),
    (
        "aes:64-cbc-lmk",
        1040,
        512,
        false,
        0x1230,
        3,
        "12710eab55999597def589d0d6e663c96a9275ae8516dc4183a277d0218a442f",
    ),
    (
        "capi:cbc(aes)-lmk",
        2048,
        512,
        false,
        0x1230,
        3,
        "7288bbf4e0d2e04ee11a2292b833178a3ace5c91c1015a0a05c646db26b09e9f",
    ),
    (
        "aes-cbc-tcw",
        64,
        512,
        false,
        0x1230,
        3,
        "4b13ac7c96ecf643be825d7f69011ed7e953fd88cc725ea0c040caf244d1dd52",
    ),
    (
        "aes:4-xts-plain64",
        256,
        512,
        false,
        0x1231,
        6,
        "9adaad600328a19d898692608c4f8676208297dede0420d7c2bc29796df5b6f5",
    ),
    (
        "capi:xts(aes)-plain64",
        64,
        4096,
        false,
        0x9180,
        2,
        "f84c371d535f9e0f3cbeff2e1a30e1109673a8f21d8e6cc02982f26e25d9d6ba",
    ),
    (
        "aes-cbc-plain64",
        32,
        1024,
        true,
        0x2460,
        3,
        "f487d929e3fa87a9758c106516c010e97e701ecf7d9bef8804a251cd9d815474",
    ),
    (
        "aes-xts-plain",
        32,
        512,
        false,
        0x1_0000_1230,
        3,
        "849f43ea451a9b2a79d4c75fc1c5d4ed6f1bf18317b31c49b242022dde3f0e8f",
    ),
];

/// Every IV generator, key layout (multi-key, LMK seed, TCW and Elephant
/// key tails) and both syntaxes, on the engine alone.
fn engine_vectors() -> TestResult {
    for &(spec, key_len, sector_size, large, cc, sectors, expected) in KATS {
        let key = test_key(key_len);
        let plain = test_plain(sector_size as usize * sectors);
        let opts = CryptOptions {
            sector_size,
            iv_large_sectors: large,
        };
        let Ok(mut engine) = CryptEngine::prepare(spec, key_len, opts) else {
            return fail(spec, "a supported specification was refused");
        };
        if engine.set_key(&key).is_err() {
            return fail(spec, "a valid key was refused");
        }
        let mut data = plain.clone();
        if engine.crypt(Dir::Encrypt, cc, &mut data).is_err() || sha256_hex(&data) != expected {
            return fail(spec, "ciphertext disagrees with the reference vector");
        }
        if engine.crypt(Dir::Decrypt, cc, &mut data).is_err() || data != plain {
            return fail(spec, "decryption did not restore the plaintext");
        }
    }
    TestResult::Pass
}

/// The vectors on the engine, then the same sectors through a table on a
/// disk, its read-back and its status.
fn smoke_dm_crypt_iv_mode_vectors() -> TestResult {
    let engine = engine_vectors();
    if engine != TestResult::Pass {
        return engine;
    }
    for &(spec, key_len, sector_size, large, cc, sectors, expected) in KATS {
        let key = test_key(key_len);
        let plain = test_plain(sector_size as usize * sectors);
        // IV offset `cc`, data at sector 8.
        let features = feature_args(sector_size, large);
        let length = (sector_size as usize / 512 * sectors) as u64;
        let disk = Disk::zeroed((8 + length as usize + 8) * 512);
        let table = format!("{spec} {} {cc} 7:0 8{features}", hex(&key));
        let Ok((device, ())) = crypt_ctr(&table, length, on_disk(&disk)) else {
            return fail(spec, "a supported table was refused");
        };
        if device.write(0, sectors as u16, &plain).is_err() {
            return fail(spec, "table write failed");
        }
        if sha256_hex(&disk.bytes.lock()[8 * 512..8 * 512 + plain.len()]) != expected {
            return fail(spec, "table ciphertext disagrees with the reference vector");
        }
        let mut back = alloc::vec![0u8; plain.len()];
        if device.read(0, sectors as u16, &mut back).is_err() || back != plain {
            return fail(spec, "table read-back differs");
        }
        let status = format!("{spec} {} {cc} 7:0 8{features}", "0".repeat(key_len * 2));
        if device.table_status("7:0") != status {
            return fail(spec, "table status differs");
        }
    }
    TestResult::Pass
}
kernel_test_in!("block/dm_crypt", smoke_dm_crypt_iv_mode_vectors);

/// A long request is split into runs (at most 512 bytes of IVs, one key
/// index each); the runs must equal sector-by-sector requests.
fn smoke_dm_crypt_runs_match_single_sectors() -> TestResult {
    for (spec, key_len) in [
        ("aes-xts-plain64", 64),
        ("aes:4-cbc-essiv:sha256", 128),
        ("aes-cbc-eboiv", 32),
        ("aes-cbc-tcw", 64),
    ] {
        let mut engine = match CryptEngine::prepare(spec, key_len, CryptOptions::default()) {
            Ok(engine) => engine,
            Err(_) => return fail(spec, "a supported specification was refused"),
        };
        if engine.set_key(&test_key(key_len)).is_err() {
            return fail(spec, "a valid key was refused");
        }
        let plain = test_plain(512 * 70);
        let mut whole = plain.clone();
        if engine.crypt(Dir::Encrypt, 0x77, &mut whole).is_err() {
            return fail(spec, "a 70-sector request failed");
        }
        for (index, sector) in plain.chunks(512).enumerate() {
            let mut one = sector.to_vec();
            if engine
                .crypt(Dir::Encrypt, 0x77 + index as u64, &mut one)
                .is_err()
                || one[..] != whole[index * 512..(index + 1) * 512]
            {
                return fail(spec, "a run differs from its sectors one by one");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("block/dm_crypt", smoke_dm_crypt_runs_match_single_sectors);

/// Both syntaxes parse as Linux's `crypt_ctr_cipher_old` / `_new` split
/// them.
fn smoke_dm_crypt_cipher_spec_syntaxes() -> TestResult {
    type Parsed = (
        &'static str,
        &'static str,
        Option<&'static str>,
        Option<&'static str>,
        Option<&'static str>,
        u32,
    );
    let cases: &[Parsed] = &[
        (
            "aes-xts-plain64",
            "xts(aes)",
            Some("aes"),
            Some("plain64"),
            None,
            1,
        ),
        (
            "aes-cbc-essiv:sha256",
            "cbc(aes)",
            Some("aes"),
            Some("essiv"),
            Some("sha256"),
            1,
        ),
        (
            "aes-cbc-essiv:sha3-256",
            "cbc(aes)",
            Some("aes"),
            Some("essiv"),
            Some("sha3-256"),
            1,
        ),
        (
            "aes:64-cbc-lmk",
            "cbc(aes)",
            Some("aes"),
            Some("lmk"),
            None,
            64,
        ),
        ("aes", "cbc(aes)", Some("aes"), Some("plain"), None, 1),
        ("aes-plain", "cbc(aes)", Some("aes"), Some("plain"), None, 1),
        ("aes-ecb", "ecb(aes)", Some("aes"), None, None, 1),
        (
            "twofish-cbc-benbi",
            "cbc(twofish)",
            Some("twofish"),
            Some("benbi"),
            None,
            1,
        ),
        (
            "capi:xts(aes)-plain64",
            "xts(aes)",
            Some("aes"),
            Some("plain64"),
            None,
            1,
        ),
        (
            "capi:cbc(aes)-essiv:sha256",
            "cbc(aes)",
            Some("aes"),
            Some("essiv"),
            Some("sha256"),
            1,
        ),
        (
            "capi:cbc(aes)-essiv:sha3-256",
            "cbc(aes)",
            Some("aes"),
            Some("essiv"),
            Some("sha3-256"),
            1,
        ),
        (
            "capi:cbc(aes)-lmk",
            "cbc(aes)",
            Some("aes"),
            Some("lmk"),
            None,
            64,
        ),
        ("capi:xts(aes)", "xts(aes)", Some("aes"), None, None, 1),
        (
            "capi:hctr2(aes)-plain64",
            "hctr2(aes)",
            Some("aes"),
            Some("plain64"),
            None,
            1,
        ),
    ];
    for &(spec, api_name, cipher, ivmode, ivopts, tfms) in cases {
        let Ok(parsed) = parse_cipher_spec(spec, false) else {
            return fail(spec, "a valid specification was refused");
        };
        if parsed.api != api_name
            || parsed.cipher.as_deref() != cipher
            || parsed.ivmode != ivmode
            || parsed.ivopts != ivopts
            || parsed.tfms_count != tfms
        {
            return fail(spec, "specification split differently from Linux");
        }
    }
    let long = format!("aes{}-cbc-plain", "x".repeat(130));
    let bad: &[(&str, bool, &str, i32)] = &[
        ("xts(aes)-plain64", false, BAD_SPEC, errno::EINVAL),
        ("aes-xts-plain64", true, BAD_SPEC, errno::EINVAL),
        ("aes:3-cbc-plain", false, KEY_COUNT, errno::EINVAL),
        ("aes:0-cbc-plain", false, KEY_COUNT, errno::EINVAL),
        ("aes:x-cbc-plain", false, KEY_COUNT, errno::EINVAL),
        ("aes-cbc", false, IV_REQUIRED, errno::EINVAL),
        ("aes-cbc-essiv", false, ESSIV_DIGEST, errno::EINVAL),
        ("capi:cbc(aes)-essiv", false, ESSIV_DIGEST, errno::EINVAL),
        (
            "capi:authenc(hmac(sha256)xts(aes))-random",
            true,
            AEAD_SPEC,
            errno::EINVAL,
        ),
        (&long, false, CIPHER_STRINGS, errno::ENOMEM),
    ];
    for &(spec, aead, message, code) in bad {
        match parse_cipher_spec(spec, aead) {
            Err(error) if error.message == message && error.errno == code => {}
            _ => return fail(spec, "a bad specification did not fail as on Linux"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("block/dm_crypt", smoke_dm_crypt_cipher_spec_syntaxes);

/// Engine-level refusals: Linux's message for each, at the step Linux
/// reports it (allocation, key, IV constructor).
fn smoke_dm_crypt_engine_refusals() -> TestResult {
    let at_prepare: &[(&str, usize, u32, &str, i32)] = &[
        ("aes-cbc-bogus", 32, 512, INVALID_IV, errno::EINVAL),
        ("narfnull-cbc-plain64", 32, 512, ALLOC_TFM, errno::ENOENT),
        ("aes-cbc-essiv:narfhash", 32, 512, ALLOC_TFM, errno::ENOENT),
        // A 64-byte digest is outside AES's key range: no ESSIV instance.
        ("aes-cbc-essiv:sha512", 32, 512, ALLOC_TFM, errno::EINVAL),
        ("aes-cbc-elephant", 80, 512, UNKNOWN, errno::EINVAL),
        ("aes-cbc-plain64", 32, 768, SECTOR_SIZE, errno::EINVAL),
    ];
    for &(spec, key_len, sector_size, message, code) in at_prepare {
        let opts = CryptOptions {
            sector_size,
            iv_large_sectors: false,
        };
        match CryptEngine::prepare(spec, key_len, opts) {
            Err(error) if error.message == message && error.errno == code => {}
            _ => return fail(spec, "not refused as Linux refuses it"),
        }
    }
    let at_key: &[(&str, usize, usize, u32, &str)] = &[
        // SHA-1's 20 bytes are inside AES's key range, but no AES key.
        ("aes-cbc-essiv:sha1", 32, 32, 512, SET_KEY),
        ("aes-xts-plain64", 33, 33, 512, SET_KEY),
        ("aes-xts-plain64", 64, 32, 512, SET_KEY),
        // TCW's seed and whitening leave nothing for the cipher.
        ("aes-cbc-tcw", 32, 32, 512, SET_KEY),
        ("aes-cbc-tcw", 64, 64, 4096, CREATE_IV),
        ("aes-cbc-lmk", 32, 32, 4096, CREATE_IV),
        // EBOIV needs a cipher block the size of the IV.
        ("aes-ctr-eboiv", 16, 16, 512, CREATE_IV),
    ];
    for &(spec, key_len, given, sector_size, message) in at_key {
        let opts = CryptOptions {
            sector_size,
            iv_large_sectors: false,
        };
        let Ok(mut engine) = CryptEngine::prepare(spec, key_len, opts) else {
            return fail(spec, "refused before its key");
        };
        match engine.set_key(&test_key(given)) {
            Err(error) if error.message == message => {}
            _ => return fail(spec, "key step did not fail as on Linux"),
        }
        let mut data = test_plain(sector_size as usize);
        if engine.crypt(Dir::Encrypt, 0, &mut data) != Err(api::CryptoError::NoKey) {
            return fail(spec, "an engine whose key failed still encrypts");
        }
    }
    // A cipher without an IV ignores the IV mode, as Linux warns and does.
    match CryptEngine::prepare("aes-ecb-plain64", 16, CryptOptions::default()) {
        Ok(engine) if engine.iv_mode().is_none() => {}
        _ => return fail("aes-ecb-plain64", "an IV mode on ECB was not ignored"),
    }
    match CryptEngine::prepare("aes-xts-random", 64, CryptOptions::default()) {
        Ok(engine) if engine.needs_integrity() => TestResult::Pass,
        _ => fail("aes-xts-random", "the random IV did not ask for integrity"),
    }
}
kernel_test_in!("block/dm_crypt", smoke_dm_crypt_engine_refusals);

fn payload_of(key: &str, len: usize) -> Result<KeyPayload, i32> {
    match key {
        "narf:dmtest" => Ok(KeyPayload::new(test_key(len))),
        _ => Err(errno::ENOKEY),
    }
}

fn test_keyring(key_type: &str, description: &str) -> Result<KeyPayload, i32> {
    match key_type {
        "logon" | "user" => payload_of(description, 64),
        _ => Err(errno::ENOKEY),
    }
}

/// `crypt_ctr`'s refusals, with Linux's message and errno, in Linux's
/// order: arguments, key size, features, cipher, key, IV offset, device,
/// start, integrity.
fn smoke_dm_crypt_table_errors() -> TestResult {
    let key = hex(&test_key(64));
    let disk = Disk::zeroed(64 * 512);
    let saved = install_keyring_lookup(Some(test_keyring));
    let lookups = AtomicUsize::new(0);
    let cases: &[(String, u64, &str, i32)] = &[
        (
            format!("aes-xts-plain64 {key} 0 7:0"),
            16,
            NOT_ENOUGH_ARGS,
            errno::EINVAL,
        ),
        (
            String::from("aes-xts-plain64 :6x:logon:narf:dmtest 0 7:0 0"),
            16,
            KEY_SIZE,
            errno::EINVAL,
        ),
        (
            format!("aes-xts-plain64 {key} 0 7:0 0 3 allow_discards"),
            16,
            FEATURE_COUNT,
            errno::EINVAL,
        ),
        (
            format!("aes-xts-plain64 {key} 0 7:0 0 10 a b c d e f g h i j"),
            16,
            FEATURE_COUNT,
            errno::EINVAL,
        ),
        (
            format!("aes-xts-plain64 {key} 0 7:0 0 1 bogus"),
            16,
            FEATURES,
            errno::EINVAL,
        ),
        // Valued features match case-sensitively, flags do not.
        (
            format!("aes-xts-plain64 {key} 0 7:0 0 1 Sector_Size:4096"),
            16,
            FEATURES,
            errno::EINVAL,
        ),
        (
            format!("aes-xts-plain64 {key} 0 7:0 0 1 sector_size:1000"),
            16,
            SECTOR_SIZE,
            errno::EINVAL,
        ),
        (
            format!("aes-xts-plain64 {key} 0 7:0 0 1 sector_size:4096"),
            12,
            DEVICE_SIZE,
            errno::EINVAL,
        ),
        (
            format!("aes-xts-plain64 {key} 0 7:0 0 1 integrity:0:none"),
            16,
            INTEGRITY_ARGS,
            errno::EINVAL,
        ),
        (
            format!("aes-xts-plain64 {key} 0 7:0 0 1 integrity:481:none"),
            16,
            INTEGRITY_ARGS,
            errno::EINVAL,
        ),
        (
            format!("aes-xts-plain64 {key} 0 7:0 0 1 integrity:28:sha"),
            16,
            INTEGRITY_PROFILE,
            errno::EINVAL,
        ),
        (
            format!("aes-xts-plain64 {key} 0 7:0 0 1 integrity_key_size:0"),
            16,
            INTEGRITY_KEY_SIZE,
            errno::EINVAL,
        ),
        // Features are read before the cipher, the cipher before the rest.
        (
            format!("narfnull-cbc-plain {key} 0 7:0 0 1 bogus"),
            16,
            FEATURES,
            errno::EINVAL,
        ),
        (
            format!("narfnull-cbc-plain {key} x 7:0 0"),
            16,
            ALLOC_TFM,
            errno::ENOENT,
        ),
        (
            format!("aes-xts-plain64 {} 0 7:0 0", "zz".repeat(64)),
            16,
            SET_KEY,
            errno::EINVAL,
        ),
        (
            String::from("aes-xts-plain64 - 0 7:0 0"),
            16,
            SET_KEY,
            errno::EINVAL,
        ),
        (
            String::from("aes-xts-plain64 :64:encrypted:narf:dmtest 0 7:0 0"),
            16,
            SET_KEY,
            errno::EINVAL,
        ),
        (
            String::from("aes-xts-plain64 :32:logon:narf:dmtest 0 7:0 0"),
            16,
            SET_KEY,
            errno::EINVAL,
        ),
        (
            String::from("aes-xts-plain64 :64:logon:narf:absent 0 7:0 0"),
            16,
            SET_KEY,
            errno::ENOKEY,
        ),
        (
            String::from("aes-xts-plain64 :64:logon: 0 7:0 0"),
            16,
            SET_KEY,
            errno::EINVAL,
        ),
        (
            format!("aes-xts-plain64 {key} 12x 7:0 0"),
            16,
            IV_OFFSET,
            errno::EINVAL,
        ),
        (
            format!("aes-xts-plain64 {key} 1 7:0 0 1 sector_size:4096"),
            16,
            IV_OFFSET,
            errno::EINVAL,
        ),
        (
            format!("aes-xts-plain64 {key} 0 nodev 0"),
            16,
            DEVICE_LOOKUP,
            errno::ENODEV,
        ),
        (
            format!("aes-xts-plain64 {key} 0 7:0 x"),
            16,
            DEVICE_SECTOR,
            errno::EINVAL,
        ),
        (
            format!("capi:xts(aes)-random {key} 0 7:0 0"),
            16,
            INTEGRITY,
            errno::EINVAL,
        ),
        (
            format!("aes-xts-plain64 {key} 0 7:0 0 1 integrity:32:none"),
            16,
            INTEGRITY,
            errno::EINVAL,
        ),
        (
            format!("capi:narf(aes)-random {key} 0 7:0 0 1 integrity:28:aead"),
            16,
            ALLOC_TFM,
            errno::ENOENT,
        ),
        (
            format!("capi:authenc(narfmac,xts(aes))-random {key} 0 7:0 0 1 integrity:28:aead"),
            16,
            AEAD_SPEC,
            errno::ENOENT,
        ),
        (
            format!("aes-xts-plain64 {key} 0 7:0 60"),
            16,
            TOO_SMALL,
            errno::EINVAL,
        ),
    ];
    let mut result = TestResult::Pass;
    for (table, length, message, code) in cases {
        let lookup = |path: &str| {
            lookups.fetch_add(1, Ordering::Relaxed);
            if path == "7:0" {
                Ok((disk.clone() as TcbArc<dyn BlockDeviceSync>, ()))
            } else {
                Err(CtrError::new(DEVICE_LOOKUP, errno::ENODEV))
            }
        };
        let before = lookups.load(Ordering::Relaxed);
        match crypt_ctr(table, *length, lookup) {
            Err(error) if error.message == *message && error.errno == *code => {}
            _ => {
                result = fail(table, "table not refused as Linux refuses it");
                break;
            }
        }
        // Only the device, start and integrity checks come after the
        // device lookup.
        let looked = lookups.load(Ordering::Relaxed) != before;
        let after_lookup = [DEVICE_LOOKUP, DEVICE_SECTOR, INTEGRITY, TOO_SMALL].contains(message);
        if looked != after_lookup {
            result = fail(table, "the device was looked up at the wrong step");
            break;
        }
    }
    // Without a keyring, a keyring key does not even have a size.
    if matches!(result, TestResult::Pass) {
        install_keyring_lookup(None);
        let table = "aes-xts-plain64 :64:logon:narf:dmtest 0 7:0 0";
        match crypt_ctr(table, 16, on_disk(&disk)) {
            Err(error) if error.message == KEY_SIZE => {}
            _ => result = fail(table, "keyring key accepted without a keyring"),
        }
    }
    install_keyring_lookup(saved);
    result
}
kernel_test_in!("block/dm_crypt", smoke_dm_crypt_table_errors);

/// The table status lists the features in Linux's fixed order whatever
/// order the table gave, a keyring key by its description, and reloading
/// the status gives the same status (what cryptsetup compares).
fn smoke_dm_crypt_status_round_trip() -> TestResult {
    let key = hex(&test_key(64));
    let zeros = "0".repeat(128);
    let disk = Disk::zeroed(64 * 512);
    let saved = install_keyring_lookup(Some(test_keyring));
    let cases: &[(String, String)] = &[
        (
            format!("aes-xts-plain64 {key} 16 7:0 8 4 iv_large_sectors Same_CPU_Crypt sector_size:4096 allow_discards"),
            format!("aes-xts-plain64 {zeros} 16 7:0 8 4 allow_discards same_cpu_crypt sector_size:4096 iv_large_sectors"),
        ),
        (
            format!("capi:xts(aes)-plain64 {key} 0 7:0 8 8 no_write_workqueue no_read_workqueue submit_from_crypt_cpus high_priority same_cpu_crypt allow_discards iv_large_sectors sector_size:512"),
            format!("capi:xts(aes)-plain64 {zeros} 0 7:0 8 7 allow_discards same_cpu_crypt high_priority submit_from_crypt_cpus no_read_workqueue no_write_workqueue iv_large_sectors"),
        ),
        (
            String::from("aes-xts-plain64 :64:logon:narf:dmtest 0 7:0 8"),
            String::from("aes-xts-plain64 :64:logon:narf:dmtest 0 7:0 8"),
        ),
        (
            String::from("aes-xts-plain64 :64:user:narf:dmtest 0 7:0 8 0"),
            String::from("aes-xts-plain64 :64:user:narf:dmtest 0 7:0 8"),
        ),
    ];
    let mut result = TestResult::Pass;
    for (table, status) in cases {
        let first = match crypt_ctr(table, 16, on_disk(&disk)) {
            Ok((device, ())) => device.table_status("7:0"),
            Err(_) => {
                result = fail(table, "a valid table was refused");
                break;
            }
        };
        let again = match crypt_ctr(&first, 16, on_disk(&disk)) {
            Ok((device, ())) => device.table_status("7:0"),
            Err(_) => {
                result = fail(table, "the status does not load as a table");
                break;
            }
        };
        if first != *status || again != *status {
            result = fail(table, "status differs from Linux's");
            break;
        }
    }
    // A keyring key encrypts as the same key given in hex.
    if matches!(result, TestResult::Pass) {
        let mut sectors = Vec::new();
        for table in [
            format!("aes-xts-plain64 {key} 0 7:0 8"),
            String::from("aes-xts-plain64 :64:logon:narf:dmtest 0 7:0 8"),
        ] {
            let disk = Disk::zeroed(64 * 512);
            match crypt_ctr(&table, 16, on_disk(&disk)) {
                Ok((device, ())) if device.write(0, 1, &test_plain(512)).is_ok() => {
                    sectors.push(disk.bytes.lock()[8 * 512..9 * 512].to_vec());
                }
                _ => {
                    result = fail(&table, "write through a table failed");
                    break;
                }
            }
        }
        if matches!(result, TestResult::Pass) && sectors[0] != sectors[1] {
            result = fail("keyring", "a keyring key encrypts differently");
        }
    }
    install_keyring_lookup(saved);
    result
}
kernel_test_in!("block/dm_crypt", smoke_dm_crypt_status_round_trip);

static WRAPPED_CALLS: AtomicUsize = AtomicUsize::new(0);

/// A test-only `xts(aes)` above every real driver: the generic one,
/// counting its requests.
struct CountingXts;

impl SkcipherImpl for CountingXts {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        WRAPPED_CALLS.fetch_add(1, Ordering::Relaxed);
        let result = api::alloc_skcipher_driver("xts-aes-generic").and_then(|mut tfm| {
            tfm.setkey(key)?;
            match dir {
                Dir::Encrypt => tfm.encrypt_sync(iv, &data),
                Dir::Decrypt => tfm.decrypt_sync(iv, &data),
            }
        });
        api::ready(result)
    }
}

/// A test-only `cbc(aes)` whose multi-unit path does nothing: correct one
/// request at a time, wrong for a run.
struct BrokenRunsCbc;

impl SkcipherImpl for BrokenRunsCbc {
    fn crypt(&self, key: &[u8], iv: &[u8], data: Vec<u8>, dir: Dir) -> CryptoFuture {
        let result = api::alloc_skcipher_driver("cbc-aes-generic").and_then(|mut tfm| {
            tfm.setkey(key)?;
            match dir {
                Dir::Encrypt => tfm.encrypt_sync(iv, &data),
                Dir::Decrypt => tfm.decrypt_sync(iv, &data),
            }
        });
        api::ready(result)
    }
    fn crypt_units(
        &self,
        _key: &[u8],
        _ivs: &[u8],
        _unit: usize,
        _data: &mut [u8],
        _dir: Dir,
    ) -> Option<Result<(), api::CryptoError>> {
        Some(Ok(()))
    }
}

fn test_driver(name: &str, driver: &str, key_sizes: &[usize]) -> AlgInfo {
    AlgInfo {
        name: String::from(name),
        driver: String::from(driver),
        priority: 5000,
        kind: Kind::Skcipher,
        block_size: 16,
        out_size: 0,
        iv_size: 16,
        key_sizes: key_sizes.to_vec(),
        offload: false,
    }
}

/// A table on the registered [`CountingXts`] uses it, and encrypts as the
/// generic driver does.
fn check_counting_driver(driver: &str) -> TestResult {
    WRAPPED_CALLS.store(0, Ordering::Relaxed);
    let disk = Disk::zeroed(64 * 512);
    let key: Vec<u8> = (0..64).collect();
    let table = format!("aes-xts-plain64 {} 4656 7:0 16", hex(&key));
    let Ok((device, ())) = crypt_ctr(&table, 32, on_disk(&disk)) else {
        return fail(driver, "table refused");
    };
    if device.engine().driver() != driver {
        return fail(driver, "the engine did not select the highest priority");
    }
    let plain = test_plain(1024);
    if device.write(0, 2, &plain).is_err() || WRAPPED_CALLS.load(Ordering::Relaxed) == 0 {
        return fail(driver, "the selected driver did not serve the request");
    }
    // The vector of `smoke_dm_crypt_openssl_vectors` (key 0..63, IV offset
    // 0x1230 = 4656, two 512-byte sectors).
    if sha256_hex(&disk.bytes.lock()[16 * 512..18 * 512])
        != "34940cba0e91fe0965ae241734b024f040197a648bfdff686c0e3a9d0bfdb572"
    {
        return fail(driver, "ciphertext through the test driver differs");
    }
    TestResult::Pass
}

/// The engine allocates by name, so the highest-priority tested driver
/// serves it; a driver whose multi-unit path disagrees with its single
/// requests fails registration and is never selected.
fn smoke_dm_crypt_selects_highest_priority_driver() -> TestResult {
    const DRIVER: &str = "xts-aes-dmcrypt-test";
    const BROKEN: &str = "cbc-aes-dmcrypt-broken";
    let registered = api::register(
        test_driver("xts(aes)", DRIVER, &[32, 48, 64]),
        Imp::Skcipher(Arc::new(CountingXts)),
    );
    let result = match registered {
        Ok(()) => check_counting_driver(DRIVER),
        Err(_) => fail(DRIVER, "the test driver failed registration"),
    };
    api::unregister(DRIVER);
    if !matches!(result, TestResult::Pass) {
        return result;
    }
    match CryptEngine::prepare("aes-xts-plain64", 64, CryptOptions::default()) {
        Ok(engine) if engine.driver() != DRIVER => {}
        _ => return fail(DRIVER, "an unregistered driver is still selected"),
    }

    let broken = api::register(
        test_driver("cbc(aes)", BROKEN, &[16, 24, 32]),
        Imp::Skcipher(Arc::new(BrokenRunsCbc)),
    );
    let selected = CryptEngine::prepare("aes-cbc-plain64", 32, CryptOptions::default())
        .map(|engine| String::from(engine.driver()));
    api::unregister(BROKEN);
    if broken != Err(api::CryptoError::SelfTest) {
        return fail(
            BROKEN,
            "a driver with inconsistent runs passed registration",
        );
    }
    match selected {
        Ok(driver) if driver != BROKEN => TestResult::Pass,
        _ => fail(BROKEN, "a driver that failed its self-test was selected"),
    }
}
kernel_test_in!(
    "block/dm_crypt",
    smoke_dm_crypt_selects_highest_priority_driver
);

const PASSPHRASE: &[u8] = b"narf dm-crypt keyslot";
const ITERATIONS: u32 = 100;
const STRIPES: usize = 4000;

/// The volume key of the LUKS fixtures.
fn volume_key(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 13 + 5) as u8).collect()
}

/// The anti-forensic material of `key` under `hash`: stripes of filler
/// `(j * 7 + s) as u8`, then the diffused state XOR the key (the inverse
/// of `af_merge`, which with a zero last stripe yields the state).
fn af_split(hash: Luks1Hash, key: &[u8], padded: usize) -> Result<Vec<u8>, &'static str> {
    let len = key.len();
    let mut material = alloc::vec![0u8; padded];
    for stripe in 0..STRIPES - 1 {
        for (j, byte) in material[stripe * len..(stripe + 1) * len]
            .iter_mut()
            .enumerate()
        {
            *byte = (j as u8).wrapping_mul(7).wrapping_add(stripe as u8);
        }
    }
    let state = af_merge(hash, &material[..len * STRIPES], len, STRIPES)
        .map_err(|_| "anti-forensic merge failed")?;
    for (out, (s, k)) in material[(STRIPES - 1) * len..STRIPES * len]
        .iter_mut()
        .zip(state.iter().zip(key))
    {
        *out = s ^ k;
    }
    Ok(material)
}

fn put(image: &mut [u8], at: usize, bytes: &[u8]) {
    image[at..at + bytes.len()].copy_from_slice(bytes);
}

/// A LUKS1 volume as cryptsetup lays one out (4 KiB-aligned slot areas,
/// the payload after all eight), keyslot 0 open with [`PASSPHRASE`], and
/// two payload sectors of `(i * 29 + 1) as u8`. Returns the image and the
/// plaintext.
fn luks1_volume(
    cipher: &str,
    mode: &str,
    hash: &str,
    key_bytes: usize,
) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let luks_hash = Luks1Hash::from_name(hash).ok_or("bad hash name")?;
    let material_sectors = (key_bytes * STRIPES).div_ceil(512);
    let slot_sectors = material_sectors.next_multiple_of(8);
    let payload = 8 + 8 * slot_sectors;
    let mut image = luks1_header(cipher, mode, hash, key_bytes, payload, slot_sectors);
    let vk = volume_key(key_bytes);
    put(
        &mut image,
        112,
        &pbkdf2(luks_hash, &vk, &[0x33; 32], ITERATIONS, 20),
    );
    let spec = format!("{cipher}-{mode}");
    let mut material = af_split(luks_hash, &vk, material_sectors * 512)?;
    let mut keyslot =
        CryptEngine::prepare_keyslot(&spec, key_bytes).map_err(|_| "keyslot cipher refused")?;
    keyslot
        .set_key(&pbkdf2(
            luks_hash,
            PASSPHRASE,
            &[0x22; 32],
            ITERATIONS,
            key_bytes,
        ))
        .map_err(|_| "keyslot key refused")?;
    keyslot
        .crypt(Dir::Encrypt, 0, &mut material)
        .map_err(|_| "keyslot encryption failed")?;
    put(&mut image, 8 * 512, &material);
    let plain: Vec<u8> = (0..1024).map(|i| (i * 29 + 1) as u8).collect();
    let mut data = plain.clone();
    let mut engine = CryptEngine::prepare(&spec, key_bytes, CryptOptions::default())
        .map_err(|_| "payload cipher refused")?;
    engine.set_key(&vk).map_err(|_| "payload key refused")?;
    engine
        .crypt(Dir::Encrypt, 0, &mut data)
        .map_err(|_| "payload encryption failed")?;
    put(&mut image, payload * 512, &data);
    Ok((image, plain))
}

/// The LUKS1 `phdr` (LUKS1 On-Disk Format Specification 1.2.3, Clemens
/// Fruhwirth) in a zeroed image ending two sectors past the payload: slot 0
/// enabled, slots 1-7 disabled, no digest yet.
fn luks1_header(
    cipher: &str,
    mode: &str,
    hash: &str,
    key_bytes: usize,
    payload: usize,
    slot_sectors: usize,
) -> Vec<u8> {
    let mut image = alloc::vec![0u8; (payload + 2) * 512];
    put(&mut image, 0, b"LUKS\xba\xbe");
    put(&mut image, 6, &1u16.to_be_bytes());
    put(&mut image, 8, cipher.as_bytes());
    put(&mut image, 40, mode.as_bytes());
    put(&mut image, 72, hash.as_bytes());
    put(&mut image, 104, &(payload as u32).to_be_bytes());
    put(&mut image, 108, &(key_bytes as u32).to_be_bytes());
    put(&mut image, 132, &[0x33; 32]);
    put(&mut image, 164, &ITERATIONS.to_be_bytes());
    put(&mut image, 168, b"01234567-89ab-cdef-0123-456789abcdef");
    put(&mut image, 208, &0x00ac_71f3u32.to_be_bytes());
    put(&mut image, 212, &ITERATIONS.to_be_bytes());
    put(&mut image, 216, &[0x22; 32]);
    put(&mut image, 248, &8u32.to_be_bytes());
    put(&mut image, 252, &(STRIPES as u32).to_be_bytes());
    for slot in 1..8 {
        let at = 208 + 48 * slot;
        put(&mut image, at, &0x0000_deadu32.to_be_bytes());
        put(
            &mut image,
            at + 40,
            &((8 + slot * slot_sectors) as u32).to_be_bytes(),
        );
        put(&mut image, at + 44, &(STRIPES as u32).to_be_bytes());
    }
    image
}

/// `(cipher, mode, hash, key bytes, SHA-256 of the image)`.
const LUKS1_VOLUMES: &[(&str, &str, &str, usize, &str)] = &[
    (
        "aes",
        "cbc-essiv:sha256",
        "sha384",
        32,
        "ccfc6aba6b717ca5b7ac3c50c157c61333ee50a15a05170cdef72624bd742de2",
    ),
    (
        "aes",
        "xts-plain64",
        "sha1",
        32,
        "25b5e897a739eb725b37468f3a975fbefbb5c53a4bd3b00f1ccaacd138d1b051",
    ),
    // The keyslot counts benbi blocks of the cipher, the payload of CTR.
    (
        "aes",
        "ctr-benbi",
        "sha256",
        16,
        "2e6ccabb34059f3d2a10a6fa8a449eb987da4fbe95769d833f72e6b6edcfa323",
    ),
];

/// [`luks1_volume`], checked against the reference image's digest.
fn luks1_reference_volume(
    cipher: &str,
    mode: &str,
    hash: &str,
    key_bytes: usize,
    expected: &str,
) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let (image, plain) = luks1_volume(cipher, mode, hash, key_bytes)?;
    if sha256_hex(&image) != expected {
        return Err("LUKS1 fixture differs from the reference image");
    }
    Ok((image, plain))
}

/// LUKS1 keyslots and payloads under the header's cipher specification,
/// with PBKDF2 over a hash only the crypto API has (SHA-384).
fn smoke_dm_crypt_luks1_keyslot_ciphers() -> TestResult {
    for &(cipher, mode, hash, key_bytes, expected) in LUKS1_VOLUMES {
        let (image, plain) = match luks1_reference_volume(cipher, mode, hash, key_bytes, expected) {
            Ok(volume) => volume,
            Err(what) => return fail(mode, what),
        };
        let disk = Disk::with(image);
        if !matches!(
            EncryptedBlockDevice::open_luks1(disk.clone(), b"not it"),
            Err(Luks1Error::WrongPassphrase)
        ) {
            return fail(mode, "a wrong passphrase was not refused");
        }
        let Ok(device) = EncryptedBlockDevice::open_luks1(disk, PASSPHRASE) else {
            return fail(mode, "the keyslot did not open");
        };
        let mut back = alloc::vec![0u8; plain.len()];
        if device.read(0, 2, &mut back).is_err() || back != plain {
            return fail(mode, "payload read-back differs");
        }
        if device.cipher() != format!("{cipher}-{mode}") || device.key_len() != key_bytes {
            return fail(mode, "the mapping reports another cipher");
        }
    }
    TestResult::Pass
}
kernel_test_in!("block/dm_crypt", smoke_dm_crypt_luks1_keyslot_ciphers);

/// Headers whose cipher, IV mode, hash or key size the API cannot serve
/// are refused before any PBKDF2 work, with the matching error.
fn smoke_dm_crypt_luks1_refusals() -> TestResult {
    let cases: &[(&str, &str, &str, usize, Luks1Error)] = &[
        (
            "narfnull",
            "cbc-plain64",
            "sha256",
            32,
            Luks1Error::UnsupportedCipher,
        ),
        (
            "aes",
            "cbc-bogus",
            "sha256",
            32,
            Luks1Error::UnsupportedCipherMode,
        ),
        // cryptsetup has no LMK keyslots.
        (
            "aes",
            "cbc-lmk",
            "sha256",
            32,
            Luks1Error::UnsupportedCipherMode,
        ),
        (
            "aes",
            "xts-plain64",
            "narfhash",
            64,
            Luks1Error::UnsupportedHash,
        ),
        (
            "aes",
            "xts-plain64",
            "sha256",
            40,
            Luks1Error::UnsupportedKeySize,
        ),
    ];
    for (cipher, mode, hash, key_bytes, expected) in cases {
        // Iterations past the policy: refusing later than the cipher
        // check would report the work factor instead.
        let mut image = luks1_header(cipher, mode, hash, *key_bytes, 2056, 256);
        put(&mut image, 212, &u32::MAX.to_be_bytes());
        match EncryptedBlockDevice::open_luks1(Disk::with(image), PASSPHRASE) {
            Err(error) if error == *expected => {}
            _ => return fail(mode, "header not refused with the expected error"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("block/dm_crypt", smoke_dm_crypt_luks1_refusals);

/// The LUKS2 fixture's encrypted keyslot material (250 sectors), payload
/// (one 4096-byte sector) and its plaintext, checked against the reference.
type Luks2Parts = (Vec<u8>, Vec<u8>, Vec<u8>);

fn luks2_reference_parts(vk: &[u8]) -> Result<Luks2Parts, &'static str> {
    let mut material = af_split(Luks1Hash::Sha256, vk, 250 * 512)?;
    let area_key = pbkdf2(Luks1Hash::Sha256, PASSPHRASE, &[0x22; 32], ITERATIONS, 64);
    let mut area =
        CryptEngine::prepare_keyslot("aes-xts-plain64", 64).map_err(|_| "area cipher refused")?;
    area.set_key(&area_key).map_err(|_| "area key refused")?;
    area.crypt(Dir::Encrypt, 0, &mut material)
        .map_err(|_| "area encryption failed")?;
    let plain: Vec<u8> = (0..4096).map(|i| (i * 29 + 1) as u8).collect();
    let mut payload = plain.clone();
    let opts = CryptOptions {
        sector_size: 4096,
        iv_large_sectors: true,
    };
    let mut segment = CryptEngine::prepare("aes-cbc-essiv:sha256", 32, opts)
        .map_err(|_| "segment cipher refused")?;
    segment.set_key(vk).map_err(|_| "segment key refused")?;
    segment
        .crypt(Dir::Encrypt, 0, &mut payload)
        .map_err(|_| "payload encryption failed")?;
    let mut both = material.clone();
    both.extend_from_slice(&payload);
    if sha256_hex(&both) != LUKS2_DIGEST {
        return Err("LUKS2 fixture differs from the reference image");
    }
    Ok((material, payload, plain))
}

/// SHA-256 of the LUKS2 fixture's encrypted keyslot material and payload.
const LUKS2_DIGEST: &str = "c63dc9cfb2a7711e9e336e12ddd86bc33136c6bca2fb40edd12958bc1e07fa52";

/// LUKS2 as cryptsetup defaults it for a 32-byte AES-CBC volume key: the
/// keyslot area under `aes-xts-plain64` with a 64-byte area key, the
/// segment under `aes-cbc-essiv:sha256` with 4096-byte sectors (LUKS2
/// On-Disk Format Specification 1.0.0, Milan Broz).
fn smoke_dm_crypt_luks2_area_and_segment_ciphers() -> TestResult {
    const AREA: usize = 32 * 1024;
    const AREA_SIZE: usize = 256 * 1024;
    const SEGMENT: usize = AREA + AREA_SIZE;
    let vk = volume_key(32);
    let (material, payload, plain) = match luks2_reference_parts(&vk) {
        Ok(parts) => parts,
        Err(what) => return fail("luks2", what),
    };
    let b64 = crate::luks2::tests::encode_base64;
    let digest = pbkdf2(Luks1Hash::Sha256, &vk, &[0x33; 32], ITERATIONS, 32);
    let json = format!(
        concat!(
            "{{\"keyslots\":{{\"0\":{{\"type\":\"luks2\",\"key_size\":32,",
            "\"af\":{{\"type\":\"luks1\",\"stripes\":4000,\"hash\":\"sha256\"}},",
            "\"area\":{{\"type\":\"raw\",\"offset\":\"{area}\",\"size\":\"{size}\",",
            "\"encryption\":\"aes-xts-plain64\",\"key_size\":64}},",
            "\"kdf\":{{\"type\":\"pbkdf2\",\"hash\":\"sha256\",\"iterations\":{iter},",
            "\"salt\":\"{slot_salt}\"}}}}}},\"tokens\":{{}},",
            "\"segments\":{{\"0\":{{\"type\":\"crypt\",\"offset\":\"{segment}\",",
            "\"size\":\"dynamic\",\"iv_tweak\":\"0\",",
            "\"encryption\":\"aes-cbc-essiv:sha256\",\"sector_size\":4096}}}},",
            "\"digests\":{{\"0\":{{\"type\":\"pbkdf2\",\"keyslots\":[\"0\"],",
            "\"segments\":[\"0\"],\"hash\":\"sha256\",\"iterations\":{iter},",
            "\"salt\":\"{digest_salt}\",\"digest\":\"{digest}\"}}}},",
            "\"config\":{{\"json_size\":\"12288\",\"keyslots_size\":\"{size}\"}}}}"
        ),
        area = AREA,
        size = AREA_SIZE,
        segment = SEGMENT,
        iter = ITERATIONS,
        slot_salt = b64(&[0x22; 32]),
        digest_salt = b64(&[0x33; 32]),
        digest = b64(&digest),
    );
    let mut image = crate::luks2::tests::image_with_json(&json, SEGMENT + 4096);
    put(&mut image, AREA, &material);
    put(&mut image, SEGMENT, &payload);
    let disk = Disk::with(image);
    if !matches!(
        EncryptedBlockDevice::open_luks2(disk.clone(), b"not it"),
        Err(Luks2Error::WrongPassphrase)
    ) {
        return fail("luks2", "a wrong passphrase was not refused");
    }
    let Ok(device) = EncryptedBlockDevice::open_luks2(disk, PASSPHRASE) else {
        return fail("luks2", "the keyslot did not open");
    };
    let mut back = alloc::vec![0u8; 4096];
    if device.read(0, 1, &mut back).is_err() || back != plain {
        return fail("luks2", "payload read-back differs");
    }
    let status = format!(
        "aes-cbc-essiv:sha256 {} 0 7:0 {} 2 sector_size:4096 iv_large_sectors",
        "0".repeat(64),
        SEGMENT / 512
    );
    if device.table_status("7:0") != status {
        return fail("luks2", "the mapping's table differs from cryptsetup's");
    }
    TestResult::Pass
}
kernel_test_in!(
    "block/dm_crypt",
    smoke_dm_crypt_luks2_area_and_segment_ciphers
);

/// The parts that need no KEYS scope or scheduler, on the host.
#[cfg(test)]
mod host_tests {
    use super::*;

    fn pass(result: TestResult) {
        assert_eq!(result, TestResult::Pass);
    }

    #[test]
    fn dm_crypt_engine_vectors() {
        pass(engine_vectors());
    }

    #[test]
    fn dm_crypt_runs_match_single_sectors() {
        pass(smoke_dm_crypt_runs_match_single_sectors());
    }

    #[test]
    fn dm_crypt_cipher_spec_syntaxes() {
        pass(smoke_dm_crypt_cipher_spec_syntaxes());
    }

    #[test]
    fn dm_crypt_engine_refusals() {
        pass(smoke_dm_crypt_engine_refusals());
    }

    #[test]
    fn dm_crypt_luks_fixtures_match_the_reference() {
        for &(cipher, mode, hash, key_bytes, expected) in LUKS1_VOLUMES {
            assert_eq!(
                luks1_reference_volume(cipher, mode, hash, key_bytes, expected).err(),
                None,
                "{cipher}-{mode}"
            );
        }
        assert_eq!(luks2_reference_parts(&volume_key(32)).err(), None);
    }
}

# narf-block-encrypted — Specification

> Status: **v0.4** (Stage 5 implementation).
> 
> Transparent block-level encryption for native NARF volumes, Linux
> dm-crypt `crypt` targets (any cipher specification the crypto API can
> serve) and read/write interoperability with existing LUKS1/LUKS2 volumes.

## 1. Purpose & scope

**Owns:**
- **Encrypted Block Adapter**: A wrapper that implements `BlockDeviceSync` by 
  encrypting/decrypting sectors as they pass through.
- **On-disk Metadata Format**: A standard header for storing the TPM-sealed key 
  and algorithm parameters.
- **Key Unsealing Protocol**: Interaction with the suspend slot service
  (TPM/token/passphrase custody anchors) to retrieve the Volume Key (VK)
  only if the system TCB is in a verified state.
- **LUKS1 unlock**: Strict parsing, bounded PBKDF2 work, anti-forensic stripe
  merge, volume-key authentication, and a payload-offset block adapter.
- **LUKS2 unlock**: Redundant checksummed metadata selection, bounded JSON
  parsing, PBKDF2 or Argon2i/Argon2id key derivation, anti-forensic merge,
  digest authentication, and segment-offset/tweak mapping.

**Does NOT own:**
- Concrete block drivers (NVMe, VirtIO).
- Filesystem-level encryption (e.g. per-file encryption).
- Cipher implementations: the data path allocates transforms by name from
  the `narf-crypto` API (`crypto/specification/spec.md` §3), which selects
  the highest-priority tested driver (AES-NI/VAES, offload, generic).
- Keyslot creation/deletion, LUKS formatting, metadata repair, integrity
  profiles, or in-progress reencryption activation.
- Passphrase acquisition policy (early console, keyfile, or TPM); boot owns it.

## 2. On-disk Metadata Format (Header)

The encrypted volume starts with a 4096-byte metadata block (LBA 0).

| Offset | Field | Size | Description |
| :--- | :--- | :--- | :--- |
| `0x00` | Magic | 8 bytes | `NARF_ENC` |
| `0x08` | Version | 4 bytes | `0x00000001` |
| `0x0C` | Algorithm | 4 bytes | `0x00000001` (AES-256-XTS) |
| `0x10` | Key Size | 4 bytes | `64` (512 bits for XTS) |
| `0x14` | Salt | 32 bytes | Random salt for KDF (if used) |
| `0x34` | Sealed Key Len | 4 bytes | Length of the sealed blob in the slot record |
| `0x38` | Slot Record | Variable | `NARF_SLK` slot header (24 bytes: magic, version, factor, policy-digest length, sealed-blob length; little-endian), then the policy digest, then the sealed blob |

The slot record is the suspend slot service's wrap of the VK
(#1005): `EncryptedBlockDevice::format` generates the VK from
key-material entropy and wraps it through a
`VolumeKeySlotService`; `open` validates the record
(`slot_open_decision`) and unwraps through the same service.
The power crate's `AnchorVolumeKeySlot` implements the service
over the suspend custody anchors (TPM PCR-policy sealing,
token, passphrase), wrapping the 64-byte VK as two 32-byte
custody secrets; the policy digest is SHA-256 of the anchor
params and is verified before unwrap. No hardcoded key
material exists on this path; a refusing factor fails the
open closed.

## 3. Key Management

1. **Volume Key (VK)**: A random 512-bit key used for AES-256-XTS.
2. **Key Encryption Key (MK/KEK)**: A key stored in the TPM, or the TPM 
   itself acts as the MK by unsealing the VK directly.
3. **TCG Policy**: The VK is sealed against PCRs **0, 4, 9, 10**:
   - **PCR 0**: SRTM / Frame binary.
   - **PCR 4**: Bootloader handoff data.
   - **PCR 9**: Initramfs.
   - **PCR 10**: Peripheral firmware (attested via SPDM).

### 3.1 Existing LUKS1 volumes

```rust
pub fn Luks1Header::parse(bytes: &[u8]) -> Result<Luks1Header, Luks1Error>;
pub fn EncryptedBlockDevice::open_luks1(
    inner: TcbArc<dyn BlockDeviceSync>,
    passphrase: &[u8],
) -> Result<EncryptedBlockDevice, Luks1Error>;
pub fn EncryptedBlockDevice::open_luks1_with_policy(
    inner: TcbArc<dyn BlockDeviceSync>,
    passphrase: &[u8],
    policy: Luks1UnlockPolicy,
) -> Result<EncryptedBlockDevice, Luks1Error>;
pub fn EncryptedBlockDevice::open_luks2(
    inner: TcbArc<dyn BlockDeviceSync>,
    passphrase: &[u8],
) -> Result<EncryptedBlockDevice, Luks2Error>;
pub fn EncryptedBlockDevice::open_luks2_with_policy(
    inner: TcbArc<dyn BlockDeviceSync>,
    passphrase: &[u8],
    policy: Luks2UnlockPolicy,
) -> Result<EncryptedBlockDevice, Luks2Error>;
pub fn load_header(inner: &dyn BlockDeviceSync) -> Result<Luks2Header, Luks2Error>;
pub fn install_luks_passphrase_provider(provider: LuksPassphraseProvider);
pub fn probe_luks_volume(
    inner: &dyn BlockDeviceSync,
) -> Result<Option<LuksVolumeInfo>, LuksOpenError>;
pub fn open_luks_with_provider(
    inner: TcbArc<dyn BlockDeviceSync>,
) -> Result<EncryptedBlockDevice, LuksOpenError>;
```

The supported compatibility profile is LUKS version 1 with any
`<cipherName>-<cipherMode>` the dm-crypt parser (§3.5) and the crypto API
accept (`aes-xts-plain64`, `aes-cbc-essiv:sha256`, `aes-cbc-plain64`,
`aes-ctr-benbi`, ...), a 1..64-byte key the cipher takes, 512-byte encryption
sectors, and PBKDF2 over any hash the API has together with its `hmac()`
(SHA-1/256/512 on dedicated code; others, e.g. SHA-384, through the API;
cryptsetup's `ripemd160`/`whirlpool`/`stribog*` map to the kernel names).
The cipher, hash and key length are checked before any PBKDF2 work:
`UnsupportedCipher` (not in the API), `UnsupportedCipherMode` (malformed, or
an IV mode cryptsetup keyslots cannot use: `lmk`, `tcw`, `elephant`,
`random`), `UnsupportedHash`, `UnsupportedKeySize`. The fixed header is
big-endian (LUKS1 On-Disk Format Specification 1.2.3, Clemens Fruhwirth).
Keyslot material is decrypted as cryptsetup encrypts it in userspace: the
header's cipher, 512-byte sectors from IV sector zero, `benbi` counting
blocks of the cipher (not of the mode); it is merged with the LUKS
anti-forensic diffuser, then authenticated against `mkDigest` before the
payload mapping becomes visible.

The default policy rejects any single PBKDF2 invocation over 50,000,000
iterations, more than 125,000,000 aggregate iterations across the keyslots
actually tried, and any keyslot allocation over 16 MiB. Keyslots are tried in
order and the first that opens wins, as cryptsetup's `LUKS_open_key_with_hdr`
does; each attempt, its keyslot PBKDF2 plus the master-key digest check, is
charged before it runs. cryptsetup itself sets no upper bound. It sizes a
keyslot to its 2-second default on the machine that formats it: a ThinkPad
P14s Gen 5 AMD installer header has 10,880,166 iterations in slot 0, which
the earlier 10,000,000 bound refused. The LUKS2 PBKDF2 bounds are the same.
Callers may lower the work bounds, but raising them is an explicit
availability tradeoff. Parsing and open are
read-only with respect to LUKS metadata.
For each selected LUKS1 keyslot, the bounded encrypted material is read before
its PBKDF2 derivation. An unreadable keyslot therefore returns its I/O error
without spending derivation work; iteration limits, slot ordering and volume-key
authentication remain the same.

### 3.2 Existing LUKS2 volumes

Both metadata copies are read and authenticated with their declared SHA-256
or SHA-512 checksum; the valid copy with the greatest sequence ID is selected
without modifying the disk (LUKS2 On-Disk Format Specification 1.0.0, Milan
Broz). The supported activation profile is a single normal `crypt` segment
whose `encryption` the dm-crypt parser and the crypto API accept (no
`random` IV), 512/1024/2048/4096-byte encryption sectors with
`iv_large_sectors`, and a 1..64-byte volume key that cipher takes. Keyslot
areas may use any such specification with their own `area.key_size` (as
cryptsetup's `aes-xts-plain64` area with a 64-byte key over a 32-byte
volume key), decrypted as in §3.1. Keyslots use the LUKS1 AF layout with
4000 stripes and PBKDF2-HMAC (any API hash) or Argon2i/Argon2id. The segment
and area ciphers are allocated and checked before the KDF runs. Candidate
keys must pass their bound PBKDF2 digest before the mapping is returned.

Unknown mandatory requirements, integrity profiles, linear/multi-segment
reencryption states, and priority-zero keyslots in automatic mode are rejected.
The default policy caps PBKDF2 iterations, per-slot and aggregate Argon2
memory/time work, Argon2 lanes, keyslot area size, and the number of automatic
attempts. Loading and opening never repair stale metadata or write either
header.

### 3.3 Boot credential seam

Boot orchestration installs one `LuksPassphraseProvider` callback. The block
layer probes the non-secret LUKS version/UUID, calls the provider without
holding its registry lock, and keeps the returned passphrase in
`Zeroizing<Vec<u8>>` only through KDF/keyslot authentication. The initramfs
integration supplies an opt-in measured keyfile provider with
`rd.luks.key=/path` and optional `rd.luks.uuid=<uuid>` selection. Keyfile bytes
are consumed exactly; text decoding and newline stripping are forbidden. It
also supplies no-echo passphrase prompts with `rd.luks.prompt=serial|console`
(initramfs spec §5).

`install_luks_passphrase_provider_with_attempts` retries only a wrong
passphrase (1 to 5 attempts in total). Before each retry it prints cryptsetup's
"No key available with this passphrase." at KERN_ALERT, the prompt's level.

### 3.4 Userspace-authenticated device-mapper targets

```rust
pub struct DmCryptParams {
    pub data_offset_sectors: u64,
    pub length_sectors: u64,
    pub iv_offset_sectors: u64,
    pub sector_size: u32,
    pub iv_large_sectors: bool,
}
pub fn EncryptedBlockDevice::from_dm_crypt(
    inner: TcbArc<dyn BlockDeviceSync>,
    key: &[u8],
    params: DmCryptParams,
) -> Result<EncryptedBlockDevice, DmCryptError>;
pub fn EncryptedBlockDevice::from_dm_crypt_hex(
    inner: TcbArc<dyn BlockDeviceSync>,
    hex: &str,
    params: DmCryptParams,
) -> Result<EncryptedBlockDevice, DmCryptError>;
```

This constructor implements the `aes-xts-plain64` data path for Linux
userspace that has already derived and authenticated the volume key (other
cipher specifications go through `dm_crypt::crypt_ctr`, §3.5). It accepts
exactly 32 or 64 key bytes, keeps its owned copy redacted and zeroized, and neither
parses nor modifies LUKS metadata. Callers must authorize activation and
zeroize the borrowed input storage themselves. Raw-key construction is not
an authenticated LUKS open and cannot be used as the encrypted-root policy
proof required by root designation or `register_encrypted_root`.

The hex constructor accepts a fault-contained kernel copy of Linux's table
key and rejects invalid encoding. Both constructors query backing geometry in
the caller's domain. KEYS does not reach the memory of that domain, so the key
is read there, 128 bytes at a time into a zeroizing buffer on the stack, and
stored in KEYS. Crypto access and key destruction also enter KEYS. These
synchronous, preemption-pinned
scopes pair the scheduler's logical scope with the active hardware domain
backend and restore the caller's state on every return; they never span an
await or backing-device operation. The decoded temporary is zeroized in KEYS. Existing key-construction domain assertions remain enforced.

All offsets and the fixed mapping length use Linux's 512-byte sector units.
The payload offset must align to the backing LBA; the nonempty length must
align to both that LBA and the encryption-sector size. IV offset alignment
matches Linux `crypt_ctr`. Arithmetic overflow or a mapping outside the
backing capacity is rejected before I/O. `iv_large_sectors=false` numbers
each data unit by its starting 512-byte sector; `true` divides that number
by `sector_size/512`. The distinction is exercised against independent
OpenSSL AES-XTS vectors for 512-byte and 4096-byte data units.

The original backing handle remains in the data path, including any disk
policy guard. Device-mapper owns mapping suspension, table replacement,
read-only activation and the optional `allow_discards` policy above this
adapter. Those controls do not override the backing handle's restrictions.

```rust
impl EncryptedBlockDevice {
    pub fn cipher(&self) -> &str;              // table cipher string
    pub fn key_len(&self) -> usize;
    pub fn engine(&self) -> &CryptEngine;      // driver, IV mode
    pub fn table_info(&self) -> &CryptTableInfo;
    pub fn table_status(&self, device: &str) -> String;
}
```

`table_status` is `crypt_status(STATUSTYPE_TABLE)` for this adapter as a
target on `device` (`major:minor`), the key printed as that many zero digits
(Linux prints the key; cryptsetup compares only its length) or as
`:<size>:<type>:<description>` for a keyring key, features in Linux's fixed
order. LUKS opens report cryptsetup's table (`sector_size:<n>
iv_large_sectors` when not 512).

### 3.5 dm-crypt on the crypto API (`narf_block::dm_crypt`)

```rust
pub fn parse_cipher_spec(spec: &str, aead: bool) -> Result<CipherSpec<'_>, CtrError>;
pub struct CryptOptions { pub sector_size: u32, pub iv_large_sectors: bool }
impl CryptEngine {
    pub fn prepare(spec: &str, key_size: usize, opts: CryptOptions) -> Result<Self, CtrError>;
    pub fn set_key(&mut self, key: &[u8]) -> Result<(), CtrError>;
    pub fn crypt(&self, dir: Dir, cc_sector: u64, data: &mut [u8]) -> Result<(), CryptoError>;
    pub fn driver(&self) -> &str;
    pub fn iv_mode(&self) -> Option<IvMode>;
    pub fn needs_integrity(&self) -> bool;
}
pub fn crypt_ctr<D>(
    params: &str,
    len_sectors: u64,
    lookup: impl FnOnce(&str) -> Result<(TcbArc<dyn BlockDeviceSync>, D), CtrError>,
) -> Result<(EncryptedBlockDevice, D), CtrError>;
pub struct CtrError { pub message: &'static str, pub errno: i32 }
pub struct CryptFeatures { /* allow_discards ... integrity_key_size */ }
pub struct CryptTableInfo { pub cipher: String, pub key_size: usize,
                            pub key_string: Option<String>, pub features: CryptFeatures }
pub type KeyringLookup = fn(&str, &str) -> Result<KeyPayload, i32>;
pub fn install_keyring_lookup(lookup: Option<KeyringLookup>) -> Option<KeyringLookup>;
```

`crypt_ctr` constructs a target from Linux's table arguments
(`<cipher> <key> <iv_offset> <device> <start> [<#opt> <opt>...]`), checking
them in Linux `crypt_ctr`'s order and failing with its `ti->error` text and
errno (`CtrError`; device-mapper logs `device-mapper: table: <dev>: crypt:
<message>`). Cipher specifications: `cipher[:keycount]-chainmode-ivmode[:ivopts]`
and `capi:<crypto API name>-ivmode[:ivopts]`. IV generators: `plain`,
`plain64`, `plain64be`, `essiv:<hash>` (an IV generator: `ecb(<cipher>)`
keyed with the hash of each sub-key, not the `essiv()` template), `benbi`,
`null`, `eboiv`, `elephant`, `lmk` (v2/v3), `tcw`. `random`, AEAD and
`integrity:` tables parse but are refused with "Integrity profile not
supported." (no NARF device has an integrity profile; Linux also loads
`integrity:<n>:none` without `random`, whose I/O then needs one). LMK and TCW
require 512-byte sectors and an IV of at most 16 bytes. Keys: hex (`-` for
none), or `:<size>:logon|user:<description>` from the keyring the userspace
layer installs (refused as "Cannot parse key size" when none is installed,
as Linux without `CONFIG_KEYS`). Feature flags are accepted and reported;
the queueing flags change nothing (NARF encrypts in the submitting context).

The engine allocates its transforms once per target (one per key of a
multi-key specification) and transforms a request in runs of sectors that
share a key: it generates each run's IVs (at most 512 bytes) into a
zeroizing stack buffer and hands the run to the driver as one request
(`SkcipherTfm::crypt_units_sync`), so no sector allocates and CPU drivers
enter their SIMD section once per run. No lock is held across a request.

A table is loaded in the domain of the control device, used in that of every
reader and writer of the mapped one, and dropped by whoever is last. So the
engine itself is shared memory, and the key is not: it lives only in the
transforms' and IV generators' zeroizing storage, which is KEYS memory.
`CryptEngine::set_key`, `crypt` and the engine's drop enter KEYS themselves
(`KeysScope`, which also closes a shared-allocation window that the block layer
has open around the call), and no accessor hands the key out. `crypt` works in
place on shared memory; a buffer of the caller's own domain goes through a
zeroizing shared one, since KEYS cannot reach it.

## 4. Operation: Read/Write Flow

- **Read(LBA, N)**:
  1. Expose logical blocks of `max(inner LBA size, encryption-sector size)`;
     translate each visible block into the corresponding underlying LBAs at
     the authenticated segment offset.
  2. Decrypt each encryption sector with the target's engine (§3.5), its IV
     sector derived from `iv_tweak` plus its 512-byte dm-crypt sector offset
     (divided by `sector_size/512` under `iv_large_sectors`).
  3. Return plaintext to the caller.
- **Write(LBA, N)**:
  1. Encrypt each complete visible block with the same authenticated geometry
     and tweak mapping.
  2. Translate it to one or more underlying LBAs and write ciphertext at the
     segment offset. Partial encryption-sector I/O is never exposed.

## 5. Security Properties

- **TCB-Anchored**: If the kernel image or initramfs is tampered with, the 
  TPM will refuse to unseal the volume key, making the data inaccessible.
- **Sector Isolation**: AES-XTS ensures that the same plaintext at different 
  LBAs results in different ciphertext.
- **Zero-Secret Persistence**: The Volume Key is never written to disk
  unencrypted and is stored in the redacted, zeroizing `VkBytes` wrapper.
- **Header distrust:** all offsets, products, allocations, and KDF work factors
  derived from LUKS metadata are checked before I/O or allocation.
- **Authentication before exposure:** a candidate volume key is never used for
  payload I/O unless its PBKDF2 digest matches the header in constant time.
- **Current isolation limitation:** until the Stage-5 domain-entry hook is
  live, `VkBytes::new` permits FRAME during early boot. Explicit derived-key
  byte buffers are zeroized, but strict KEYS-only execution remains an exit
  gate.

## 6. Dependencies

- `narf-block`: For `BlockDeviceSync` trait.
- `narf-crypto`: The crypto API (skcipher/hash/hmac by name, multi-unit
  requests) and the SHA/PBKDF2/MD5 primitives.
- `narf-tpm`: For PCR-based unsealing.
- `capabilities`: For `TpmCap` and `BlockCap`.
- `zeroize`: For passphrase-derived keys, decrypted AF material, and digest
  scratch storage.
- `argon2`: For LUKS2 Argon2i/Argon2id KDFs with caller-owned zeroized memory.
- `serde` / `serde_json`: For typed LUKS2 metadata decoding.

## 7. References

- LUKS1 On-Disk Format Specification, version 1.2.3, Clemens Fruhwirth
  (cryptsetup project).
- LUKS2 On-Disk Format Specification, version 1.0.0, Milan Broz (cryptsetup
  project).
- cryptsetup `lib/luks1/af.c` for the interoperable AF merge/diffuse layout.
- `~/git/linux/drivers/md/dm-crypt.c` for `plain64` little-endian sector IVs
  and the default 512-byte encryption-sector behavior.
- Linux v7.3-rc4 `drivers/md/dm-crypt.c` (GPL-2.0-only; Jana Saout, Clemens
  Fruhwirth, Red Hat, Milan Broz) and
  `Documentation/admin-guide/device-mapper/dm-crypt.rst`: table syntax,
  constructor order and messages, IV generators. `block/src/dm_crypt.rs` and
  `dm_crypt_iv.rs` are derived from it and carry its notices.

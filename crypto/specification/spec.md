# crypto — Specification

> Status: **v1.0** (Stage 4 design lock). v0.1 outlined the
> Cap<Key>-typed primitives + SecureRing direction; v1.0 locks
> the in-kernel-vs-userspace split, the RustCrypto adoption
> policy, the FIPS posture, the post-quantum migration path,
> the TPM requirement, and ABI versioning.

## 1. Purpose & scope

**Owns:**

- **Primitive algorithms** — hash (SHA-2, SHA-3, BLAKE3), AEAD
  (AES-GCM, AES-GCM-SIV, ChaCha20-Poly1305), MAC (HMAC), signatures
  (Ed25519, ECDSA P-256), KDF (HKDF), XOFs (SHAKE).
- **RNG infrastructure** — entropy sources, DRBG (NIST SP 800-90A
  CTR_DRBG or Hash_DRBG), per-task RNG handles.
- **Key material management** — typed `Cap<Key, R>` handles; secret
  storage in a reserved PKS/MTE domain; zeroisation on drop.
- **Constant-time discipline** — which crates we vet, how we audit,
  cycle-counter tests against declared constant-time properties.
- **Hardware acceleration interfaces** — AES-NI, SHA-NI (x86_64);
  ARMv8 Cryptography Extensions (aarch64); opt-in behind caps.
- **Attestation / measured-boot primitives** — TPM/RoT interface
  (Stage 4).
- **Secure-channel construction** — the `SecureRing` wrapper over
  `ipc/` Narf-Ring providing AEAD transport.

**Does NOT own:**

- Raw protocol stacks (TLS, SSH, Noise) — those live above the kernel.
- Key provenance policy (who gets which key) — `security-model/`.
- Narf-Ring primitive itself — `ipc/` provides, `crypto/` wraps.
- Statistical validation of constant-time claims — `verification/`.

## 2. Assumptions

- `memory/` allocates a reserved `DomainId::KEYS` for secret material.
- `capabilities/` can mint `Cap<Key, R>` tokens.
- `arch/` exposes entropy sources (`RDSEED` / `RNDR`) and accelerator
  instructions.
- `verification/` includes constant-time benchmarks in its perf suite.

## 3. Public interface

### 3.1 Primitives (arch-neutral façade)

```rust
pub trait Hash { type Output; fn update(&mut self, b: &[u8]); fn finalize(self) -> Self::Output; }
pub trait Aead { /* seal, open with cap-gated key */ }
pub trait Signer { /* sign with Cap<Key, Sign>, verify with Cap<Key, Verify> or public key */ }
pub trait Kdf { /* derive(Cap<Key, Derive>, salt, info) -> Cap<Key, _> */ }
```

Concrete algorithms (initial set):

The block-encryption surface includes typed `AesXts128` and `AesXts256`
key capabilities. Their `plain64` helpers accept an explicit power-of-two
data-unit size (16 bytes or larger); compatibility wrappers for AES-256-XTS
retain the Linux/LUKS1 512-byte default. A final short data unit must contain
at least one AES block; invalid lengths return `CryptoError::InvalidInput`
rather than reaching backend assertions. Block-device adapters impose the
stricter whole-encryption-sector rule before calling these primitives.

| Role      | Algorithm                         |
| --------- | --------------------------------- |
| Hash      | SHA-256, SHA-512, SHA3-256, BLAKE3 |
| AEAD      | AES-256-GCM, AES-256-GCM-SIV, ChaCha20-Poly1305 |
| MAC       | HMAC-SHA-256                      |
| Sig       | Ed25519 (primary), ECDSA P-256 (interop) |
| KDF       | HKDF-SHA-256                      |
| XOF       | SHAKE-128, SHAKE-256; four streams in lock step (`sha3x4`) |
| Stream    | ChaCha20 (via AEAD, not standalone exposed) |
| Disk      | AES-256-XTS, 512-byte data units, `plain64` little-endian sector tweak |
| Key wrap  | AES Key Wrap, 128-bit KEK (`aes_kw::aes_wrap` / `aes_unwrap`, RFC 3394; IEEE 802.11 EAPOL-Key Key Data; on the library AES: AES-NI / Crypto Extensions where present) |

`gcm::{seal, open, gmac, gmac_verify}` supplies AES-GCM and GMAC (NIST SP
800-38D) with a 12-byte nonce and a 16-byte tag, for 802.11 GCMP-128/256 and
BIP-GMAC-128/256. The key length (16 or 32 bytes) selects the variant; any
other length is `Error::Key`. `open` checks the tag over the ciphertext
before decrypting and leaves `body` unchanged on every error; `gmac_verify`
compares with `subtle`. Where the CPU has them, `seal` / `open` / `gmac`
run on the library GCM of `arch::x86_64` (VAES or AES-NI with PCLMULQDQ) or
`arch::aarch64` (the Crypto Extensions with PMULL). The portable backends are
constant-time: `aes` is the fixsliced software implementation (no lookup
tables), and `polyval` is BearSSL's `ghash_ctmul64`. x86_64 pins both with
`aes_force_soft` / `polyval_force_soft`; aarch64 uses them by default (no
`aes_armv8` / `polyval_armv8`). Tests (`crypto/gcm`): SP 800-38D Test Cases
2-4 and 14-16, 802.11 GCMP-128 and GCMP-256 MPDUs, and the BIP-GMAC-128/256
Deauthentication vectors.

`aes_ccm::{seal, open}` supplies the AES-128-CCM profile used by 802.11
CCMP: 13-byte nonce, detached eight-byte MIC and a two-byte message-length
field. `aes_ccm::{seal_256, open_256}` is the CCMP-256 profile (IEEE
802.11-2020 §12.5.3, selector 00-0F-AC:10): a 32-byte temporal key and a
16-byte MIC (`TAG_LEN_256`), otherwise the same contract. Both run on
AES-NI or the Crypto Extensions where present, else the portable library
AES. Tests (`crypto/aes_ccm`) add the 802.11 J.6.4 CCMP MPDU, CCMP-256
over it and boundary vectors (from OpenSSL's AES-CCM), and the CPU paths
against the portable cipher. Messages longer than 65535 bytes fail before mutation. Associated data
uses RFC 3610's two/six/ten-byte length encodings. `open` commits plaintext
only after Subtle MIC verification and leaves caller ciphertext unchanged on
all errors; temporary plaintext, CBC/CTR state and the AES key schedule are
zeroized. The protocol owner supplies unique nonces, refuses packet-number
wrap and commits replay state only after successful authentication. These
packet primitives take protocol-owned raw temporal keys like the existing
BIP/key-wrap helpers; they do not create or change capability grants.

`bip::{protect_mmie, verify_mmie}` is the 802.11 management-frame integrity
surface. It accepts an explicit CMAC-128, CMAC-256, GMAC-128, or GMAC-256
suite and validates its 16/32-byte IGTK, 48-bit replay IPN, and trailing
18/26-byte MMIE. CMAC authenticates `BIP AAD || body`; GMAC derives the
96-bit A2/IPN nonce and authenticates the same bytes with `gcm::gmac`, so
BIP-GMAC takes GCM's CPU paths (as mac80211 takes the kernel's `gcm(aes)`). Every variant masks a beacon timestamp and refuses to wrap the
48-bit transmit IPN. The helpers do not update a caller's replay window: the
MAC owner commits an IPN only after successful verification.

`michael_mic::michael_mic` is the TKIP data-frame MIC primitive.  It binds
the selected 802.11 DA/SA, QoS TID (zero for non-QoS) and payload using the
eight-byte directional Michael key.  It exists for hardware-decrypted,
fragmented ath11k RX frames; TKIP RC4 encryption and key mixing remain
firmware-owned.

`md5::{md5, hmac_md5}` (RFC 1321, RFC 2104) and `rc4::{Rc4, rc4_skip}`
exist only for EAPOL-Key Key Descriptor Version 1 (IEEE 802.11-2020
§12.7.2), which a TKIP pairwise cipher selects: HMAC-MD5 is its Key MIC and
RC4 keyed with `Key IV || KEK`, after discarding 256 keystream octets,
encrypts its Key Data. Neither is a general-purpose primitive. `Rc4::new`
refuses an empty key or one longer than 256 octets; both wipe their state on
drop. Tests: `crypto/md5` (RFC 1321 A.5 suite, RFC 2202 cases 1-3 and 6),
`crypto/rc4` (RFC 6229 40-bit key at offsets 0/16/240/256, the ARC4
examples).

`blake2::{blake2s, blake2b, Blake2s, Blake2b}` are BLAKE2s and BLAKE2b
(RFC 7693) in the shape of Linux's `lib/crypto` BLAKE2 API: keyed (up to 32
/ 64 bytes) or unkeyed, any digest length from 1 to 32 / 64 bytes, one-shot
or streaming; keys and state are wiped on drop. The crypto API names are
Linux's `blake2b-{160,256,384,512}` and, for BLAKE2s, `blake2s-{128,160,224,256}`.
Tests: RFC 7693 Appendix A/B and the Appendix E self-test, keyed reference
KATs.

Post-quantum: algorithm choice left as an open question (§8).

### 3.2 RNG / DRBG

`try_per_task_rng() -> Result<ChaCha20Rng, CryptoError>` and
`try_fill_random_bytes(&mut [u8]) -> Result<(), CryptoError>` are the current
fallible protocol-entropy adapters. Each nonempty fill obtains a fresh 256-bit
seed from feature-gated, bounded RDSEED then RDRAND (x86_64), or RNDRRS then
RNDR (aarch64), and expands it with ChaCha20. Source failure discards any
partial seed, zeroizes the full caller output and returns
`CryptoError::EntropyUnavailable`; no cycle-counter fallback is accepted.
Empty fills need no entropy. Temporary seeds are zeroized. This adapter
explicitly trusts the architectural RNG; it does not implement the system
pool, jitter collection, per-task handle lifecycle, or the SP 800-90B service
specified below — that discipline lives on the key-material surface, next.
The legacy Stage-3 `per_task_rng` / `fill_random_bytes`
helpers were removed (issue #1296): they were predictable
cycle-counter streams, and the `try_` adapters above are now the only
per-task RNG surface — no predictable helper remains to misuse.

The key-material surface (issue #996) is the only sanctioned source for
SMS/SMK-class key generation: `has_hw_entropy() -> bool`,
`try_fill_key_material(&mut [u8]) -> Result<(), CryptoError>`, and
`key_material_rng() -> Result<ChaCha20Rng, CryptoError>`. It draws only
from the seed-grade architectural source — RDSEED on x86_64 (RDRAND, a
conditioned output per §6, is never a fallback here) and RNDR/RNDRRS on
aarch64 — with availability probed from CPUID leaf 7 EBX:18 /
ID_AA64ISAR0_EL1.RNDR on every draw, never assumed. Every released byte
is covered by SP 800-90B health discipline: a startup test over 1024
drawn-and-discarded bytes before the first release, plus continuous
Repetition Count and Adaptive Proportion tests over the raw byte
stream, parameterised at an assumed min-entropy of 1 bit per byte with
α = 2^-32 (RCT cutoff 33 consecutive identical bytes; APT 512-byte
windows, cutoff 326 occurrences of the window's reference byte). A
health failure latches the source off for the rest of the boot.
Absence, starvation, and health failure all return
`CryptoError::EntropyUnavailable` — the §5 starvation rule: no silent
fallback to a weaker source, and in particular never to the
cycle-counter placeholder. Failed fills zeroize the caller's whole
output buffer, and partial seeds are never published. The predictable
`per_task_rng` helper had no live consumers outside this crate
(consumer audit at the #996 landing) and was removed by issue #1296.
Key generation through a cycle-counter-seeded stream, or mixing such
output into key material, remains a spec violation.

One consumer of this section lives outside the crate: the userspace
CSPRNG pool (`filesystem::csprng`, backing `getrandom(2)`, `/dev/random`,
`/dev/urandom` and `AT_RANDOM`) seeds and reseeds exclusively through
this surface — the key-material surface above when a seed-grade source
is present, and, on x86_64 machines with RDRAND but no RDSEED, the
protocol adapter as a labelled Conditioned seed class (issue #1026;
the floor contract is specified in `filesystem` §3.0d). The tree has
one entropy truth: no consumer probes the RNG instructions privately.

```rust
pub struct Rng;                                           // typed handle
pub fn rng_open(cap: &Cap<Rng, Read>) -> Rng;
pub fn rng_fill(r: &Rng, buf: &mut [u8]);
pub fn rng_reseed(r: &mut Rng, cap: &Cap<Rng, Reseed>);
```

- **Entropy sources:** primary HW RNG (`RDSEED` / `RNDR`), jitter
  fallback for platforms lacking both. Entropy conditioning via a
  NIST-approved DRBG (CTR_DRBG default; Hash_DRBG option).
- **Health tests:** SP 800-90B continuous health tests (RCT + APT).
  Failure disables the primary source and falls back, with a
  `tracing/` event and a `critical` severity log.
- **Per-task handles:** each task gets an RNG handle derived from the
  system DRBG via fork-safe reseeding; a compromised task cannot
  predict another task's output.
- **Reseeding policy:** forced every `2^16` calls or every `N` seconds
  (configurable at boot); triggered on any attestation event.
- **DRBG performance contract.** The master DRBG must support at least
  a measured `concurrent_rng_fill_per_sec` ops/sec budget on the
  smallest target hardware before per-task RNG handles are considered
  safe at high task-creation rates. The number is set in
  `verification/`'s perf suite (initial target: 1 M `rng_fill(64 B)`
  ops/sec/CPU). Falling below the budget is a perf-blocking
  regression — not just a microbench note — because the scheduler's
  Stage 3 task-creation throughput depends on it.
- **Boot-key-store bootstrap.** Manifest verification in Stage 2
  needs a key before `capabilities/` is initialised; there is no
  cap chain to gate a `Cap<KeyMgr, Import>` yet. NARF provides a
  `BootKeyStore` singleton populated by `boot/` from a
  measured-boot-rooted blob. The store exposes `import_root` exactly
  once during `crypto::init`; after that call returns, the store is
  irrevocably sealed (memory zeroed, function pointer redirected to
  a trap stub). The root key is then accessible only via the normal
  cap path. This closes the ambient-key gap during early boot.
- **Hardware RNG core** (`narf_crypto::hwrng`, Linux
  `drivers/char/hw_random/core.c`). Device sources (virtio-rng, TPM,
  SMCCC TRNG, SoC RNG blocks, CCP, module-provided `narf_hwrng_*`
  sources) register with a quality (entropy bits per 1024 output bits;
  0 means the default, 1024):

  ```rust
  pub trait HwRng: Send + Sync { /* read(buf, wait), read_sleeping, killable, init, cleanup */ }
  // `rng` is shared memory (`narf_lib::sync::shared_arc`).
  pub fn register(name: &str, quality: u16, rng: Arc<dyn HwRng>) -> Result<(), HwRngError>;
  pub fn unregister(name: &str) -> bool;
  pub trait Interrupt: Send { /* pending, sleep, killed: the reader's signals */ }
  pub async fn read_sleeping(buf: &mut [u8], wait: bool,                 // /dev/hwrng
      interrupt: &mut dyn Interrupt) -> Result<usize, HwRngError>;
  pub fn read(buf: &mut [u8], wait: bool) -> Result<usize, HwRngError>; // synchronous callers
  pub fn store_current(name: &str) -> Result<(), HwRngError>;            // rng_current
  pub fn store_quality(quality: u16) -> Result<(), HwRngError>;          // rng_quality
  pub fn set_entropy_sink(sink: EntropySink);
  pub async fn pm_suspend_prepare();                                     // hwrng_pm_notifier
  pub fn pm_suspend_prepare_sync();                                      // PM_RESTORE_PREPARE
  pub fn pm_post_suspend();
  ```

  One read runs at a time (Linux `reading_mutex`), so a source needs no
  lock against itself; the core calls `HwRng::read_sleeping`, in which a
  source that waits for its device sleeps. A signal of a `/dev/hwrng`
  reader, or the freezer, ends its read between two chunks and while it
  waits for its turn: with the bytes it has, or, with none, so that the
  call runs again (`-ERESTARTSYS`, Linux `rng_dev_read`). A source whose
  device raises an interrupt when it has data (virtio-rng) is `killable`: its
  read sleeps for as long as the device takes, and SIGKILL, the freezer or a
  stop of the feeder ends that, but no other signal (Linux
  `wait_for_completion_killable`). Any other source does a bounded wait.
  `unregister` returns once no read of the source is in flight and its
  `cleanup` has run (Linux `hwrng_unregister`, `cleanup_done`); it is called
  from process context.

  The best-quality source is current unless the user chose one. A
  feeder task moves the current source's output into the kernel pool
  with `bytes × quality / 1024` bits of credit (Linux `hwrng_fillfn`),
  on a reseed interval that lengthens with uptime. A suspend or
  hibernation stops the feeder before the tasks are frozen, waits for its
  read in flight, but not for that of a `/dev/hwrng` reader, and lets it run again after they are thawed; a boot that
  restores an image does the same around the restore (Linux
  `hwrng_pm_notifier`). The pool records a
  pool seeded this way as the `HwRng` seed class (`filesystem/` spec),
  never as architectural entropy.
- **Crypto API RNGs.** `stdrng` resolves to the SP 800-90A DRBGs
  (`api::drbg`: Linux's 18 `drbg_{pr,nopr}_{ctr_aes*,sha*,hmac_sha*}`
  drivers and priorities, CAVP-tested); `jitterentropy_rng`
  (`api::jent`, SP 800-90B jitter collector with its power-up, RCT
  and APT tests) is the DRBG's seed source where Linux uses it.

### 3.3 Keys as capabilities

```rust
pub struct Key<Alg>;                          // opaque; secret lives in DomainId::KEYS
pub type Cap_Sign      = Cap<Key<Ed25519>, Sign>;
pub type Cap_Decrypt   = Cap<Key<AesGcm256>, Decrypt>;
pub type Cap_KdfMaster = Cap<Key<Generic>, Derive>;

pub fn import(material: Zeroizing<Vec<u8>>, kind: KeyKind, cap: &Cap<KeyMgr, Import>) -> Cap<Key<_>, _>;
pub fn generate(kind: KeyKind, rng: &Rng, cap: &Cap<KeyMgr, Generate>) -> Cap<Key<_>, _>;
pub fn derive(parent: Cap<Key<_>, Derive>, salt: &[u8], info: &[u8]) -> Cap<Key<_>, _>;
pub fn revoke(k: Cap<Key<_>, _>);             // scrubs + destroys all derivatives
```

Invariants on `Cap<Key, _>`:

- The raw key bytes are **never** visible outside `DomainId::KEYS`.
  Only the cryptographic *operation* crosses domain boundaries.
- Key derivation uses HKDF (or algorithm-appropriate KDF); the child
  cap's rights are a subset of the parent's.
- Dropping the last cap derived from a key zeroises the key storage.
- `Zeroizing<T>` (RustCrypto idiom) wraps any caller-provided material.

### 3.4 Constant-time discipline

- Declared constant-time primitives are tagged with a doc attribute
  and a companion Kani/bench test (see §5 and `verification/`).
- Secret-dependent branches and indices forbidden inside primitive
  implementations; `#[deny(clippy::indexing_slicing)]` on crypto crates.
- `subtle` crate used for constant-time comparisons
  (`CtOption`, `Choice`).
- Primitives whose constant-time status depends on a HW instruction
  (AES-NI, `vaesenc`, PMULL on aarch64) detect the feature at init and
  fall back to software that is *also* constant-time. No silent
  downgrade to a variable-time path.

### 3.5 Hardware acceleration

```rust
pub fn hwaccel_status() -> HwAccelReport;     // what we're actually using
```

| Feature                    | x86_64 path                                  | aarch64 path                                   |
| -------------------------- | -------------------------------------------- | ---------------------------------------------- |
| AES modes + AEAD           | AES-NI + PCLMULQDQ; VAES + VPCLMULQDQ (AVX2, AVX-512) | ARMv8 AES + PMULL; without CE, bit-sliced NEON (parallel modes) and `TBL` S-box NEON (serial modes, MACs, single blocks), GHASH on the 8-bit `PMULL` |
| SHA-1 / SHA-2              | SHA-NI; AVX2 / SSSE3 fallbacks               | ARMv8 SHA-1 / SHA-2 / SHA-512 extensions; without them, SHA-256 with a NEON schedule and scalar SHA-256 / SHA-512 |
| SHA-3 / SHAKE              | portable; four-way AVX2 / AVX-512VL Keccak for `sha3x4` | ARMv8.2 SHA-3 extension (`EOR3`, `RAX1`, …); two-way NEON or SHA-3 Keccak for `sha3x4` |
| ML-KEM / ML-DSA transforms | AVX2 NTT, inverse NTT, products              | NEON NTT, inverse NTT, products                |
| ChaCha20 / Poly1305        | SSSE3 / AVX2 / AVX-512 (ChaCha20); radix-2^64 scalar, AVX / AVX2 / AVX-512F radix-2^26 (Poly1305, runs of 288 bytes and more) | NEON                                          |
| CRC32C / CRC32 / CRC-T10DIF / CRC64 | SSE4.2 `crc32`; PCLMULQDQ / VPCLMULQDQ (`ymm`, `zmm`) folding | CRC32 instructions; PMULL folding (PMULL-8 for CRC-T10DIF without PMULL-64) |
| RNG                        | `RDSEED`                                     | `RNDR` / `RNDRRS` (ARMv8.5)                   |

The CRC-T10DIF and CRC64 library functions (Linux `crc_t10dif_update`,
`crc64_be`, `crc64_nvme`; Linux v7.3 has no crypto-API names for them)
fold on PCLMULQDQ / VPCLMULQDQ on x86 and fall back to `narf_lib`, whose
own versions carry the portable tables and the arm64 PMULL folds:

```rust
// narf_crypto::crc (feature "kernel")
pub fn crc_t10dif_update(crc: u16, data: &[u8]) -> u16; // poly 0x8BB7, MSB-first, raw
pub fn crc_t10dif(data: &[u8]) -> u16;                  // crc_t10dif_update(0, data)
pub fn crc64_be(crc: u64, data: &[u8]) -> u64;          // ECMA-182, MSB-first, raw
pub fn crc64_nvme(crc: u64, data: &[u8]) -> u64;        // reflected, inverted in and out
```

The x86 CRC drivers are `crc32-pclmul`, `crc32-vpclmul`,
`crc32-vpclmul-avx512`, `crc32c-intel`, `crc32c-pclmul`,
`crc32c-vpclmul` and `crc32c-vpclmul-avx512` (`zmm` folds from 512
bytes, SSE4.2 below, ranked under the `ymm` driver on CPUs Linux marks
`X86_FEATURE_PREFER_YMM`).

HW accel is capability-gated via `Cap<HwCrypto, Use>`. Absence of a
given accelerator never silently changes the algorithm exposed — only
the implementation underneath.

The mechanism is the by-name algorithm registry in `narf_crypto::api`
(the Linux crypto API's shape):

```rust
// What `imp` holds is shared memory (`narf_lib::sync::shared_arc`).
pub fn register(info: AlgInfo, imp: Imp) -> Result<(), CryptoError>;
pub fn unregister(driver: &str) -> bool;
pub fn alloc_hash(name: &str) -> Result<HashTfm, CryptoError>;      // "sha256", "hmac(sha256)", "cmac(aes)"
pub fn alloc_skcipher(name: &str) -> Result<SkcipherTfm, CryptoError>; // "cbc(aes)", "ctr(aes)", "xts(aes)"
pub fn alloc_aead(name: &str) -> Result<AeadTfm, CryptoError>;      // "gcm(aes)", "rfc7539(chacha20,poly1305)"
pub fn alloc_aead_sync(name: &str) -> Result<AeadTfm, CryptoError>; // offload engines masked (CRYPTO_ALG_ASYNC)
pub fn alloc_sig(name: &str) -> Result<SigTfm, CryptoError>;        // "ed25519", "ecdsa-nist-p256", ML-DSA, SLH-DSA
pub fn alloc_kpp(name: &str) -> Result<KppTfm, CryptoError>;        // "ecdh-nist-p256", "curve25519"
pub fn alloc_akcipher(name: &str) -> Result<AkcipherTfm, CryptoError>; // "rsa"
pub fn alloc_rng(name: &str) -> Result<RngTfm, CryptoError>;        // "stdrng" (SP 800-90A DRBG)
pub fn alloc_kem(name: &str) -> Result<KemTfm, CryptoError>;        // ML-KEM and hybrids (NARF type)
pub fn alloc_cipher(name: &str) -> Result<CipherTfm, CryptoError>;  // "aes", "des", "des3_ede", "cipher_null"
pub fn fuzz_driver(driver: &str, iters: usize) -> Result<bool, CryptoError>;
pub fn list() -> Vec<AlgRecord>;                                    // /proc/crypto
```

A `HashTfm` digests a whole message (`digest`), or gives the running state
of one fed in pieces (`crypto_ahash_init`, `_update`, `_final`; a clone is
`_export` and `_import`):

```rust
impl HashTfm {
    pub fn stream(&self) -> Result<HashStream, CryptoError>;   // NoKey as digest()
}
impl HashStream {                              // Clone; wiped on drop
    pub fn update(&mut self, data: &[u8]);
    pub fn finish(&self) -> Vec<u8>;           // equals digest() of it all
}
```

Every hash and MAC that can be registered has a stream. It runs the library
code of the hash, and for `cmac`, `xcbc` and `cbcmac` the best cipher of the
name inside, whichever driver the handle selected. A new hash name gets its
vectors in `testmgr` and its stream in `stream.rs` together.

Each `alloc_*` has an `alloc_*_driver(driver)` twin that names one
implementation. The kinds follow Linux's types (`ahash`, `skcipher`,
`aead`, `sig`, `kpp`, `akcipher`, `rng`, `cipher`); `kem` is NARF's own,
since Linux has no key-encapsulation type. `Kind::Cipher` is the
single-block cipher (Linux `crypto_cipher`), synchronous, that the mode
templates build on:

```rust
pub trait CipherImpl: Send + Sync {
    fn expand(&self, key: &[u8]) -> Result<Box<dyn CipherKey>, CryptoError>;
}
pub trait CipherKey: Send + Sync {             // the schedule, zeroed on drop
    fn encrypt(&self, blocks: &mut [u8]);      // each whole block, in place
    fn decrypt(&self, blocks: &mut [u8]);
}
impl CipherTfm {
    pub fn setkey(&mut self, key: &[u8]) -> Result<(), CryptoError>;
    pub fn block_size(&self) -> usize;
    pub fn encrypt_blocks(&self, blocks: &mut [u8]) -> Result<(), CryptoError>;
    pub fn decrypt_blocks(&self, blocks: &mut [u8]) -> Result<(), CryptoError>;
}
```

The ciphers are `aes` (`aes-generic`, `aes-aesni`, `aes-ce`), `des`,
`des3_ede` and `cipher_null` (identity, 1-byte blocks, key length 0);
the null hash `digest_null` (empty digest, any key; Linux
`crypto/crypto_null.c`) is registered beside them. A cipher or
skcipher whose only key length is 0 needs no `setkey`. Signature requests carry a context
string and explicit randomness (FIPS 204 / 205), KEM requests their
seed and encapsulation randomness, so self-tests can pin outputs; the
handles supply fresh kernel entropy for ordinary callers.

- Each implementation carries an algorithm name, a unique driver name
  and a priority: the portable set at 100 (`*-generic`, registered on
  first use), offload engines at 300, CPU-instruction paths at 400.
  Lookups return the highest-priority implementation that passed.
- Every registration first runs that algorithm's known-answer vectors
  (`api::testmgr`). A failing implementation is kept, marked failed and
  never selected; a name with no vectors cannot be registered.
- Requests return futures that own their buffers, so an engine can
  complete from its interrupt; `*_sync` helpers poll to completion.
- `hmac(<hash>)` is instantiated over the best registered hash on
  first lookup, then self-tested like any other registration.
- The block-cipher mode templates (`api::templates_sym`) are
  instantiated the same way, composed as Linux 7.3 composes them:
  `ecb`, `cbc`, `ctr`, `xctr`, `cmac`, `xcbc` and `cbcmac` over a cipher;
  `cts(<cbc skcipher>)`; `xts(...)` and `lrw(...)` over an `ecb(...)`
  skcipher (an argument that is not one is retried as `ecb(<arg>)`;
  XTS takes its tweak cipher by the cipher's name);
  `essiv(<skcipher>,<unkeyed hash>)`; `gcm(X)` = `gcm_base(ctr(X),ghash)`
  and `ccm(X)` = `ccm_base(ctr(X),cbcmac(X))`; `rfc4106` / `rfc4543`
  over a 12-byte-IV AEAD and `rfc4309` over a 16-byte-IV one. An
  instance is named `tmpl(<inner names>)`, has the driver name
  `tmpl(<inner drivers>)` (`gcm_base(...)` / `ccm_base(...)` for GCM and
  CCM) and its inner's priority (the mean of the two for `gcm_base` /
  `ccm_base`); a lookup by name or by driver name is satisfied only by
  an instance carrying that name, as Linux's larval is. A name a driver
  implements resolves to that driver, since templates are consulted only
  on a miss. An instance whose name has no known-answer vectors is not
  registered (the self-test gate applies to instances too), so the
  vector set lists the names served only by templates (`cbc(des)`,
  `ctr(des3_ede)`, `lrw(aes)`, `cmac(des3_ede)`, `ecb(cipher_null)`, …).
- Template instances record the entries they were built on (Linux's
  spawns). A registration that passes retires the instances built on
  any other implementation of its name and kind whose priority is not
  above its own (`crypto_alg_finish_registration`); `unregister`
  removes the instances built on the driver, and those built on them
  (`crypto_remove_spawns`); `user::set_priority` does the same for the
  entry it replaces. Handles already allocated keep working; the next
  lookup builds over the current best. A driver's own registration
  whose driver name looks like an instance is never removed this way.
- The network templates (`api::templates_net`) are instantiated the
  same way: `authenc(<hmac>,<skcipher>)` and `authencesn(...)` (keyed
  with the `crypto_authenc_extractkeys` blob, `authenc_key_blob` /
  `authenc_extract_keys`; tags 1..digest), `rfc3686(<ctr>)`,
  `rfc7539esp(chacha20,poly1305)`, and the IV generators
  `seqiv(<aead>)` / `echainiv(<authenc over cbc>)`. For the ESP AEADs
  the request AAD is the ESP header without the IV; the IV generators
  take the sequence number as the request IV and return
  `IV ‖ ciphertext ‖ tag`. An AEAD that declares no key lengths takes an
  encoded key its implementation validates.
- `alloc_aead_sync` returns the best tested implementation that is not
  an offload engine, for callers that run a request to completion where
  they stand (MACsec's datapath; Linux masks `CRYPTO_ALG_ASYNC`).
- A hash whose `AlgInfo::key_sizes` contains 0 takes an optional key
  (Linux `CRYPTO_ALG_OPTIONAL_KEY`: `blake2b-*`, `blake2s-*`, `crc32`,
  `crc32c`): without `setkey` it digests unkeyed instead of failing with
  `NoKey`.
- An implementation registered above the generic priority must also
  agree with the generic implementation of its algorithm on pseudorandom
  keys, IVs, AAD and lengths (`testmgr::fuzz`, Linux's
  `CONFIG_CRYPTO_SELFTESTS_FULL` comparison). Lengths are drawn to land
  on the block strides the SIMD loops branch on. For `hmac(<hash>)`,
  which the generic set does not register, the reference is the
  template over the generic `<hash>` (Linux's `hmac-<hash>-lib`); for a
  mode template name no generic driver implements (`lrw(aes)`), the
  template over the generic set.
- CPU implementations live in `crypto/src/arch/{x86_64,aarch64}` and are
  registered after the generic set, under Linux's driver names
  (`gcm-aes-aesni`, `sha256-ce`, …). Where Linux v7.3 dispatches inside
  `lib/crypto` behind one `*-lib` driver, x86 registers each
  instruction-set variant under the name Linux used before
  (`sha256-ni`, `sha512-avx2`, `blake2s-256-ssse3`, `chacha20-avx2`,
  `crc32c-intel`, `crc32-pclmul`, `nhpoly1305-avx2`, `curve25519-x86`),
  ranked within the CPU band, so each is tested and reachable by driver
  name. aarch64 does the same for its NEON fallbacks (`ghash-neon`,
  `*-aes-neon`, `sha256-arm64-neon`, `sha256-arm64`, `sha512-arm64`), and names GCM without FEAT_PMULL as Linux v7.3's
  template instance (`gcm_base(ctr-aes-neonbs,ghash-lib)`). The `*-generic` drivers call only portable code (never a
  library function with a CPU fast path), so the fuzz compares two
  independent implementations. The plain library functions
  (`gcm`, `aes_ctr`, `sha256`, …) dispatch to the same code, as Linux's
  `lib/crypto` arch dispatch does.
- x86 vector code runs only inside `simd::section` (legacy SSE) or
  `simd::section_wide` (VEX/EVEX, via `narf_arch::x86_64::kernel_fpu`):
  the kernel is soft-float and the register file belongs to user tasks.
  aarch64 needs no section — exception entry saves the FP/SIMD file.
- The post-quantum schemes use vector code below their own boundaries,
  not through the registry: ML-KEM's `ntt` / `invntt` / `basemul_acc`
  and ML-DSA's `ntt` / `invntt_tomont` / `pointwise_montgomery` reach
  `arch::pq`, which checks the vector code against the portable
  functions before first use and falls back to them whenever the vector
  unit is unusable or `simd::force_portable_for_test` is on. Outputs are
  bit-identical either way. Matrix and vector sampling reads four
  SHAKE streams at once through `sha3x4`:

  ```rust
  pub struct Shake128x4; pub struct Shake256x4;   // new([&[u8]; 4]), squeeze([&mut [u8]; 4])
  pub fn shake128x4(inputs: [&[u8]; 4], out: [&mut [u8]; 4]);
  pub fn shake256x4(inputs: [&[u8]; 4], out: [&mut [u8]; 4]);
  pub fn keccak_f1600_x4(s: &mut State4);       // best checked back end
  ```
- `hwaccel_status()` reports the CPU features probed by `accel` and the
  `(algorithm, driver)` pairs currently selected above the generic set.
- Offload drivers queue requests per device the way Linux's CCP does:
  idle engine queues are taken round-robin, then up to 100 requests
  wait for one, then requests that may backlog are accepted with
  `-EBUSY` and the rest refused with `-ENOSPC`.
- Loadable modules provide algorithms and hwrng sources through the
  `narf_crypto_*` / `narf_hwrng_*` exports (`modules/src/kabi_crypto.rs`;
  synchronous callback). ABI version 1 (`AlgDesc`) covers hash,
  skcipher and AEAD kinds. Version 2 (`AlgDescV2`, the same fields plus
  `flags`) adds kpp (`OP_PUBLIC_KEY`, `OP_SHARED_SECRET`) and akcipher
  (`OP_ENCRYPT` under the DER public key, `OP_DECRYPT` under the
  private key) and `FLAG_NEED_FALLBACK`: a callback answering
  `ENOTSUPP` (-524) has that request run on the best self-tested CPU
  implementation of the same name (Linux `CRYPTO_ALG_NEED_FALLBACK`).
  Version-1 modules keep working unchanged. A module kpp is accepted
  only for `ecdh-nist-p256`, `ecdh-nist-p384` and `curve25519`; the
  kernel checks the secret (`1 <= d < n`, non-zero) and the peer value
  (on the curve) before the module sees them, and refuses an all-zero
  X25519 result, as the generic implementations do. A module akcipher
  declares its largest output (at most 1024 bytes); the API sees its
  output size as key-dependent. The self-test of a module algorithm
  runs from a kernel task after the module is Live. The record layouts
  live in `modules/src/kabi_crypto_abi.rs`, which module source
  compiles too. The AMD CCP builds as such a module (`ccp.ko`,
  `drivers/crypto/ccp`, feature `module`): the built-in driver's
  algorithms at the same names and priority, its TRNG and its memcpy
  channel, over a no-alloc synchronous engine.
- A lookup by name resolves in this order: a registered algorithm or
  driver name; an `hmac(...)` instance; a generic implementation
  registered on demand (`generic::on_demand`, the analogue of Linux's
  `crypto_larval_lookup` module load: SLH-DSA, whose self-tests are
  slow, registers on the first lookup of its name rather than at
  boot); a template instance (`templates_net`, the block-cipher mode
  templates, the asymmetric templates below). `alloc_*_driver` with a
  template driver name (`hmac(md5-generic)`, `cbc(des-generic)`)
  instantiates it too.
  Otherwise `NotFound`.
- Asymmetric algorithms follow Linux 7.3's names and encodings
  (`api::asym`): `rsa` (DER `RSAPublicKey` / `RSAPrivateKey`, 512 to
  4096-bit moduli, CRT with a fault check, constant-time Montgomery
  exponentiation and blinding); `pkcs1pad(rsa)` (encrypt / decrypt);
  `pkcs1(rsa,<hash>)` signatures; `ecdsa-nist-p256` / `-p384` / `-p521`
  over raw `r ‖ s`, with any digest length (FIPS 186-5 `bits2int`);
  `ecdh-nist-p256` / `-p384`; and the encoding templates
  `x962(ecdsa-nist-p*)` (DER `Ecdsa-Sig-Value`, decoded strictly) and
  `p1363(ecdsa-nist-p*)`. A template instance takes its inner
  algorithm's priority, is named `tmpl(<inner driver>)`, and goes away
  with its inner algorithm. ECDSA signing is behind the `ecdsa-sign`
  feature (RFC 6979 nonces).
- Disk encryption submits a run of data units in one request:

  ```rust
  impl SkcipherTfm {
      pub fn crypt_units_sync(&self, encrypt: bool, data: &mut [u8], unit: usize,
                              ivs: &[u8]) -> Result<(), CryptoError>;
  }
  ```

  Unit `i` is `data[i * unit..]` under the IV at `ivs[i * iv_size..]`.
  Implementations with a multi-unit path (`SkcipherImpl::crypt_units`:
  the generic modes and XTS, the AES-NI / VAES ECB, CBC and XTS
  drivers, the `ecb` / `cbc` / `ctr` / `xctr` template instances)
  process the run in one call; others get one request per
  unit. Registration checks that the multi-unit path matches single
  requests.
- The user-space interfaces (`AF_ALG`, `NETLINK_CRYPTO`; `userspace/`
  and `net/` specs) reach the registry through `api::user`:
  `registered()` (with live user counts, which `/proc/crypto`'s
  `refcnt` reports), `registered_behind(&RegisteredPlace)` for a listing
  that is made in pieces, `instantiate(name, kind)` for template instances,
  `set_priority`, `unregister_unused`, and `alloc_*_user` handles that
  can be duplicated (`accept(2)` on a hash socket clones its state).
- Host builds of the crate (its unit tests, and other crates' host
  tests that link it with `kernel`) enter no kernel boundary in
  `simd::section`: the kernel path is compiled for `target_os = "none"`
  only. In host unit tests `force_portable_for_test` is per thread,
  so tests running in parallel do not switch each other's back ends.
- `/proc/crypto` is `list()`.
- The parity ledger against Linux's hardware crypto is
  `crypto/research/linux-hw-crypto-gaps.tsv`.

### 3.6 SecureRing — authenticated IPC channel

Implemented in `crypto/src/secure_ring/` (`kernel` feature). Protocol
version 1; module docs carry the byte layouts.

```rust
pub struct SecureRingKey;                                  // KeyAlg::SecureRing (0x40), PQ_SECURE
pub type KeyCap = Cap<Key<SecureRingKey>, Invoke>;

pub enum Frame { Hello(Vec<u8>), Inline(InlineRecord), Bulk(BulkRecord) }  // impl Retag
pub struct RingEnd<const N: usize> { /* Producer<Frame, N>, Consumer<Frame, N> */ }
pub fn ring_pair<const N: usize>() -> (RingEnd<N>, RingEnd<N>);

pub enum Kem { XWing, X25519MlKem768 }                     // crypto API "xwing" / "x25519-mlkem768"
pub enum Aead { ChaCha20Poly1305, Aes256Gcm }               // "rfc7539(chacha20,poly1305)" / "gcm(aes)"
pub enum SigAlg { Ed25519, MlDsa65 }                        // "ed25519" / "mldsa65", 32-byte seeds
pub struct Config { kems, aeads, rekey_after: u64, max_auth_failures: u32 }
pub struct LocalIdentity;   // signing seeds (Zeroizing); add / generate / public
pub struct PeerIdentity;    // pinned public keys; pin

impl<const N: usize> Handshake<N> {
    pub fn initiate(end: RingEnd<N>, cap: KeyCap, local: &LocalIdentity,
                    peer: &PeerIdentity, cfg: &Config) -> Result<Self, Error>;
    pub fn respond(/* same */) -> Result<Self, Error>;
    pub fn poll(&mut self) -> Result<Progress, Error>;          // non-blocking step
    pub async fn complete(self) -> Result<SecureRing<N>, Error>;
    pub fn into_ring(self) -> Result<SecureRing<N>, Error>;      // after Established
}
impl<const N: usize> SecureRing<N> {
    pub fn co_trusted_pair(cap: &KeyCap, measurement: &[u8; 32], cfg: &Config)
        -> Result<(Self, Self), Error>;
    pub fn from_direct_key(end: RingEnd<N>, cap: KeyCap, role: Role,
                           direct_key: &[u8; 32], measurement: &[u8; 32],
                           cfg: &Config) -> Result<Self, Error>;
    pub fn try_send(&mut self, msg: &[u8]) -> Result<(), Error>;  // Error::Full on a full ring
    pub async fn send(&mut self, msg: &[u8]) -> Result<(), Error>;    // waits on the ring's waker
    pub fn try_recv(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, Error>;
    pub async fn recv(&mut self) -> Result<Zeroizing<Vec<u8>>, Error>;
    pub fn close(&mut self) -> Result<(), Error>;
}
```

Transport: two Narf-Rings of `Frame`, one per direction, used
unchanged (release/acquire indices, waker back-pressure, `Result` on
receive; `Frame` implements `Retag`, a no-op today because no frame
carries a cross-domain pointer).

**Handshake** (unless co-trusted). The initiator sends `Hello`
(version, KEM id, offered AEADs, 32-byte nonce, a fresh ephemeral
encapsulation key); the responder picks the first AEAD of its own list
the initiator offered, encapsulates and answers `Reply` (version, KEM,
AEAD, nonce, ciphertext), then sends `Auth ‖ Finished` under its
handshake keys; the initiator verifies and answers with its own `Auth
‖ Finished`. `Auth` carries one signature per identity key of the
sender over `"NARF SecureRing v1 " ‖ "initiator auth"|"responder
auth" ‖ 0 ‖ alg ‖ SHA-256(public key) ‖ SHA-256(transcript so far)`;
the receiver requires exactly one valid signature from each key it
pinned for the peer and no other. Mutual authentication is Ed25519,
ML-DSA-65, or both (hybrid identities: both must verify). `Finished`
is HMAC-SHA-256 over the transcript hash under a finished key.

KEM choice: **X-Wing** (draft-connolly-cfrg-xwing-kem: ML-KEM-768 +
X25519, SHA3-256 combiner over both shared secrets and the X25519
ciphertext and public key) is the default; `X25519MLKEM768` (the TLS
group's KEM, `ss_M ‖ ss_X`) is the alternative. X-Wing is preferred
because it is a stand-alone IND-CCA KEM whose combiner binds the
classical ciphertext itself, so the channel's security does not depend
on its own transcript binding the way the TLS group's concatenation
depends on TLS's; it is the CFRG's general-purpose hybrid; and its
decapsulation key is a 32-byte seed. `Config::default()` lists X-Wing
then X25519MLKEM768 and the initiator uses the first one the crypto
API provides, so a build without X-Wing (the FIPS policy approves only
X25519MLKEM768) still handshakes; the KEM id is in the signed
transcript, so it cannot be downgraded in flight. Either keeps the
channel confidential if ML-KEM-768 or X25519 holds (§9.4).

**Key schedule** (HKDF-SHA-256, TLS 1.3-style `Expand-Label` with the
label prefix `"nsr1 "`): `hs = Extract("NARF SecureRing v1", ss)`;
`i hs` / `r hs` secrets from `hs` over `H(Hello ‖ Reply)`; `master =
Extract(Expand-Label(hs, "derived", ""), 0^32)`; `i ap` / `r ap`
traffic secrets from `master` over the full transcript hash;
`"finished"`, `"key"`, `"iv"` and `"upd"` (next epoch) expansions.
Co-trusted peers (same kernel image and TCB) skip the handshake: `prk
= Extract(measurement, direct_key)`, traffic secrets `"i direct"` /
`"r direct"`; the measured-boot digest as salt keeps endpoints of
different images apart.

**Records.** Header `(content type, direction, epoch u32, sequence
u64, length u32)` travels in clear and is the AEAD's AAD (with a
`"NSR1"` prefix). Nonce = per-direction IV ⊕ (direction bit ‖ 31-bit
epoch ‖ 64-bit sequence), so the two directions and all epochs use
disjoint nonces under any key. Receive side: a 128-record sliding
window (RFC 4303 style) rejects duplicates and records older than the
window; the window commits only after the tag verifies. Rekey: after
`Config::rekey_after` records (default 2^24, under RFC 8446 §5.5's
AES-GCM limit) the sender ratchets to `Expand-Label(secret, "upd")`
and epoch + 1; the receiver follows only when a record of epoch + 1
authenticates, and rejects any other epoch. Epoch 2^31 − 1 exhausted
fails with `Error::Exhausted` (the peers must re-handshake). Wrong
direction, epoch or replay are errors returned to the caller; more than
`max_auth_failures` authentication failures poison the channel.

**Inline vs large payloads.** Payloads up to `INLINE_MAX` (192 bytes)
are sealed inline in the slot (`InlineRecord`, fixed-size body). Larger
payloads (up to 16 MiB) are sealed into a separate buffer; the slot
carries the header and the 16-byte tag (`BulkRecord`). Within one
domain the buffer is an owned heap allocation moved through the ring.
Across domains it becomes a `Cap<SharedRegion, Read>` plus length in
place of the `Vec`: the sender seals into the region before publishing
the slot, revokes its own write right, and the receiver retags the
region pointer in `Retag::retag` (aarch64) and opens from it; the tag
and header in the slot authenticate the region's contents, so a peer
that keeps write access can only cause an `Auth` failure. That
cross-domain form needs the ipc §8.2 bulk-message path and is not
implemented yet; today `SecureRing` endpoints live in one domain.

**Keys.** Each endpoint holds a `KeyCap`; every operation calls
`Cap::invoke`, so revoking the key object stops the channel and wipes
its keys at the next operation (`Error::KeyRevoked`). The shared
secret, handshake and traffic secrets, IVs, AEAD keys (`setkey` with
zeros on wipe) and identity seeds live in `Zeroizing` storage; close,
failure, revocation and drop wipe them, and the handshake drops its
secrets once the traffic secrets exist.

Use cases: cross-trust-boundary userspace ↔ kernel channels, audited
tracing streams, cross-machine Narf-Rings (post-Stage-4, over a
transport that carries `Frame`s).

### 3.7 Attestation / measured boot (Stage 4 outline)

```rust
pub fn measure(blob: &[u8]) -> Measurement;   // Hash(kind, blob)
pub fn extend_pcr(pcr: PcrIndex, m: &Measurement, cap: &Cap<Tpm, Extend>);
pub fn quote(nonce: &[u8], cap: &Cap<Tpm, Quote>) -> AttestationQuote;
```

- Measurements over boot artefacts (bootloader, kernel image, driver
  manifests) form a measured-boot log.
- TPM-backed when the platform has one; software attestation as
  fallback (with lower assurance clearly marked).
- Driver manifests signed (§4) *and* measured; verification + extend
  are bundled.

## 4. Signed driver manifests and AI-agent signing

- Every driver manifest (`drivers/`) carries an Ed25519 signature
  over its canonicalised contents. `drivers/` calls
  `crypto::verify_manifest(m, trust_roots)` at load time.
- Release signing (`process/` §11): Ed25519 by maintainer-held keys.
  AI agents may not hold release-signing keys.
- AI-agent commit signing (`process/` §6): agent account signs with
  an agent-scoped key issued by the project root; rotation every 90
  days. The agent's signature does not substitute for human review;
  it only proves which agent produced the commit.

## 5. Invariants & safety properties

- **No secret leaves `DomainId::KEYS`.** The key material domain is
  reserved by `memory/` and accessible only to code holding
  `Cap<KeyMgr, _>`. Cryptographic operations are invoked *into* the
  domain; inputs/outputs cross the boundary, keys do not.
- **Zeroisation on drop is mandatory.** Any `Key<_>` storage uses the
  `zeroize` crate's `Zeroizing` wrapper; `Drop` verifies.
- **Constant-time primitives are tagged and tested.** A declared
  constant-time primitive has a companion test in `verification/`.
- **RNG never returns under entropy starvation.** If the DRBG cannot
  reseed (SP 800-90B health check failure), `rng_fill` blocks or
  returns `Err(EntropyStarvation)` per the caller's cap; it does not
  fall back to a lower-quality source silently.
- **Algorithm agility is a crate-level change, not an ABI break.**
  Cap types are generic over `Alg`; swapping Ed25519 for a
  post-quantum signature is a type-substitution at the call site.
- **No ambient key access.** Every cryptographic operation passes an
  explicit `Cap<Key, R>`. No "get the system signing key" static path
  anywhere.

## 6. Architecture notes

### x86_64
- Entropy: `RDSEED` (preferred, DRBG-grade), `RDRAND` (conditioned
  output only).
- AES: AES-NI + VAES where available; PCLMULQDQ / VPCLMULQDQ for GCM.
- SHA: SHA-NI.
- Permutation extensions (for ChaCha20 etc.): AVX-512 F/VL where available.

### aarch64
- Entropy: `RNDR` / `RNDRRS` (ARMv8.5+); jitter DRBG fallback.
- AES: ARMv8 AES (`AESE`, `AESD`, `AESMC`, `AESIMC`); without it,
  bit-sliced NEON and `TBL`/`TBX` S-box NEON.
- SHA: ARMv8 SHA-2 extension; without it, SHA-256 with the message
  schedule on NEON, and SHA-256 / SHA-512 on the integer unit.
- GHASH: `PMULL`; without FEAT_PMULL, the 8-bit `PMULL` of baseline
  AdvSIMD.

All HW-accel paths are probed at init via `arch/` feature-detect.

## 7. Dependencies

- **Consumes:** `memory/` (reserved KEYS domain, secure allocator),
  `capabilities/` (typed `Cap<Key, R>`), `arch/` (entropy + accel
  primitives), `tracing/` (health-test / reseed events), `ipc/`
  (for `SecureRing` wrapping).
- **Provides to:**
  - `process/` — commit/release/agent signing; audit-trail signatures.
  - `drivers/` — manifest signature verification.
  - `boot/` — measured-boot hash chain (Stage 4).
  - `userspace/` — cap-gated crypto handles for user programs.
  - `ipc/` — `SecureRing` variant.
  - `tracing/` — optional signed trace streams for audit-grade records.
  - `security-model/` — primitive assumptions + threat boundary doc.

## 8. Stage assignment

| Stage | Lands                                                       |
| ----- | ----------------------------------------------------------- |
| 1     | Design sketch: `Cap<Key, R>` types, RNG/DRBG interface, entropy plumbing. Only primitive to land as usable code: SHA-256 + BLAKE3 (for build reproducibility + measurement prep). |
| 2     | AEAD (AES-GCM + ChaCha20-Poly1305), HMAC, Ed25519 verify, KDF (HKDF). Driver-manifest signature verification gates driver load. |
| 3     | Ed25519 sign, full key-mgmt cap surface, `SecureRing`, per-task RNGs. |
| 4     | Measured-boot / TPM integration, post-quantum algorithm plan, FIPS-mode decision. |

## 9. Resolved decisions

### 9.1 In-kernel vs userspace crypto split (resolved)

**Decision:** **primitives in-kernel; key policy in
userspace daemon**.

In-kernel (under `DomainId::KEYS`):
- AEAD encrypt/decrypt for `SecureRing` (hot path).
- HMAC / signature verify for module-load checks (hot path).
- TLS-record encrypt/decrypt if a network driver wants
  per-connection offload (hot path).

In userspace:
- Key generation (rare; crypto daemon).
- Certificate validation chain (rare; PKI policy daemon).
- Key rotation policy (declarative).

The kernel exposes `Cap<Key, Use>` to drivers; the daemon
exposes `Cap<KeyMgr, Mint>` to operators. Drivers never see
key bytes; operations on `Cap<Key, Use>` apply the key inside
`DomainId::KEYS` and return ciphertext / signatures only.

### 9.2 RustCrypto adoption (resolved)

**Decision:** **RustCrypto traits as the API baseline**, with
hand-vetted implementations for the primitives the kernel
depends on for security (AES-GCM, ChaCha20-Poly1305, SHA-256,
SHA-3, BLAKE3, Ed25519, X25519, HKDF).

Each adopted crate is pinned by audited commit hash in
`crypto/Cargo.toml`. CI verifies the crates haven't
unilaterally updated against the audit baseline.

For algorithms outside this list (older / experimental),
RustCrypto remains available but unaudited; drivers needing
them mark `requires_unaudited_crypto = true` in their
manifest and the cert chain must explicitly authorise.

**Licensing:** the workspace is GPL-2.0-or-later (matching the
Linux kernel licensing posture so register layouts and driver
references can be borrowed in either direction). Adopted
external crates may be MIT, Apache-2.0, BSD, MPL, or GPL — any
license that's GPLv2-compatible. Crate licenses are reverified
each time the audit baseline is bumped.

#### 9.2.1 Clean-room implementations

In parallel with the RustCrypto wrappers, `crypto/src/` holds
from-scratch implementations of the primitives we need to be
able to ship without an external dependency. Every algorithm
is implemented directly from its public specification — no code
copied, transliterated, or paraphrased from a GPL source — and
the canonical references are linked in-module:

| Algorithm        | Module                       | Authoritative spec                                                    |
|------------------|------------------------------|------------------------------------------------------------------------|
| SHA-256          | `sha256.rs`                  | <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf>          |
| SHA-512          | `sha512.rs`                  | <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf>          |
| ChaCha20         | `chacha20.rs`                | <https://datatracker.ietf.org/doc/html/rfc8439>                        |
| Poly1305         | `poly1305.rs`                | <https://datatracker.ietf.org/doc/html/rfc8439#section-2.5>            |
| ChaCha20-Poly1305 AEAD | `aead.rs`              | <https://datatracker.ietf.org/doc/html/rfc8439#section-2.8>            |
| HKDF-SHA-256     | `hkdf.rs`                    | <https://datatracker.ietf.org/doc/html/rfc5869>                        |
| Curve25519 / Ed25519 field arith. | `curve25519.rs` | <https://datatracker.ietf.org/doc/html/rfc7748>, <https://datatracker.ietf.org/doc/html/rfc8032>, <https://cr.yp.to/ecdh/curve25519-20060209.pdf>, <https://eprint.iacr.org/2008/522.pdf> |
| Ed25519 signing/verify | `ed25519.rs`           | <https://datatracker.ietf.org/doc/html/rfc8032>                        |

Known-answer tests live in `crypto/src/primitive_tests.rs`.
Each test cites its source vector (FIPS 180-4 SHA examples,
RFC 8032 §7.1, RFC 8439 §2.4.2 / §2.5.2 / §2.8.2, RFC 5869
Appendix A.1) so the clean-room provenance can be re-audited
from the test suite alone.

### 9.3 FIPS mode (resolved)

**Decision:** **FIPS-compliance is a Stage 5+ effort**, not
v1.0. Algorithm choice is FIPS-friendly (AES-GCM, SHA-2/3,
ECDSA-P256, ECDH-P256, HMAC) so the eventual FIPS push is a
mechanical exercise — power-on-self-test wrappers,
boundary-defined cryptographic-module spec, validation
submission. None of these changes the API.

For now, the kernel runs in non-FIPS-mode permanently. Build
flag `narf.crypto.fips_strict` is reserved for the future.

### 9.4 Post-quantum from v1.0 (resolved)

**Decision:** **NARF ships PQ algorithms as first-class
primitives at v1.0**, not as a future migration. ML-KEM-768
(FIPS 203) and ML-DSA-65 (FIPS 204) were finalised in August
2024; the spec lifetimes (decades for stored secrets, years
for signed code) make "ship classical, swap later" a
foreseeable mistake.

The default algorithm selections at v1.0:

| Use                       | Classical (legacy peers) | PQ (default for new) | Hybrid (mixed-trust) |
| ------------------------- | ------------------------ | -------------------- | -------------------- |
| Module signature          | Ed25519                  | **ML-DSA-65**        | Ed25519 + ML-DSA-65  |
| KEM (TLS, IPsec, SecureRing handshake) | X25519     | **ML-KEM-768**       | X25519 + ML-KEM-768  |
| Long-term identity        | Ed25519                  | **ML-DSA-87**        | Ed25519 + ML-DSA-87  |
| AEAD (per-record)         | AES-256-GCM / ChaCha20-Poly1305  | unchanged    | n/a (symmetric, PQ-safe with 256-bit keys) |
| Hash                      | SHA-256 / SHA-3-256 / BLAKE3 | unchanged       | n/a (PQ-safe at ≥256-bit output) |

**Hybrid mode** is the recommended default for cross-system
communication during the migration window: combine a
classical primitive with a PQ primitive so the connection is
secure if **either** holds. Both in-tree hybrids pair ML-KEM-768
with X25519:

- **X-Wing** (`"xwing"`, draft-connolly-cfrg-xwing-kem): a
  stand-alone KEM whose SHA3-256 combiner hashes both shared
  secrets with the X25519 ciphertext and public key. The
  `SecureRing` handshake (§3.6; `ipc/spec` §8.4) uses it by
  default because its IND-CCA security does not depend on the
  surrounding protocol binding the classical ciphertext.
- **X25519MLKEM768** (`"x25519-mlkem768"`,
  draft-ietf-tls-ecdhe-mlkem, TLS group 0x11ec): ML-KEM part
  first, shared secret `ss_M ‖ ss_X` fed to the TLS 1.3 key
  schedule, whose transcript hash binds both shares. The TLS
  client (`net/src/tls_client.rs`) offers it first with an
  X25519 share alongside, and handles a HelloRetryRequest to
  either group. `SecureRing` accepts it as its alternative
  KEM.

For module signing, the kernel CA can issue **either** an
Ed25519-only cert (legacy vendor compat) or an ML-DSA cert
(post-quantum) or a dual-signed cert. The loader accepts any;
the security policy declares which it requires (release
builds require at least one PQ signature for code loaded
after Stage 5).

The type-parametric `Cap<Key<Alg>,_>` shape is the same as in
the prior outline:

```rust
pub struct Key<Alg: KeyAlg>;

pub trait KeyAlg: 'static {
    const ID: AlgorithmId;
    type Plaintext;
    type Ciphertext;
    const PQ_SECURE: bool;     // true for ML-KEM, ML-DSA, Hybrid wrappers
}

impl KeyAlg for Ed25519     { const PQ_SECURE: bool = false; ... }
impl KeyAlg for MlDsa65     { const PQ_SECURE: bool = true; ... }
impl KeyAlg for Hybrid<X25519, MlKem768>  { const PQ_SECURE: bool = true; ... }
```

The `PQ_SECURE` flag lets policy code reject PQ-insecure caps
in security-sensitive contexts at compile time.

The `KeyAlg` ids are grouped by family: `0x01..=0x07` classical
(Ed25519, AES-GCM-256, ChaCha20-Poly1305, HKDF, AES-XTS), `0x10..=0x15`
KEMs (ML-KEM-512/768/1024, X25519, X25519MLKEM768, X-Wing),
`0x20..=0x25` ML-DSA-44/65/87 verify and sign, `0x30..` the SLH-DSA
parameter sets, and `0x40` the SecureRing session key (§3.6).

`narf_crypto::pq` is the typed façade over these schemes:

```rust
pub trait Kem: KeyAlgorithm { /* sizes */ }
pub trait PqSecure: Kem {}
pub type Hybrid<C, P> = <(C, P) as HybridOf>::Scheme;   // Hybrid<X25519, MlKem768>
pub fn kem_keypair<A: Kem>(..); pub fn kem_encapsulate<A: Kem>(..); pub fn kem_decapsulate<A: Kem>(..);
pub fn mldsa_generate<P: MlDsaParams>(..); pub fn mldsa_sign<P: MlDsaParams>(..);
pub fn mldsa_sign_deterministic<P: MlDsaParams>(..); pub fn mldsa_verify<P: MlDsaParams>(..);
pub fn slhdsa_sign<A: SlhDsaSet>(..); pub fn slhdsa_verify<A: SlhDsaSet>(..);
pub enum HybridMode { .. }  pub enum PqAlg { .. }
pub const fn fips_mode() -> bool;               // false: no FIPS build yet
pub const fn fips_allowed(alg: PqAlg) -> bool;  // X-Wing is not FIPS-approved; X25519MLKEM768 is
```

Signing and decapsulation take `Cap<Key<..>, Invoke>`; verification
and encapsulation take public keys.

**Implementation status:** no external PQ crates are vendored.
ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) and both
hybrid combiners are clean-room in-tree implementations written
from the FIPS documents and the IETF drafts, checked against the
NIST ACVP vectors and registered with the crypto API (§3.5) like
every other algorithm, so hardware or SIMD back ends can register
under the same names. The hybrid combiners are the drafts' own
(X-Wing's SHA3-256 combiner; the TLS group's concatenation), not
an HKDF construction of NARF's. PQ code is larger than the
classical equivalents; the kernel image budget accounts for it.

**Performance** at v1.0 (Cascade Lake, KVM):
- Ed25519 sign: ~50 µs; verify: ~150 µs.
- ML-DSA-65 sign: ~250 µs; verify: ~110 µs.
- X25519: ~25 µs; ML-KEM-768 encaps: ~80 µs / decaps: ~90 µs.

PQ is slower per-op but acceptable for the use cases (module
load is rare; SecureRing handshake is per-connection not
per-message). Drivers that need crypto-agility on the data
plane (e.g. encrypted swap) should batch operations to
amortise.

Stage 5+ may add ML-KEM-1024 / ML-DSA-87 for higher security
levels; these are minor SDK bumps.

### 9.5 Side channels (resolved)

**Decision:** **timing channels mitigated, power/EM
out-of-scope** (per `security-model/spec` §10.1). Constant-time
implementations are mandated for all key-touching code (e.g.
the AES round function uses table-free `vaes` instructions on
x86_64; ChaCha20 is naturally constant-time).

Power/EM side channels require physical-attack mitigations
(masked AES variants, secure enclaves) that are platform-
engineering, not kernel.

### 9.6 TPM requirement (resolved)

**Decision:** **TPM 2.0 required for release builds**, optional
for dev/CI. See `boot/spec` §8.2 + `security-model/spec` §9.

Without TPM, the kernel CA root key is stored unsealed; an
attacker with kernel-image-write access could substitute a
rogue CA. With TPM, the CA root is sealed against PCR 7+14;
attackers must defeat both the boot chain and the TPM unseal.

### 9.7 AI-agent key custody (resolved)

**Decision:** **agent signing keys live under
`Cap<KeyMgr, MintAgent>` held by `process/`'s build-pipeline
process**, not in the running kernel. Agent commits are
signed at PR merge time by the build pipeline, not by a key
present at runtime.

Rotation authority: the `process/` review board controls
agent key rotation as a privileged operation requiring
multi-party authorisation (per `process/` §6).

This keeps the kernel's runtime trust surface small — no
"AI-agent" key category exists at runtime; everything is
either kernel CA, vendor cert, or device firmware.

## 10. ABI versioning

`crypto/` exports through SDK at `@v0`:

- `Cap<Key<Alg>, _>` for each adopted algorithm.
- AEAD encrypt/decrypt operations.
- Signature verify operations.
- `extend_pcr(pcr, data)` for measured-boot extension.

`CRYPTO_ABI_MAJOR = 1`, `CRYPTO_ABI_MINOR = 0`. Adding a new
algorithm (e.g. ML-KEM) is a minor bump. Removing or changing
an algorithm's wire format is a major bump.

## 11. Open questions

(none — all v0.1 questions resolved in §9)

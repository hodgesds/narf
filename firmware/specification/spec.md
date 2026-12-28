# firmware — Specification

> Status: **v0.1** (Stage 6 design draft).

## 1. Purpose & scope

**Owns:**

- The **firmware blob registry** — a name-indexed table of vendor
  firmware images the kernel can hand to a driver at probe time
  (e.g. `qcom/qcnfa765/amss.bin`, `intel/iwlwifi-cc-a0-77.ucode`,
  `amd/acp/sof-rn.ri`).
- The **`Cap<FirmwareBlob, Read>` surface** drivers see — a
  capability-gated read-only handle to a specific blob whose
  bytes live in contiguous virtual memory ready for staging via BHI /
  ACP-DMA / wherever the device's loader expects.
- **Discovery + load policy** — where blobs come from
  (initramfs, root-partition /lib/firmware/, in-tree fallback)
  and how the kernel decides which one a driver gets. Uses the
  Linux hybrid model: initramfs holds only blobs needed before
  root mounts; /lib/firmware/ holds everything else.
- **Signature verification** — every blob is verified against
  the kernel's trusted-firmware-signers root before it can be
  handed to a driver. Unsigned blobs are accepted only when the
  build profile sets `firmware-allow-unsigned` (developer
  builds; never production).
- **Lifecycle** — refcounted load, RCU-protected access,
  unload-on-revoke. A blob's bytes stay resident only while at
  least one cap holds it open.
- **Userspace hot-load surface** — a privileged daemon can
  install or replace a blob at runtime via `sys_firmware_install`,
  cap-gated against `Cap<FirmwareRegistry, Write>`.

**Does NOT own:**

- The **device-side loader protocol** (BHI / SBL / AMSS hand-off
  for QCNFA, iwlwifi's `IWL_UCODE_*` phases, ACP `RI_LOAD`,
  HDA codec firmware patch streams). Each driver crate owns
  the protocol that its silicon understands; this crate only
  hands the driver verified bytes and, when available, a direct coherent address.
- Filesystem decisions (`filesystem/`). Discovery uses the
  filesystem registry — `firmware/` itself is FS-agnostic.
- DMA-coherent allocation (`io/`) or page-backed kernel mapping (`memory/`).
  This crate owns the cap surface and backing lifetime; each device transport
  owns its DMA staging.
- Driver bring-up (`drivers/`). Drivers query the registry from
  inside their own probe; the framework doesn't gate probe on
  firmware presence — that's a per-driver decision (NIC drivers
  may stay in `Bound` state without firmware; storage drivers
  may not).

## 2. Why this is a separate crate

Firmware loading is a cross-cutting concern that wires three
existing kernel surfaces together (filesystem reads, owned kernel
allocation, capability minting) plus signature verification. A
single home prevents three failure modes the kernel has to
prevent:

1. **Inline firmware loaders in driver crates.** If every driver
   reaches into `narf-filesystem::open` directly to pull blobs,
   each driver re-implements path resolution, fallback policy,
   caching, and signature verification — the very pattern the
   `drivers/specification/spec.md` decries with "no driver
   should walk PCIe itself."

2. **Hidden allocation in IRQ-time hot paths.** Real-silicon
   experience (see `feedback_cap_bootstrap_hot_path.md`) is that
   any allocation done per-event grows unbounded. A firmware
   *load* is a one-shot operation that happens once during
   probe; once loaded, blob access is a `Cap<FirmwareBlob, Read>`
   read with no allocation. Putting the registry in one place
   makes that boundary obvious.

3. **Untraceable firmware-version coupling.** When a kernel
   ships, the bound-driver inventory should record exactly which
   firmware blob (sha256 + version string + signer fingerprint)
   each driver bound against. A single registry crate is the
   authoritative source for that record.

## 3. Design principles

The registry verifies firmware from the staged initramfs at `Stage::Fs`
before PCI probes run at `Stage::Device`. Firmware on the mounted root
becomes available at `Stage::Late`: through the eager `firmware-scan-rootfs`
walk, and through `request()`, which looks one name up in the root's
`/lib/firmware` when a driver asks for it (§5, item 3a).

Registry payloads prefer contiguous CPU staging storage and fall back to
`narf_memory::vmalloc::valloc`, which maps individual physical pages into a
contiguous kernel virtual range. Thus a WCN6855 AMSS or board database larger
than 4 MiB does not require a high-order DMA allocation. `BlobView::bytes`
always exposes the complete verified payload; `phys: Option<u64>` is `Some`
only for contiguous backing and is a physical address, never a requester
IOVA. A driver requiring DMA must stage or map verified bytes for its own
requester even when `phys` is `Some`. Both backings are retained by the
same entry/cap-binding `Arc` and released on its last drop. Signature
verification still precedes allocation. Buddy and DMA allocation limits are
unchanged. Linux references: `fs/kernel_read_file.c::kernel_read_file` uses
`vmalloc`; ath11k's `mhi.c` sets 512 KiB segments for MHI's
`mhi_alloc_bhie_table`.

Build configuration: `NARF_FIRMWARE_TRUSTED_KEYS` may name an absolute
path to a text file containing one Ed25519 public key per line (64 hex
digits; blank lines and `#` comments allowed, at most 32 distinct keys).
The build rejects malformed, zero, or empty configured key sets. Omitting
the variable embeds no keys. `register_initcalls()` installs these roots
before firmware discovery, with SHA-256 public-key fingerprints. Runtime
firmware files cannot add trust roots. These are public keys only.

`cargo narf firmware pack-firmware --name NAME --payload FILE --signature SIG
--public-key KEY` verifies a detached 64-byte Ed25519 signature over the
32-byte BLAKE3 payload digest using a raw 32-byte public key, then writes
`target/firmware/NAME`. Omitting both signing arguments retains the unsigned
developer format. Signing/private-key custody happens outside cargo narf.

Linux wireless regulatory data uses its existing upstream signature rather
than this Ed25519 firmware format. The build requires the OpenSSL CLI and
verifies the bundled unmodified `regdb/regulatory.db` against its detached
PKCS#7 `regulatory.db.p7s`, using only the bundled Linux `sforshee` and `wens`
public certificates. Input signature certificates cannot introduce trust
roots. `NARF_WIRELESS_REGDB` may name an absolute directory containing a
replacement database/signature pair; missing, oversized, malformed or
untrusted input fails the build without fallback. Verification snapshots
the bytes before checking them, and those exact bytes are embedded in the
kernel. This check remains mandatory with `firmware-allow-unsigned`.
No private key, re-signing, network fetch or host-country inference occurs.
Database updates require a rebuild; runtime PKCS#7/rootfs updates are not
implemented. Wireless owns decoding, conservative rule projection, country
selection and current-policy enforcement.

Discovery/install rejection of the exact `wireless-regulatory.bin` name is
remembered: subsequent opens return `SignatureInvalid`, rather than absence
that would enable a default-policy fallback. Only a later successful signed
installation clears this rejection; unsigned developer blobs cannot clear it.
This does not revoke previously issued blob capabilities or automatically
replace an already active wireless policy; its trusted owner must clear or
replace that live installation under the existing wireless lifecycle rules.

1. **Caps in, bytes out.** A driver requests `Cap<FirmwareBlob,
   Read>` by canonical name; the registry returns either the
   cap or `NotFound`. The driver never sees a path, never
   touches the filesystem, never decides which copy of a blob
   wins. This mirrors how `Cap<BusDevice, Write>` walls drivers
   off from PCIe enumeration.

2. **One-shot + RCU-grace unload.** Blobs are typically loaded
   once at driver probe and live until the driver unbinds. Hot
   paths re-borrow the same cap; they don't re-load the blob.
   Cap revocation triggers an RCU grace period before the
   underlying DMA pages are returned to the allocator.

3. **Discovery is policy, not mechanism.** The mechanism is "the
   filesystem registry can resolve `firmware/<name>`." The
   policy — which mount provides those bytes, and how a vendor
   ships an updated package — is set per-build and observable
   via `firmware::source_for(name)`. Splitting policy out lets
   distros deliver firmware via signed packages while
   constrained-flash builds embed blobs directly.

4. **Signed by default.** Production builds reject unsigned
   blobs at the registry layer. The signature root is the
   kernel's trusted-firmware-signers list (managed alongside
   the trusted-driver-signers list owned by `drivers/`).
   Developer builds opt out via the `firmware-allow-unsigned`
   feature flag, which prints a one-line warning at every
   blob hand-out (`firmware: WARNING: handing out unsigned blob
   '<name>' (firmware-allow-unsigned)`, printed by every `open`
   of an unsigned entry). The signing surface mirrors the module-
   loader signing surface from `drivers/specification/spec.md`.

5. **Mirror existing kernel patterns.** Cap minting +
   revocation matches `Cap<T, R>` lifecycle. Signature
   verification reuses `narf-crypto::verify_ed25519`. Path
   resolution + read goes through `narf-filesystem`. RCU grace
   uses `narf-rcu`. Recording + observability uses
   `narf_drivers::record_bound`-style inventory hooks.

## 4. Public API surface

`register_initramfs_scan_initcall()` schedules bundled firmware discovery at
`Stage::Fs`, after initramfs staging and before `Stage::Device` probes and
`Stage::Late` display bring-up. Boot must install trusted-loader authority
before running the stages. This scan reads the staged archive directly and
does not require a mounted root. Rootfs discovery remains at `Stage::Late`
after root mounting; signature checks and source precedence are unchanged.

`linux_regulatory_database() -> &'static [u8]` exposes the immutable,
build-authenticated Linux wireless-regdb v20 database. It does not grant
transmit permission or register a mutable firmware blob. Runtime files and
firmware-registry writes cannot replace this kernel asset or its trust roots.

```rust
/// A loaded firmware blob, addressable by canonical name. Holds a
/// reference-counted handle into coherent or page-backed kernel storage;
/// the bytes are dropped when the last `Cap<FirmwareBlob, _>`
/// pointing at this entry is revoked.
#[derive(Debug)]
pub struct FirmwareBlob;
impl CapType for FirmwareBlob { const KIND: CapKind = CapKind::Firmware; }

/// Cap-gated registration authority. Held by the firmware-load
/// daemon (or by initramfs unpack code at boot). Bootstrapped once.
#[derive(Debug)]
pub struct FirmwareRegistry;
impl CapType for FirmwareRegistry { const KIND: CapKind = CapKind::FirmwareRegistry; }

/// Errors surfaced by the registry. Mirrors the
/// `narf-bus::ProbeError` shape.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FirmwareError {
    /// No blob registered under this canonical name.
    NotFound,
    /// Blob was found but its signature didn't verify.
    SignatureInvalid,
    /// Blob was found but its declared format isn't one we support.
    BadFormat,
    /// Allocation failed minting the cap.
    OutOfMemory,
    /// The registry authority cap was revoked.
    AuthorityRevoked,
    /// Name is empty, absolute, or contains a `..` component.
    InvalidName,
    /// Caller-provided destination is smaller than the payload.
    BufferTooSmall,
}

/// Read-only blob accessor. Returned by the cap's `view()` method.
/// The slice is valid for the lifetime of the cap.
#[derive(Copy, Clone, Debug)]
pub struct BlobView<'a> {
    /// Canonical name (e.g. "qcom/qcnfa765/amss.bin"). Stable.
    pub name:    &'static str,
    /// Vendor-supplied version string, parsed from the blob's
    /// metadata. None if the format doesn't carry one.
    pub version: Option<&'a str>,
    /// BLAKE3 of the blob bytes (historical field name). Recorded in the bound-driver
    /// inventory so kernel snapshots can correlate driver
    /// behaviour with firmware version.
    pub sha256:  [u8; 32],
    /// Signer fingerprint (Ed25519 public-key hash). None when
    /// the build allows unsigned blobs and this one is unsigned.
    pub signer:  Option<[u8; 32]>,
    /// Verified bytes in contiguous kernel virtual memory. The physical
    /// backing may consist of separate pages; drivers stage transport DMA.
    pub bytes:   &'a [u8],
    /// Direct coherent physical address, or None for page-backed storage.
    /// None requires copying into the driver's own DMA staging buffers.
    pub phys:    Option<u64>,
}

/// Look up a blob by canonical name. Returns a fresh
/// `Cap<FirmwareBlob, Read>` on success.
pub fn open(
    name: &str,
    auth: &Cap<FirmwareRegistry, Read>,
) -> Result<Cap<FirmwareBlob, Read>, FirmwareError>;

/// Linux `request_firmware()`: look `name` up in the mounted root's
/// `/lib/firmware` (§5, item 3a), then `open` it. Reads the disk with
/// `narf_scheduler::block_on`, so it must be called from a context that
/// may sleep, with no `IrqSafeSpinLock` held. From inside an executor
/// poll or an IRQ/trap handler it skips the disk and behaves as `open`.
/// Errors are `open`'s; why a disk candidate was refused is logged.
pub fn request(
    name: &str,
    auth: &Cap<FirmwareRegistry, Read>,
) -> Result<Cap<FirmwareBlob, Read>, FirmwareError>;

/// Which blobs a root-filesystem lookup may admit. A policy can only be
/// stricter than the build: no value admits an unsigned blob in a build
/// without `firmware-allow-unsigned`. `request` uses `Build`.
pub enum Policy {
    /// Unsigned blobs only under `firmware-allow-unsigned`.
    Build,
    /// Signed blobs only, whatever the build allows.
    SignedOnly,
}

/// Copy verified firmware into caller-owned storage. Equivalent in
/// purpose to Linux `request_firmware_into_buf()`.
pub fn read_into(
    name: &str,
    auth: &Cap<FirmwareRegistry, Read>,
    dst: &mut [u8],
) -> Result<usize, FirmwareError>;

/// Cap method. Borrows the blob's view; the returned slice is
/// valid until the cap is dropped or revoked.
impl Cap<FirmwareBlob, Read> {
    pub fn view(&self) -> Result<BlobView<'_>, FirmwareError>;
}

/// Install (or replace) a blob in the registry. Cap-gated against
/// `Cap<FirmwareRegistry, Write>`. The supplied `bytes` are
/// validated (signature + format) before the registry accepts
/// them.
pub fn install(
    name:  &'static str,
    bytes: &[u8],
    auth:  &Cap<FirmwareRegistry, Write>,
) -> Result<(), FirmwareError>;

/// Snapshot of the registry — name + sha256 + signer for every
/// loaded blob. Used by `narf-observability` for the kernel's
/// firmware-version report.
pub fn snapshot() -> Vec<BlobIdentity>;
```

Like Linux `request_firmware()`, lookup names may contain embedded
`..` text (for example `foo..bin`) but must not contain a `..` path
component. NARF additionally rejects empty and absolute names so a
request cannot escape the registry namespace.

## 5. Discovery + load order — Linux hybrid model

The registry is populated in four sources, in priority order.
The model mirrors Linux (`linux/drivers/base/firmware_loader/main.c`
`fw_get_filesystem_firmware` for the search-path pattern;
`linux/init/initramfs.c` for the boot-time initramfs include):

1. **In-tree fallback** (lowest priority). A driver crate may
   embed a known-good blob via `include_bytes!`. The blob is
   handed to the registry at the crate's `register_initcalls`
   stage. In-tree blobs are typically permissively-licensed
   reference firmware (e.g. virtio device firmware,
   specifically-permitted vendor blobs). The build profile
   `firmware-no-in-tree` strips them entirely so that
   licence-restricted images always come from one of the
   higher-priority sources.

2. **initramfs** (mid-low priority, `BlobSource::Initramfs`).
   `firmware-scan-initramfs` at `Stage::Fs` scans the
   multiboot2 initramfs CPIO for `firmware/*` entries. By
   default the initramfs carries **no firmware** (so Limine can
   allocate it as a multiboot2 module without running out of
   memory on the 1.7 GiB linux-firmware bundle). Use
   `cargo narf build image --initramfs-firmware <glob>` to add blobs
   needed BEFORE root mounts (CPU microcode, early-FB GPU
   firmware, storage-controller quirk blobs). Entries here
   override in-tree fallbacks of the same canonical name.

3. **Root partition** (mid-high priority, `BlobSource::Rootfs`).
   `firmware-scan-rootfs` at `Stage::Late`, registered AFTER
   `root-mount-auto`, walks `/lib/firmware/` on the mounted root
   partition. It reads the final eight bytes of each candidate to check the
   `NRFW` marker and metadata length before reserving space for the payload.
   A candidate that fits is read to completion and goes through the usual
   trailer and signature verification. An allocation failure skips that file.
   `cargo narf build image` stages everything NOT matched by
   `--initramfs-firmware` into `target/rootfs-firmware-staging/
   lib/firmware/`; `cargo narf disk disk-write-partitioned` copies that
   tree onto the NARF_ROOT ext4 partition. Rootfs entries shadow
   Initramfs entries of the same name (later wins). In ISO-only
   boots (QEMU CD-only, no root partition mounted) this initcall
   returns `NotPresent` — that is documented as OK. The walk opens
   `lib/firmware` as directories and does not follow a `/lib` symlink,
   so on a usr-merged distro (`/lib -> usr/lib`: CachyOS, Arch, Fedora)
   it finds nothing; such roots are served by 3a.

3a. **Lazy root-filesystem lookup** (`request()`, `BlobSource::Rootfs`).
   Linux `_request_firmware` → `fw_get_filesystem_firmware`, one name at
   a time, when a driver asks for it. Nothing walks the distro tree.
   Pure logic lives in the host-tested `narf-firmware-lookup` crate.
   - **Candidates, in order:** for each suffix pass `""` then `.zst`,
     each directory `lib/firmware/updates` then `lib/firmware`
     (relative to the `/` mount). A later pass runs only if the earlier
     one found no file at all (Linux runs the `.zst` pass only on
     `-ENOENT`). Within a pass a refused candidate moves on to the next
     directory, and the pass's result is its last candidate's, as in
     Linux's `fw_get_filesystem_firmware` loop. So `<name>` anywhere
     beats `<name>.zst` anywhere.
   - **Paths resolve through the VFS**, so `/lib -> usr/lib` and
     linux-firmware's per-file aliases
     (`amdgpu/psp_13_0_4_toc.bin.zst -> psp_13_0_11_toc.bin.zst`) are
     followed. The final file must be a regular file.
   - **`.zst`** is decompressed in the kernel with `ruzstd` 0.9
     (`no_std`, `default-features = false`, safe Rust). As in Linux
     (`fw_decompress_zstd`), the frame must declare
     `Frame_Content_Size`; the output is reserved fallibly once at that
     size. In addition, before any decoder state is allocated, content
     size and window are checked against `MAX_FIRMWARE_BYTES`
     (128 MiB), reserved bits and dictionaries are refused, and decoding
     runs in 64 KiB steps. The frame must regenerate exactly the
     declared size, its `Content_Checksum` (XXH64) must match, and only
     skippable frames may follow. The compressed file is also bounded
     by the same limit before it is read.
   - **Admission:** a file ending in an `NRFW` trailer is verified
     exactly as an initramfs blob (§6). A file without one is a raw
     vendor file, an unsigned blob (§6).
   - **Priority:** what loads lands in `Rootfs`. A name already held by
     `HotInstall` or `Rootfs` is not looked up again. A refused,
     corrupt or unreadable file does not shadow a lower tier: the
     request falls back to the initramfs or in-tree copy, and the
     reason is logged (`firmware: /lib/firmware has no usable '<name>':
     ...`).
   - **Not implemented:** `.xz` (Linux's third pass) — a `.xz` file
     found after both earlier passes miss is reported as
     `XzUnsupported` and nothing loads; `firmware_class.path=`; and the
     `/lib/firmware/updates/<UTS_RELEASE>` and
     `/lib/firmware/<UTS_RELEASE>` directories. The user-mode fallback
     helper is not used either.

4. **Hot install** (highest priority, `BlobSource::HotInstall`).
   A privileged daemon may call `sys_firmware_install` after boot
   to push an updated blob without rebooting. The hot-installed
   blob replaces any prior entry of the same name; existing
   `Cap<FirmwareBlob, Read>` handles continue to point at the old
   bytes (RCU grace) and re-open to pick up the new one.

Lookup walks priority high → low: `HotInstall` → `Rootfs` →
`Initramfs` → `InTree`. The first match wins. The
`source_for(name)` accessor reports which source served a given
blob so observability tools can audit deployment.

### Build-time firmware split: `--initramfs-firmware`

```
$ cargo narf build image --initramfs-firmware "amd-ucode/*" \
                    --initramfs-firmware "intel-ucode/*"
cargo narf build image: initramfs firmware: 12 entries (4.2 MiB)
cargo narf build image: rootfs firmware:    38214 entries (1696.3 MiB)
```

With no `--initramfs-firmware` flags (the default):
- initramfs carries zero firmware (< 200 KiB for init + shell)
- All of `target/firmware/` goes to the root partition
- Limine can allocate the initramfs as a multiboot2 module

### Deferred items

- **Firmware signature verification on rootfs** — blobs read from
  `/lib/firmware/` are still validated by the NARF trailer parser
  and signature verifier before registration. Signature key
  rotation for rootfs-delivered firmware (A/B partition rollback,
  signed-package updates) is a follow-up.
- **A/B partition for firmware rollback** — single root partition
  is the current layout; a second partition for staged updates is
  a future disk-layout addition.

## 6. Signature model

Every blob carries an embedded signature trailer:

```text
+----------------------------+
|   raw firmware bytes        |
+----------------------------+
|  Ed25519 signature (64 B)   |
|  signer fingerprint (32 B)  |
|  metadata (variable)        |
|  metadata length (4 B LE)   |
|  trailing magic 'NRFW' (4 B)|
+----------------------------+
```

Verification: hash the `raw firmware bytes` with BLAKE3, then verify
ordinary Ed25519 over that 32-byte digest using the trusted public key
selected by its SHA-256 fingerprint. The historical `sha256` identity
field also contains BLAKE3; the unversioned format cannot change this
algorithm without a migration. Metadata is advisory and is not signed.
Security-sensitive policy fields must live in the authenticated payload.

The signers list lives in the kernel image as a build-time
constant (mirrors trusted-driver-signers from
`drivers/specification/spec.md` §11). Field updates to the
signers list require a kernel rebuild; this is intentional — a
stolen signing key is a kernel-level security event.

**Unsigned blobs.** Two kinds of blob carry no verifiable signature: an
`NRFW` blob whose signature and fingerprint are all zero (the sentinel
`cargo narf firmware import-firmware` writes), and a raw vendor file from
the root filesystem (no `NRFW` trailer at all, as distros install
linux-firmware). Both are admitted only in a `firmware-allow-unsigned`
build and only under `Policy::Build`; a production build and
`Policy::SignedOnly` refuse them (`UnsignedRejected`), and a refused file
is not registered. An admitted unsigned blob has `signer: None`, and
every `open` of it prints the hand-out warning of §3 principle 4. A
signed `NRFW` blob (from any source, `.zst`-compressed or not) is verified
against the trusted signers as before; an unknown signer is
`SignatureInvalid`.

Blob metadata is a small CBOR / type-length-value blob carrying:

- `version`: vendor-supplied version string
- `device_compat`: list of `(vid, did)` pairs the firmware is
  intended for (advisory; the registry doesn't refuse a blob
  whose compat list misses the actual silicon — that's a driver
  concern)
- `min_kernel_abi`: minimum kernel-firmware ABI version

## 7. Userspace driver hosting

Per `drivers/specification/spec.md` §15, drivers may run in user
mode behind cap-mediated syscalls. The firmware registry surface
mirrors that:

- `open(name, &auth)` becomes a syscall the kernel forwards to
  the central registry; the returned `Cap<FirmwareBlob, Read>`
  is mapped into the user driver's cap table.
- `BlobView::bytes` is a pointer into the user driver's address
  space — the kernel maps the underlying backing pages
  read-only into the user AS at cap-grant time. This matches the
  shape used for `MmioRegion` and `DmaBuffer` in the userspace
  driver runtime (`drivers/runtime`).
- `BlobView::phys` is optional. A physically scattered blob must be staged
  in driver-owned DMA buffers before a device can read it.

The signature verification step always happens kernel-side. A
user driver never receives a blob that the kernel hasn't already
accepted.

## 8. Observability hooks

- `firmware::snapshot()` returns one entry per loaded blob;
  `narf-observability` rolls this into the kernel's
  bound-driver / system-state report.
- Each driver bind-time call to `firmware::open` records a
  `BoundFirmware { driver_name, blob_name, sha256, signer }`
  tuple in `narf_drivers::record_bound_firmware`. Crash
  bundles include this so reproductions know which firmware
  was loaded.
- The flight-recorder ring (`narf-tracing`) gets a `firmware`
  event class: `Loaded(name)`, `OpenedByDriver(driver, name)`,
  `Revoked(name)`. Useful for diagnosing
  load-order-dependent races.

## 9. Concrete client examples

### QCNFA765 (WiFi 6E) — Stage-6 wifi data plane

```rust
// In drivers/net/src/qcnfa765.rs, after BAR0 + MHIVER read.
let amss_cap = firmware::open(
    "qcom/qcnfa765/amss.bin",
    &firmware_authority,
).map_err(|_| WifiError::FirmwareMissing)?;
let amss = amss_cap.view()?;
// MHI copies verified bytes into its own BHI/BHIe DMA staging buffers;
// the registry's full image need not be physically contiguous.
self.stage_and_load(amss.bytes)?;
```

### Intel ACP6.0 (laptop array mic)

```rust
// In drivers/audio/src/acp6.rs, post BAR0 reset.
let ri_cap = firmware::open(
    "amd/acp/sof-rn.ri",
    &firmware_authority,
)?;
let ri = ri_cap.view()?;
// SAFETY: ACP DMA region is identity-mapped; len bounded by
// `ACP_RI_REGION_SIZE`.
unsafe { self.acp_ri_load(ri.bytes); }
```

### Intel iwlwifi (cross-architecture coverage)

```rust
// Driver picks blob name based on subdevice + SKU, queries
// once, walks the embedded UCODE_* sections itself. The
// registry doesn't know what's inside — it just hands the
// bytes over.
let ucode_cap = firmware::open(
    "intel/iwlwifi-cc-a0-77.ucode",
    &firmware_authority,
)?;
self.parse_and_stage_ucode(&ucode_cap.view()?.bytes)?;
```

## 10. Out of scope (Stage-6 follow-ups)

- **Firmware update orchestration** — no rollback safety net for
  in-place firmware updates. A vendor wanting that surface ships
  it in their userspace daemon.
- **Live-migration of bound firmware** — an updated blob doesn't
  hot-rebind running drivers. The driver must voluntarily
  re-open. Fine because firmware updates without a driver
  restart are vanishingly rare.
- **Cross-architecture binary translation** — blobs land
  byte-identical to what the device expects. No
  arch-conditional fixup, no on-the-fly disassembly. If a vendor
  ships a fat blob with multiple sections, the driver picks.
- **Compression beyond root-filesystem `.zst`** — `install()`, the
  initramfs scan and the eager rootfs scan take uncompressed blobs;
  the installer and `cargo narf firmware import-firmware` decompress
  first. Only `request()`'s lazy lookup decompresses, and only zstd
  (§5, item 3a). `.xz` is not supported.

## 11. Migration plan from the current state

Today drivers either embed firmware via `include_bytes!`
(virtio-gpu icon font, the bochs default-VGA palette) or simply
don't have firmware support (QCNFA765 stops at MHIVER read; the
Intel HDA driver doesn't load codec patches).

Stage-6 lands `firmware/` in three steps:

1. **Crate skeleton + cap types** — empty registry, `open` that
   always returns `NotFound`. Drivers compile against the
   surface but every wifi / audio driver still skips firmware
   load. (1 PR.)

2. **In-tree fallback path + signature verification** —
   `register_initcalls` adds in-tree blobs at `Stage::Subsys`.
   QCNFA765 + Intel HDA + Intel ACP6 grow firmware-load paths
   that succeed only when the in-tree fallback is present.
   (3 PRs, one per driver.)

3. **Linux hybrid model + hot-install paths** — `firmware-scan-
   initramfs` walks the (now-minimal) initramfs at `Stage::Fs`;
   `firmware-scan-rootfs` walks `/lib/firmware/` on the root
   partition after `root-mount-auto`; `sys_firmware_install` ships
   for runtime updates. `cargo narf build image --initramfs-firmware` splits
   the firmware bundle between initramfs and rootfs so Limine can
   allocate the initramfs as a multiboot2 module. (2 PRs.)

After Stage-6, `qcnfa765.rs` graduates from "presence-only" to
"WiFi 6E associate + station", `hda.rs` from "controller bring-up
+ stream prep" to "audible playback + capture", and the Intel
ACP6 driver gets its mic-array data plane.

## 12. Open questions

- Should the registry be **kernel-globally** unique or
  **per-domain**? Per-domain matches the rest of the cap model
  but adds a name-resolution dimension drivers don't actually
  want. Lean toward kernel-global with the trusted-signer list
  as the only access gate.
- Is the **ELF-with-`.firmware`-section** packaging idea worth
  the complexity? An alternate to flat blobs is shipping
  firmware as ELF objects with a `.firmware` section and
  metadata in a `.note.NRFW` segment. ELF tooling becomes
  available for free, but the in-kernel verifier grows.
- **Compression**: root-filesystem `.zst` is decompressed by
  `request()` (§5, item 3a). Open: `.xz` (needs a bounded `no_std`
  LZMA2 decoder), and whether the initramfs should carry compressed
  blobs if GPU/wifi sets push it past a pain threshold.
- **Eager scan vs lazy lookup**: `firmware-scan-rootfs` still walks
  `/lib/firmware` eagerly and does not follow `/lib -> usr/lib`.
  Drivers that call `request()` do not need it; whether to retire it
  once every driver requests lazily is open.

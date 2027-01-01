# Writing a NARF kernel module

This guide is for authors of out-of-tree NARF kernel modules. For
the design rationale, see [DESIGN.md](./DESIGN.md). For the
architecture-comparison overview, see the workspace-root
`COMPARISON.md`.

## Project layout

> **Status note.** Build your module with:
>
> ```sh
> cargo narf build build-module --manifest-path /path/to/Cargo.toml \
>   --package <your-crate> --arch x86_64
> ```
>
> which compiles the crate, takes its own object members out of the
> `staticlib` archive, and `ld -r`s them into a single relocatable
> object — merging the per-static `.modinfo` sections in the process.
> The link also folds rustc's per-function and per-object sections
> (`.text.*`, `.rodata.*`, `.data.*`, `.bss.*`) into one section per kind,
> so a driver `.ko` carries under twenty section headers instead of one
> per function. A section you name yourself keeps its own name unless it
> falls in one of those families: `.modinfo`, `.narf_kparams` and any
> other `#[link_section]` outside them stay distinct, but a
> `#[link_section = ".rodata.table"]` is merged into `.rodata`.
> Works for `aarch64` too; it links with `rust-lld` rather than the host
> `ld`, which refuses foreign-architecture objects.
>
> Your `kernel_abi=` has to match the running kernel, and the hash is
> derived from the kernel's export table, so it is not something you can
> know when writing the crate. Read it from the target kernel and stamp
> it in at build time:
>
> ```sh
> cat /sys/kernel/abi_hash                       # e.g. 0x1f3a90c2
> cargo narf build build-module --package <your-crate> \
>       --arch x86_64 --kernel-abi 0x1f3a90c2
> ```
>
> The source's own `kernel_abi=` line is a placeholder; `--kernel-abi`
> overwrites it in place.
>
> `build-module` also attaches a `.narf_versions` section to every
> `.ko`: one `{ u32 crc; char name[64]; }` entry per undefined symbol,
> with the expected CRC taken from the kernel's own export table
> (`modules/src/kabi.rs`) — the same table the whole-table `kernel_abi`
> hash folds. You do nothing to opt in; rebuilding through
> `build-module` regenerates it. The full table is written to
> `target/<triple>/kabi.symvers` on every build. If your module imports
> a symbol provided by another module rather than the kernel, pass that
> provider's table with `--symvers <path>` (repeatable, `name crc` per
> line); an undefined symbol absent from every table fails the build
> naming it. A `.ko` built by an older `build-module` carries no
> versions section — rebuild it through the current `build-module`
> before loading it on a kernel with per-symbol CRC enforcement on the
> load path.
>
> Production kernels require a module signature from a trusted signer:
> Ed25519, ML-DSA-65 (FIPS 204, post-quantum), or both. Configure the
> trusted raw public keys with absolute build-time paths, one key per line
> in hex: `NARF_MODULE_TRUSTED_KEYS` for Ed25519 (64 hex digits) and
> `NARF_MODULE_TRUSTED_MLDSA_KEYS` for ML-DSA-65 (3904 hex digits, the
> 1952-byte encoded key). `NARF_MODULE_SIGNATURE_POLICY` picks what the
> kernel requires: `any` (default; either kind or both), `pq` (an
> ML-DSA-65 signature, alone or with Ed25519) or `dual` (both). Every
> signature a module carries must verify, whatever the policy.
>
> Have the release signer sign the exact final raw or compressed module
> bytes. For a compressed production module, build the envelope first and
> attach the signature second:
>
> ```sh
> cargo narf build build-module --package <your-crate> --arch x86_64 \
>   --kernel-abi 0x1f3a90c2 --compress --out module.ko.lz4
> # Produce module.sig over BLAKE3(module.ko.lz4) with the release signer.
> cargo narf build attach-module-signature --module module.ko.lz4 \
>   --signature module.sig --public-key module.pub
> ```
>
> The ML-DSA-65 signature is pure ML-DSA over the module bytes themselves
> (as Linux signs modules with ML-DSA), with the FIPS 204 context string
> `narf-module-v2`, so a module signature is valid for nothing else the
> key signs. With OpenSSL 3.5 or later:
>
> ```sh
> openssl pkeyutl -sign -rawin -inkey mldsa65.pem -in module.ko.lz4 \
>   -pkeyopt context-string:narf-module-v2 -out module.mldsa
> openssl pkey -in mldsa65.pem -pubout -outform DER -out mldsa65.pub.der
> # ML-DSA-65 only; add --signature/--public-key as well for a dual signature.
> cargo narf build attach-module-signature --module module.ko.lz4 \
>   --mldsa-signature module.mldsa --mldsa-public-key mldsa65.pub.der
> ```
>
> `--mldsa-public-key` takes the raw 1952-byte key or the DER
> SubjectPublicKeyInfo above. `build-module` accepts the same four signing
> options. cargo narf verifies every detached signature before writing the
> `NRFM` trailer: the fixed 104-byte version 1 trailer for Ed25519 alone
> (unchanged, so existing signed modules keep loading), a version 2
> trailer otherwise (layout in `modules/src/sign.rs`). The signature covers
> the compressed `NRFCMOD` header and LZ4 bytes, so production kernels
> authenticate before allocating the bounded (32 MiB maximum) output buffer
> or running the decompressor. Unsigned modules are accepted only by
> kernels built with the explicit developer/CI `module-allow-unsigned`
> feature.
>
> Out-of-line `core`, `alloc` and `compiler_builtins` code, and code
> from kernel-free dependency crates, is linked into the `.ko` from the
> staticlib archive: `build-module` offers the archive lazily after
> your crate's own objects and section-GCs the result, so only what
> your code reaches is kept. A module that wants a heap, `async` and
> locks depends on [`narf-module-rt`](./rt) (see
> [Writing against `narf-module-rt`](#writing-against-narf-module-rt)).
> A dependency on a *kernel* crate (`narf-lib`, `narf-bus`, …) still
> fails the `nm -u` gate: its symbols live in the kernel image, not in
> any KSYMTAB.

A NARF module is a stand-alone Cargo crate that builds to a single
relocatable ELF object (`crate-type = "staticlib"`). A minimal
`Cargo.toml`:

```toml
[package]
name = "rtl9999"
version = "0.1.0"
edition = "2024"
license = "GPL-2.0-or-later"

[lib]
name = "rtl9999"
crate-type = ["staticlib"]   # produces .a; we extract the .o

[dependencies]
# None. A module links *against* the kernel — the loader resolves its
# undefined symbols through KSYMTAB — so it declares what it calls in an
# `extern "C"` block and depends on nothing. In particular do NOT depend
# on `narf-modules`: that is the loader, and pulling it in would compile
# a second copy of the memory, filesystem, console and time crates into
# your module, all already resident in the running kernel.
```

Source layout:

```
rtl9999/
  Cargo.toml
  src/
    lib.rs
  modinfo.txt        ← static modinfo k=v lines (see below)
  kparams.txt        ← optional initial parameter values
```

## The `.modinfo` section

The kernel reads metadata from a `.modinfo` ELF section. The
recommended workflow is to write `modinfo.txt` and have your build
script (or a one-line `objcopy` call) inject it into the final
object:

```
# modinfo.txt
name=rtl9999
version=0.1.0
license=GPL-2.0-or-later
author=Some Author
description=RTL9999 vendor driver
target_domain=net
required_caps=DmaBuffer:Write,BusDevice:Write,NetIface:Write
depends=narf-pci,narf-io
kernel_abi=0xCAFEBEEF      # see DESIGN.md §3
```

To inject:

```sh
objcopy --add-section .modinfo=modinfo.txt --set-section-flags \
    .modinfo=alloc,readonly rtl9999.a rtl9999.ko
```

(For Phase 1, a small helper script lives at
`tools/mkmodule.sh`. Production builds will get a Cargo `build.rs`
wrapper that does this automatically.)

The format is one `key=value` per line. Recognised keys:

  * `name=` — module name. Required. Becomes
    `/sys/module/<name>/`. Must be unique among loaded modules.
  * `version=` — semver, free-form. Surfaced in
    `/sys/module/<name>/version`.
  * `license=` — SPDX identifier. Must be GPL-compatible.
  * `author=` — free-form.
  * `description=` — free-form.
  * `target_domain=` — author's default PKS-isolated driver-domain hint.
    The system owner may override it at load with `domain=<name>`; a runtime
    module can never select `FRAME`. Known names: `net`,
    `block`, `graphics`, `input`, `crypto`, `misc`, `scratch`,
    `driver0`..`driver4`. With frame confinement on (the default), a module
    that names `scratch` or no domain is refused.
  * `required_caps=` — comma-separated list of `Kind:Right`
    capability specs. The kernel refuses to load if the module
    references a cap-gated export it didn't declare. Example:
    `required_caps=DmaBuffer:Write,BusDevice:Write,NetIface:Write`.
  * `depends=` — comma-separated list of module names this module
    needs loaded first. Names only: an entry like `foo>=1.2` or
    `foo=1.2`, or one containing characters outside `[A-Za-z0-9_-]`,
    fails manifest parsing (`-EINVAL`). Load-order enforcement and
    autoloading arrive with the kernel-side resolver; until then the
    field is parsed and validated but not yet acted on.
  * `kernel_abi=` — 32-bit hex hash of the kernel's exported ABI
    surface. Get it from `cat /sys/kernel/abi_hash` after boot. It is
    derived from the export table, so it changes when the symbols you
    can call change — not on every kernel rebuild.

## What you can call

A module may call the kernel only through the exported ABI in
`modules/src/kabi.rs`. This is a hand-written surface, not a projection
of the kernel's internal APIs, and the reason is that **Rust has no
stable ABI**: the layout of `&dyn Trait`, of any `repr(Rust)` struct,
and the calling convention itself may all change between compilations
with nothing in the toolchain reporting it. Only `extern "C"` over
primitives and `repr(C)` types can safely cross into a separately
compiled module.

So the surface is small and grows deliberately. Today:

| Symbol | Signature | Notes |
|---|---|---|
| `narf_printk` | `(*const u8, usize) -> i32` | UTF-8 bytes to the console; `-22` on null / empty / invalid UTF-8 |
| `narf_kmalloc` | `(usize, usize) -> *mut u8` | size, align; null on failure or invalid layout. Up to 64 MiB in use per domain, shared by its modules |
| `narf_kfree` | `(*mut u8, usize, usize) -> ()` | must repeat the exact size and align |
| `narf_monotonic_ns` | `() -> u64` | monotonic clock |
| `narf_register_pci_driver` | `(*const u8, usize, u16, u16, usize) -> i32` | register a PCI ID and C-ABI probe callback |
| `narf_register_usb_driver` | `(*const u8, usize, u16, u16, u16, u8, u8, u8, usize) -> i32` | name, `match_flags`, vendor, product, interface class/subclass/protocol, probe; flags as Linux `usb_device_id` (1 VID/PID, 2 class, 4 subclass, 8 protocol), plus 16 for a driver that goes on after a reset of the device (see [System sleep and shutdown](#system-sleep-and-shutdown)) and 32 for one whose device may suspend while nobody uses it (`narf_usb_autopm_get`). Offered only devices no built-in driver claimed; `-ENODEV` without a USB stack |
| `narf_register_sdio_driver` | `(*const u8, usize, u16, u16, u8, usize) -> i32` | register an SDIO function-driver match: vendor/device ids, function F1..=F7, C-ABI probe callback |
| `narf_register_dt_driver` | `(*const u8, usize, *const u8, usize, usize) -> i32` | register a Devicetree driver match on one `compatible` string; C-ABI probe callback |
| `narf_pci_prepare_probe` | `(u64) -> i32` | park inherited PCI decoding/mastering and enter D0 before BAR/DMA setup; refused once live resources exist |
| `narf_pci_enable` | `(u64, u16) -> i32` | enable command bits on the callback's device |
| `narf_bar_map` | `(u64, u8) -> u64` | map a BAR and return an opaque handle |
| `narf_bar_len` | `(u64, u64, *mut u64) -> i32` | length of a mapped BAR handle |
| `narf_mmio_read32` | `(u64, u64, u64, *mut u32) -> i32` | bounded BAR read |
| `narf_mmio_write32` | `(u64, u64, u64, u32) -> i32` | bounded BAR write |
| `narf_mmio_wait32` | `(u64, u64, u64, u32, u32, u64) -> i32` | responsive masked register wait; 1 ns–1 s |
| `narf_dma_retain_on_teardown` | `(u64, u32) -> i32` | keep DMA allocations pinned after teardown if drain cannot be proven; retain=1 before exposing ring addresses; requires `DmaBuffer` |
| `narf_dma_alloc` | `(u64, usize) -> u64` | coherent allocation in the selected domain; requires `DmaBuffer` |
| `narf_dma_addr` | `(u64, u64, u64, *mut u64) -> i32` | device-visible address at a checked offset |
| `narf_dma_write` | `(u64, u64, u64, *const u8, usize) -> i32` | bounded copy into DMA memory |
| `narf_dma_read` | `(u64, u64, u64, *mut u8, usize) -> i32` | bounded copy out of DMA memory |
| `narf_dma_wait8` | `(u64, u64, u64, u8, u8, u64) -> i32` | responsive masked DMA-status wait; 1 ns–1 s |
| `narf_dma_free` | `(u64, u64) -> i32` | revoke and release a DMA handle |
| `narf_dma_alloc_mapped` | `(u64, usize, u32, *mut usize, *mut u64, *mut usize) -> u64` | coherent buffer below `2^addr_bits` (32..=64) **with its CPU mapping**, for drivers whose rings the CPU walks; writes CPU address, device address and reserved length; handle shared with `narf_dma_free`/`narf_dma_addr`; requires `DmaBuffer` |
| `narf_pci_identity` | `(u64, *mut u8, usize) -> i32` | 16-byte LE record: vendor, device, subsystem vendor/device, revision, class, segment, bus, devfn; requires `BusDevice` |
| `narf_msi_enable` | `(u64, u16, *mut u16, *mut u16, *mut u64, *mut u32) -> i32` | exactly `want` (power of two ≤ 32) aligned plain-MSI vectors, delivery left off; writes count, first kernel vector, Message Address and vector 0's Data; `-28` ask for fewer, `-95` no MSI, `-16` MSI/MSI-X already set up; requires `BusDevice` |
| `narf_msi_set_enabled` | `(u64, u32) -> i32` | flip MSI delivery for that block |
| `narf_pcie_aspm` | `(u64, u16, *mut u16) -> i32` | set Link Control's ASPM field (bits 1:0) only; writes the previous field |
| `narf_pci_config_write32` | `(u64, u16, u32) -> i32` | config dword in the device-specific window 0x40..0x100 (dword-aligned); `-1` (EPERM) inside the PM, MSI, MSI-X or PCI Express capability or any capability header; vendor-specific bodies writable; requires `BusDevice` |
| `narf_pci_command` | `(u64, u16, u16, *mut u16) -> i32` | clear then set Command bits (decode 0x2, master 0x4, INTx disable 0x400 only) and write the readback; requires `BusDevice` |
| `narf_usb_spawn_poller` | `(u64, usize, u64) -> i32` | spawn one 1 ms periodic task-context callback for the USB function behind `dev`; the USB counterpart of `narf_spawn_poller`; requires `BusDevice` |
| `narf_usb_netif_register_with_context` | `(u64, *const u8, usize, *mut u32) -> i32` | register one copy-mode Wi-Fi station interface (`wlan%d`) for the USB function behind `dev`; requires `NetIface` |
| `narf_usb_netif_rx` | `(u64, u32, *mut u8, usize) -> i32` | deliver one received Ethernet frame to the stack on the interface registered for `dev`; requires `NetIface` |
| `narf_usb_netif_set_ipv4` | `(u64, u32, *const u8, *const u8, u32) -> i32` | stamp out-of-band IPv4 address/gateway/MTU (MBIM bearer) and raise carrier; requires `NetIface` |
| `narf_usb4_native_control` | `(u64, *mut u32) -> i32` | cached platform USB4 `_OSC` grant mask (USB3/DP/PCIe/XDomain bits) for a live PCI NHI token; `-19` refused/foreign; requires `BusDevice` |
| `narf_pci_firmware_query` | `(u64, u32, u32, *mut u8, usize, *mut usize) -> i32` | fixed Intel Wi-Fi BIOS query on the calling module's bound PCI device; requires `BusDevice`; source 1 ACPI key 1..12, source 2 Intel Wi-Fi DSM function 0..255, source 3 EFI catalog key 1..17; see below |
| `narf_mlx4_reset` | `(u64) -> i32` | claim/reset a fresh ConnectX-3 PF, or one whose RESUME callback runs, restoring kernel-captured PCI state |
| `narf_msix_enable` | `(u64) -> i32` | discover/retain MSI-X; `-95` when unsupported; requires `BusDevice` |
| `narf_device_pm_register` | `(u64, usize) -> i32` | register a NIC PM callback `extern "C" fn(device, event) -> errno`, pinned through the live module/domain gate; requires `BusDevice` |
| `narf_pci_power` | `(u64, u32, u32) -> i32` | saved PCI/MSI-X lifecycle for module NICs: park, D3hot, restore D0, enable DMA, query PME / ASPM policy, disable unsafe endpoint L1; requires `BusDevice` |
| `narf_msix_claim` | `(u64, *mut u16) -> i32` | allocate/program one kernel IRQ vector |
| `narf_irq_set_handler` | `(u64, u16, usize, u64) -> i32` | attach `extern "C" fn(u64) -> i32`; callback runs in task context |
| `narf_spawn_poller` | `(u64, usize, u64) -> i32` | immediate then 1-ms task-context callback; non-zero return retires it |
| `narf_register_device_pm` | `(u64, usize, u64) -> i32` | system suspend/resume and shutdown callback `extern "C" fn(cookie, event, arg) -> i32` (see [System sleep and shutdown](#system-sleep-and-shutdown)); `-22` null callback, `-19` not this module's live device, `-16` already registered; requires `BusDevice` |
| `narf_spawn_budgeted_poller` | `(u64, usize, u64) -> i32` | budgeted task poller: return 1 for more work, 0 to sleep 1 ms, otherwise retire; requires `BusDevice` |
| `narf_spawn_irq_poller` | `(u64, u16, usize, u64) -> i32` | IRQ-woken budgeted poller with a 100-ms watchdog fallback; requires `BusDevice` |
| `narf_irq_mask_on_entry` | `(u64, u16, u64, u64) -> i32` | clear a validated device mask register in the hard IRQ stub; requires `BusDevice` |
| `narf_netif_set_rx_drain` | `(u64, u32, usize) -> i32` | packet-only, nonblocking callback for synchronous network waits; returns 1 on packet progress; requires `NetIface` |
| `narf_netif_register` | `(u64, *const u8, usize, *mut u32) -> i32` | register a copy-mode Ethernet interface and TX callback; requires `NetIface` |
| `narf_netif_register_with_context` | `(u64, *const u8, usize, *mut u32) -> i32` | TX callback receives `(dev_token, frame, len)`; use for multiple devices per module; requires `NetIface` |
| `narf_netif_register_with_metadata` | `(u64, *const u8, usize, *mut u32) -> i32` | register metadata-aware copy-mode TX (nic_protocol ABI v1); requires `NetIface` |
| `narf_netif_set_control` | `(u64, u32, usize) -> i32` | install RTL8125 v1 NIC controls on a metadata-aware interface; requires `NetIface` |
| `narf_netif_set_link` | `(u64, u32, u32) -> i32` | publish physical carrier for this module's own device and ifindex; IFF_UP unchanged; requires `NetIface` |
| `narf_netif_enable_tx_queue` | `(u64, u32, u32) -> i32` | enable FIFO TX backpressure; TX callbacks must only copy/enqueue, never wait; requires `NetIface` |
| `narf_netif_tx_complete` | `(u64, u32, u32, u64) -> i32` | complete an ordered TX batch; validates packet and byte counts; requires `NetIface` |
| `narf_netif_tx_quiesce` | `(u64, u32) -> i32` | stop TX admissions and drain active enqueue callbacks before a reset; requires `NetIface` |
| `narf_netif_tx_reset` | `(u64, u32, u32) -> i32` | discard pending TX accounting after quiesce; running=1 reopens, 0 fails permanently, 2 resumable stopped queue; requires `NetIface` |
| `narf_netif_unregister` | `(u64, u32) -> i32` | deregister the interface `ifindex` on device `dev` (explicit counterpart of the register calls; the unload sweep still tears down an interface the module never deregisters); `-ENODEV` for a foreign device or no interface, `-EINVAL` for a mismatched ifindex; requires `NetIface` |
| `narf_netif_rx` | `(u64, u32, *mut u8, usize) -> i32` | synchronously deliver copied RX bytes to the registered interface |
| `narf_netif_name` | `(u64, u32, *mut u8, usize, *mut usize) -> i32` | the kernel's name of this module's interface (`eth%d`); `-105` with the needed length when short; requires `NetIface` |
| `narf_netif_rx_meta` | `(u64, u32, *mut u8, usize, u32, u32, u32, u32, u32, u64) -> i32` | `narf_netif_rx` with the skb fields: queue (`u32::MAX` none), VLAN (bit 16 a stripped tag, low 16 its TCI), checksum (bit 0 L3, bit 1 L4, bits 4..7 `CHECKSUM_UNNECESSARY` level + 1, bits 16..31 `gro_segs`), hash, hash type (0 none, 1 L2, 2 L3, 3 L4), timestamp (`u64::MAX` none); requires `NetIface` |
| `narf_netif_set_link_info` | `(u64, u32, u32, u32, u32) -> i32` | carrier (0/1) with speed in Mbit/s (0 unknown) and duplex (0 unknown, 1 half, 2 full); requires `NetIface` |
| `narf_netif_set_tx_meta_callback` | `(u64, u32, usize) -> i32` | replace the TX callback with `extern "C" fn(dev, frame, len, meta: u64) -> i32`; `meta` bits 0..1 L4 checksum (0 none, 1 TCP, 2 UDP, 3 SCTP), bit 2 `more`, 16..31 TSO MSS, bit 32 VLAN insert, 48..63 its TCI; requires `NetIface` |
| `narf_netif_set_offloads` | `(u64, u32, u32, u32) -> i32` | advertise the frame-contract offloads: flags bit 0 TX checksum, bit 1 RX checksum, bit 2 VLAN insert, and the largest TSO frame; TX offloads need the meta callback first (`-95`); requires `NetIface` |
| `narf_netif_set_hw_features` | `(u64, u32, u64, u64) -> i32` | the driver's own `NETIF_F_*` `hw_features` / `features` outside the frame contract (`ethtool -k`); requires `NetIface` |
| `narf_netif_set_admin` | `(u64, u32, u32) -> i32` | set `IFF_UP` from the driver (its own `dev_open` / `dev_close`, a failed open going back down); requires `NetIface` |
| `narf_netif_set_config_callback` | `(u64, u32, usize, u64) -> i32` | the interface's device control: `extern "C" fn(cookie, mac, mtu, flags, addrs, n) -> i32` gets the stack's MAC, MTU and rx-mode (bit 0 promiscuous, bit 1 all-multicast; `n` 8-byte records: MAC, 1 unicast / 0 multicast, pad); a negative return fails the change; requires `NetIface` |
| `narf_netif_set_tx_frame_callback` | `(u64, u32, usize) -> i32` | owned frames reach `extern "C" fn(dev, q, mode, frame, rec, rec_len, meta) -> i32`: mode 0 `try_xmit`, 1 `try_xmit_requeue`, 2 the owned-frame send hook; `rec` the 64-byte frame record (buffer CPU / device address, length, payload offset / length, queue, flags, `TxTiming`, timestamp-request handle); return 0 sent, 1 busy, 2 dropped, bit 2 = handed back; `-16` installed; requires `NetIface` |
| `narf_netif_set_tx_backpressure` | `(u64, u32, usize, usize, u32) -> i32` | the per-queue transmit contract: `query(dev, op, q) -> u64` (0 queue count, 1 queue `q`'s handle, 2 link speed), `select(dev, frame, len, priority, rx_queue, mode) -> u32` (`netdev_pick_tx`; mode 1 with `skb->priority` / RX queue, `u32::MAX` none); flags bit 0 `tx_uses_picked_queue`; `-95` before the frame callback; requires `NetIface` |
| `narf_netif_set_tx_pools` | `(u64, u32, *const u64, usize, usize, u32) -> i32` | `enable_zero_copy_tx_context`: queue `i`'s frames built in pool handle `i`, `headroom`, `flow_affine` 0/1 (0 pools: the owned-frame hook alone); requires `NetIface` |
| `narf_txq_create` | `(u32, u32) -> u64` | a kernel `struct netdev_queue` (ring length, worst-frame descriptors), owned by the module until release or unload; 0 on failure; requires `NetIface` |
| `narf_txq_op` | `(u64, u32, u64, u64) -> i64` | 0 stopped, 1 stop, 2 wake (was stopped), 3 refused, 4 reset, 5 the wake pass (may call back: hold no module lock), 6 activate, 7 deactivate, 8 active, 9 restarts, 10 busy, 11 sent(bytes, free), 12 completed(pkts \| free << 32, bytes), 13 qdisc length; requires `NetIface` |
| `narf_txq_release` | `(u64) -> i32` | drop the module's queue handle; requires `NetIface` |
| `narf_txpool_create` | `(usize, usize) -> u64` | a kernel TX pool of up to `cap` (≤ 256) `buf_len`-byte (≤ 64 KiB) buffers in the module's domain; requires `DmaBuffer` |
| `narf_txpool_op` | `(u64, u32, u64) -> i64` | 0 prefill(n) → added, 1 available, 2 buffer length; requires `DmaBuffer` |
| `narf_txpool_release` | `(u64) -> i32` | drop the module's pool handle (the stack's references keep it); requires `DmaBuffer` |
| `narf_txf_free` | `(u64, u64) -> i32` | end an owned frame (`dev_kfree_skb_any`); requires `NetIface` |
| `narf_txf_recycle` | `(u64, u64, u64) -> i32` | end an owned frame, its buffer back to pool handle `pool`; requires `NetIface` |
| `narf_tx_tstamp_op` | `(u64, u64, u32, *mut u64) -> i32` | on a timestamp request: 0 cookie (through `out`), 1 `SKBTX_IN_PROGRESS`, 2 keep, 3 `skb_tx_timestamp`, 4 release; requires `NetIface` |
| `narf_netif_tx_tstamp_complete` | `(u64, u32, u64, u64, u32) -> i32` | a hardware TX timestamp (`cookie`, `ns`, or positive errno `error`) to its socket; 1 matched, 0 none; requires `NetIface` |
| `narf_netif_publish_rings` | `(u64, u32) -> i32` | register the interface's `Interface` adapter (frame rings) with the net registry; after the frame callback; requires `NetIface` |
| `narf_netif_set_queue_info` | `(u64, u32, u32, u32) -> i32` | real RX / TX queue counts (1..=64) for the adapter; requires `NetIface` |
| `narf_netif_set_rss` | `(u64, u32, *const u8, usize, *const u8, usize) -> i32` | RSS key (≤ 64 bytes) and indirection table of stack queues (≤ 512); both empty: off; requires `NetIface` |
| `narf_netif_set_queue_affinity` | `(u64, u32, u32, u32, u32) -> i32` | queue `q`'s CPU and kernel vector (`u32::MAX` none); requires `NetIface` |
| `narf_netif_ring_attach_state` | `(u64, u32, *mut u32, *mut u64) -> i32` | which adapter rings consumers took: the aggregate one (0/1), each queue's (bit per queue); requires `NetIface` |
| `narf_netif_ring_rx` | `(u64, u32, u32, *const u8, usize, u32, u32, u32, u32, u32, u64) -> i32` | a consumer copy into ring `ring` (`u32::MAX` aggregate, else the queue) with `narf_netif_rx_meta`'s fields; `-2` ring not taken, `-105` full; requires `NetIface` |
| `narf_netif_ring_rx_dma` | `(u64, u32, u32, u64, u64, u32, u32, u32, u32, u32, u32, u32, u64) -> i32` | as `narf_netif_ring_rx` without the copy: coherent buffer `dma` of DMA device `dma_dev` becomes the consumer's frame (`offset`, `len`); `0` / `-105` took it (never touch it again), `-16` / `-2` / `-19` left it the module's; requires `NetIface` |
| `narf_netif_set_xdp` | `(u64, u32, usize, u64) -> i32` | `ndo_bpf` / `ndo_xdp_xmit` with `xdp_features`: `extern "C" fn(dev, op, a, b, c) -> i64`, op 1 setup (`a` program handle or 0, `b` bit 0 has-frags, 32..63 flags), op 2 xmit (`a`/`b` a frame list lent for the call, `c` flags; returns frames taken); 0 callback withdraws; requires `NetIface` |
| `narf_xdp_prog_release` | `(u64) -> i32` | the module's last reference to an attached program; requires `NetIface` |
| `narf_xdp_run` | `(u64, *mut u8, usize, *mut u64, usize) -> i64` | `bpf_prog_run_xdp` on module memory: `hard`/`hard_len` the head buffer, in/out record (`data`, `data_end`, queue, frags flag + `frag_size << 32`, `nr_frags`, `data_meta` (`data + 1`: no metadata room), then address / reach / size per frag); verdict 0 pass, 1 drop, 2 aborted, 3 tx, 4 redirect, 5 cpumap, 6 broadcast, 7 XSK map / 8 cpumap redirect the kernel already completed (target for `narf_xdp_redirect`, or for 7 / 8 the positive errno / 0, in bits 32..63; the top bit of a target may be set, so only -4095 to -1 is an errno); requires `NetIface` |
| `narf_xdp_take_broadcast` | `(*mut u32, usize, *mut u32) -> i32` | this CPU's staged devmap broadcast ports and exclude-ingress flag; requires `NetIface` |
| `narf_xdp_redirect` | `(u32, usize, u32, *mut u64) -> i32` | `xdp_do_redirect(ifindex)` for a frame of `len` (`has_frags` 0/1): a target handle, or its errno; requires `NetIface` |
| `narf_xdp_flush` | `(u64, *const u64, usize) -> i32` | `xdp_do_flush` of a lent frame list to a target; requires `NetIface` |
| `narf_xdp_target_release` | `(u64) -> i32` | drop a redirect target; requires `NetIface` |
| `narf_cpu_count` | `() -> u32` | `num_online_cpus()` |
| `narf_current_cpu` | `() -> u32` | `smp_processor_id()` of the calling upcall |
| `narf_pci_pm_register` | `(u64, u32, usize, u64) -> i32` | the module's `dev_pm_ops` behind the PCI bus PM layer: `extern "C" fn(cookie, phase) -> i32` with phase 1 suspend, 2 resume, 3 freeze, 4 thaw, 5 poweroff, 6 restore (0 ok, `-16` busy); named after interface `ifindex` (0 none); withdrawn at unload; requires `BusDevice` |
| `narf_pci_pm_op` | `(u64, u32, u32) -> i32` | on the registered function: 1 `pci_set_power_state(arg: 0 D0 .. 3 D3hot, 4 D3cold)`, 2 `pci_restore_state`, 3 `pci_wake_from_d3(arg)`, 5 `pci_save_state`; on any bound function, registered or not: 4 `device_set_wakeup_enable(arg)` (`-22` without PM wake capability); requires `BusDevice` |
| `narf_pci_pm_unregister` | `(u64) -> i32` | withdraw `narf_pci_pm_register`; requires `BusDevice` |
| `narf_netif_link_state` | `(u64, u32, *mut u32) -> i32` | administrative state of this module's own device/interface as one flags word (link-up, carrier, radiotap link layer); requires `NetIface` |
| `narf_netif_set_link_layer` | `(u64, u32, u32) -> i32` | switch a down, carrier-free interface's link representation: 0 Ethernet, 1 radiotap; requires `NetIface` |
| `narf_netif_monitor_begin` | `(u64, u32, *mut u64) -> i32` | begin AF_PACKET monitor publication on this module's own device/interface; returns an opaque token; requires `NetIface` |
| `narf_netif_monitor_frame` | `(u64, u64, *const u8, usize) -> i32` | publish one radiotap+MPDU buffer only to AF_PACKET, under a monitor token; requires `NetIface` |
| `narf_netif_monitor_end` | `(u64, u64) -> i32` | end the capture a monitor token issued and drop its handle; requires `NetIface` |
| `narf_netif_monitor_enable_tx` | `(u64, u64, usize) -> i32` | register the module radiotap injection callback `extern "C" fn(dev, frame, len) -> i32` for a monitor token capture generation; retired with the generation; requires `NetIface` |
| `narf_wireless_open` | `(u64, u32, u32, *mut u64) -> i32` | open a versioned permanent wireless host on this module's existing probe device; requires `NetIface` |
| `narf_wireless_open_with_event` | `(u64, u32, u32, usize, *mut u64) -> i32` | open a versioned permanent wireless host with a per-session event callback for native-to-module control-plane events; requires `NetIface` |
| `narf_wireless_submit` | `(u64, u64, u32, *const u8, usize, *mut u64) -> i32` | copy one bounded family-protocol request into retained host work; only poll's terminal result completes it; requires `NetIface` |
| `narf_wireless_poll` | `(u64, u64, u64, *mut u8, usize, *mut usize) -> i32` | poll once: -EAGAIN pending, -ENOBUFS reports required bytes, zero consumes a copied result; requires `NetIface` |
| `narf_wireless_cancel` | `(u64, u64, u64) -> i32` | request cancellation of a wireless operation; native resources stay retained until terminal completion; requires `NetIface` |
| `narf_wireless_close` | `(u64, u64) -> i32` | withdraw the wireless service and request native teardown; requires `NetIface` |
| `narf_firmware_open` | `(*const u8, usize, *mut u64, *mut usize) -> i32` | resolve a vendor firmware blob by name and retain it for this module; requires `Firmware` |
| `narf_firmware_read` | `(u64, u64, *mut u8, usize, *mut usize) -> i32` | copy up to `len` bytes of an open firmware handle starting at `offset`; requires `Firmware` |
| `narf_firmware_close` | `(u64) -> i32` | release a firmware handle; unload releases any still-open handle; requires `Firmware` |
| `narf_mmio_read64` | `(u64, u64, u64, *mut u64) -> i32` | one 8-byte-aligned 64-bit register read (`readq`); `-22` for a bad handle, offset or alignment |
| `narf_mmio_write64` | `(u64, u64, u64, u64) -> i32` | one 8-byte-aligned 64-bit register write (`writeq`) |
| `narf_netif_set_ethtool_callback` | `(u64, u32, u32, usize, u64, *const u8, usize) -> i32` | the interface's ethtool ops (and the ndo hooks routed through `NicControl`): an op channel (see "Control plane" below) of encoding `version`, with its `ETH_SS_PRIV_FLAGS` names NUL-terminated back to back; `-71` for another version; requires `NetIface` |
| `narf_netif_set_driver_info` | `(u64, u32, *const u8, usize) -> i32` | `ETHTOOL_GDRVINFO`'s `driver\0version\0bus_info` (empty version = none); requires `NetIface` |
| `narf_netif_set_fw_version` | `(u64, u32, *const u8, usize) -> i32` | `ETHTOOL_GDRVINFO`'s firmware version; requires `NetIface` |
| `narf_hwmon_register` | `(u64, *const u8, usize, u32, usize, u64, *mut u32) -> i32` | `hwmon_device_register_with_info`: name, description and channels (labels with visibility, fixed now as in Linux; `encode_hwmon_info`), readings through an op channel; stores the `hwmon<N>` id; requires `BusDevice` |
| `narf_hwmon_unregister` | `(u64, u32) -> i32` | `hwmon_device_unregister`; requires `BusDevice` |
| `narf_phc_register` | `(u64, *const u8, usize, u32, usize, u64, *mut u32) -> i32` | `ptp_clock_register`: `ptp_clock_info`'s static half and pins (`encode_phc_info`), ops through an op channel; stores the `/dev/ptpN` index; requires `BusDevice` |
| `narf_phc_unregister` | `(u64, u32) -> i32` | `ptp_clock_unregister`; open descriptors keep a clock whose ops answer `-19`; requires `BusDevice` |
| `narf_phc_clock_event` | `(u64, u32, u32, u32, u64) -> i32` | `ptp_clock_event` on the module's own clock: kind 0 EXTTS (value = ns), 1 EXTOFF (value = `i64` offset), 2 PPS, on a channel; requires `BusDevice` |
| `narf_wall_time` | `(*mut i64, *mut u32) -> i32` | `ktime_get_real_ts64`: seconds and nanoseconds since the epoch |
| `narf_macsec_set_offload` | `(u64, u32, u32, usize, u64) -> i32` | `netdev->macsec_ops`: every `mdo_*` with its encoded `macsec_context` through an op channel; requires `NetIface` |
| `narf_macsec_clear_offload` | `(u64, u32) -> i32` | withdraw the offload; requires `NetIface` |
| `narf_macsec_secy_get` | `(u64, u64, *mut u8, usize, *mut usize) -> i32` | a view of the live SecY behind a context's handle, encoded like a context's SecY; `-2` once deleted, `-105` with the length when short; requires `NetIface` |
| `narf_macsec_secy_state` | `(u64, u64, *mut u32) -> i32` | bit 0 the SecY's device runs, bit 1 it was deleted (an unknown handle is); requires `NetIface` |
| `narf_macsec_sa_set_next_pn` | `(u64, u64, u32, u64, u32, u64, u64) -> i32` | `sa->next_pn = pn` on the live SA (`rx` 1: RX SA `an` of channel `sci`; 0: TX SA `an`) when it is still the SA object `sa_id` names (a view's `CSa::sa_id`, Linux's SA pointer; `-2` otherwise); requires `NetIface` |
| `narf_macsec_pn_wrapped` | `(u64, u64, u32) -> i32` | `macsec_pn_wrapped(secy, tx_sa[an])` on the live SecY; requires `NetIface` |
| `narf_pci_register_shutdown` | `(u64, usize, u64) -> i32` | `pci_driver.shutdown`: `extern "C" fn(cookie, state) -> i32` (0 restart, 1 power-off) from `device_shutdown()`, newest probe first; requires `BusDevice` |
| `narf_pci_register_remove` | `(u64, usize, u64) -> i32` | `pci_driver.remove`: `extern "C" fn(cookie) -> i32` from the kernel's `pci_device_remove` when the function is unbound while the module stays (hot removal), before its device context goes; requires `BusDevice` |
| `narf_pci_of_node_props` | `(u64, *mut u8, usize, *mut usize) -> i32` | the function's Devicetree node properties (records: `u32` name length, `u32` value length, name, value); `-19` without a Devicetree or node, `-105` with the length when short; requires `BusDevice` |
| `narf_pci_of_mac_nvmem` | `(u64, *mut u8) -> i32` | `of_get_mac_address_nvmem`: the node's `mac-address` NVMEM cell (`nvmem-rmem` fixed-layout providers) into 6 bytes; `-19` no Devicetree / node, `-2` no cell, `-517` unregistered provider, `-22` not a valid unicast address; requires `BusDevice` |
| `narf_pci_intx_pin` | `(u64, *mut u8) -> i32` | `PCI_INTERRUPT_PIN` (0 none, 1..=4); requires `BusDevice` |
| `narf_pci_intx_route` | `(u64, *mut u32, *mut u32) -> i32` | `pdev->irq`: the IOAPIC GSI (`_PRT`) or GIC SPI (`interrupt-map`, pin swizzled to the root bus) with flags bit 0 level, bit 1 active-low, bit 2 GIC; `-2` no pin, `-6` no route; requires `BusDevice` |
| `narf_pci_intx_bind` | `(u64, usize, u64, *mut u16) -> i32` | bind the routed INTx as a masked oneshot line; `extern "C" fn(cookie) -> i32` runs after each delivery, as `narf_irq_set_handler`'s; stores the kernel vector; `-16` shared / bound, `-6` no level route; requires `BusDevice` |
| `narf_pci_intx_unmask` | `(u64) -> i32` | re-enable the line once the handler cleared its source; requires `BusDevice` |
| `narf_pci_intx_set_wake` | `(u64, u32) -> i32` | `enable_irq_wake` / `disable_irq_wake` (`on` 1 / 0) for the bound INTx line; `-2` none bound, `-6` no wake routing; requires `BusDevice` |
| `narf_pci_intx_release` | `(u64) -> i32` | `free_irq` for the INTx line (also at teardown); requires `BusDevice` |
| `narf_usb_config_descriptor` | `(u64, *mut u8, usize, *mut usize) -> i32` | copy the probed configuration descriptor; `-105` with the required length when short; requires `BusDevice` |
| `narf_usb_configure` | `(u64, *const u8, usize, usize, u64, *mut u64) -> i32` | configure endpoints by address (attributes come from the descriptor); returns a request id |
| `narf_usb_control` | `(u64, *const u8, *const u8, usize, usize, u64, *mut u64) -> i32` | 8-byte SETUP + OUT data (or `len = 0` for IN); `SET_ADDRESS` refused; a cleared halt starts an idle bulk endpoint anew at the host controller too |
| `narf_usb_control_msg` | `(u64, *const u8, *const u8, usize, u32, usize, u64, *mut u64) -> i32` | `usb_control_msg`: `narf_usb_control` that ends with `-110` after so many milliseconds, 0 for no limit |
| `narf_usb_submit` | `(u64, u8, *const u8, usize, usize, u64, *mut u64) -> i32` | one bulk/interrupt transfer on a configured endpoint; IN passes a null data pointer and its capacity (4096 bytes at most; for an isochronous endpoint what its descriptors say that it sends in one service interval, below 16 MiB) |
| `narf_usb_poll` | `(u64, u64, *mut u8, usize, *mut usize) -> i32` | `-11` pending; `-105` keeps the result; otherwise copies IN data, stores the length, returns the URB status and consumes the id |
| `narf_usb_cancel` | `(u64, u64) -> i32` | request cancellation of a bulk or interrupt-IN request; keep polling |
| `narf_usb_serial_register` | `(u64, u32, usize, u64, *mut u32) -> i32` | publish `/dev/ttyUSB<N>` backed by the device; kick callback on writes |
| `narf_usb_serial_tx` | `(u64, u32, *mut u8, usize, *mut usize) -> i32` | take bytes writers queued on the node |
| `narf_usb_serial_rx` | `(u64, u32, *const u8, usize) -> i32` | deliver received bytes to readers; returns bytes accepted |
| `narf_usb_set_interface` | `(u64, u8, u8, usize, u64, *mut u64) -> i32` | select an alternate setting: reconfigure its endpoints (isochronous IN included) and send `SET_INTERFACE`; `-16` while a transfer is pending on the old endpoints; returns a request id |
| `narf_usb_video_register` | `(u64, u8, usize, u64, *mut u32) -> i32` | publish `/dev/video<N>` for a VideoStreaming interface; formats and controls come from its descriptors; the event callback runs on each STREAMON / STREAMOFF and each relayed control request |
| `narf_usb_video_request` | `(u64, u32, *mut u32) -> i32` | the waiting request as four `u32`s `[seq, op, payload bytes, frame bytes]`, once the camera is committed to the stream; op is 1 to start, with 0x100 if all frames have that many bytes, 0x200 at SuperSpeedPlus, 0x400 at high speed with a `bcdUSB` of 2.20 and the camera's `UVC_QUIRK_STREAM_NO_FID`, `_INVALID_DEVICE_SOF` and `_MJPEG_NO_EOF`, or 2 to stop; `-11` when none waits |
| `narf_usb_video_done` | `(u64, u32, u32, i32) -> i32` | answer request `seq` with 0 or a negative errno (which fails the ioctl) |
| `narf_usb_video_frame` | `(u64, u32, *const u64, *const u8, usize) -> i32` | deliver one frame to the node's readers, with three `u64`s `[frames begun before it, capture time in ns, flags (1 damaged, 2 the stream has ended: no data)]` |
| `narf_usb_video_header` | `(u64, u32, *const u64, *const u8, usize) -> i32` | deliver the header of one payload (3..=255 bytes) to the metadata node, before its frame, with two `u64`s `[time, USB frame number]` |
| `narf_usb_video_log` | `(u64, u32, u32, *const u8, usize) -> i32` | tell the kernel log a line of up to 512 bytes about the node's camera at `KERN_DEBUG`, behind the camera's name if the third argument is not 0 |
| `narf_usb_video_stats` | `(u64, u32, *const u32, usize) -> i32` | tell what the node's stream has come to since it started, 15 numbers for its file `stats` in debugfs: frames, packets, empty ones, those with an error, those with a broken header; frames with an early, an initial and a constant PTS; frames with enough SCRs and with differing ones; how many USB frames went by, the last, the least and the greatest of them; 1 once there was a packet |
| `narf_usb_frame_number` | `(u64) -> i32` | the number of the USB frame that the controller is in (0..=2047); `-95` if it does not tell |
| `narf_usb_video_ctrl_request` | `(u64, u32, *mut u32) -> i32` | the waiting control request as six `u32`s `[seq, bRequest, selector, unit, length, first 4 bytes of SET_CUR]`, for the camera's VideoControl interface, or its VideoStreaming interface if the unit is 0; `-11` when none waits |
| `narf_usb_video_ctrl_data` | `(u64, u32, u32, *mut u8, usize) -> i32` | all the bytes that SET_CUR request `seq` sends (at most 4096) |
| `narf_usb_video_ctrl_done` | `(u64, u32, u32, i32, *const u8, usize) -> i32` | answer control request `seq` with 0 and the bytes a GET read (at most 4096), or a negative errno |
| `narf_blk_register` | `(u64, *const u8, usize, *const u64, usize, u64) -> i32` | publish a disk: name, geometry `[block size, capacity, max blocks, flags]`, request callback, cookie |
| `narf_blk_copy_in` | `(u64, u64, u64, u64, usize, usize) -> i32` | inside a write request: copy request bytes into one of the module's DMA buffers |
| `narf_blk_copy_out` | `(u64, u64, u64, u64, usize, usize) -> i32` | inside a read request: copy DMA buffer bytes into the request |
| `narf_blk_fill` | `(u64, u64, usize, *const u8, usize) -> i32` | inside a read request: copy module memory into the request (USB drivers) |
| `narf_blk_fetch` | `(u64, u64, usize, *mut u8, usize) -> i32` | inside a write request: copy request bytes into module memory (USB drivers) |
| `narf_usb_wait` | `(u64, u64, u64) -> i32` | wait up to 1 s for a callback-less bulk/interrupt request, polling it inline |
| `narf_usb_autopm_get` | `(u64, usize, u64, *mut u64) -> i32` | keep the device awake, and wake it if runtime PM has suspended it (Linux `usb_autopm_get_interface`): completion, cookie, request id. The request ends once the device is awake; its length is 1 if the device was reset for that. Without it a request to a suspended device is `-113`. Requests to a disk of the driver need none |
| `narf_usb_autopm_put` | `(u64) -> i32` | the end of one `narf_usb_autopm_get`; `-22` without one |
| `narf_usb_needs_remote_wakeup` | `(u64, u32) -> i32` | 1 if the device has to wake the host by itself while it is suspended (Linux `needs_remote_wakeup`); one that cannot stays awake |
| `narf_udelay` | `(u64) -> i32` | busy-wait 1 ns–1 s while the kernel sleep pumps keep ticking |
| `narf_preempt_disable` / `narf_preempt_enable` | `() -> ()` | keep the CPU for the calling upcall, as the holder of a lock that others spin for must; nests; undone when the upcall returns |
| `narf_sleep_lock_begin` / `narf_sleep_lock_end` | `() -> ()` | around a lock the upcall may sleep with, from before the attempt until after the release; nests; undone when the upcall returns |
| `narf_sleep_lock_wait` | `() -> ()` | one step of a wait for such a lock: other tasks of the CPU run, the holder perhaps among them |
| `narf_random_bytes` | `(*mut u8, usize) -> i32` | ≤ 4096 bytes from the health-tested entropy source; `-11` when none is healthy (output zeroed) |
| `narf_smbios_read` | `(usize, *mut u8, usize, *mut usize) -> i32` | copy the firmware SMBIOS structure table from an offset; writes its total length; `-61` with no table |
| `narf_firmware_signed` | `(u64) -> i32` | 1/0: whether an open firmware handle carries a verified signer; requires `Firmware` |
| `narf_module_param` | `(*const u8, usize, *mut u8, usize, *mut usize) -> i32` | the calling module's parameter value (see [Module parameters](#module-parameters)); `-2` undeclared, `-105` with the needed length |
| `narf_pcie_state` | `(u64, *mut u8, usize) -> i32` | 20-byte LE record: Device Caps/Control/Status, Link Caps/Status, upstream Link Control + presence flag; requires `BusDevice` |
| `narf_pci_config_read32` | `(u64, u16, *mut u32) -> i32` | read-only aligned config dword at `0x40..=0xffc` (never the standard header); requires `BusDevice` |
| `narf_wireless_regdomain` | `(*mut u8, usize, *mut usize) -> i32` | the host's installed regulatory domain as one NRGD v1 record (decode with `narf_wireless::reg::parse_domain_record`, which accepts the world domain "00"); `-61` none, `-105` with the needed length; requires `NetIface` |

| `narf_bar_map_control` | `(u64, u8) -> u64` | as `narf_bar_map`, but Device attributes even on a prefetchable BAR (control registers); same handle space |
| `narf_mmio_read8` | `(u64, u64, u64, *mut u8) -> i32` | bounded 8-bit BAR read |
| `narf_mmio_read16` | `(u64, u64, u64, *mut u16) -> i32` | bounded, 2-byte-aligned 16-bit BAR read |
| `narf_mmio_write8` | `(u64, u64, u64, u8) -> i32` | bounded 8-bit BAR write |
| `narf_mmio_write16` | `(u64, u64, u64, u16) -> i32` | bounded, 2-byte-aligned 16-bit BAR write |
| `narf_firmware_signer` | `(u64, *mut u8, usize) -> i32` | copy the verified signer key (32 bytes) of open firmware; -ENODATA when unsigned; requires `Firmware` |
| `narf_register_acpi_driver` | `(*const u8, usize, *const u8, usize, usize, usize, u64) -> i32` | register an ACPI driver: name, NUL-separated HID list, probe/remove callbacks; one driver per module; requires `PlatformDriver` |
| `narf_unregister_acpi_driver` | `() -> i32` | unregister this module's ACPI driver; `-ENODEV` when none; requires `PlatformDriver` |
| `narf_aml_evaluate_method` | `(*const u8, usize, *const u8, usize, *const u8, usize, *mut u8, usize, *mut usize) -> i32` | evaluate an AML method by path; args/results are flat 32-byte quads; `-105` (`-ENOSPC`) with the required length when short; requires `PlatformDriver` |
| `narf_acpi_find_devices_by_hid` | `(*const u8, usize, *mut u8, usize, *mut usize, *mut usize) -> i32` | NUL-separated device paths matching a HID; null buffer + len 0 is a size query; requires `PlatformDriver` |
| `narf_acpi_register_notify_handler` | `(*const u8, usize, usize, u64) -> i32` | subscribe a handler to ACPI notify events on a path; `-ENODEV` unknown path, `-EEXIST` duplicate; requires `PlatformDriver` |
| `narf_acpi_unregister_notify_handler` | `(*const u8, usize, usize) -> i32` | remove a notify subscription; `-ENODEV` when absent; requires `PlatformDriver` |
| `narf_led_register` | `(*const u8, usize, u32, usize, usize, usize, u64, *const u8, usize) -> i32` | publish an LED with set/get/trigger callbacks and an optional default trigger (if the name is taken, as `<name>_1` and so on); requires `PlatformDriver` |
| `narf_led_unregister` | `(*const u8, usize) -> i32` | remove an LED, single-color or multicolor, by the name it was registered with (driven off first); `-ENODEV` when absent; requires `PlatformDriver` |
| `narf_led_register_multicolor` | `(*const u8, usize, *const u32, usize, u32, usize, u64, *const u8, usize) -> i32` | publish a multicolor LED: name, `LED_COLOR_ID_*` channel table, max brightness, `set_channels(cookie, levels, n)`, cookie, optional default trigger; sysfs gains `multi_index` / `multi_intensity`; requires `PlatformDriver` |
| `narf_led_register_trigger` | `(*const u8, usize, usize, u64) -> i32` | publish a trigger: `compute(cookie, value, max) -> level`; requires `PlatformDriver` |
| `narf_led_unregister_trigger` | `(*const u8, usize) -> i32` | remove a trigger; `-EBUSY` while LEDs use it; requires `PlatformDriver` |
| `narf_led_register_trigger_attrs` | `(*const u8, usize, *const u8, usize, usize, usize, u64) -> i32` | publish a trigger with per-LED sysfs attributes (NUL/newline-separated names): `compute(cookie, led, max, elapsed_ms) -> level`, optional `validate(cookie, attr, attr_len, value, value_len) -> errno`; requires `PlatformDriver` |
| `narf_led_trigger_param` | `(u64, *const u8, usize, *mut u8, usize, *mut usize) -> i32` | copy a LED's value of one of the trigger's attributes (from inside `compute`); `-ENOENT` unset, `-105` with the needed length; no cap |
| `narf_led_audio_mic_muted` | `() -> u8` | current audio mic-mute state (0/1) from the LED core; no cap |
| `narf_led_fw_count` | `(u32) -> i32` | number of firmware LEDs of a kind (`0` GPIO, `1` PWM) in the kernel's table; requires `PlatformDriver:Read` |
| `narf_led_fw_describe` | `(u32, u32, *mut u8, usize, *mut usize) -> i32` | copy one firmware LED's `key=value` descriptor; `-ENOENT` no entry, `-105` with the needed length; requires `PlatformDriver:Read` |
| `narf_led_fw_claim` | `(u32, u32) -> i32` | claim a firmware LED for this module; `-EBUSY` held elsewhere, `-EPROBE_DEFER` controller not registered yet; requires `PlatformDriver` |
| `narf_led_fw_release` | `(u32, u32) -> i32` | release a claim this module holds (unload releases them all); requires `PlatformDriver` |
| `narf_led_fw_drive` | `(u32, u32, u64) -> i32` | drive a claimed firmware LED: raw GPIO level, or PWM duty in ns; `-EPERM` when not claimed; requires `PlatformDriver` |
| `narf_led_activity` | `(u32, u32) -> u64` | one system activity counter for a trigger: `0` possible CPUs, `1` CPU online, `2` CPU idle ns, `3` monotonic ns, `4` input-event counter, `5` backlight (`0` off, `1` lit, `2` no panel); unknown source reads `u64::MAX`; requires `PlatformDriver:Read` |

The `more` TX metadata bit is an optional batching hint. PCI and USB
plain-frame callbacks may enqueue or ring each frame immediately; a burst
hint alone does not require an offload callback. Checksum, TSO and VLAN
insertion requests still require explicit support and remain rejected by
plain-frame adapters and the default `Nic::transmit_meta` implementation.

Declare them as you would any foreign function:

```rust
unsafe extern "C" {
    fn narf_printk(ptr: *const u8, len: usize) -> i32;
    fn narf_monotonic_ns() -> u64;
}
```

DMA exports are link-time cap gated. A dual-build driver using them emits
`required_caps=DmaBuffer:Write` in `.modinfo` (the `narf_driver!` macro accepts
the corresponding optional `required_caps` literal); the loader refuses to
resolve those imports when the declaration is absent. MSI-X, IRQ, and poller
exports likewise require `BusDevice` (for example,
`required_caps=DmaBuffer:Write,BusDevice:Write`). Network registration and RX
require `NetIface`; a driver using the full device path normally declares all
three. The USB datapath exports (`narf_usb_*`) require `BusDevice`. Their
`dev` is the token a USB probe received; every request is submitted, then
optionally reported through a completion callback (task context, the
module's domain) and collected with `narf_usb_poll`. `drivers/usb/ftdi` is the
worked example: a USB-serial driver built entirely from completions;
`drivers/usb/ch341` is a second one, for WCH CH340/CH341,
`drivers/usb/cp210x` another (vendor control OUT with a data stage,
interface-indexed requests), and `drivers/usb/pl2303` another, with a
control-OUT data stage (`SET_LINE_CODING`). The block
exports (`narf_blk_*`) require `BlockDevice`. A registered disk joins the
block registry (`/dev/<name>`, partitions, filesystems). Each request runs
synchronously: the kernel calls the module's
`extern "C" fn(cookie, request, op, lba, count) -> i32` (op 0 read, 1 write,
2 flush) in the module's domain, one request per disk at a time, split to the
module's `max blocks`. The module moves data only with `narf_blk_copy_in` /
`narf_blk_copy_out` (to and from its own DMA buffers: PCI drivers) or
`narf_blk_fill` / `narf_blk_fetch` (to and from module memory: USB drivers).
The module never sees the caller's buffer. `drivers/nvme` (`module_probe.rs`)
is the PCI worked example, a polled NVMe host; `drivers/usb/storage` is the
USB one, BOT over bulk requests waited with `narf_usb_wait` (callback-less
requests only; it polls the transfer inline, so a synchronous request
callback never depends on another task running). `drivers/virtio/blk`
(`virtio_blk.ko`) is a second PCI example: one polled split virtqueue in
module-owned DMA, with the virtio capabilities found through
`narf_pci_config_read32`. The platform exports
(`narf_register_acpi_driver`, `narf_aml_evaluate_method`, `narf_acpi_*`,
`narf_led_*`) require `PlatformDriver` and let a module behave like an
ACPI platform driver: register one driver per module against a HID list,
evaluate AML methods, subscribe to notify events, and publish LEDs and
triggers into the LED class. AML values cross the boundary as flat
32-byte quads (tag, int, payload offset/length, or Package child count)
— flat C arguments, one per value field, so no `repr(C)` struct is
shared with the separately compiled module and the signature CRC covers
every field. A module declares `required_caps=PlatformDriver:Write` in
`.modinfo`. The worked example is `drivers/platform/thinkpad_led`
(dual-build): the builtin build registers LEDs directly, the module
build registers through these exports, and `drivers/leds/audio_micmute`
is a trigger-only module that reads the mic-mute feed with
`narf_led_audio_mic_muted` (the one export in the family with no cap).
A trigger that needs per-LED settings registers with
`narf_led_register_trigger_attrs` instead: it names its sysfs
attributes (Linux `led_trigger.groups`, e.g. `pattern` and `repeat`),
the LED class publishes them on each LED while the trigger drives it,
stores the written values per LED, and the trigger's `compute` reads
them back with `narf_led_trigger_param` using the LED id it was
called with. A store restarts the trigger's phase on that LED, and an
optional `validate` callback can refuse a value with `-EINVAL`.
A LED with several colored channels (an RGB status LED, a
white-plus-amber charge LED) registers with
`narf_led_register_multicolor` instead of `narf_led_register`: it
lists its channel colors as Linux `LED_COLOR_ID_*` values, and the
LED class keeps brightness, the per-channel `multi_intensity` values
and the trigger. The module gets one `set_channels` call with every
channel's level already scaled (`brightness * intensity /
max_brightness`), so a trigger blinks the LED in the color userspace
chose. `narf_led_unregister` removes it like any module LED.
GPIO and PWM LEDs that the firmware describes (`gpio-leds` and
`pwm-leds` Devicetree nodes) are driven by the module-only
`drivers/leds/gpio_leds` (`leds-gpio`) and `drivers/leds/pwm_leds`
(`leds-pwm`). The kernel decodes the nodes into a table; the module
reads each entry's descriptor with `narf_led_fw_describe` (name,
default state and trigger, `active-low`, scale and PWM period), claims
it with `narf_led_fw_claim`, registers the LED with `narf_led_register`
and drives the line or channel it claimed with `narf_led_fw_drive`. A
module never gets a controller handle and can drive only what it
claimed.
Triggers that follow system state rather than a pattern (Linux's
`activity`, `cpu`, `input-events` and `backlight`) sample it with
`narf_led_activity` from `compute` and keep their own last sample in
module statics; `drivers/leds/cpu` is the example, registering `cpu`
and one `cpuN` trigger per CPU from one module with the CPU as cookie.
`drivers/platform/system76_kbd` is the module-only ACPI LED example: it
publishes `system76_acpi::kbd_backlight` and handles the firmware's
keyboard hotkeys through the notify export, with no built-in LED.
The cpufreq exports (`narf_register_cpufreq_driver` /
`narf_unregister_cpufreq_driver`, `narf_rdmsr_safe`,
`narf_wrmsr_safe`) require `CpufreqDriver` and let a module behave
like a cpufreq driver: register one driver per module for a backend
kind (`0` Intel HWP, `1` AMD CPPC, `2` ACPI `_PSS`), with its
`init_cpu` / `program` callbacks required and `current` / `suspend` /
`resume` / `exit_cpu` optional (`0` = not implemented). The six
callbacks cross as flat `usize` addresses — no `repr(C)` struct is
shared with the separately compiled module, so the signature CRC
covers every field. `narf_cpuid` and `narf_cpu_current` need no cap
(unprivileged reads). A module declares
`required_caps=CpufreqDriver:Write` in `.modinfo`. Phase 1 only
(registration + accessors; tracker #2932): the core does not call
any driver callback yet, so a phase-1 module registers and
unregisters but is never driven — the tick path and the core
refactor that consumes the registry are phase 2. On aarch64 the
registration and MSR/CPUID exports answer `-ENODEV` (no cpufreq
core on this arch); `narf_cpu_current` works on both arches.
Unload removes the module's cpufreq driver via the loader backstop,
so a dangling callback address can never survive into the tick path.
Unload removes the module's ACPI driver, notify shims, LEDs, and
triggers; an LED that is still registered is driven off first, and a
trigger that LEDs still use answers `-EBUSY` until the backstop
force-reverts those LEDs to no trigger. The retained per-device cap is still checked on every invocation; the
manifest declaration only controls whether the imports can link.

IRQ callbacks never run in hard-IRQ context. The FRAME handler accounts and
wakes an in-tree task, which pins the Live module, enters its effective
load-time domain, and then calls the supplied function. A callback returning
non-zero stops its pump. Device teardown removes the binding before module
text is unmapped.

Do not hand-roll register or descriptor-status spin loops in a module. Use
`narf_mmio_wait32` or `narf_dma_wait8`: the in-tree implementation applies a
wall-clock deadline and pumps the scheduler's responsiveness hooks. The TX
callback passed to `narf_netif_register` borrows its frame only until return;
copy or DMA it synchronously. The RX buffer passed to `narf_netif_rx` is also
borrowed synchronously and may be rewritten in place by the stack before the
call returns.

For multiple adapters, use `narf_netif_register_with_context` with an
`extern "C" fn(u64, *const u8, usize) -> i32` callback. Resolve all BARs,
DMA buffers, ring positions and serialization by the supplied device token.
Two cards with identical PCI IDs are separate contexts. The e1000 and IGC
examples retain up to 32 independent contexts per module image and return
`ENOSPC` when their state table fills.

These stay undefined in the object you build; the loader resolves them
against KSYMTAB and patches the call sites. A name the kernel does not
export is a load-time failure reporting that symbol, not a link error
here — your module is linked long before it meets a kernel.

Every export is `unsafe`, including the ones taking no pointers. The
boundary is unsafe as a whole, because nothing has verified your
arguments, and marking only the pointer-taking ones would imply the rest
had been checked.

Safe wrappers may live in your crate or in a kernel-free dependency
crate: `cargo narf build build-module` links out-of-line code from the
crate's dependencies into the `.ko`, so a wrapper in another crate is
resolved inside the module and only the `narf_*` export it calls is
left for KSYMTAB.

Each export carries a CRC computed from its signature. If the kernel's
signature changes, your module is refused at load with a CRC mismatch
rather than being called with the wrong stack layout. You do not have
to do anything to opt into that: `cargo narf build build-module`
writes the CRC your module was built against for every symbol it
imports into a `.narf_versions` section in the `.ko`, and the loader
checks each entry against the kernel's registered CRC at relocation
time, failing the load with `CrcMismatch` — naming the symbol and
both CRCs — on a disagreement. A `.ko` without a `.narf_versions`
section, or an imported symbol with no entry in it, is likewise
rejected: rebuild the module through `build-module` to gain the
section. No force-load escape hatch exists.

Referencing a symbol that is *not* exported is a load-time failure, not
a link-time one: the relocator reports `SymbolNotFound` naming the
symbol.

## Writing against `narf-module-rt`

[`narf-module-rt`](./rt) is a kernel-free crate built only from
`narf_printk`, `narf_kmalloc`, `narf_kfree`, `narf_monotonic_ns` and the
lock helpers `narf_preempt_*` and `narf_sleep_lock_*`.
Depending on it gives a module:

| Piece | What it is |
|---|---|
| `heap::KernelHeap` | The module's `#[global_allocator]` (installed for you on the kernel target), so `alloc::{vec, boxed, string, format}` work. |
| `printkln!` | Whole-line console output, split only at UTF-8 boundaries. |
| `sync::SpinLock` | For state shared between concurrent upcalls; its guard is `!Send`, and its holder is not preempted, so it must not wait for another task. |
| `sync::SleepingLock` | For a synchronous holder that waits for the hardware or a kernel service; its guard is `!Send`, and waiters let other tasks run. |
| `sync::Mutex` | Async mutex whose guard may be held across `.await`. |
| `time` | `now_ns`, `Deadline`, `sleep_until`/`sleep_ms`, `yield_now`, `spin_ns`. |
| `exec::Executor` | Runs the module's own futures. Keep one in a `static` and call `run()` from every upcall (poller, IRQ vector callbacks, probe). Tasks must be `Send`. |

The kernel never polls a module's futures: a `Future` cannot cross the
KABI. The device poller (`narf_spawn_poller`, every 1 ms) is the
executor's heartbeat; wakers and IRQ callbacks only bring the next pass
forward. Module code always runs in task context, so the locks spin
across CPUs but never mask interrupts.

The kernel makes one call at a time from the pollers, the interrupt tasks
and the USB completion tasks of a module, whatever CPUs those run on: a
callback never meets another of them. An interrupt callback runs on the CPU
that takes the interrupt; a poller without one stays on the CPU it started
on; a USB bulk or interrupt completion runs where the host controller's
interrupt arrives.

These callbacks do not wait for that turn and come on any CPU and at any
time, so what they share with the ones above needs a lock:

- transmit, ethtool and other control callbacks, from system calls;
- the kick of a serial or video node, from a `write` or an `ioctl`;
- the receive drain (`narf_netif_set_rx_drain`), from a network wait;
- the completion of an interrupt-IN request that `narf_usb_cancel` ends. It
  runs inside that call: do not hold a lock that the callback takes.

A probe is no exception. The poller, the interrupt task or the completion of
a transfer that it starts can run on another CPU before the call that
started it returns. Take the lock of the shared state before that call and
store the request id under it.

`modules/rt-smoke` is the reference: it allocates, formats and runs two
futures under an async mutex from `narf_module_init`, and the
`modules/e2e` kernel test loads it on both architectures.

`narf_pci_firmware_query` is for bounded BIOS acquisition in PCI driver task
context, with no IRQ lock held. Its selectors, EFI name/GUID catalog,
bounded AML decoder and single-call buffer helper live in
`src/kabi_pci_firmware_abi.rs`, which is kernel-free and can be included in
the module. ACPI keys 1..12 are WRDS, EWRD, WGDS, PPAG, WTAS, WRDD, SPLC,
ECKV, WBEM, DSBR, GLAI and WPFC. The Intel Wi-Fi DSM uses its fixed GUID,
revision 0 and empty argument package. Both sources require the kernel's
delegated Power authority and the exact PCI endpoint companion. EFI keys
select only cataloged names under the Intel Wi-Fi or Wi-Fi/Bluetooth GUID.

Allocate 12288 bytes for an AML result (256 preorder 32-byte quads maximum,
depth 4, at most 4096 payload bytes) or 65536 bytes for a raw EFI result.
Zero needed means absent. `-28` reports the required length, but a second
call executes firmware again: use `fetch` to avoid repeating AML side effects.
Authority, firmware and ambiguous-companion failures are errors rather than
absent tables. The owner/token and retained probe grant must still match at
the terminal copy, so a retired device's result cannot reach its replacement.

`drivers/wireless/ath11k` is the full-driver example: a whole Wi-Fi driver
that builds both built in and as a `.ko` from one source tree. Its kernel
services sit behind one `platform` module that re-exports the kernel crates
(built in) or `narf-module-rt` plus KABI wrappers (module) under the same
names. Pure protocol crates are linked with their `kernel` feature off.
`modules/e2e/ath11k` loads it.

`drivers/wireless/mt76` (`mt76.ko`, MT7921/MT7922) follows the same shape
for a driver whose kernel-only features (AP/P2P control authorities, WoW,
system PM) are woven through its shared owner: `src/platform/kabi.rs` gives
those types an unconstructible stand-in, so the owner code links unchanged
and the paths that need them cannot be reached. `modules/e2e/mt76` loads it.

`drivers/wireless/ath10k` follows the same shape and adds two patterns. Its
transport was written against `narf-bus` types (`BusDevice`,
`Cap<BusDeviceCap, Write>`, `MmioRegion`, the `pci`/`pci_express` config
helpers); the module platform provides those names over the KABI
(`narf_pci_command`, `narf_pcie_state`, the device-specific config dwords),
so the transport code is unchanged. Kernel-only authorities the radio code merely
carries (`narf_wireless::ap_control`) become structs with a private
uninhabited field, so the code compiles unchanged and no value can exist in
the `.ko`. `modules/e2e/ath10k` loads it.

`drivers/wireless/rtw` (rtw88 USB) is the USB full-driver example. A driver
that names many kernel crates directly can keep its bodies unchanged: its
`platform` module defines modules with the kernel crates' own names
(`platform::narf_time`, ...), and each driver file imports them under
`#[cfg(feature = "module")]`. Import them explicitly, not with a glob: a
glob import that shadows a crate also in the extern prelude (a kernel-free
`narf_wireless`) is ambiguous (E0659). PCI types the USB build cannot have
are uninhabited enums, so shared PCI-only branches compile and are provably
unreachable. A USB function's heartbeat and netdev come from
`narf_usb_spawn_poller` and `narf_usb_netif_*` (the bus-context exports
refuse USB tokens). `modules/e2e/rtw88` loads it.

`drivers/net/aqc1xx` (`aqc1xx.ko`, the whole Aquantia/Marvell Atlantic
driver for every `aq_pci_tbl` id) keeps the platform in one place: an OS
facade `src/os/` whose built-in backend re-exports the kernel crates under
their own names and whose module backend (`src/os/module/`) provides the
same names over the KABI. The Linux-ported files import those names from
`crate::os` only, so both builds compile the same text. Its module
interface transmits through `narf_netif_set_tx_meta_callback` (checksum,
TSO and VLAN requests reach the driver), receives through
`narf_netif_rx_meta`, and registers its `dev_pm_ops` with
`narf_pci_pm_register`. Its datapath is
the built-in one over the netdev datapath exports (`src/os/module/data*.rs`,
`DATAPATH_ABI_DESIGN.md` "Module netdev datapath"): kernel TX queues behind
the stack's `pfifo_fast` qdisc with busy frames handed back for requeue,
owned frames built in kernel pools and mapped in place, `skb->priority` and
TX timestamp requests with each frame, the `Interface` adapter with its
per-queue RX rings, and native XDP run on the RX pages in place.
Its control plane crosses through op channels:
ethtool (`narf_netif_set_ethtool_callback`, hooked under the facade's
`set_device_control`), hwmon, the PHC and the MACsec offload, plus the
shutdown upcall, the Devicetree MAC, the routed INTx line and 64-bit MMIO
(see "Control plane" below). `modules/e2e/aqc1xx` loads it.

`drivers/wireless/iwlwifi` takes the same split for a driver whose files name
the kernel crates directly. Its `src/iwlwifi/module/kernel.rs` defines
modules named like the kernel crates (`narf_time`, `narf_io`, ...) holding the
subset the module-built files use, and each such file adds
`#[cfg(feature = "module")] use crate::iwlwifi::module::kernel::*;`, which
shadows the absent extern crates; the built-in build is untouched. Roles the
module does not carry are uninhabited types under the shared code's names
(`module/absent.rs`), so that code compiles unchanged and the unreachable
paths are proven so by the type checker. `modules/e2e/iwlwifi` loads it.

## Control plane: op channels

A kernel object with many methods (an interface's `NicControl`, a
`HwmonDevice`, a `HardwareClock`, a `MacsecOffload`) crosses as one **op
channel**: the module registers one
`extern "C" fn(cookie: u64, op: u32, req: *const u8, req_len: usize,
reply: *mut u8, reply_cap: usize, out_len: *mut usize) -> i32` with the
encoding's version (`CTL_ABI_VERSION`; another version is `-EPROTO`),
and the kernel's adapter (`kabi_ctl.rs`, `kabi_ptp.rs`, `kabi_macsec.rs`)
implements the trait by calling it, one op per method, in the module's
domain through the call gate.

- `op` is an `ETH_OP_*`, `HWMON_OP_*`, `PHC_OP_*` or `MACSEC_OP_*` code;
  `req` is the op's `#[repr(C)]` request record (plus a variable tail where
  the op says so), lent for the call.
- The module writes the reply to `reply`, its length to `*out_len`, and
  returns 0, or returns a negative errno. A reply longer than `reply_cap`
  returns `-ENOBUFS` with the length needed; the kernel calls again with
  that much room (up to 1 MiB).
- The records and op codes are `modules/src/kabi_ctl_abi.rs` (the
  plumbing, ethtool, hwmon), `kabi_ptp_abi.rs` and `kabi_macsec_abi.rs`: plain C
  structs, explicit padding, every size asserted at compile time, `u8` for
  `bool`, a `has_*` byte for `Option`, `u128` link-mode masks as four `u32`
  words (least significant first). The file is kernel-free and names its
  type universe through its mount point (`super::nic`, `super::rss`,
  `super::phc`, `super::macsec`), so a Rust module compiles the kernel's
  own source (`#[path]`) against its mirror types and the two sides cannot
  drift; a C module follows the same layouts.
- Static facts cross once, at registration, where Linux fixes them too:
  the private-flag names, a hwmon device's channels and their visibility,
  `ptp_clock_info`'s counts, flags and pin table. The kernel never calls a
  module from inside one of the module's own export calls.
- A method the module does not carry runs the kernel trait's default on
  top of the forwarded ones, exactly as for a built-in driver. A failed
  call (the module is going) answers what the trait's default would; a
  non-`Result` method that cannot be answered says the device is absent.
- Everything is keyed by `(owner, dev)`. The device context's retirement
  withdraws the ethtool ops, hwmon devices, clocks (open `/dev/ptpN`
  descriptors keep a clock whose ops answer `-ENODEV`), MACsec offloads and
  SecY handles, the shutdown callback and the INTx line.

A sound card is the same shape (`kabi_sound.rs`, records in
`kabi_sound_abi.rs`): `narf_snd_card_register(dev, info, len,
CTL_ABI_VERSION, callback, cookie, &card, &generation)` publishes the
module's card in the sound facade's registry — the kernel owns
`/dev/snd`, the ALSA PCM/control surface and stream state; the module
owns the controller/codec and answers `SND_OP_*` calls (open,
hw_params, prepare, trigger, pointer, copy-mode write/read, mixer
get/put/TLV). Identity, per-direction capabilities, default params
and the control list cross once in `info`
(`kabi_sound_abi::encode_card`); sample data is copy-mode, no DMA
buffer is shared. Registration is generation-stamped:
`narf_snd_card_unregister(dev, card, generation)` and
`narf_snd_control_changed(dev, card, generation, index, kind)` name
the registration they mean, a stale generation is `-ENOENT`, and open
stream leases refuse after unregister or device-context retirement
instead of reaching a successor card. `dev` is the probed device
token, or 0 for a virtual card with no bus function (Linux's platform
device): `drivers/audio/snd-dummy` is the reference consumer, loading
it is the opt-in, and the unload sweep retires its card if exit does
not. This is the platform the HDA/ACP `.ko` builds port onto; until a
body answers the ops its probe stays `-ENOSYS` rather than publishing
a dead card.

MACsec keeps the kernel's SecY objects in the kernel. A context carries
the SecY as a view (its SAs' next PN and `active` as they were), its live
SecY as a handle id, and an SA is named `(handle, direction, SCI, AN)`:
the driver's later reads (`netif_running`, `is_dead`, a fresh view) and
writes (the SA stats ops' PN write-back, `macsec_pn_wrapped`) are
`narf_macsec_secy_*` / `_sa_set_next_pn` / `_pn_wrapped` calls on the live
objects.

## Lifecycle symbols

Every NARF module exports two C-ABI symbols the kernel calls:
`narf_module_init` and `narf_module_exit`. You write them directly —
there is no macro, and deliberately so. The plumbing is six lines, and a
macro to hide it would have to live in a crate you depend on, which for
anything but a trivial one means compiling a second copy of kernel code
into your module.

```rust
#![no_std]

/// Called once, after relocations are applied and the image is sealed.
/// Return 0 for success, or a negative errno.
#[unsafe(no_mangle)]
pub extern "C" fn narf_module_init() -> i32 {
    if !hardware_present() {
        return -19;   // -ENODEV
    }
    0
}

/// Called on `rmmod` once the refcount reaches zero. Optional — omit it
/// and the loader treats the module as having nothing to tear down.
#[unsafe(no_mangle)]
pub extern "C" fn narf_module_exit() {
    teardown_everything();
}
```

Returning the errno yourself is the point: a wrapper that mapped a
`Result` onto `0` / `-1` would throw away exactly the distinction
`insmod` reports to the user.

## Declaring capability requirements

A module that calls cap-gated kernel exports must list the cap in
its `required_caps=`. The kernel refuses to link the export
otherwise. Example:

```rust
// In your module:
fn my_init() -> Result<(), &'static str> {
    // This call uses narf_block::register_block_device, which is
    // a cap-gated export requiring `CapKind::BlockDevice`.
    narf_block::register_block_device(/* … */);
    Ok(())
}
```

Your `modinfo.txt` must contain:

```
required_caps=BlockDevice:Write
```

If you forget, the loader rejects the module with:

```
modules: load rejected — required cap BlockDevice missing for
         symbol narf_block_register_block_device
```

## Module parameters

A module declares its parameters, with defaults, in a `.narf_kparams`
section: one `name=value` per line. The simplest way is a `#[used]`
static, which survives `build-module`'s section GC (it is emitted
`SHF_GNU_RETAIN`):

```rust
#[used]
#[link_section = ".narf_kparams"]
static KPARAMS: [u8; 18] = *b"debug=0\nring=4096\n";
```

(or inject a text file with `objcopy --add-section
.narf_kparams=kparams.txt --set-section-flags .narf_kparams=alloc,readonly`
after the build).

At load the kernel parses the section into the module's parameter slots,
then applies, in order:

1. every `<module>.<name>=value` token on the kernel command line, where
   `<module>` is the `.modinfo` `name=` (`ath11k.ssid=lab` sets `ssid`
   for a module named `ath11k`), and
2. the load's own `name=value` arguments (`init_module`'s parameter
   string; `domain=` is the placement option, not a parameter) — so an
   explicit load argument wins, as with Linux `modprobe`.

Values for names the module does not declare are ignored. The result is
mirrored at `/sys/module/<name>/parameters/<p>` (readable and writable).

Inside the module, read the current value with `narf_module_param`
(`-2` for an undeclared name, `-105` with the needed length when the
buffer is short), or through `narf-module-rt`:

```rust
let debug = narf_module_rt::param::get("debug")
    .ok()
    .and_then(|v| v.parse::<u32>().ok())
    .unwrap_or(0);
```

Values are strings; the module parses them. Anything on the kernel
command line is readable by every process through `/proc/cmdline`, so
secrets belong in a load-time argument, not there.

## Loading the module

Once compiled and `objcopy`'d into a `.ko`, load it via the
syscall:

```rust
use narf_modules::syscalls::sys_init_module_with_params;

let bytes: Vec<u8> = std::fs::read("rtl9999.ko").unwrap();
let module = sys_init_module_with_params(&bytes, "domain=driver3").expect("load");
```

Or from userspace via the system call (post-syscall-wiring):

```sh
# The loader-facing equivalent passes `domain=driver3` as the module params.
modprobe rtl9999 domain=driver3
```

Drivers that must register their hardware match before the boot-time device
probe can be staged in the initramfs and selected on the bootloader-supplied
kernel command line:

```text
modules_load=lib/modules/rtl9999.ko modules_domain=driver3
```

`modules_load=` accepts comma-separated archive paths. Autoload runs after the
kernel ABI and trust roots exist but before `Stage::Device`. The optional
`modules_domain=` value is the administrator's placement decision and
overrides each image's `target_domain=` author hint. Runtime-loaded text can
never be placed in `FRAME`; normal signature, ABI-hash, and required-capability
checks still apply.

Use `modules_domains=lib/modules/a.ko=driver2,lib/modules/b.ko=driver3` for
per-image placement; `modules_domain` remains the fallback. A distribution can
put an external Cargo manifest, signing inputs, initramfs path, and placement
in a source-neutral
[`--composition` file](../docs/extending/composition.md), avoiding NARF
workspace edits.

To unload:

```rust
use narf_modules::syscalls::sys_delete_module;
sys_delete_module("rtl9999").expect("unload");
```

Or:

```sh
rmmod rtl9999
```

## A complete "hello world" module

```rust
#![no_std]

extern crate alloc;
use alloc::sync::Arc;

use narf_filesystem::procfs::{register_proc, ProcFile, unregister_proc};

#[derive(Debug)]
struct HelloFile;

impl ProcFile for HelloFile {
    fn read(&self) -> alloc::vec::Vec<u8> {
        b"hello from rtl9999\n".to_vec()
    }
}

fn my_init() -> Result<(), &'static str> {
    register_proc("foo", Arc::new(HelloFile));
    Ok(())
}

fn my_exit() {
    unregister_proc("foo");
}

#[unsafe(no_mangle)]
pub extern "C" fn narf_module_init() -> i32 {
    match my_init() {
        Ok(()) => 0,
        Err(_) => -22,   // -EINVAL
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn narf_module_exit() {
    my_exit()
}
```

With:

```
# modinfo.txt
name=rtl9999
version=0.1.0
license=GPL-2.0-or-later
author=Example
description=Hello world
target_domain=misc
kernel_abi=0x00000000
```

After `modprobe rtl9999`, `cat /proc/foo` prints `hello from
rtl9999`. After `rmmod rtl9999`, `/proc/foo` is gone.

## Reference counting

If your module exposes long-lived handles (open file descriptors,
held capabilities), you must increment the module's refcount when
the handle is acquired and decrement when it's released. The
kernel refuses to unload a module with non-zero refcount.

```rust
use narf_modules::registry;

fn open_handle() {
    if let Some(m) = registry::lookup("rtl9999") {
        m.refcount.get();
    }
}

fn close_handle() {
    if let Some(m) = registry::lookup("rtl9999") {
        m.refcount.put();
    }
}
```

Phase 1 caveat: there's no automatic instrumentation. Authors must
do this by hand. A future `Arc<Module>`-rooted holder type will
make refcount management RAII.

## Reading the manifest at runtime

```rust
if let Some(m) = narf_modules::registry::lookup("rtl9999") {
    let v = &m.manifest.version;
    // …
}
```

## Lifecycle errors

`init` returning a non-zero value:

  * `-19` — `ENODEV`, device not present. The kernel logs but
    doesn't taint.
  * `-22` — `EINVAL`, generic bad-arg.
  * Any other negative value is surfaced verbatim in the kernel
    log + syscall return.

`exit` returning is mandatory once `rmmod` is in progress —
there's no way to refuse from inside `exit`. To refuse unload,
keep the refcount non-zero.

`rmmod` itself answers `-EBUSY`, changing nothing, while:

  * the module's `init` is still running;
  * another unload of it is already in progress;
  * any kernel callback is inside the module's text (a probe, poller, IRQ
    or USB completion, netif TX, block request). Every callback pins the
    module for its duration automatically; you do not take references
    for them.

Once `rmmod` succeeds no callback is running and none can start: `exit`
runs exactly once, then the kernel withdraws your matches, device
contexts, disks and interfaces before unmapping the image.

## Differences vs Linux `.ko`

| Aspect | Linux | NARF |
|---|---|---|
| Manifest format | NUL-separated k=v in `.modinfo` | Same |
| Lifecycle ABI | `init_module()` / `cleanup_module()` C symbols | `narf_module_init` / `narf_module_exit` |
| Cap requirements | `EXPORT_SYMBOL_GPL` ± LSM hooks | Per-symbol `required_cap` + manifest declare |
| Isolation | None (driver in TCB) | PKS/MTE per-domain |
| ABI versioning | per-symbol CRC + `vermagic` | per-symbol CRC + per-kernel `kernel_abi` hash |
| Signature | Linux-signing-keys / PKCS#7 (RSA, ECDSA, ML-DSA) | `sign::SignatureVerifier` (Ed25519-over-BLAKE3, ML-DSA-65, or both; `NARF_MODULE_SIGNATURE_POLICY` any / pq / dual; fail-closed: unsigned / untrusted-signer / invalid-signature images rejected; unsigned loads only under the developer/CI-only `module-allow-unsigned` feature) |
| Parameters | `module_param!` macro | `.narf_kparams` section + `params::find` |

## Diagnostics

  * `/proc/modules` — one-line summary per loaded module.
  * `/sys/module/<name>/` — per-module attributes
    (`name`, `version`, `refcnt`, `taint`, `initstate`, `size`,
    `parameters/<p>`, `sections/<sec>`).
  * `/sys/kernel/abi_hash` (planned) — the kernel ABI hash a
    module's `kernel_abi=` must match.

## System sleep and shutdown

A device that must survive system sleep, or be put in reset on reboot,
registers one callback with `narf_register_device_pm(dev, callback, cookie)`
(Linux `dev_pm_ops` `.suspend` / `.resume` and `pci_driver::shutdown`). The
kernel enters it through the module call gate, in task context, as
`callback(cookie, event, arg)`:

| `event` | When | `arg` | Return |
|---|---|---|---|
| 1 suspend | async system-PM prepare, before device interrupts are gated | 0 suspend-to-idle, 3 S3, 4 S4 | 0 done, 1 still running, or `-errno` |
| 2 resume | after the synchronous device resume restored the transport | 0, or 1 for a USB device that was reset | as suspend |
| 3 shutdown | reboot / power-off | 0 | ignored |

Suspend and resume are polled. Start the work on the module's executor on
the first call and return 1. The kernel calls again about every millisecond,
up to 120 s (Linux's `DPM_WATCHDOG_TIMEOUT` default), while the device's
IRQ and poller upcalls keep running. Return the work's result when it ends.
At suspend, `-16`, `-11` or `-110` abort the transition as retryable and any
other error as a driver failure. After a failed suspend the kernel does not
call resume for this device, so leave it working. Shutdown runs with the
system otherwise idle: drive your executor yourself (as `narf_module_exit`
does) until the device is in reset, within a fixed budget. The registration
goes inert when the device context is retired. `ath11k.ko` is the first
user (`drivers/wireless/ath11k/src/ath11k/iface_module.rs`).

A PCI function sleeps in D3, as Linux's PCI bus has it: after suspend returned
0 for every device the kernel saves its configuration and puts it there, and
before resume it is in D0 again with its configuration, MSI and MSI-X. Program
the registers behind the BARs again on resume and touch none of them in
between. A function that the driver left in a low-power state is not touched.
D3 arms PME when the driver enabled wakeup (`narf_pci_pm_op`).

If the device has disks (`narf_blk_register`), register the callback before
them. The kernel then holds new requests back from before suspend until after
resume, except for S4, and no request runs when suspend is called.

A USB device may lose its state in the sleep. By default it is unbound then and
probed again. A driver that can go on (Linux `reset_resume`) sets flag 16 in
`narf_register_usb_driver`. If the same device is still there, the kernel
resets it, sets its configuration and the endpoints of the last
`narf_usb_configure` again, and resume gets `arg` 1. Everything else that the
driver told the device is lost. An error from that resume has the device probed
again. A driver with a request still pending or with an alternate setting
selected is always probed again. `drivers/usb/storage` is the worked example.

## Live DMA rings and unload

Set `narf_dma_retain_on_teardown(dev, 1)` before exposing DMA addresses to a
controller. In `narf_module_exit`, stop engines and interrupts and wait for the
controller's documented master-request drain. Clear retention with value 0
only when that fence succeeds. On failure, leave retention set: the kernel
withdraws the device and quarantines its DMA allocations after unload.
`drivers/net/igc/src/module_probe.rs` implements this pattern using the shared
I225/I226 protocol. Clearing PCI Bus Master alone does not prove completion.

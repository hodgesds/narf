# Device-datapath C-ABI — design

Status: **Stages 0–4 implemented (copy-mode e1000 reference)**. Owner: driver
dual-build effort.

## Problem

The original loadable-driver path could register a PCI match through
`narf_register_pci_driver`, but could not bring up or drive the device because
PCI config, BAR/MMIO, DMA, MSI-X/IRQ, polling, and subsystem registration were
Rust-ABI only. The staged C ABI below closes that gap for a copy-mode network
driver; e1000 is the reference implementation. Block registration and
zero-copy/IOMMU-backed module mappings remain later extensions.

See `modules/src/kabi.rs` for the existing (deliberately tiny) export surface
and its CRC/`kernel_abi`-hash versioning; this is a large, deliberate addition
to it.

## Non-goals (for the first slice)

- Zero-copy DMA into the module's own address space (frame payloads copied
  through kernel-domain accessors first; zero-copy is a later optimization).
- A general IOMMU per-domain mapping story (the IOMMU is identity-mode today —
  `io/src/iommu.rs`).
- Hot-unplug / surprise-removal of a module-driven device.
- Non-PCI buses (I²C/SPI/platform) — separate per-bus registration exports,
  out of scope here. USB has both halves: registration
  (`narf_register_usb_driver`) and the transfer datapath below
  ([USB transfer datapath](#usb-transfer-datapath)).

## The core constraint

From the primitive inventory, every rich kernel object a driver touches is
`repr(Rust)` and most of the execution primitives are `Future`-based:

| Primitive | Why it can't cross C-ABI as-is |
|---|---|
| `Cap<BusDeviceCap, Write>` | `repr(Rust)`; the module trampoline retains it only in a kernel-owned device context |
| `MmioRegion` (`bus/src/bar.rs`) | `repr(Rust)`; and its VA is a kernel mapping the module's PKS domain can't touch |
| `DmaBuffer` (`io/src/lib.rs`) | `repr(Rust)`; `cpu_ptr()` is a kernel direct-map pointer (but `dma_addr().raw()` is a plain `u64`) |
| `MsixTable` / `MsixVector` | `repr(Rust)` (private fields) |
| `spawn*` (`scheduler`) | all take `impl Future` — a `.ko` can only hand over an `extern "C" fn` |
| `wait_for_irq` | returns a `Future` — same problem; but the sync `SyncHandler = fn(u64) -> IrqStatus` path IS C-compatible |
| `iface::register` / `registry().register` | `SendFn`/`TxMeta`/`Interface` are `repr(Rust)`/trait objects |
| domain enter/exit | PKS/MTE-specific `repr(Rust)` scope guards |

## Architecture: handle table + callback trampolines

One pattern resolves all of the above — effectively an in-kernel "syscall"
interface for modules:

1. **The kernel keeps every rich object; the module holds only opaque `u64`
   handles.** On probe, the kernel mints a **device context** keyed by the
   device token, holding the `Cap<BusDeviceCap, Write>`, mapped BARs, DMA
   buffers, the MSI-X table, and the registered interface. Each resource the
   module creates (map a BAR, alloc DMA, claim a vector) returns a `u64`
   handle into that context. The module never sees a Rust object or a kernel
   pointer.

2. **Every module→kernel call is a C-ABI export** that takes a handle (+ the
   device token for cap lookup), **re-validates the stored cap**
   (`Cap::invoke()`), performs the op through the **kernel** bridge, and returns
   a primitive / errno. MMIO reads/writes, DMA descriptor access, config
   access, MSI-X programming, and netif RX all go through these.

3. **Every kernel→module call is a trampoline** that pins a Live module,
   enters its effective domain (`domain::enter`), calls the module's
   `extern "C"` callback, and exits. Hard IRQ handlers never execute module
   text: they account/wake in FRAME and an in-tree task performs the upcall.
   The module supplies callbacks for probe, deferred IRQ work, netif TX, and
   the background poll loop.

4. **The in-tree shim owns all `Future`s.** Because `spawn*`/`wait_for_irq` are
   `Future`-based and a `.ko` cannot produce a `Future`, a small in-tree shim
   owns the async task: it `await`s the IRQ/timer and then calls the module's
   `extern "C"` poll callback (trampolined into the module domain). The module
   is pure synchronous `extern "C"` code; the async machinery stays in-tree.

This makes the module boundary a narrow, auditable set of C functions +
callbacks, with the cap checked on every op and the PKS domain entered on every
upcall — the isolation model the module system already established holds.

### Handle / context model

```
DeviceCtx (kernel-side, keyed by dev_token):
    owner:      ModuleId                     // resolves effective load-time domain
    cap:        Cap<BusDeviceCap, Write>   // from probe; validated on every op
    device:     BusDevice
    bars:       Vec<MmioRegion>            // 1-based handle -> mapped BAR
    dmabufs:    Vec<Option<Cap<DmaBuffer, Write>>> // monotonic handle -> buffer
    msix:       Option<MsixTable>
    iface:      Option<(name, ifindex, tx_callback)> // legacy stack entry; cap-gated ABI
    irq_cbs:    Vec<(vector, extern "C" fn(u64) -> i32, cookie)>
    poll_cb:    Option<(extern "C" fn(u64) -> i32, cookie)>
```

Handles are indices into per-context tables (not raw pointers). DMA slots are
never reused during a context's lifetime, so a freed handle remains stale
instead of aliasing a later allocation; stale/forged handles return `-EINVAL`,
never a wild dereference. Context + all resources are torn down on module
unload (see Lifetime).

## Export surface (staged)

All `extern "C"`, all errno-returning `i32` (or `u64` handle, `0` = invalid),
added to the `kernel_abi!{}` block. `dev` = device token the probe received.

**Stage 1 — PCI + MMIO**
```
narf_pci_prepare_probe(dev) -> i32                 // park inherited DMA/decode, checked D0 entry
narf_mlx4_reset(dev) -> i32                       // fresh or resuming ConnectX-3 PF reset + PCI restore
narf_pci_enable(dev, cmd_bits: u16) -> i32          // set/readback Command, cap-checked
narf_bar_map(dev, bar_idx: u8) -> u64               // -> mmio handle (0 = fail)
narf_mmio_read32(dev, mmio: u64, off: u64, out: *mut u32) -> i32
narf_mmio_write32(dev, mmio: u64, off: u64, val: u32) -> i32
narf_mmio_wait32(dev, mmio: u64, off: u64, mask: u32, expected: u32, timeout_ns: u64) -> i32
```

`narf_pci_prepare_probe` is for a fresh, exclusively executing probe token,
before mapping BARs or allocating DMA/MSI-X/pollers/interfaces. It refuses
existing resources (`-EBUSY`) and resolves the caller's exact device authority;
the D0 wait holds no context spinlock. It leaves BME and memory decode off and
INTx disabled. The module enables memory for setup, then BME only after owning
and programming every DMA ring. PCIe No Snoop Enable is cleared/readback for
cached coherent DMA; unrelated controls and RW1C Device Status are preserved.
`narf_pci_enable` returns `-EIO` when configuration disappears or requested bits
do not latch. Preparation is not a DMA completion or teardown fence.

`narf_mlx4_reset` follows `narf_pci_prepare_probe` for a fresh ConnectX-3 PF
before any BAR/DMA/poller/interface resources are published. It claims the
hardware ownership register, performs the Linux semaphore/reset sequence,
and restores a PCI snapshot captured by the kernel. Wrong owner/token,
other PCI IDs, live resources, semaphore timeout and unavailable hardware
fail. It grants no raw header-write interface and is not a live reset API.

The first ABI intentionally exports only the 32-bit MMIO width needed by
e1000. PCI configuration reads and additional MMIO widths are not part of the
implemented contract; they should be added only with a concrete driver and
their own ABI review.

**Stage 2 — DMA**
```
narf_dma_alloc(dev, len: usize) -> u64              // -> dma handle; allocated in the device's domain
narf_dma_addr(dev, dma: u64, off: u64, out: *mut u64) -> i32   // device-visible address for descriptors
narf_dma_write(dev, dma: u64, off: u64, src: *const u8, len: usize) -> i32  // kernel-domain memcpy in
narf_dma_read(dev, dma: u64, off: u64, dst: *mut u8, len: usize) -> i32     // kernel-domain memcpy out
narf_dma_wait8(dev, dma: u64, off: u64, mask: u8, expected: u8, timeout_ns: u64) -> i32
narf_dma_free(dev, dma: u64) -> i32
```

**Stage 3 — MSI-X / IRQ + poller**
```
narf_msix_enable(dev) -> i32
narf_msix_claim(dev, out_vector: *mut u16) -> i32   // alloc + program a vector to a kernel-alloc'd IDT slot
narf_irq_set_handler(dev, vector: u16, cb: usize, cookie: u64) -> i32
narf_spawn_poller(dev, cb: usize, cookie: u64) -> i32
  // in-tree shim spawns a Future that waits on the device's IRQ/a tick and calls cb (trampolined)
  // cb is the address of extern "C" fn(u64) -> i32; non-zero retires the pump
narf_register_device_pm(dev, cb: usize, cookie: u64) -> i32
  // cb is extern "C" fn(cookie: u64, event: u32, arg: u32) -> i32: system
  // suspend (1, arg = 0/3/4 target) and resume (2, arg = 1 if a USB device was
  // reset), polled while cb returns 1,
  // and shutdown (3, synchronous). See modules/src/module_pm.rs.
```

**Stage 4 — netif registration + the e1000.ko proof**
```
narf_netif_register(dev, mac: *const u8 /*6*/, tx_cb: extern "C" fn(frame: *const u8, len: usize) -> i32, out_ifindex: *mut u32) -> i32
narf_netif_register_with_context(dev, mac: *const u8 /*6*/, tx_cb: extern "C" fn(dev: u64, frame: *const u8, len: usize) -> i32, out_ifindex: *mut u32) -> i32
narf_netif_rx(dev, ifindex: u32, frame: *mut u8, len: usize) -> i32  // synchronous stack delivery; XDP may rewrite
narf_netif_set_link(dev, ifindex: u32, carrier: u32) -> i32 // physical carrier only; 0 or 1
```
The kernel registers a legacy-stack interface with a permanent in-tree
`SendCtxFn` trampoline; the unloadable callback address remains only in the
owner/device context. The module's TX callback receives borrowed frame bytes
and copies them into its DMA buffer; its poll/IRQ callback drains the RX ring
and calls `narf_netif_rx`. The KABI imports are link-time gated by
`NetIface:Write`, and every runtime operation revalidates the retained device
capability.

Rough surface: ~20 exports. Each adds a CRC entry and moves the
`kernel_abi` hash once (modules are already hash-gated, so this is expected);
`nm -u` gate + `clippy --module-config` already cover the `.ko` side.

## Framekernel: end-user frame/domain placement at load time

NARF is a framekernel: a minimal Ring-0 TCB (`DomainId::FRAME = 0`, the *frame*)
plus hardware-isolated domains (`DRIVER_0..`, `SCRATCH`, …). A loadable driver is
a service that lives **outside** the TCB, confined to a domain. The datapath ABI
above is precisely the frame boundary for that service — so this design must get
the *placement* decision right, not just the mechanics.

**Principle: the module author does not choose their own isolation; the end
user does.** Before this work the loader took the domain solely from the
module's own `target_domain=` modinfo. The implemented policy is:

- `target_domain=` becomes an **author hint / request**, not the authority.
- `init_module` accepts an **end-user domain selector at load time** (via a
  module param, e.g. `domain=driver2`, or a dedicated loader argument/policy),
  which **overrides** the manifest hint. The person running the kernel decides
  how much to isolate a module they didn't write.
- The effective domain is **clamped by policy**: a module can **never** be
  placed in `FRAME` (the TCB) — that is the invariant the framekernel rests on.
  A future signature/policy table may further restrict which non-FRAME domains
  a given signer may request.
- This stacks with the existing `required_caps` gating (also requests the
  loader grants or denies): the user controls both **where** a module runs
  (domain = isolation) and **what** it may do (caps = capability envelope).

The datapath ABI honors this automatically: each device context records its
owner `ModuleId`; every upcall resolves that owner's effective load-time domain
and enters it, while `narf_dma_alloc` takes the active domain from that gated
call context. Thus the selected placement flows through MMIO/DMA/IRQ/poll/TX
without trusting a module-supplied domain value.

Built-in drivers never consume the loader parameter. Their code placement and
resource domains are compile-time choices; the built-in e1000 path, for
example, assigns its coherent rings to `DomainId::DRIVER_0` statically.

Net effect: *even if someone else wrote the module, the end user chooses how it
is loaded* — which domain it is isolated in, and which capabilities (and thus
which parts of this ABI) it may use.

## Cap threading

`narf_register_pci_driver` registers a vendor/device pair.
`narf_register_pci_class_driver` registers an exact class, subclass and
programming interface. For example, `nvme.ko` registers `01:08:02` for
standard PCI NVMe controllers. Both match types retire with the registering
module and receive the same owner-scoped device token.

`module_probe_trampoline` **stores** the `Cap<BusDeviceCap, Write>` in the
device context keyed by `dev_token` before calling the module's probe, and
removes it when the module unloads. Every device export looks the context
up by `dev` and invokes an operation through the retained cap before touching hardware — so a
module can only drive a device it was actually probed for, and only while its
cap is live.

## DMA safety (the load-bearing decision)

`alloc_coherent` draws from the flat buddy allocator (not a domain-tagged
heap) with the IOMMU in identity mode, and `DmaBuffer::cpu_ptr()` is a kernel
direct-map pointer. Module scope narrows PKS/PCID to the module's own domain
**plus the kernel's** (`modules/DESIGN.md`, "What this does NOT do"), and the
direct map is the kernel's, so a module's domain can in fact reach that
pointer; what a module lacks without an export is the pointer itself, and a
lifetime contract for it. Three options:

- **(A) Kernel-domain accessors (recommended for the slice).** The module never
  touches DMA memory directly; it builds descriptors and moves frame bytes via
  `narf_dma_write`/`narf_dma_read` (kernel-domain memcpy, cap-checked). PKS
  isolation is fully preserved; cost is one memcpy per packet (same as a
  copy-mode driver). Simplest to get right.
- **(B) Map DMA pages into the module domain.** Zero-copy, but relaxes PKS for
  those pages and, without a per-domain IOMMU, gives the device (and the
  module) broad physical reach. Defer until there's a per-domain IOMMU story.
- **(C) Bounce via the iface DMA pool.** Only helps net.

Recommendation (first slice): ship **(A)**; note (B) as a perf follow-up gated
on IOMMU per-domain mapping.

**(B) landed for ring-walking drivers** as `narf_dma_alloc_mapped` (see "PCI
identity, plain MSI and mapped DMA" below), alongside (A). Its justification is
the reachability fact above, not a per-domain mapping: the pointer grants no
access the module's domain did not already have, and the export is the
contract that a later per-domain DMA keying (with the IOMMU story) narrows. A
driver with tens of descriptor rings and multi-megabyte link-descriptor banks
(ath11k) cannot afford one cap-checked export call per descriptor word.

## Lifetime / unload (prerequisite)

Driving hardware from a module makes unload load-bearing: on `rmmod` the kernel
must quiesce the device (disable bus-master + MSI-X), stop the poller, drop the
registered interface, free DMA buffers, release BAR handles, and remove the
match + thunk from the bus registry — **before** the module's text is unmapped,
or an IRQ/poll/TX callback would call into freed code. Stage 0 now wires
owner-attributed match/context removal into `delete_module` and clears PCI
command bits enabled through the context. The underlying `ioremap` remains in
the bus-wide mapping cache, whose entries are shared and not reference-counted;
tearing it down per module would invalidate other users of the same BAR.

## Staging & proof

1. **Stage 0 — loader groundwork** (**implemented**):
   (a) device-context table + deregistration wired into `delete_module`
   (teardown before text unmap); (b) **end-user load-time domain placement** —
   `init_module` honors a user-supplied `domain=` selector that overrides the
   manifest `target_domain` hint, clamped so a module can never land in `FRAME`.
   Both are module-system changes independent of
   the ABI surface and gate the framekernel placement story.
2. **Stage 1 — PCI + MMIO** exports (**implemented**); cap stored in the context. Smoke: a `.ko`
   maps BAR0 and reads the e1000 device-status register.
3. **Stage 2 — DMA** exports (**implemented**). Smoke: the e1000 `.ko` allocates
   a coherent buffer in its operator-selected domain, writes a descriptor-shaped
   pattern, reads it back, resolves the device address, proves stale-handle
   rejection after free. The Stage-4 path then retains both rings and all
   per-descriptor buffers for unload cleanup.
4. **Stage 3 — MSI-X/IRQ + poller** (**implemented**). MSI-X-capable devices
   retain the table, allocate/program kernel vectors, and install a FRAME-only
   accounting handler; a timeout-bounded executor pump observes `fire_count`
   and invokes the module through its domain/lifecycle gate. QEMU's legacy
   82540EM may lack MSI-X, so the e1000 `.ko` also registers a recurring 1-ms
   poller; the smoke drives executor rounds and observes callbacks firing in
   the operator-selected domain.
5. **Stage 4 — netif + e1000.ko e2e** (**implemented**). The module resets the
   QEMU 82540EM, programs persistent copy-mode rings, registers an unload-safe
   interface, and transmits an ARP request through a real hardware descriptor
   completion. Because the normal kernel-test boot already owns the same NIC
   with the built-in driver, the RX half injects a device-shaped completion
   into the module-owned coherent ring and proves copy-out, gated stack
   ingress, callback scheduling, and descriptor rearm deterministically.
   `cargo narf smoke e1000-module-net-smoke --arch=x86_64` supplies the exclusive
   proof: it suppresses the built-in claimant, ABI-stamps and initramfs-loads
   `e1000.ko` before PCI probing with `modules_domain=driver2`, then carries
   live host-forwarded TCP and UDP exchanges plus a guest DNS query over the
   module-owned 82540EM. e1000 stays built-in by default; the `.ko` path is the
   reference ABI proof.

Each stage is independently reviewable and testable; we stop/reassess after any.

## Risks / open questions

- **Security surface.** ~20 exports giving a module DMA/MMIO/IRQ. Mitigated by:
  cap-checked every op, handle-table bounds checks, PKS-domain trampolines on
  every upcall, and (A)'s no-direct-DMA-access stance. Still the most
  sensitive ABI in the tree — wants careful review per export.
- **IRQ callback latency.** Resolved in favour of safety: module text never
  runs in hard-IRQ context. The in-tree handler advances `fire_count` and wakes
  a task-context pump. The pump's 10-ms timeout is only a teardown/missed-wake
  backstop; normal delivery is waker-driven.
- **ABI churn.** ~20 new CRC entries; every signature is a promise. Keep them
  primitive-only (handles + pointers + lengths), never a `repr(Rust)` type.
- **Beyond the reference consumer.** e1000 (net), ftdi, ch341 and pl2303
  (USB) and nvme (block) are the implemented runtime-load consumers. Other
  dual-build drivers should add exports only as their concrete datapaths
  require them, rather than widening this ABI speculatively.
- **Perf.** Copy-mode DMA (A) is fine for bring-up/bulk-NIC but not for a
  high-rate datapath; (B) is the eventual answer and needs the IOMMU work.

## PCI identity, plain MSI and mapped DMA

Status: **implemented**; ath11k (WCN6855) is the first consumer. The
additive exports, all primitive-only:

```text
narf_pci_identity(dev:u64, out:*mut u8, len:usize)->i32
narf_msi_enable(dev:u64, want:u16, out_count:*mut u16, out_base_vector:*mut u16, out_addr:*mut u64, out_data:*mut u32)->i32
narf_msi_set_enabled(dev:u64, enabled:u32)->i32
narf_pcie_aspm(dev:u64, aspmc:u16, out_prev:*mut u16)->i32
narf_dma_alloc_mapped(dev:u64, len:usize, addr_bits:u32, out_cpu:*mut usize, out_bus:*mut u64, out_len:*mut usize)->u64
```

- **Identity** is a fixed 16-byte little-endian record (vendor, device,
  subsystem vendor/device, revision, 24-bit class, segment, bus, devfn).
  Board-data names and calibration files key on it, and a driver that
  registers one probe for several device ids learns which one it got.
- **Plain MSI** programs exactly `want` vectors (a power of two, ≤ 32) as
  one aligned kernel block, leaves delivery disabled and returns the block's
  first vector with the Message Address and vector 0's Message Data — a
  device that programs its own interrupt sources (ath11k writes `addr` and
  `data + i` into SRNG/CE registers) needs both. A smaller grant is a
  different interrupt layout, so it is refused with `-ENOSPC` and the module
  asks again with fewer. Each vector takes `narf_irq_set_handler` like an
  MSI-X claim; the hard handler is the same accounting stub. MSI and MSI-X are
  exclusive per context (`-EBUSY`). Teardown clears MSI Enable before
  detaching handlers and freeing the block.
- **ASPM** writes only Link Control bits 1:0 and returns the previous field;
  there is still no general config-space write.
- **Mapped DMA** is `narf_dma_alloc` under an address limit with the CPU
  mapping returned (see "DMA safety"). Handles share the `narf_dma_*`
  namespace and are still never reused, so a driver that allocates per packet
  pools large mapped buffers itself.

Runtime services added with them, not tied to a device:

```text
narf_udelay(ns:u64)->i32                                   // 1 ns..=1 s, sleep pumps keep ticking
narf_random_bytes(buf:*mut u8, len:usize)->i32             // ≤ 4096; -EAGAIN when no healthy source
narf_smbios_read(off:usize, buf:*mut u8, len:usize, out_total:*mut usize)->i32
narf_firmware_signed(handle:u64)->i32                      // 1 signed / 0 unsigned
narf_module_param(name:*const u8, name_len:usize, out:*mut u8, cap:usize, out_len:*mut usize)->i32
```

`narf_module_param` serves the module's `.narf_kparams` slots after the loader
applied `<module>.<param>=` from the kernel command line and then the load's
own arguments (`modules/MODULE_AUTHORING.md`, "Module parameters").

**Additive (iwlwifi.ko):**

```text
narf_firmware_signer(handle:u64, out:*mut u8, len:usize)->i32   // 32-byte verified signer key
```

`narf_firmware_signed` says whether a blob is signed; a driver that binds a
signed input to its signer (iwlwifi's Gen2 per-platform TX-power programs,
whose built-in `Asset` carries `signer`) needs the key itself. Returns 0,
`-ENODATA` for an unsigned blob, `-EINVAL` for a null or short output, or
`-EBADF`. Requires `Firmware`, like the other firmware exports.

## Device-specific PCI configuration window

Status: **implemented**; brcmfmac (`brcm` `.ko`, Broadcom FullMAC PCIe) is
the first consumer. Broadcom parts select the backplane address their BAR0
window decodes, and ring their firmware mailbox, through vendor registers in
PCI configuration space (Linux `brcmf_pcie_select_core` writes
`BRCMF_PCIE_BAR0_WINDOW` = 0x80, `brcmf_pcie_send_mb_data` writes
`BRCMF_PCIE_REG_SBMBX` = 0x98), and park decode and bus mastering around BAR
sizing and firmware download. Reads use the softMAC
`narf_pci_config_read32` and Command parking the shared `narf_pci_command`
(both below); the one export added here is primitive-only and requires
`BusDevice`:

```text
narf_pci_config_write32(dev:u64, offset:u16, value:u32)->i32
```

- **Window.** Writes reach only the device-specific region 0x40..0x100,
  dword-aligned (`-EINVAL` otherwise): never the standard header (BARs,
  Command, the capability pointer), never extended space.
- **Writes** are further refused (`-EPERM`) for any dword overlapping a
  structure the kernel owns there: the Power Management (8 bytes), MSI
  (sized from its Message Control), MSI-X (12 bytes) and PCI Express
  (0x3C bytes) capabilities, and the header dword of every other capability
  (the list links and vendor-specific length). Vendor-specific capability
  bodies, where Broadcom's window registers live, stay writable. The list
  is walked through the cap-gated accessors on every write. ASPM remains
  `narf_pcie_aspm`'s; interrupt routing remains the MSI exports'.
- **Errors.** `-ENODEV` for a token with no context of this module,
  `-EOPNOTSUPP` off PCI, `-EIO` when the device cap is revoked or the
  device is gone.
- **Versioning.** New names only; no existing export changed. A module
  built against them fails to resolve on an older kernel instead of being
  called with the wrong layout.

## Control BARs and 8/16-bit MMIO

Status: **implemented**; rtlwifi (`rtl.ko`) is the first consumer. Additive
exports, all primitive-only, in their own block of `modules/src/kabi.rs`:

```text
narf_bar_map_control(dev:u64, bar_idx:u8)->u64
narf_mmio_read8(dev:u64, bar:u64, off:u64, out:*mut u8)->i32
narf_mmio_read16(dev:u64, bar:u64, off:u64, out:*mut u16)->i32
narf_mmio_write8(dev:u64, bar:u64, off:u64, val:u8)->i32
narf_mmio_write16(dev:u64, bar:u64, off:u64, val:u16)->i32
```

- **Why the widths.** Realtek's SYS, EFUSE and power-sequence registers are
  addressed by byte and by word. Linux drives them with
  `rtl_read_byte`/`rtl_write_word`. Emulating a byte write with a
  read-modify-write of the enclosing dword also writes back the neighbouring
  bytes. Some of those are write-1-to-clear status or self-clearing
  triggers, such as `REG_EFUSE_CTRL+3`'s read strobe and `APS_FSMCO`'s power
  request. Stage 1's "add widths only with a concrete driver" condition is
  met by this one.
- **Rules.** The handle, owner and bounds resolution is
  `narf_mmio_read32`/`_write32`'s. A 16-bit offset must also be 2-byte
  aligned, matching `MmioRegion::read16`'s contract. A bad handle, offset or
  alignment is `-EINVAL`, and a write is then not issued.
- **Control mapping.** `narf_bar_map` maps a prefetchable BAR
  write-combining. A register BAR must not be mapped that way: posted writes
  could merge and reorder. `narf_bar_map_control` is the built-in
  `map_bar_control` with Device attributes. It shares `narf_bar_map`'s
  handle space, `narf_bar_len` and teardown.
- **No new authority.** No config-space read or write is added. A module
  still learns its function only through `narf_pci_identity` and changes
  config only through `narf_pci_enable` / `narf_pcie_aspm`.

## Wireless copy-mode host services

The wireless extension uses permanent family host adapters. The loadable
frontend owns its PCI probe, opaque service/control operations and poller;
the native MCU/WFDMA engine stays in the host. This explicitly differs from
relocating that hardware engine into the module image. Real kernel netdev and
wiphy publication occurs only after that engine's firmware/identity admission.
Bus holds registration-neutral hooks and opaque ids, so it has no dependency
on wireless or firmware Rust objects.

The additive C exports are:

```text
narf_wireless_open(dev:u64, family:u32, version:u32, out_session:*mut u64)->i32
narf_wireless_open_with_event(dev:u64, family:u32, version:u32, event_callback:usize, out_session:*mut u64)->i32
narf_wireless_submit(dev:u64, session:u64, opcode:u32, bytes:*const u8, len:usize, out_op:*mut u64)->i32
narf_wireless_poll(dev:u64, session:u64, op:u64, bytes:*mut u8, len:usize, out_len:*mut usize)->i32
narf_wireless_cancel(dev:u64, session:u64, op:u64)->i32
narf_wireless_close(dev:u64, session:u64)->i32
```

All six require `NetIface` at symbol resolution. Module identity comes from
the existing call gate. Every lookup matches that identity, its exact device
token, never-reused session and original current probe cap/slot/generation.
No scalar id grants access to a different module/device. Unsupported versions
fail before host I/O. Maximum request/reply sizes are4096/65536 bytes; replies
remain in kernel storage and are copied during a final current device grant
with exact service/device-context presence held. Permanent host hooks run
outside registry locks. A kernel-only publish closure performs the actual
non-reentrant copy; MT76 encloses it with the existing native receive-epoch
publication gate, so rekey/close cannot interleave a stale module-byte copy.
`-EAGAIN` retains pending work. `-ENOBUFS` retains a terminal reply and reports
its required size. Zero consumes a copied terminal reply; negative native
terminal errors consume it too. A forged/stale handle never enters the host.

MT76 family `0x6d743736`, version 1 (copy-mode), is **retired**: the
`mt76` copy-mode host (`drivers/wireless/mt76/src/module_host.rs` /
`module_protocol.rs`) was removed, no host answers that family, and
`mt76.ko` runs MCU/WFDMA in-module over the generic `WIFI` host below.
Its wire records (INITIALIZE / SCAN / ASSOCIATE / DISASSOCIATE / TRANSMIT
/ RECEIVE / FIRMWARE_CHUNK) are void; the receive-epoch final gate it
owned now lives in `firmware_transport.rs` (`publish_received`).

WIFI family `0x77696669`, **version 2** (generic host, `narf-wireless`),
uses the following little-endian records. All reserved fields must be zero;
input length must match exactly. One session per probe device; one retained
operation per session (every v2 opcode completes at submit, the poll only
collects the reply); the same retained-operation cancellation contract as
the retired MT76 family (unstarted work drops with `-ECANCELED`, started
work is retained to its actual terminal result, a cancelled success
reports `-EALREADY`).
`open_with_event` registers the per-session event callback for native→module
events; a plain open has no event channel. The callback is invoked only
through the bus call gate and forgotten on close or device retirement.

A module opens its session **before** registering its netdev: the netif
bridge names a netdev on a device with a wireless session `wlan%d`, and
`REGISTER_WIPHY` binds the wiphy shell to it by ifindex, taking its name —
nl80211 resolves wiphy ↔ netdev by name, so the two form one `wlan0`.

| Opcode | Request | Reply |
|---|---|---|
|1 REGISTER_WIPHY|ifindex u32 (the module's own netdev on this device), MAC[6], modes u32, hw_caps u8, cipher count u8<=9 (distinct known suites: ath11k's full `cipher_suites[]` fits), band count u8 1..3, flags u8, max scan SSIDs u8<=16, reserved u8, max scan IE len u16<=2048; cipher suites u32[]; per band freq u32, channel count u8 1..64, reserved u8, channels u8[]|assigned wiphy index u32|
|2 SCAN_RESULT|BSSID[6], channel u8, security u8 (open/WEP/WPA/WPA2/WPA3=0..4), frequency u32, RSSI i8, reserved u8, SSID len u8<=32, reserved u8, IE len u16<=2048, SSID, IEs|empty|
|3 SCAN_DONE|status i32 (0, or a negative errno)|empty|
|4 CONNECT_RESULT|802.11 status u16 (0 = success), reserved u16, BSSID[6], reserved u16, frequency u32|empty; success raises carrier|
|5 DISCONNECTED|reason u16, locally generated u8, reserved u8|empty; drops carrier, reports unsolicited loss to nl80211|
|20 AP_RESULT|seq u64, op u8 (the completed AP event 0x13..0x1e), status i32, ack u8|empty; completes the matching in-flight AP operation (seq + op must match, else refused)|
|21 AP_EVENT|kind u8 (0 = management, 1 = control, 2 = packet loss), management: frequency u32, signal i16, present u8, frame len u16, frame; control: peer MAC[6], ethertype u16, unencrypted u8, PDU len u16, PDU; packet loss: peer MAC[6], reserved[2], packets u32|empty; a native AP receive event, filtered by the module's frame registrations (management) or control port (control), or a station of the AP that did not acknowledge the last `packets` frames|

`flags` are the module's SME offloads: `PSK_OFFLOAD = 1` (4-way handshake
from a PMK), `SAE_OFFLOAD = 2` (WPA3-SAE from a password),
`REPORTS_DISCONNECT = 4`. The shell advertises them to nl80211, so a
CONNECT's PMK or SAE password reaches the module's supplicant (the FullMAC
split); a userspace SME (`SecurityConfig::External`) is refused.

| Event | Payload |
|---|---|
|1 SCAN_REQUEST|flags u8 (bit0 active), frequency count u8, SSID count u8, reserved u8, IE len u16, reserved u16, frequencies u32[], SSIDs (len u8 + bytes)[], IEs|
|2 CONNECT|BSSID[6] (zero = any), security u8 (open/PSK/SAE = 0..2), reserved u8, frequency u32 (0 = any), SSID len u8, reserved u8, IE len u16, secret len u16, reserved u16, SSID, IEs, secret (32-byte PMK or SAE password)|
|3 DISCONNECT|reason u16, reserved u16|
|4 SCAN_ABORT|empty|
|5 SET_IFTYPE|iftype u32 (2 station, 3 AP, 6 monitor, 8 P2P client; 9 P2P GO and 10 P2P device refused — GO needs the AP owner plus P2P device/ROC, DEVICE is a control-only interface); a synchronous mode change, refused while associated, scanning, or up; the host records the new type only on acceptance|
|6 SET_MONITOR_CHANNEL|frequency u32, width u32, center1 u32, center2 u32 (nl80211 width values); retained while down, capture starts on admin-UP|
|19 AP_START|seq u64, `ApConfig` record + `ApStartSettings` record (`narf-wireless::module_wire::encode_ap_start`); START runs the native start and commit in one owner hold and returns the receive epoch|completes as `OP_AP_RESULT`|
|20 AP_STOP|seq u64|completes as `OP_AP_RESULT`; idempotent (STOP while not started reports 0)|
|21 AP_SET_BEACON|seq u64, beacon head/tail/probe records (`encode_ap_beacon`)|completes as `OP_AP_RESULT`|
|22 AP_ADD_STA|seq u64, `StationConfig` record (`encode_ap_station`)|completes as `OP_AP_RESULT`|
|23 AP_SET_STA|seq u64, `StationConfig` record (`encode_ap_station`)|completes as `OP_AP_RESULT`|
|24 AP_DEL_STA|seq u64, peer MAC[6] optional, reason u32 (dropped by the module, as built in)|completes as `OP_AP_RESULT`|
|25 AP_ADD_KEY|seq u64, `KeyParams` record (`encode_ap_key`)|completes as `OP_AP_RESULT`|
|26 AP_DEL_KEY|seq u64, idx u8, pairwise u8, unicast u8, peer MAC[6] optional|completes as `OP_AP_RESULT`|
|27 AP_DEFAULT_KEY|seq u64, idx u8, unicast u8, multicast u8, unicast_mgmt u8, multicast_mgmt u8 (only the index reaches the module, as built in)|completes as `OP_AP_RESULT`|
|28 AP_MGMT_TX|seq u64, cookie u64, `MgmtTxRequest` record (`encode_ap_mgmt_tx`)|completes as `OP_AP_RESULT` with the ack bit|
|29 AP_REGISTER_FRAME|seq u64, frame_type u16, prefix bytes (`encode_ap_register_frame`)|completes as `OP_AP_RESULT`|
|30 AP_CONTROL_TX|seq u64, `ControlPortTxRequest` record (`encode_ap_control_tx`)|completes as `OP_AP_RESULT` with the ack bit|

The callback's return is acceptance; the outcome is the matching report. The
shell waits 15 s for `SCAN_DONE`, 20 s for `CONNECT_RESULT` and 3 s for
`DISCONNECTED`, aborting the scan or withdrawing the connect on timeout.
Modes are the `WirelessModes` bits (STATION=1, AP=2, MONITOR=4, P2P=8);
`hw_caps` bits are HT=1, VHT=2, HE=4, EHT=8. Perf class: no hot path
(control plane only; frames never pass through the host). A P2P-capable
module advertises the P2P mode bit; the host renders the P2P
device/client/GO interface types and the one built-in interface
combination (at most two STATION|P2P_CLIENT, one AP|P2P_GO, one P2P_DEVICE,
three interfaces on one channel), and a P2P client joins as a station role
whose `CONNECT` carries the P2P network flag into the retained boot owner.
NoA offload stays unadvertised. An AP-capable module advertises the AP mode
bit and the `ext::AP` extension word (bit 7) in the `REGISTER_WIPHY`
extension word (`FLAG_EXTENDED`); the host renders the AP interface type
and the same one built-in combination. Each AP event carries the shell's
`seq u64` and completes as `OP_AP_RESULT` within 3 s (a late completion is
refused as stale, and a timeout never kills a started AP); native AP
receive events arrive as `OP_AP_EVENT` and delivery requires
administrative UP, as built in. The auth/assoc state machine stays
userspace (hostapd) — the driver exposes the AP control plane. Probe
templates above ~3 KB cannot ride one 4096-byte v2 request (`MAX_REQUEST`)
and are refused with EMSGSIZE before any hardware write. Monitor capture
itself stays in the module:
the host refuses any explicit MONITOR_FLAGS mask, and the module publishes
radiotap+MPDU frames to AF_PACKET through the `narf_netif_monitor_*` KABI exports
(`narf_netif_link_state`, `narf_netif_set_link_layer`,
`narf_netif_monitor_begin/frame/end`), whose kernel-side token enforces the
generation / namespace / mode-rebind rules.

## USB transfer datapath

Status: **implemented; `ftdi.ko` (`drivers/usb/ftdi`) is the reference
consumer**, proven by `cargo narf smoke ftdi-module-serial-smoke`.

A USB module probe runs inside the async attach cascade, and module text
cannot produce or await a `Future`, so a blocking "do a transfer" export is
impossible. The USB exports therefore follow Linux's URB model on top of the
handle-table pattern above:

```text
narf_usb_config_descriptor(dev, buf, len, out_len) -> i32
narf_usb_configure(dev, endpoints, count, callback, cookie, out_urb) -> i32
narf_usb_control(dev, setup[8], data, len, callback, cookie, out_urb) -> i32
narf_usb_control_msg(dev, setup[8], data, len, timeout_ms, callback, cookie, out_urb) -> i32
narf_usb_submit(dev, endpoint, data, len, callback, cookie, out_urb) -> i32
narf_usb_poll(dev, urb, buf, len, out_len) -> i32
narf_usb_cancel(dev, urb) -> i32
narf_usb_serial_register(dev, family, kick, cookie, out_port) -> i32
narf_usb_serial_tx(dev, port, buf, len, out_len) -> i32
narf_usb_serial_rx(dev, port, data, len) -> i32
narf_usb_wait(dev, urb, timeout_ns) -> i32
narf_usb_autopm_get(dev, callback, cookie, out_urb) -> i32
narf_usb_autopm_put(dev) -> i32
narf_usb_needs_remote_wakeup(dev, on) -> i32
narf_usb_set_interface(dev, iface, alt, callback, cookie, out_urb) -> i32
narf_usb_video_register(dev, vs_iface, event, cookie, out_node) -> i32
narf_usb_video_request(dev, node, out[4]) -> i32
narf_usb_video_done(dev, node, seq, status) -> i32
narf_usb_video_frame(dev, node, info[3], data, len) -> i32
narf_usb_video_header(dev, node, info[2], data, len) -> i32
narf_usb_video_log(dev, node, named, line, len) -> i32
narf_usb_video_stats(dev, node, words, len) -> i32
narf_usb_frame_number(dev) -> i32
narf_usb_video_ctrl_request(dev, node, out[6]) -> i32
narf_usb_video_ctrl_data(dev, node, seq, out, len) -> i32
narf_usb_video_ctrl_done(dev, node, seq, status, data, len) -> i32
```

All of them require `BusDevice`. Their path is `kabi.rs` → `narf_bus::module_usb`
(shape checks; bus sits below the USB stack) → the USB stack's permanent
`Datapath` hooks (`drivers/usb/src/module_datapath.rs`).

- **Context, not capability.** USB devices carry no `Cap` object today
  (built-in class drivers hold an `Arc<USBDevice>`). The equivalent
  authority is the context the class registry mints for exactly one
  `(module, token)` immediately before that module's probe. Every export
  resolves the caller's identity from the module call gate together with
  the token, so a module reaches only devices it was probed for, and only
  until a declined probe, an unplug or its unload retires the context.
  Transfers additionally carry the xHCI slot generation, so a reused slot
  is stale.
- **Copy mode, kernel buffers.** OUT payloads are copied at submit and IN
  payloads at poll; transfer buffers are the xHCI endpoint pages. Module
  memory is never a DMA target, so the unload question from
  [DMA safety](#dma-safety-the-load-bearing-decision) does not arise.
- **Kernel-owned futures, module completions.** Control and configure
  requests run in in-tree tasks; bulk and interrupt receipts are polled by
  a per-context pump task while any are pending. A terminal request fires
  the module's optional `extern "C" fn(u64) -> i32` completion through the
  module callback gate, outside every lock, and the module collects it
  with `narf_usb_poll` (`-EAGAIN` pending; `-ENOBUFS` retains it; otherwise
  consumed, with a Linux URB status).
- **Time.** `narf_usb_control_msg` is `usb_control_msg`: the module says how
  long the request may take, its turn on the default pipe included, and 0 is
  no limit. It ends with `-ETIMEDOUT`. Its kernel task sleeps until the
  controller's interrupt. `narf_usb_control` has the short limit of the
  controller for each stage.
- **Attributes from the descriptor.** `narf_usb_configure` names endpoints
  by address; type, packet size and interval come from the configuration
  descriptor the device was matched with, so a module cannot program an
  endpoint the device does not describe. `SET_ADDRESS` is refused on EP0.
  Isochronous IN transfers are offered only on endpoints that
  `narf_usb_set_interface` configured, because an isochronous endpoint
  address repeats across a streaming interface's alternate settings and
  only the selected one says which packet size is in force. That export
  drops the interface's old endpoints, configures the new alternate's
  (keeping the high-bandwidth multiplier) and sends `SET_INTERFACE`;
  it refuses with `-EBUSY` while a transfer is still pending on an old
  endpoint. Isochronous OUT is not offered.
- **Cancellation is a request.** A bulk TD is stopped in a kernel task and
  completes `-ECANCELED` (an OUT may already have reached the device); an
  interrupt-IN wait completes `-ECANCELED` with its kernel-page TRB left
  armed; control, configure and interrupt-OUT run to completion (`-EBUSY`).
- **A subsystem sink.** Like `narf_netif_*` for e1000, a USB driver needs a
  place to deliver data. `narf_usb_serial_*` publishes a module-backed
  `/dev/ttyUSB<N>`: writers' bytes queue in the node's TX ring and run the
  module's kick callback; the module drains them to bulk-OUT and delivers
  bulk-IN payloads to readers. `btusb.ko` hands its controllers to the
  Bluetooth host through the [HCI transport](#bluetooth-hci-transport)
  export. `narf_usb_video_*` publishes a module-backed `/dev/video<N>`
  for `uvcvideo.ko`: the kernel builds the node's formats from the
  device's own VideoStreaming descriptors, each STREAMON / STREAMOFF is
  posted as a numbered request through the module's event callback and
  waits (5 s) for the module's `narf_usb_video_done`, so a stream that
  cannot start fails the ioctl, and the module hands over frames, each with
  its number, its time and whether it is damaged, with
  `narf_usb_video_frame`, and before it the headers of its payloads with
  `narf_usb_video_header`, for the metadata node. The kernel builds the node's V4L2 controls
  and negotiates its formats itself, sending each class request it needs,
  PROBE and COMMIT included, through a one-at-a-time control relay
  (`narf_usb_video_ctrl_request` / `narf_usb_video_ctrl_data` /
  `narf_usb_video_ctrl_done`) that the module carries to its camera
  between its own EP0 requests. A WWAN sink (for `cdc_mbim.ko`) is the
  next extension.
  A storage module instead publishes a disk through the
  [block datapath](#block-datapath).
- **Runtime PM.** A driver that registers with flag 32 supports autosuspend.
  Its device may suspend after its idle time if no request is pending, no disk
  request runs and nobody holds a `narf_usb_autopm_get`. That call is a
  request too, because it may have to wake the device first.
- **Synchronous waits for synchronous callers.** A block request callback
  must finish its request before returning, and it may run inside an
  executor poll, so it cannot wait for the per-context pump task.
  `narf_usb_wait` polls one bulk or interrupt request inline (the xHCI
  bulk poll drains the event ring itself, as the built-in MSC driver's
  `block_on_spin` bridge relies on) and needs no other task to run. It
  only accepts requests submitted without a completion callback, so it
  never swallows one or re-enters the module, and it refuses control and
  configure requests (`-EOPNOTSUPP`), which complete in kernel tasks.

Proof: `ftdi-module-serial-smoke` boots with QEMU's `usb-serial` (FTDI
FT232BM) wired to a host socket, the built-in FTDI binder stepped aside
(`narf-drivers-usb/ftdi-module-only`), and `ftdi.ko` autoloaded. The module
reads the device descriptor (control IN), configures its endpoints, runs
the FTDI bring-up (control OUT), and publishes `/dev/ttyUSB0`. The guest
shell's `echo` reaches the host socket through module-submitted bulk-OUT,
and the host's reply reaches the shell's `cat` through module-submitted
bulk-IN. In-kernel smokes (`drivers/usb/module-datapath`,
`modules/kabi`) cover argument validation, owner isolation, the serial
bridge, retirement and the control-request lifecycle. The kernel-test VM
never attaches its QEMU keyboard, so that lifecycle smoke runs against a
synthesised slot and compares bytes only when a slot really answers.

`pl2303.ko` (`drivers/usb/pl2303`) is a second consumer with the same
shape: endpoint configuration, the PL2303 bring-up (vendor writes, then
`SET_LINE_CODING` with its 7-byte OUT data stage and
`SET_CONTROL_LINE_STATE`), and a module-backed `/dev/ttyUSB<N>` registered
as serial family 2. QEMU has no PL2303 model, so it has no end-to-end
smoke; CI builds it through the `nm -u` gate.

## Block datapath

Status: **implemented; `nvme.ko` (`drivers/nvme`, `module_probe.rs`) is the
reference consumer**, proven by `cargo narf smoke nvme-module-block-smoke`.

Every storage `.ko` (nvme, ahci, sdhci, the RAID HBAs) had only a
registration path: PCI/MMIO/DMA let a module drive a controller, but there
was nowhere to deliver sectors. The block sink is that place:

```text
narf_blk_register(dev, name, name_len, geometry[4], request, cookie) -> i32
narf_blk_copy_in(dev, request, dma, dma_off, req_off, len) -> i32
narf_blk_copy_out(dev, request, dma, dma_off, req_off, len) -> i32
narf_blk_fill(dev, request, req_off, src, len) -> i32
narf_blk_fetch(dev, request, req_off, dst, len) -> i32
```

All five require `BlockDevice`. They are implemented in the modules crate
(`modules/src/module_block.rs`), which owns the module call gate and can
reach both the bus DMA table and the block registry.

- **A real disk.** `narf_blk_register` validates the name (lowercase ASCII,
  at most 31 bytes, unused) and geometry (`[block size 512..=65536, capacity,
  max blocks <= 1 MiB of data, flags]`; bit 0 volatile write cache, bit 1
  read-only), checks that the caller holds a live probe context for `dev`
  (`narf_bus::module_device_live` for PCI, `module_usb::context_live` for
  USB), and registers an ordinary
  `BlockDeviceSync`. `/dev/<name>`, the disk-write policy, partition
  scanning and filesystems treat it like any built-in disk.
- **Synchronous requests, like the built-in polled drivers.** `read`,
  `write` and `flush` call the module's
  `extern "C" fn(cookie, request, op, lba, count) -> i32` through the module
  call gate and return when it does. Requests are split to the module's max
  blocks and serialised per disk, so a module sees one request at a time.
  A module that registers a disk from its probe and is then read during
  that registration (disk policy) is already in its own context; that
  nested request skips the gate and still takes the per-disk slot.
- **Kernel-side copies; the module never sees the caller's buffer.**
  Inside a request the module asks the kernel to copy between the request
  and either one of its own DMA buffers (`narf_blk_copy_in`/`copy_out`, via
  `narf_bus::module_dma_read`/`write`: PCI drivers) or module memory it
  names (`narf_blk_fetch`/`fill`: USB drivers, whose transfers already copy
  through module memory and who own no bus DMA buffers). A copy is
  checked against the request's owner, token, direction and length, and a
  second concurrent copy of the same request is `-EBUSY`. Request ids are
  never reused, so a copy after the callback returned is `-EINVAL`.
- **Unload and removal.** `delete_module` (and a failed init) calls
  `retire_owner` before the bus context goes: new requests fail
  `DeviceRemoved`, a running one is waited out (5 s bound), and every disk
  is unregistered, all before module text is unmapped. The bus also reports
  every retired PCI or USB device context
  (`narf_bus::module_context_retired`: unplug, reprobe, declined probe), and
  the disks registered for that one device are retired the same way, so an
  unplugged stick's disk disappears instead of failing in place.
- **System sleep.** The disks of a device with a PM callback take no request
  from before its suspend until after its resume, and the suspend waits for a
  running one (`hold_token`, `release_token`, called by `module_pm.rs`).

The NVMe module uses one admin and one I/O queue, polled with `narf_dma_wait8`,
and publishes namespace 1. It uses a 64 KiB data buffer and a fixed PRP list.
The x86_64 release preset selects this module for PCI probing and root
discovery. The built-in driver provides MSI-X, multiple namespaces, AER and
device power states in builds that select it.

Proof: `nvme-module-block-smoke` serves a purpose-built 32 KiB image with a
host-only marker in sector 1. The guest shell writes a token into sector 0
of `/dev/nvme0n1` (a read-modify-write through the module), then reads the
whole disk back: the token and the marker must both come back. After QEMU
exits, the host image must hold the token at byte 0 with every other byte
unchanged. In-kernel smokes (`modules/block`, `modules/kabi`) cover name
and geometry validation, limits, request splitting, errno mapping, read-only
and flush flags, copy checks and retirement.

`usb-storage.ko` (`drivers/usb/storage`) is the USB consumer. Its probe and
the configure / `SET_CONFIGURATION` steps run from completions; the SCSI
bring-up (TEST UNIT READY, INQUIRY, READ CAPACITY(10)) and every block
request then run synchronously as CBW → data → CSW over callback-less bulk
requests waited with `narf_usb_wait`, at most 4 KiB per command (one
transfer). `narf-drivers-usb/msc-module-only` steps the built-in binder
aside. Its PM callback flushes the stick before a sleep, and it keeps the disk
if the stick was reset meanwhile. `usb-storage-module-block-smoke` proves it with the same
write/read-back/image check as the NVMe smoke, over QEMU's `usb-storage`.

`virtio_blk.ko` (`drivers/virtio/blk`, `narf-drivers-virtio-blk`) is a
second PCI consumer. It finds the virtio common, notify and
device-configuration structures with `narf_pci_config_read32`, maps their
BARs with `narf_bar_map_control`, runs queue 0 as one split virtqueue in a
module-owned DMA page (header → data → status chains, a 64 KiB data
buffer), kicks the notify register and polls the used index with
`narf_dma_wait8`; it publishes `vd<letter>` with the device's block size,
read-only and volatile-cache flags. Exit resets the device before its DMA
is released. `narf-drivers-virtio/virtio-blk-module-only` withdraws the
built-in `virtio-blk-pci` initcall. It is built by CI's `build-module` job;
there is no QEMU smoke for it yet.

## USB device poller and the regulatory domain

Status: **implemented; `rtw88.ko` (`drivers/wireless/rtw`, RTL8821CU /
RTL8822BU) is the first consumer.** Additive exports, in their own block at
the end of `kabi.rs`:

```text
narf_usb_spawn_poller(dev, callback, cookie) -> i32                 BusDevice
narf_usb_netif_register_with_context(dev, mac, tx_callback, out_ifindex) -> i32
                                                                     NetIface
narf_usb_netif_rx(dev, ifindex, frame, len) -> i32                   NetIface
narf_wireless_regdomain(buf, len, out_len) -> i32                    NetIface
```

A driver written against `async` (a `narf-module-rt` executor) needs a
heartbeat, a netdev and, for Wi-Fi, the regulatory domain. A PCI module gets
the first two from its bus device context (`narf_spawn_poller`,
`narf_netif_register_with_context`). A USB function's context lives in the
USB stack instead (see [USB transfer datapath](#usb-transfer-datapath)),
which has neither, and those exports refuse USB tokens (`-ENODEV`).

- **Same authority as the USB datapath.** Every call resolves the caller
  through the module call gate and requires a live USB context of that
  module for `dev` (`narf_bus::module_usb::context_live`) — at spawn and
  registration, and again before every poller run, every TX callback and
  every RX delivery. Module text is entered only through the lifecycle /
  domain gate, which refuses once unload began.
- **Retirement with the context.** Pollers and interfaces are kept per
  `(module, token)` in `modules/src/usb_wifi.rs` and retired by the
  module-context-retired hook (which already retires module disks) when the
  USB context goes away: detach, declined probe or unload, all before
  module text is unmapped. A second `narf_usb_spawn_poller` for the same
  device replaces the first.
- **Netdev.** `wlan%d`, copy mode, no offloads, like the bus netif bridge;
  the TX callback has `narf_netif_register_with_context`'s signature.
- **Regulatory domain.** `narf_wireless_regdomain` copies the domain the
  kernel's regulatory database holds (bootstrapping the staged signed policy
  if none is installed, as a built-in driver's `ensure_domain` does) as one
  NRGD v1 record — `narf_wireless::reg::parse_policy`'s layout, with the
  world domain's "00" allowed; `narf_wireless::reg::parse_domain_record`
  decodes it (`parse_policy` refuses "00", which no deployment policy may
  select). Read-only: a module cannot install a domain.
  `-ENOBUFS` sizes the buffer; `-ENODATA` when there is none.

**Not provided: a wiphy for a USB function.** The wireless broker
(`narf_bus::module_wireless`) and the `WIFI` family host bind a session to a
bus device context's `Cap<BusDeviceCap, Write>`, which a USB function does
not have (`BusAddr` has no USB variant, and minting a device capability for
it is a capability-model decision). So a USB Wi-Fi module publishes a
netdev but no nl80211 wiphy; `rtw88.ko` drives its in-driver SME from module
parameters instead. Extending the broker to USB functions is open.

Proof: `modules/e2e/rtw88` loads the real `rtw88.ko` (relocations, init,
USB/PCI claims, refusal of a probe without a USB context, clean unload).
QEMU emulates no Realtek USB Wi-Fi device, so the poller, netdev and
regulatory paths run first on hardware.

## USB bearer IPv4 stamp and USB4 native control

Status: **implemented**; `cdc_mbim.ko` and `usb4-nhi.ko` (#3944 lane 7)
are the first consumers. Additive exports:

```text
narf_usb_netif_set_ipv4(dev, ifindex, address, gateway, mtu) -> i32  NetIface
narf_usb4_native_control(dev, out_mask) -> i32                       BusDevice
```

- **Bearer stamp.** A raw-IP USB bearer learns its address out-of-band
  (MBIM CID_IP_CONFIGURATION_INFO), not from DHCP/ARP. The stamp is the
  module counterpart of the built-in bearer's `set_iface_ipv4` +
  `set_mtu` + carrier raise, gated on the same live `(module, token)`
  interface record as `narf_usb_netif_rx`. Zero gateway = none
  reported; `mtu` 0 leaves the MTU alone.
- **USB4 grant.** Starting NHI ring 0 without firmware's `_OSC`
  native-control grant fights the platform connection manager, and
  the handshake is platform-wide and once-per-boot. The export runs
  it kernel-side (platform `_OSC` USB4 capability, then the USB4
  `_OSC` query/commit ANDing USB3|DP|PCIe|XDomain with the grant),
  caches the outcome, and requires the caller's live PCI device
  token. It does not decide ICM coexistence: the module samples
  `REG_FW_STS` itself and stands down on firmware-managed hosts
  before asking. `-ENODEV` = foreign/retired token or refused grant.

## softMAC PCI state and config reads

Status: **implemented**; ath9k (every chip owner) is the first consumer. A
softMAC chip has no firmware between the driver and the radio. The driver
gates its own bus mastering around every DMA-stop proof, picks its SerDes
workarounds from the upstream link's ASPM policy, and enforces the host
regulatory domain itself, which it reads through the shared
`narf_wireless_regdomain` (NRGD v1; "USB device poller and the regulatory
domain" above). The bus-master gating uses the shared
`narf_pci_command` (clear, then set, Memory Space / Bus Master / INTx
Disable, and the register read back), added for mt76. The additive
exports here, all primitive-only:

```text
narf_pcie_state(dev:u64, out:*mut u8, len:usize)->i32                         // BusDevice
narf_pci_config_read32(dev:u64, offset:u16, out:*mut u32)->i32               // BusDevice
```

- **PCIe state** is a fixed 20-byte little-endian record:
  - Device Capabilities u32
  - Device Control u16
  - Device Status u16
  - Link Capabilities u32
  - Link Status u16
  - the upstream bridge's Link Control u16
  - flags u8 (bit 0: that Link Control is present)
  - 3 reserved bytes

  It is read-only. `-EOPNOTSUPP` means the function has no PCI Express
  capability.
- **Config read** returns one aligned dword at `0x40..=0xffc`: the
  device-dependent region and extended space, never the standard header
  (identity, BARs and Command are the bus's). It is read-only. `-EIO` means
  the offset is beyond the function's config window. ath9k reads AR9462's
  L1-entry-latency word at `0x70c`.
`modules/kabi` (`smoke_kabi_softmac_exports`) covers the cap gating, the
state-record and config-read bounds, refusal without a device context, and
and an NRGD regulatory record that parses back to the installed domain. There is still no
general config-space write. Existing exports keep their signatures and
semantics.

## Full-driver netdev: offloads, RX metadata, link facts and PCI PM

The copy-mode interface of Stage 4 carries bytes only. A full Ethernet
driver built as a module (`drivers/net/aqc1xx`, the whole Linux atlantic
driver) needs the rest of what its built-in build hands `narf_net` and the
PCI bus PM layer. The exports below (`modules/src/kabi.rs`, kernel side in
`modules/src/kabi_net.rs`) add it, each naming the interface by
`(dev, ifindex)` and re-validating the device authority, with values as
flat integers:

```
narf_netif_name(dev, ifindex, out, cap, out_len) -> i32
narf_netif_rx_meta(dev, ifindex, frame, len, queue, vlan, csum, hash, hash_type, timestamp_ns) -> i32
narf_netif_set_link_info(dev, ifindex, carrier, speed_mbps, duplex) -> i32
narf_netif_set_tx_meta_callback(dev, ifindex, callback) -> i32
narf_netif_set_offloads(dev, ifindex, flags, max_tso_bytes) -> i32
narf_netif_set_hw_features(dev, ifindex, hw_features, features) -> i32
narf_netif_set_admin(dev, ifindex, up) -> i32
narf_netif_set_config_callback(dev, ifindex, callback, cookie) -> i32
narf_cpu_count() -> u32
narf_current_cpu() -> u32
narf_pci_pm_register(dev, ifindex, callback, cookie) -> i32
narf_pci_pm_op(dev, op, arg) -> i32
narf_pci_pm_unregister(dev) -> i32
```

- **TX offloads.** `narf_netif_set_tx_meta_callback` switches the
  interface's bus TX callback to `ModuleTxCallback::WithMeta`; the bus
  bridge then passes each frame's `TxMeta` packed into a `u64`
  (`narf_bus::driver_match::pack_module_tx_meta`) instead of refusing
  non-plain metadata. Only then may `narf_netif_set_offloads` advertise TX
  checksum, TSO or VLAN insertion (`-EOPNOTSUPP` before), so the stack never
  hands a module a frame whose offload it cannot see.
- **Device configuration.** `narf_netif_set_config_callback` installs a
  `DeviceControl` proxy, so the stack's MAC, MTU and rx-mode changes
  (`ndo_set_mac_address`, `ndo_change_mtu`, `ndo_set_rx_mode` with the
  unicast / multicast lists) enter the module through the callback gate.
  Its `nic()` is the module's ethtool ops once
  `narf_netif_set_ethtool_callback` gave it some (below), in either order.
- **RX metadata** decodes to `narf_net::RxMeta` and enters
  `narf_net::iface::on_rx_frame_meta` with the recorded queue, so GRO,
  checksum skipping and hash consumers see what the driver set.
- **PCI PM.** `narf_pci_pm_register` builds the kernel's `PciDevPm` for
  the module's function and registers a `DevicePmOps` proxy behind
  `narf_power::pci_pm::register_pci_driver_pm`; each phase enters the
  module through the callback gate. `narf_pci_pm_op` reaches the same
  `PciDevPm` (power state, save / restore, PME, wakeup enable). The device
  context's retirement (failed probe, unload) withdraws the registration,
  so system PM never calls unmapped module text.

The datapath (the transmit-queue contract, owned frames, the `Interface`
registry adapter and native XDP) and the control plane (ethtool, the PHC,
MACsec, hwmon, the PCI shutdown and remove upcalls and platform services)
are carried by the next two sections.

## Module netdev datapath: owned frames, queue contract, pools, rings, XDP

DMA allocations are resolved through the live device token, with separate
CPU and device addresses. `narf_txpool_create_for(dev, buf_len, cap)` creates
a requester-bound TX pool under a conservative 32-bit mask and the module's
effective CPU label. Prefer it to the legacy unscoped pool constructor,
whose refill is refused under PerDomain mode. Owned-frame handoff prepares
the frame for the destination requester before constructing its bus-address
record; a busy refusal retains the resulting frame and metadata. A pool
refuses foreign requester buffers during recycling.

Status: **implemented**; `aqc1xx.ko` is the first consumer. Kernel side in
`modules/src/kabi_data.rs` (TX), `kabi_data_rx.rs` (registry adapter) and
`kabi_data_xdp.rs` (XDP); smokes in `kabi_data_tests.rs` (`modules/kabi`).

The copy-mode interface lends every frame to the module, so a full driver
lost what its built-in build has: the stack's `pfifo_fast` qdisc with
per-queue `netif_tx_stop_queue` / `netif_tx_wake_queue` and
`dev_requeue_skb`, frames the stack builds in the queue's DMA pool and the
driver maps in place, `skb->priority`, `skb_tx_timestamp`, per-queue RX
publication and native XDP. Every object involved (`TxQueue`, `DmaPool`,
`Frame`, `TxTstamp`, `XdpProgram`, `XdpRedirectTarget`, the `Interface`
adapter and its `narf_ipc` rings) is `repr(Rust)` or a trait object, so the
handle-table pattern above applies: **the kernel keeps the object, the
module holds a `u64` handle**, and every kernel→module call goes through
the module call gate.

```text
narf_netif_set_tx_frame_callback(dev, ifindex, callback) -> i32            NetIface
narf_netif_set_tx_backpressure(dev, ifindex, query, select, flags) -> i32  NetIface
narf_netif_set_tx_pools(dev, ifindex, pools, n, headroom, flow_affine) -> i32 NetIface
narf_txq_create(ring_len, max_frame_descs) -> u64                          NetIface
narf_txq_op(txq, op, a, b) -> i64                                          NetIface
narf_txq_release(txq) -> i32                                               NetIface
narf_txpool_create(buf_len, cap) -> u64                                    DmaBuffer
narf_txpool_create_for(dev, buf_len, cap) -> u64                           DmaBuffer
narf_txpool_op(pool, op, arg) -> i64                                       DmaBuffer
narf_txpool_release(pool) -> i32                                           DmaBuffer
narf_txf_free(dev, frame) -> i32                                           NetIface
narf_txf_recycle(dev, frame, pool) -> i32                                  NetIface
narf_tx_tstamp_op(dev, tstamp, op, out) -> i32                             NetIface
narf_netif_tx_tstamp_complete(dev, ifindex, cookie, ns, error) -> i32      NetIface
narf_netif_publish_rings(dev, ifindex) -> i32                              NetIface
narf_netif_set_queue_info(dev, ifindex, nrx, ntx) -> i32                   NetIface
narf_netif_set_rss(dev, ifindex, key, key_len, table, table_len) -> i32    NetIface
narf_netif_set_queue_affinity(dev, ifindex, q, core, irq) -> i32           NetIface
narf_netif_ring_attach_state(dev, ifindex, out_all, out_queues) -> i32     NetIface
narf_netif_ring_rx(dev, ifindex, ring, frame, len, queue, vlan, csum, hash, hash_type, ts) -> i32 NetIface
narf_netif_ring_rx_dma(dev, ifindex, ring, dma_dev, dma, offset, len, queue, vlan, csum, hash, hash_type, ts) -> i32 NetIface
narf_netif_set_xdp(dev, ifindex, callback, features) -> i32                NetIface
narf_xdp_prog_release(prog) -> i32                                         NetIface
narf_xdp_run(prog, hard, hard_len, rec, rec_len) -> i64                    NetIface
narf_xdp_take_broadcast(out, cap, out_exclude) -> i32                      NetIface
narf_xdp_redirect(ifindex, len, has_frags, out_target) -> i32              NetIface
narf_xdp_flush(target, rec, rec_len) -> i32                                NetIface
narf_xdp_target_release(target) -> i32                                     NetIface
```

### Owned-frame handoff

- **One callback for owned frames.** `narf_netif_set_tx_frame_callback`
  installs `extern "C" fn(dev, q, mode, frame, rec, rec_len, meta) -> i32`.
  The kernel parks each owned `Frame` the stack offers in the device's
  generation-checked slab and calls it with the handle, a 64-byte
  little-endian record and the packed `TxMeta`
  (`pack_module_tx_meta`). `mode` is 0 `try_xmit`, 1 `try_xmit_requeue`
  (the qdisc's `dev_hard_start_xmit`), 2 the owned-frame send hook (the
  IPC TX ring, a packet socket's hardware-timestamped frame).
- **The record:** CPU and device address of the buffer's byte 0, buffer
  length, payload offset and length, `Frame::queue`, flags, the
  `TxTiming` (`SKBTX_HW_TSTAMP` cookie, launch time, `skb->priority`) and
  a separate handle for the sender's `raw_sock::TxTstamp` (0 none). Layout
  in `kabi_data.rs` (`TXF_REC_LEN`).
- **Results:** 0 sent (the module now owns the handle), 1 busy, 2
  dropped; bit 2 (`RETURNED`) hands the frame back without ending it, and
  the stack requeues it (`dev_requeue_skb`). A module that was not entered
  (unloading, retired device) never owned the handles: the kernel takes the
  frame back and drops it.
- **Ending a frame.** The clean calls `narf_txf_free`
  (`dev_kfree_skb_any`: the buffer is freed, the sender's byte charge and
  timestamp request released) or `narf_txf_recycle` (`pool.release(
  frame.into_parts().0)`). A frame still held when the device context
  retires is a buffer the device may yet read, so its memory is
  quarantined; its charge and request are released.
- **The byte charge crosses.** A module that sets `BP_XMIT_COPY` (bit 1 of
  `narf_netif_set_tx_backpressure`'s flags) runs `try_xmit_copy` itself:
  the owned-frame callback's mode 3 lends the stack's frame
  (`rec`/`rec_len` are its bytes, for the call) and passes the sender's
  byte charge as a handle in `frame` (0 none), which the module owns and
  ends with `narf_txf_free` when its skb goes (or at once on a refusal).
  Without the flag the kernel copies the lent frame into the queue's pool
  (or a coherent buffer of the module's domain), with the charge attached,
  and offers it owned, in the driver's order of checks (queue past the
  real ones, stopped, empty).
- **Reachability.** The record's CPU address is the reason
  `narf_dma_alloc_mapped` returns one ("DMA safety"): the kernel's direct
  map is reachable from module scope, so the pointer grants nothing the
  domain did not have.

### Transmit-queue contract

`narf_txq_create` makes a kernel `narf_net::txq::TxQueue` (`struct
netdev_queue`) owned by the module, not a device (a driver makes its queues
before and between probes); unload retires the module's queues and pools
(`retire_owner`). `narf_txq_op` is the queue's whole driver surface:
stopped, stop, wake, refused, reset, the wake pass (`net_tx_action` →
`qdisc_run`, which may call back into the module, so no module lock may be
held across it), activate / deactivate (`dev_activate`, `noop_qdisc`),
counters, `sent` / `completed`.
`narf_netif_set_tx_backpressure` registers the kernel's `TxBackpressure`
for the interface: `query(dev, op, q) -> u64` (queue count, queue `q`'s
handle, link speed), `select(dev, frame, len, priority, rx_queue, mode) ->
u32` (`ndo_select_queue` / `netdev_pick_tx` with `skb->priority` and the
recorded RX queue), `flags` bit 0 `tx_uses_picked_queue`. The stack's
`pfifo_fast` then runs for the module device exactly as for a built-in one.

### Zero-copy pools

`narf_txpool_create` makes a kernel `narf_io::pool::DmaPool` (at most 256
buffers of at most 64 KiB) in the caller's effective domain;
`narf_txpool_op` prefills it and reads it. `narf_netif_set_tx_pools` is
`enable_zero_copy_tx_context`: queue `i`'s frames are built in pool `i`, by
the stack, in device-visible memory, and reach the module owned.

### Registry adapter and RX rings

`narf_netif_publish_rings` registers a kernel `narf_net::Interface` for the
module's interface. Its answers never call module code — registry
consumers call it under the registry lock: name, MAC, MTU, carrier and
offloads come from the interface entry; queue counts, RSS (key and
indirection table of stack queues) and per-queue affinity (CPU, kernel
vector) are pushed by the module. `rx_ring` / `rx_queue_ring(q)` are
kernel rings; which ones consumers took is `narf_netif_ring_attach_state`,
which the module samples at the start of every receive pass (and on its
poller pass) and then attaches its own rings, so the first frame received
after a take reaches the consumer. The module hands each consumer copy over
with `narf_netif_ring_rx_dma`: the coherent buffer the driver copied into
becomes the consumer's frame in place (one copy, as built in; `0` or
`-ENOBUFS`, a full ring, took the buffer, anything else left it the
module's), or pushes it with `narf_netif_ring_rx` (`narf_netif_rx_meta`'s
skb fields, copied before return; a full ring drops, `-ENOBUFS`). The IPC TX ring is drained by a kernel task into the
owned-frame callback (mode 2). The device's retirement unregisters the
adapter and closes its producers.

### Native XDP

`narf_netif_set_xdp` registers a kernel `XdpDevice` for the interface with
the module's `xdp_features` and `extern "C" fn(dev, op, a, b, c) -> i64`:

- op 1 `ndo_bpf(XDP_SETUP_PROG)`: `a` a program handle (0 detach), `b`
  bit 0 `xdp_has_frags`, bits 32..63 the attach flags. The module keeps the
  handle as long as Linux keeps `bpf_prog` references; the last one goes
  with `narf_xdp_prog_release`. A refusal returns `-errno`.
- op 2 `ndo_xdp_xmit`: `a`/`b` a frame list (count, then per frame
  address, length, frag count, frag address / length), lent for the call;
  `c` the flags. Returns the frames taken.

`narf_xdp_run` is `bpf_prog_run_xdp` over module memory: the kernel builds
the `xdp_buff` from `hard` (`data_hard_start` .. `frame_sz`) and an in/out
record — `data`, `data_end`, `queue_index`, frags flag with
`rxq->frag_size`, `nr_frags`, `data_meta` (`data + 1` for a buffer
prepared without metadata room, as Atlantic's is), then per frag address,
reach and size — runs the program there, and writes back the window,
`data_meta`, frags flag, frag count and sizes with the verdict (low byte; the
redirect target or cpumap CPU in bits 32..63). A target is for
`narf_xdp_redirect` only: it names a device whatever network namespace that is
in, and its top bit may be set, so of the negative results only -4095 to -1 are
errnos. The program sees the interface it was attached to, never a name the
module supplies. `narf_xdp_redirect` / `narf_xdp_flush` /
`narf_xdp_target_release` are `xdp_do_redirect` (the checks and errnos of
`__xdp_enqueue`), `xdp_do_flush` (frames lent for the call) and the end of
the `bq` entry; `narf_xdp_take_broadcast` reads this CPU's devmap broadcast
staging.

### Not carried

- **An owned frame between devices.** The kernel has an owned `xdp_frame`
  (`bypass::xdp_frame::XdpFrameBuf`, returned when dropped), but frames still
  cross the KABI lent for the call: `ndo_xdp_xmit` into a module and a
  module's redirect copy at the receiving side. Handing one over would need
  the module's page references released from wherever the target's TX
  clean runs (an upcall into module context from any CPU), which no export
  provides.
- **A pool buffer for a lent frame.** The module's pool has no
  `try_acquire`, so the driver's `try_xmit_copy` copies a lent frame into
  a coherent buffer of its own (the built-in driver uses the queue's pool
  when it has a buffer free).

## Control plane: op channels and PCI platform services

`NicControl`, `HwmonDevice`, `narf_time::phc::HardwareClock` and
`narf_net::macsec::MacsecOffload` are trait objects with request families
of `repr(Rust)` types. Each crosses as one **op channel**: a single module
callback per object, `fn(cookie, op, req, req_len, reply, reply_cap,
out_len) -> i32`, whose requests and replies are versioned `#[repr(C)]`
records (`modules/src/kabi_ctl_abi.rs` with the plumbing, ethtool and hwmon,
`kabi_ptp_abi.rs`, `kabi_macsec_abi.rs`; `CTL_ABI_VERSION`). The kernel side
(`kabi_ctl.rs`, `kabi_ptp.rs`, `kabi_macsec.rs`) is an adapter that
implements the kernel trait by calling the channel, so the stack, the PTP
chardev and the MACsec core see an ordinary driver object.

```
narf_netif_set_ethtool_callback(dev, ifindex, version, callback, cookie, priv_names, priv_len) -> i32
narf_netif_set_driver_info(dev, ifindex, info, len) -> i32
narf_netif_set_fw_version(dev, ifindex, fw, len) -> i32
narf_hwmon_register(dev, info, len, version, callback, cookie, out_id) -> i32
narf_hwmon_unregister(dev, id) -> i32
narf_phc_register(dev, info, len, version, callback, cookie, out_index) -> i32
narf_phc_unregister(dev, index) -> i32
narf_phc_clock_event(dev, index, kind, channel, value) -> i32
narf_wall_time(out_secs, out_nanos) -> i32
narf_macsec_set_offload(dev, ifindex, version, callback, cookie) -> i32
narf_macsec_clear_offload(dev, ifindex) -> i32
narf_macsec_secy_get(dev, handle, out, cap, out_len) -> i32
narf_macsec_secy_state(dev, handle, out_flags) -> i32
narf_macsec_sa_set_next_pn(dev, handle, rx, sci, an, pn, sa_id) -> i32
narf_macsec_pn_wrapped(dev, handle, an) -> i32
narf_pci_register_shutdown(dev, callback, cookie) -> i32
narf_pci_register_remove(dev, callback, cookie) -> i32
narf_pci_of_node_props(dev, out, cap, out_len) -> i32
narf_pci_of_mac_nvmem(dev, out) -> i32
narf_pci_intx_pin(dev, out_pin) -> i32
narf_pci_intx_route(dev, out_line, out_flags) -> i32
narf_pci_intx_bind(dev, callback, cookie, out_vector) -> i32
narf_pci_intx_unmask(dev) -> i32
narf_pci_intx_set_wake(dev, on) -> i32
narf_pci_intx_release(dev) -> i32
narf_mmio_read64(dev, bar, off, out) -> i32
narf_mmio_write64(dev, bar, off, value) -> i32
```

- **Why records, not flat arguments.** The flat-argument rule exists
  because a struct pointer's signature CRC covers only the struct's name.
  An op channel carries an explicit encoding version instead, checked at
  registration, every record's size is asserted at compile time, and the
  record file is compiled by the kernel and the Rust module alike, so the
  two layouts are one source. Variable parts (strings, register dumps,
  flow-rule lists, a SecY's SC list) follow their header record.
- **Ethtool.** One op per `NicControl` method a driver overrides
  (`ETH_OP_*`: settings, per-op gets and sets, link ksettings with
  125-bit masks, WoL, rings, pause, EEE, coalesce, RSS, statistics with
  their strings, registers, module EEPROM, PHY tunables, phys-id,
  timestamping config, mqprio, flow rules, features, VLAN filters,
  presence). The adapter runs the trait's default for every other method.
  Private-flag names cross at registration (`&'static` in the trait).
  `DeviceControl` keeps both halves: `kabi_net`'s configuration callback
  and the ethtool ops, whichever is installed first.
- **hwmon.** The channels and their visibility are the registration's
  (Linux builds a hwmon device's attributes once); readings are calls.
- **PHC.** `ptp_clock_info`'s static half (`max_adj`, the channel and pin
  counts, pins, supported flags, `getmaxphase`) is the registration's, as
  `ptp_clock_register` copies it; gettime / settime / adjtime / adjfine /
  adjphase / enable / verify are calls; `ptp_clock_event` is an export.
  The registry entry is the kernel's (pins, event queues, dialed
  frequency). Hardware timestamps are the datapath's: RX ones ride
  `narf_netif_rx_meta`, TX ones the per-frame timestamp request and its
  completion (`kabi_data*.rs`).
- **MACsec.** The kernel's SecY, SC and SA objects never cross. Each
  `mdo_*` gets its `macsec_context` encoded: the interface, offload kind,
  `update_pn`, AN, key, the op's RX SC and SA / TX SA, and the SecY view
  (TX SC flags and four SA slots, each RX SC with four). The live SecY is a
  per-module handle id (one id per SecY; a deleted SecY's id answers
  dead), and a view's SA is named `(handle, direction, SCI, AN)`, so the
  driver's later reads and its PN write-back / `macsec_pn_wrapped` act on
  the live objects. The SA stats ops reply their record even when they
  fail, as Linux shows `ctx->stats` either way.
- **PCI platform services.** A module sees neither the bridges above its
  function nor the firmware tables, so the kernel answers for the token's
  function, as Linux's PCI core computes `pdev->irq` and `of_node` for a
  driver: the Devicetree node's properties (`platform_get_ethdev_address`
  runs the driver's own `of_get_mac_address` over them), the interrupt
  pin, the routed INTx (`_PRT` on x86_64; the swizzle to the root bus and
  every `interrupt-map` nexus on aarch64), bound as a masked oneshot line
  whose deliveries reach a task-context callback like a claimed MSI-X
  vector's. `pci_driver.shutdown` runs from the bus's `device_shutdown`
  walk through `narf_bus::driver_match::set_module_shutdown_hook` (a
  module-bound function no longer falls through to a built-in hook of the
  same match name). 64-bit MMIO is one access each way.
- **Lifetime.** Everything is keyed by `(owner, dev)` and withdrawn when
  the device context retires; an adapter whose context is gone answers
  `-ENODEV` without calling the module, and the kernel never calls a
  module from inside one of the module's own export calls.

## Bluetooth HCI transport

`narf_hci_register(dev, send, receive)` requires the Bluetooth capability
and a current device context owned by the calling module: a PCI Bluetooth
function (class 0x0d11), or a USB device whose configuration carries a
Bluetooth HCI interface (0xe0/0x01/0x01, or the vendor-class 0xff/0x01/0x01
form Linux `btusb` also binds). A USB transport's liveness follows the USB
context, so detach retires it like a PCI remove; `narf_register_device_pm`
accepts the same USB tokens for system sleep.
Both callbacks are in that module's image and run through the existing
module call gate. The device token and standard H4 packet type are passed
separately from a buffer borrowed for the duration of the call. Command,
ACL and SCO sends return zero or a negative errno. Event, ACL and SCO
receives return a byte count, zero for an empty queue, or a negative errno.
The host rejects an out-of-range byte count and keeps the HCI objects on
the kernel side of the boundary.

Registration schedules the host HCI initialization sequence. The host
publishes the HCI index only after that sequence succeeds.
`narf_hci_control(dev, op)` uses operation 0 for status (`-EAGAIN` pending,
0 ready, `-EIO` failed), 1 and 2 to park and resume the transport during
system sleep, and 3 to withdraw it. Device retire and module unload also
withdraw pending and ready transports. A withdrawn transport refuses
callbacks and loses its HCI index, connections, and pump. Module execution
references and the PCI context's capability still gate each callback.

## GPU-class datapath (#1027)

Status: **substrate + DRM host implemented; no GPU driver consumes it yet.** First
customer (intel vs amdgpu) is Daniel's call — the ABI is deliberately
both-consumable and neither driver's probe changes in this slice.

What already crossed the boundary before this section: PCI registration
(exact-ID and exact-class), BAR map/MMIO, MSI/MSI-X/INTx, generic DMA,
firmware fetch, PCI PM. What was missing was everything GPU-*class*:
bind identity, modeset/scanout publish, console handoff, submission,
and clean unload. Of those, this slice implements bind identity +
scanout publish/unpublish + quiesce; submission stays reserved
(`caps::SUBMIT` declares intent, grants nothing) until its record
format is designed with the first customer.

Shape, following the accel/HCI precedents rather than inventing a new
one: flat scalar exports (`narf_gpu_register/unregister`,
`narf_gpu_scanout_publish/unpublish`, BusDevice-cap-gated), a single
op-dispatch callback (`extern "C" fn(token, generation, op, arg)`),
versioned constants in `kabi_gpu_abi`, and a host-services seam
(`kabi_gpu::install_host`) so the loader never depends on the GPU
facade. The DRM core installs the host from
`drivers/gpu/src/drm_module_host.rs` at composition time,
vendor-feature independent and allocating nothing until a module
binds; publish records the scanout geometry in the DRM core,
generation-fenced, and withdraw/retire removes it before module text
unmaps. (A kernel built without the GPU facade installs no host and
publish stays `-ENODEV`, recording nothing.) Registration is bind
identity, never a modeset: a probe must not claim the display (return
0) until publish succeeds, which is why the registration-only intel/
amdgpu `.ko`s keep declining probe today.

Lifetime is generation identity, not a liveness boolean. Register
stamps a monotonic, never-reused generation; every export and upcall
presents/checks it; remove, context loss and the unload sweep retire
the binding and withdraw any published scanout through the host before
module text unmaps. A stale generation is `-ESTALE` and cannot act on
a later rebind of the same owner/token. Only display-class functions
(PCI base class `0x03`, Linux `PCI_BASE_CLASS_DISPLAY`) may bind; the
card's HDMI-audio function (`0x040300`) is refused.

Console ownership follows the #1027 design comment (Linux
`register_framebuffer`/`fbcon` rule, pinned v7.4-rc5): the console
belongs to the currently registered framebuffer, the boot fb registers
first and stays as fallback, publish takes the console over,
unpublish/retire falls back, and the console holds no reference
pinning the module. Scanout geometry is validated kernel-side (DRM
fourcc `XR24`/`AR24` only in v1, stride covers the row, bounded
dimensions). The geometry-only descriptor cannot take the console
over — there is no framebuffer memory for it to walk — so the host
slice records publish in the DRM core and says so, rather than
claiming a takeover that did not happen. Naming the framebuffer
memory (generic DMA handle vs VRAM/BAR offset) is first-customer
dependent and lands with that customer's probe conversion; only then
does publish register a framebuffer the console rebinds to.

Remainder, in order: (1) first customer converts its probe (intel
feature split is the seam, or amdgpu's wrapper) and proves
load → publish → unload in a fixture, including the framebuffer-memory
handle shape and console rebind; (2) submission record + fence/syncobj
surface; (3) `[drivers.gpu]` `"m"` config row — only after (1), never
ahead of a real datapath. Calls owed (Daniel): first customer;
console-handoff rule confirmation; whether submission v1 is copy-mode
records (accel-style) or ring publish (netif-style).

# bus — Specification

> Status: **v1.0** (Stage 3 design lock). v0.1 covered
> enumeration + claim; v1.0 locks the `Cap<BusDevice, _>` mint
> protocol the drivers framework relies on, the match-table
> dispatcher contract, the hot-plug event API, per-driver IOMMU
> group binding, and ABI versioning.

## 1. Purpose & scope

**Owns:**

- PCIe enumeration via ECAM — bus/device/function walk, header
  parsing, BAR sizing, capability list discovery (MSI/MSI-X, PM,
  Express, ATS, PRI, ACS).
- MMIO / platform-bus enumeration from ACPI tables (MCFG, DSDT
  device nodes) or devicetree (`/soc`, `/pci` nodes).
- **Device registry** — a cap-addressed list of discovered devices.
- MSI / MSI-X vector allocation and binding via `interrupts/`.
- IOMMU group discovery (coordinating with `io/`).
- Hot-plug events (PCIe Native Hot Plug + firmware notifications).
- Runtime device injection (virtio-mmio device tree patching for VMs).

**Does NOT own:**

- Driver matching / binding policy — `drivers/` framework does that
  using a manifest lookup against bus output.
- DMA buffer allocation — `io/`.
- IRQ routing — `interrupts/` (we only allocate vectors).
- Per-driver config-space reads beyond the header — each driver owns
  its own config-space cap, just gated here.

## 2. Assumptions

- `arch/` provides MMIO access primitives.
- `memory/` can map config-space (or present it pre-mapped from boot).
- `boot/` has already handed us ACPI RSDP / devicetree pointers.
- `interrupts/` has a MSI-vector allocator we can request from.
- `capabilities/` can mint `Cap<BusDevice, _>` tokens.

## 3. Public interface

`unsafe dma::platform_from_dt(blob, path, mask) -> Result<DmaDevice, IoError>`
resolves the exact node's inherited coherence and reserved coherent pool.
Under translation it accepts the single-stream `arm,smmu-v3` binding with
`#iommu-cells = 1` and a 16-bit stream ID; missing, malformed or unsupported
bindings fail closed. Its caller must have reserved the DT shared DMA pools
at boot. It never infers a stream ID from MMIO or a CPU domain.


`driver_match::module_dma_device(owner, token, addr_bits)` resolves a
`DmaDevice` only through that module's existing live device capability.
Opaque and mapped module allocations use this requester's domain and
negotiated mask; CPU allocation labels never select a requester.

The module TX callback enum also supports metadata-aware callbacks through
`module_netif_register_with_metadata`. The lifetime/domain gate receives the
complete `TxMeta`; its queue retains 14–16384-byte packets and metadata for
the opt-in ABI, while legacy callbacks retain plain-frame admission.
The optional `TxMeta::more` batching hint is accepted by legacy callbacks in
both direct and queued TX paths: they may enqueue or ring each frame
immediately. A hint alone never causes a fully formed packet to be dropped.
Checksum, TSO and VLAN insertion requests still require a metadata-aware
callback; their admission and frame-length limits remain unchanged.
`module_netif_has_metadata` validates eligibility before NIC controls attach.
All callbacks remain bound to the owning module, device token and ifindex. That is
the number that the interface was registered with, and a cookie from then on: it does
not change when the interface moves to another network namespace.

`pci::device_power::DevicePower` owns endpoint D3hot state. `park()` snapshots
header, PCIe controls, LTR and L1SS controls and clears BME; `suspend(wake)`
uses no PME (0), endpoint-owned runtime PME (1), or externally owned system
PME (2). `resume()` returns to D0 and restores config with BME off;
`enable()` is called only after driver ring reconstruction. `wake_pending()`
reads config-space PME and `aspm_enabled()` observes endpoint/parent policy;
`disable_l1()` applies an endpoint-only workaround. Settle waits hold no
IRQ-off lock. Current device authority is checked on every operation.
`MsixTable::save_power_state/restore_power_state` preserve all allocated
message address/data/control words and function enable state; callers must
mask sources and restore BARs before restoring MSI-X. Sources stay masked
until the driver's poller drains/rearms them.

`driver_match::module_pci_power(owner, token, op, arg)` exposes those ordered
operations (0 park, 1 D3hot, 2 D0 restore, 3 enable, 4 pending PME, 5 ASPM
policy, 6 disable L1) through the module endpoint grant. Kernel hard-IRQ mask
writes are suppressed while parked. `module_power_device` lends current
endpoint authority only to kernel PM adapters. No module callback runs under
the global device-context lock.
`module_netif_tx_suspend` discards confirmed-reset queue accounting while
keeping a resumable stopped queue; permanent failure still uses reset(false).


`driver_match::module_netif_set_link(owner, token, ifindex, carrier)`
publishes physical carrier for the interface owned by that module/device
context, inside its current device-capability invocation. A foreign context
returns `-ENODEV`, and a foreign ifindex returns `-EINVAL`; administrative
IFF_UP is unchanged. The `narf_netif_set_link` module export requires
`NetIface:Write` and accepts only carrier values 0 or 1.

`module_netif_register_with_context(owner, token, mac, ModuleTxCtxFn)`
registers a device-aware copy-mode Ethernet callback with signature
`extern "C" fn(token, frame, len) -> i32`. TX resolves the registered
device token and validates its capability before entering the module's
existing lifecycle/domain gate. `ModuleTxCallback::{Legacy, WithDevice}`
preserves the old callback registration interface. Neither callback may
retain the borrowed frame after returning. Driver information records the
owning PCI BDF so identical adapters get separate sysfs parents.

`driver_match::module_dma_retain_on_teardown(owner, token, retain)` verifies
current device authority and owner before changing teardown retention. A module
sets retention before posting DMA addresses and clears it only after a proven
hardware drain/reset. While retention is set, context teardown masks IRQs,
disables bus mastering and revokes the device token, but preserves the coherent
allocations in the I/O registry. This deliberately quarantines memory when
completion cannot be proven; command-bit disable alone is not a DMA fence.


`read_bar` sizes BARs with Command I/O and Memory Space decoding disabled,
using 16-bit Command accesses so adjacent RW1C Status bits are untouched.
Bus Master and other Command bits are preserved. A 64-bit pair remains
undecoded until both words are restored. High-half/invalid indices are
rejected before mutation; normal errors restore the original Command.
Disable and restoration writes are read back. `BarError::ConfigFailed`
reports a failed configuration transaction; a failed BAR restoration leaves
decoding disabled so no probe address is exposed. The exclusive cfg/BAR
ownership contract requires all BAR users, including IRQ handlers, to be
quiesced for sizing. `map_bar` and `map_bar_control` share this contract.

`map_bar` maps prefetchable MMIO windows with write-combining attributes:
PAT WC on x86_64, MAIR Normal-NC on aarch64. Register BARs remain Device.
These attributes match user mappings of native GPU framebuffer windows.
Unprogrammed windows return `BarError::Unimplemented`; an ioremap failure,
including a conflicting memory type, returns `BarError::MappingFailed`.
`map_bar` never substitutes an unverified physical-address mapping.

`unsafe map_bar_control(device, idx) -> Result<MmioRegion, BarError>` maps
control-register BARs with Device attributes even when PCI marks them
prefetchable. VirtIO register capabilities and every MSI-X table access use
this entry point from their first mapping. Identical ready mappings reuse
their VA; conflicting prior mappings still fail closed. Its exclusive
device/config-space ownership contract is the same as `map_bar`.

`unsafe claim_mmio(phys, len, holder) -> Result<MmioClaim, BarError>` is the same
for a window firmware describes instead of a BAR: a devicetree `reg`, an ACPI
`_CRS` memory range, a chipset base read from configuration space (Linux
`devm_platform_ioremap_resource`). The window is reserved for `holder`, mapped
Device, and refused when it is empty, wraps, or covers System RAM. A driver's
constructor takes `claim.region()`, not the physical address: the kernel maps no
MMIO at its physical address, so `MmioRegion::virt` is never `phys`.

While an `MmioClaim` lives, nobody else gets any byte of its range: a second
`claim_mmio`, and a `map_bar` of a BAR that covers part of it, end with
`BarError::Busy(holder)`, and the bus prints both names. Dropping the claim gives
the range back, so a probe that fails after it can be repeated or followed by
another driver. A driver keeps the claim with its device, or calls
`claim.keep()` once a device is bound that it never unbinds. A loadable
module's window is held by its device context, until unload. `map_bar` records
the BAR under the name of its function, which may map it again;
`registry::remove_device` forgets it.

`unsafe map_mmio_shared(phys, len) -> Result<MmioRegion, BarError>` maps without
reserving (Linux `devm_ioremap`). It is for registers in a range that several
drivers use: a function's own BAR, the mailbox page of an SMU, a chipset block of
which each driver has registers of its own. `claim_firmware` and
`map_firmware_shared` are the two forms for memory the firmware kept back (a
firmware TPM's control area, a PCC subspace), and also take ACPI memory.

Three host checks in `cargo-narf` hold this: no register access or `virt` takes a
`PhysAddr`'s raw value, no driver maps Device memory with the unchecked
`ioremap`, and the drivers that map registers without reserving them are the ones
in a list.

I/O ports have the same rules (`ports`, x86_64 only: elsewhere every claim
fails). `claim_ports(base, len, holder) -> Result<PortClaim, BarError>` is Linux
`request_region`, and `claim.region()` is a `PortRegion`, whose accessors check
the offset. `claim_ports_muxed` is `request_muxed_region`: ports that several
drivers use in turn, such as the index and data port of a Super I/O chip. It
waits while another muxed claim has them, and is refused when somebody holds them
with `claim_ports`. A driver takes it for one access and drops it. `unsafe
map_io_bar(device, idx)` and `hold_io_bar(device, &bar)` record an I/O BAR under
the name of its function. `unsafe PortRegion::shared` reserves nothing, for ports
that somebody else holds. A fourth host check in `cargo-narf` refuses a driver
that uses a port and reserves none, unless it is in a list.

`unsafe pci_rom::read_image(device, max) -> Result<Vec<u8>, PciOpError>` gives
the driver that owns a function its expansion ROM: the decoder is turned on,
the ROM claimed and mapped, the image chain copied, and both undone.

`MsixTable::enable()` enables delivery and clears the function mask after
entries and handlers are programmed. `unsafe MsixTable::disable()` masks
the function and clears MSI-X enable; the owner must stop device causes
and synchronize handlers before releasing their state or vector numbers.

`unsafe msi::disable(&MsiConfig)` clears MSI Enable without touching the
programmed message or Multi-Message Enable, so a later `msi::enable`
resumes the same vectors.

`msi::save_msi(&authority, &device) -> Result<SavedMsi, _>` snapshots the
MSI capability (control, address lo/hi, data, per-vector mask when
present). `msi::restore_msi(&authority, &device, &SavedMsi)` follows Linux
`__pci_restore_msi_state`: Enable off, address and data (32- or 64-bit
layout), mask, then Multi-Message Enable and Enable last; it reads the whole
capability back and fails unless it equals the snapshot. Drivers use it after
a D3hot->D0 transition that kept the function owner (e.g. rtw89 WoW).

The vectors of a multi-message function share one Mask Bits register. The bus
layer keeps what each register holds (Linux `msi_desc::pci.msi_mask`) and
changes it under one lock (`dev->msi_lock`): masking or unmasking a vector
writes that value and never reads the register back. `restore_msi` writes it
too, in place of the snapshot's mask, for a function whose vectors
`activate_msi` set up. The vectors start unmasked.

The bus layer keeps every mapped MSI-X table reachable (Linux
`dev->msix_base` + the MSI descriptors): the first `MsixTable` access that
maps the table BAR registers it by bus address; dropping the table forgets
it. `msix::save_msix(&authority, &device) -> Result<Option<SavedMsix>, _>`
is the MSI-X part of `pci_save_state`: `None` with MSI-X off, otherwise every
entry's message and Vector Control (`SavedMsix::entries`, `SavedMsixEntry`);
`NotEnabled` when MSI-X is on but no table of the function is mapped.
`msix::restore_msix(&authority, &device, &SavedMsix)` is
`__pci_restore_msix_state`: INTx disabled, MSI-X enabled with MASKALL, each
entry rewritten as `__pci_write_msi_msg` does (an unmasked entry masked
around the message write, read back) and its Vector Control restored, then
MASKALL cleared. `narf_power::pci_pm::EcamSleepIo` saves and restores it with
the header and MSI.

Drivers never choose an interrupt's CPU (Linux `pci_alloc_irq_vectors_affinity`
+ `request_irq`):

```rust
pub unsafe fn MsixTable::activate_vector(&mut self, vector_idx: u16, irq_vector: u8,
    affinity: Option<&narf_interrupts::affinity::IrqAffinityDesc>) -> Result<MsixVector, MsixError>;
pub unsafe fn MsixTable::activate_vectors(&mut self, start_idx: u16, n: u16, irq_base: u8,
    affinity: Option<&[IrqAffinityDesc]>) -> Result<Vec<MsixVector>, MsixError>;
pub unsafe fn msi::activate_msi(cfg: &mut MsiConfig, base_irq: u8,
    affinity: Option<&[IrqAffinityDesc]>) -> Result<u64, MsiError>;
pub fn msi::MsiConfig::message_data(&self, cap: &Cap<BusDeviceCap, Write>)
    -> Result<u32, MsiError>;
/// dev_to_node / pcibus_to_node: the host bridge's node (ACPI _PXM of the
/// PCI root or its nearest ancestor, through SRAT), None = NUMA_NO_NODE.
pub fn numa::dev_to_node(device: &BusDevice) -> Option<u32>;
pub fn numa::pcibus_to_node(segment: u16, bus: u8) -> Option<u32>;
pub fn numa::set_pci_root_node(segment: u16, bus: u8, node: Option<u32>);
```

Each vector is set up in the interrupt core with the function's node and the
optional managed affinity (`irq_domain_alloc_desc`), the core chooses the
CPU (`irq_startup`, `interrupts/` §3) and the entry / capability is written
for it, masked for a managed vector without an online CPU in its mask. The
vector's `narf_interrupts::affinity::Retarget` (`irq_set_affinity` for
MSI-X: x86_64 recomposes the entry's address for the target CPU's APIC,
masking an unmasked entry around the write; aarch64 moves the ITS event to
the CPU's collection) and its entry mask are registered. An entry activated
again keeps its CPU. On aarch64 the ITS MAPD/MAPTI for the chosen CPU happens
inside activation. VMD children get the bridge's message and are not
retargetable (`vmd_irq_set_affinity` is `-EINVAL`). The second and later
vectors of a multi-message MSI block without interrupt remapping share the
first one's address: they are delivered to its CPU and cannot move
(LINUX-GAP: Linux grants x86 multi-message MSI only with remapping).
`program_msi_message` stays for host-bridge-internal MSI controllers
(brcmstb), whose messages are not arch MSIs.
`MsiConfig::message_data` reads the current 16-bit message data at the
32-bit or 64-bit capability's data offset under `Cap::invoke`. Device
firmware and ring MSI producers use this programmed value, rather than
the CPU vector: AMD-Vi carries the remapping entry index in message data.

Interrupt remapping (x86_64, `interrupts/` §3 `x86_64::remap`):
`activate_msi` and `activate_vector` compose their message through
`remap::compose_msi` for the function's source
`msi::ir_source(device) -> Option<IrSource>` (requester ID; exact
validation for a PCIe or bus-0 function, by bus for conventional PCI
behind a bridge). MSI uses slot `msi::IR_MSI_SLOT` (`0x1_0000`) for its
whole power-of-two block, MSI-X the table index, so the destination may be
any APIC ID; without remapping a destination above 255 is refused as
before. A remapped MSI-X vector's `Retarget` moves only its remapping
entry. Entries stay bound per (function, slot) across `MsixTable::disable`
(suspend paths re-enable without reprogramming); programming a slot again
rewrites its entry in place, so a function never holds more entries than
it has slots.

`activate_msi` installs each vector's `Retarget` too (x86_64; `PCI-MSI`):
under remapping each vector of the block moves its own entry (slot
`IR_MSI_SLOT` + n); without remapping only a single-message function moves,
its Message Address rewritten for the new APIC (Linux `msi_set_affinity`
with the vector unchanged), since a block's vectors share one address. VMD
children are not retargetable.

`pci_express::clear_and_set_link_control(cap, dev, clear, set) -> u16`
read-modify-writes PCIe Link Control and returns the prior value (Linux
`pcie_capability_clear_and_set_word(PCI_EXP_LNKCTL)`); `LNKCTL_ASPMC` names
the ASPM L0s/L1 field.

`pci_express::clear_and_set_device_control(cap, dev, clear, set) -> u16`
is the same read-modify-write for Device Control (cap + 0x08,
`pcie_capability_clear_and_set_word(PCI_EXP_DEVCTL)`), returning the prior
value; `pci_express::set_readrq(cap, dev, rq)` is Linux `pcie_set_readrq`
(`DEVCTL_READRQ` = bits 14:12 = `(ffs(rq) - 8)`, `readrq_field`; a size
outside 128..=4096 or not a power of two is refused, Linux `-EINVAL`).
`pci_express::parent_link_control(child_cap, child) -> Result<Option<u16>,
PcieCapError>` reads the immediate registered upstream bridge's Link Control
inside the child's current `Read` capability invocation. `None` denotes no
parent, no PCIe capability or an all-ones unavailable register; a revoked
child capability fails before config access. This read-only relationship
query grants no bridge capability and cannot change either end's ASPM policy.

`pci::set_command(write_cap, device, bits)` enables registered upstream
bridges before granting endpoint memory decoding or mastering, matching
Linux `pci_enable_device_flags` / `pci_enable_bridge` ordering. `MEM_SPACE`
setup enables only parent memory decoding; `BUS_MASTER` additionally enables
parent mastering. Endpoint mastering stays clear until its driver grants it.
The current endpoint `Cap::invoke` encloses hierarchy resolution and every
Command access. The bus resolves the complete same-segment type-1 path,
rejects ambiguous or cyclic parents, and updates Command words root first
under its shared bridge lock. All-ones reads or failed Command readbacks
return `PciError::NotReady` before the endpoint grant. Windows, ASPM and reset controls are unchanged;
shared bridge enables survive a failed endpoint probe. The legacy
`enable_upstream_bridges(device) -> usize` recovery helper still reports the
number changed on success and zero on failure; `set_command` propagates the
underlying failure.

`pci::prepare_memory_probe(write_cap, device) -> Result<Option<PciPowerState>,
PciError>` encloses initial command parking and D0 entry in one current
invocation. It verifies BME and memory decode are clear with INTx disabled,
waits at least 10 ms after leaving a lower power state, and restores/readbacks
BARs and the ROM BAR before mapping. It returns the prior power state (`None`
for a function without PM). A missing function or failed state/readback returns
`PciError::NotReady`. It never enables mastering or memory decode, and is not
a completion fence for previously published DMA.

`pci::park_inherited_mastering(write_cap, device) -> Result<bool,
PciError>` clears only `BUS_MASTER` (decode/INTx untouched, readback
verified, absent function `NotReady` unwritten) and reports whether
mastering was parked. `pci::park_inherited_interrupts(write_cap,
device) -> Result<bool, PciError>` is its IRQ twin (#4268): it clears
MSI Enable and sets MSI-X Function Mask while clearing MSI-X Enable
(config-space only, readback verified, absent function `NotReady`
unwritten, no MSI caps `Ok(false)`), so re-enabling mastering for DMA
cannot re-arm a message the previous owner programmed. First bus
`init` runs both over every enumerated PCI function before ROM
sizing/PM init, so a previous kernel's leftover mastering or MSI
delivery (kexec handoff, #4158) cannot DMA or interrupt into reused
state ahead of probe; re-`init` never re-parks under live drivers,
later-discovered functions (VMD/hotplug/SR-IOV/brcmstb) park at
discovery, and `prepare_memory_probe` parks both again at probe.

`pci::set_command` enables upstream bridge forwarding before granting
endpoint memory decode or bus mastering. A memory-only probe can read BAR
registers while the endpoint's bus mastering stays parked. Restoring a
saved Command follows the same ordering after restoring the BARs.
Every bus-master grant (`set_command`, bridge forwarding, saved-Command
restore) is refused with `PciError::StaleTranslation` while identity DMA
would run under IOMMU translation inherited from the previous kernel
(#4268, `narf_io::iommu::bus_mastering_refused`); decode/INTx changes
stay allowed so drivers can identify and reset the function, and
per-domain mode lifts the refusal by reprogramming the units.

`module_pci_prepare_probe(owner, token)` exposes that initial preparation to
the caller's fresh module context; existing BAR/DMA/MSI-X/poller/interface
resources return `-EBUSY`. The module serializes initial setup. Waiting for
D0 holds no global context spinlock. `narf_pci_prepare_probe` is the C-ABI
wrapper; see `modules/DATAPATH_ABI_DESIGN.md`. It additionally clears and
readbacks PCIe No Snoop Enable for the module's cached coherent allocations,
preserving other controls without acknowledging Device Status RW1C bits.
`module_pci_enable` verifies that requested Command bits latched before
reporting success; absent configuration or rejected bits return `-EIO`.
Both `module_pci_enable` and `module_pci_command` attach the granted PCI
requester's DMA domain before setting bus mastering. Domain construction
runs outside the device-context lock; command publication revalidates the
live capability under that lock. Initial preparation and engine quiescence
remain the driver's responsibility.

`mlx4_reset::reset_pf(write_cap, device) -> Result<(), PciError>` claims a
ConnectX-3 PF (`15b3:1003`/`1007`) and follows Linux's HCA reset sequence:
capture the first 256 PCI bytes excluding dwords 22/23, acquire the hardware
semaphore (10-second deadline), issue reset, wait one second without device
access, wait up to two seconds for vendor ID, restore PCIe Device/Link
Control and the type-0 header with Command last. Callers must own a fresh,
parked D0 function without live DMA/IRQ resources. The module entry
`driver_match::module_mlx4_reset(owner, token, resuming)` enforces the
fresh-resource condition, except for a device whose RESUME callback runs, and
exact owner/token lookup; `narf_mlx4_reset` exposes it through
the KABI. Saved configuration remains kernel-owned, and no arbitrary PCI
header writes become available to modules. Waits hold no context spinlock
and block nested executor polling. Successful ownership is retained for
the device lifetime; runtime reset/rebind and full teardown remain separate.

On x86, PCI enumeration maps and probes only the inclusive bus range of
the selected segment-zero ACPI MCFG allocation.

PCI network modules probe in module registration order within a discovered
batch (§9.5), so their netdevs allocate names in that order.

### 3.1 Device descriptor

```rust
pub struct DeviceId { pub vendor: u16, pub device: u16, pub class: u32 }

pub struct DeviceLocation {
    pub bus:      BusKind,            // Pcie { seg, bus, dev, fn_ } | Mmio { base } | Devicetree(path)
    pub numa:     Option<NumaNodeId>,
}

pub struct DeviceInfo {
    pub id:       DeviceId,
    pub loc:      DeviceLocation,
    pub bars:     [Option<Bar>; 6],   // PCIe; MMIO case uses bars[0]
    pub msi:      MsiSupport,
    pub iommu:    Option<IommuGroup>,
}
```

### 3.2 Enumeration API

```rust
/// All devices present at this moment — both boot-time and
/// hot-plugged. Iterated lazily; safe to walk while hot-plug events
/// are firing because the registry uses RCU.
pub fn devices() -> impl Iterator<Item = &'static DeviceInfo>;

/// Boot-time-only snapshot, named for its semantics. Returns the set
/// of devices present at the end of `bus::init`. Stable for the
/// kernel's lifetime; never reflects hot-plug. Useful for the
/// boot-log "we found these devices" report and for tests.
pub fn snapshot() -> &'static [DeviceInfo];

pub fn watch() -> impl Stream<Item = BusEvent>;       // hot-plug arrivals / removals
```

`boot_dtb() -> Option<PhysAddr>` returns the firmware Devicetree blob the
aarch64 `init` received (`None` on x86_64 or a DTB-less boot); the blob lies
in boot-reserved RAM under the direct map and drivers read it with
`narf_firmware_fdt::discover`. `pci::devfn_path(&BusDevice) ->
Option<Vec<u8>>` returns each hop's `device << 3 | function` from the root
bus down to the function (via `upstream_bridge`), the chain Linux
`pci_set_of_node` / `of_pci_find_child_device` follows; drivers pass it to
`narf_firmware_fdt::for_pci_function` to reach the function's `of_node`
(ath11k `qcom,calibration-variant` / `memory-region`).

**DT platform drivers (`dt_match`).** The Devicetree counterpart of the
PCI match table (Linux `platform_driver_register` + `of_match_table`):

```rust
pub type DtProbeFn = fn(blob: &'static [u8], path: &str) -> Result<(), ProbeError>;
pub struct DtMatch { pub name: &'static str, pub compatible: &'static [&'static str], pub probe: DtProbeFn }
pub fn register_dt_driver(m: DtMatch);        // replace by name
pub fn unregister_dt_driver(name: &str);      // also drops its bindings
pub fn registered_dt_drivers() -> Vec<DtMatch>;
pub fn probe_dt_blob(blob: &'static [u8]) -> usize;   // nodes bound by this walk
pub fn probe_all_dt() -> usize;                      // probe_dt_blob(boot_dtb) + deferred probes
pub fn register_deferred_probe(name: &'static str, retry: fn() -> usize);
pub fn bound_dt_nodes() -> Vec<(String /* path */, &'static str /* driver */)>;
```

A walk visits every enabled node (`status` absent / `okay` / `ok`), tries
the node's `compatible` strings in order (most specific first) against
every registered table and calls the first hit's probe with the full node
path. A node binds once (recorded by path); a probe error leaves it unbound
for a later walk. A bus core whose devices are not platform devices (SPI,
serdev) registers a retry for its own deferred probes, which every
`probe_all_dt` runs after the walk, also with no Devicetree. A PCI walk that
bound a device runs them too (`driver_deferred_probe_trigger`). Its devices
each hold a `probe_slot::ProbeSlot`, which loses no driver or provider that
registers during a probe (`attach`, `retry`, `trigger`). Walks are
idempotent, so each DT driver's
`Stage::Device` initcall may call `probe_all_dt` (the TCB boot path is not
involved). No `Cap<BusDeviceCap>` is minted: DT nodes are not registry
`BusDevice`s; the probe reads its resources from the blob.

Appends made after enumeration (hot-plug arrivals, bridge-enumerated
children) are visible to `devices()` immediately. The match-table
dispatcher's binding walk (§9) additionally observes appends made
*during* the walk itself — see §9.5.

### 3.3 Device capability

```rust
pub fn claim(info: &DeviceInfo, cap: &Cap<BusRegistry, Claim>) -> Cap<BusDevice, _>;
```

`Cap<BusDevice, _>` bundles:

- Permission to map BARs via `memory/`.
- Permission to request MSI/MSI-X vectors via `interrupts/`.
- Permission to create DMA contexts via `io/`.
- A config-space window for the device (PCIe extended config for
  PCIe devices).

A driver normally gets one such cap per device it owns; the
driver's manifest names the device by `DeviceId` and the
framework matches.

`sriov::read_sriov_caps(cap, device)` decodes the SR-IOV extended
capability when present (Linux `pci_iov_init`'s probe half).
`sriov::enable_sriov(cap, device, num_vfs)` is the bus half of
SR-IOV enablement (Linux `sriov_init` + `sriov_enable`): it
programs the System Page Size (lowest set Supported Page Sizes
bit), sizes and programs each VF BAR from the MMIO pool (window =
per-VF size x TotalVFs), writes NumVFs, re-reads VF Offset /
Stride, and sets Control VF Enable + VF Memory Space Enable.
`sriov::disable_sriov(cap, device)` clears VF Enable + MSE and
NumVFs; the caller must already have removed enumerated VFs. VF
enumeration (creating `BusDevice`s at the `virtfn_bus` /
`virtfn_devfn` addresses) is a later lane; the pure geometry
helpers live in `sriov` for it.

### 3.4 Config-space access

```rust
pub const CFG_WINDOW_BYTES: u64 = 4096;

pub fn pci::read_config32(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    offset: u16,
) -> Result<u32, PciError>;
```

Reads one dword from anywhere in the claimed function's 4 KiB config
window. `pci::save_config` covers the standard type-0 header and
`pci_cap` walks the capability list, but vendors put device-specific
state in 0x40..0x100 that is neither — Intel's HECI firmware-status
words at 0x40 / 0x48 / 0x60 are the motivating case. `offset` must be
dword-aligned and within `CFG_WINDOW_BYTES`, else `PciError::BadOffset`.

A read of a device that has fallen off the bus returns `0xFFFF_FFFF`,
the same as the raw ECAM read; callers that need to distinguish that
from a real all-ones value must check liveness another way.

```rust
pub fn pci::write_config32(
    cap: &Cap<BusDeviceCap, Write>,
    device: &BusDevice,
    offset: u16,
    value: u32,
) -> Result<(), PciError>;
```

Writes one dword with the same offset rules. It exists for state that
`pci::restore_config` does not cover after a device-level reset: PCIe
capability control words and extended capabilities such as Resizable
BAR. Callers write zero into RW1C status halves sharing the dword.

`pci::{read_config8, read_config16, write_config8, write_config16}` take
the same arguments and do one access of their own width, for registers
defined as a byte or a word: the neighbours are not rewritten, and a device
that decodes the width (the i6300ESB watchdog) sees the one it expects.
`offset` must be aligned to the width.

```rust
pub const pci::PM_D3HOT_DELAY_MS: u64 = 10;
pub enum pci::PciPowerState { D0, D1, D2, D3Hot }
pub fn pci::power_state(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice)
    -> Result<Option<PciPowerState>, PciError>;
pub fn pci::set_power_state(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice,
    state: PciPowerState) -> Result<(), PciError>;
pub fn pci::bridge_bus_range(device: &BusDevice) -> Option<(u8, u8)>;
pub fn pci::upstream_bridge(device: &BusDevice) -> Option<BusDevice>;
pub fn pci::sibling_function(device: &BusDevice, function: u8) -> Option<BusDevice>;
```

`power_state` / `set_power_state` read and write the PMCSR PowerState of
the PCI PM capability (`CapNotPresent` without one; `Ok(None)` for an
all-ones read). The write preserves every other PMCSR field, writes 0 to
the RW1C PME_Status bit and refuses D1/D2 the PMC register does not
advertise. Neither waits: the caller sleeps `PM_D3HOT_DELAY_MS` after a
D3hot entry or exit before the next config access, on the timer wheel
(`power/` §3.5 runtime-PM PCI layer). `pm_d3hot_cycle` keeps its own
bounded wait for the SDHCI reset quirk.

`bridge_bus_range` reads a type-1 header's secondary/subordinate bus
numbers. `upstream_bridge` (Linux `pci_upstream_bridge`) finds the
registered bridge whose secondary bus is the function's bus, and
`sibling_function` another function of the same slot; both read only
the type-1 / registry data and need no capability.

`pci::pme` exposes endpoint PME registers without claiming a platform route:

```rust
pub enum WakeState { D0, D1, D2, D3Hot, D3Cold }
pub struct Status { pub supported_states: u8, pub enabled: bool, pub pending: bool }
pub fn status(cap: &Cap<BusDeviceCap, Read>, device: &BusDevice)
    -> Result<Status, PmeError>;
pub fn arm(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice, state: WakeState)
    -> Result<(), PmeError>;
pub fn disarm(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice)
    -> Result<bool, PmeError>;
```

The trusted driver binding must supply the capability and `BusDevice` for
the same exclusively owned endpoint. `BusDeviceCap` currently carries a
capability identity and epoch without a recorded PCI-address binding;
`Cap::invoke` checks current validity, not that the supplied device matches
that identity. These APIs rely on the existing config-space caller-ownership
contract and do not authorize selecting another function with an endpoint cap.
The caller also serializes PMCSR with its power-state writer.

Every read/write runs inside the supplied current `Cap::invoke`. `arm`
requires the actual PMC.PME_Support bit and refuses an already-enabled source
without changing it. It sets PME_Enable and acknowledges stale W1C
PME_Status while preserving D-state, data and unrelated control fields;
enable readback must succeed. `disarm` returns the observed terminal status,
disables PME and acknowledges status, with disable readback. Absent,
malformed, truncated or all-ones PM capability words fail closed. The caller
retains ownership through failed cleanup. These functions neither change
D-state nor provide auxiliary
power, an upstream bridge grant, ACPI wake routing or a wake interrupt.
`disarm_observed` returns a `DisarmObservation` containing the actual observed
pending bit and a separate `terminal: Result<(), PmeError>`. An outer Ok
means an observation exists, not that disable succeeded. Callers retain the
observation before propagating a terminal error, because W1C may already
have cleared the hardware cause. The existing `disarm` wrapper still returns
an error unless terminal disable/readback succeeded.
The PCI core's own PME semantics, for the PCI PM layer (`power/` §3.5a):

```rust
pub struct Pm { pub pmc: u16, pub pmcsr: u16 }   // pme_support(), d1_support(), d2_support()
pub fn registers(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Result<Pm, PmeError>;
pub fn write_pmcsr(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice, pmcsr: u16)
    -> Result<(), PmeError>;
/// Linux `__pci_pme_active`.
pub fn pme_active(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice, enable: bool)
    -> Result<(), PmeError>;
/// The wake half of Linux `pci_pm_init`.
pub fn pm_init(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice) -> Result<bool, PmeError>;
```

`registers` reads PMC and PMCSR (`Pci(CapNotPresent)` without a PM
capability, `Unavailable` for a malformed one or an all-ones PMCSR);
`write_pmcsr` writes PMCSR verbatim. `pme_active` is a no-op without
PME_Support, else writes PMCSR with PME_Status acknowledged and PME_En set
or cleared; unlike `arm` it neither refuses an enabled source nor reads the
enable back. `pm_init` marks a PME-capable function wakeup-capable (§3.16)
and turns its PME off, returning whether PME is supported.

The `kernel-test` graph additionally exports the scoped
`ecam::__test_windows` registration and one-window PME arm/disarm-receipt failure
fixture. Both restore their prior test ownership and are absent from the
production feature graph; neither establishes an actual platform wake route.

The `test-ram-bars` feature exports `bar::__test_ram_bars`, whose guard lets a
fixture's RAM stand in for the BARs `map_bar` otherwise refuses to map over
System RAM. It is not part of `kernel-test`: only
`narf-drivers-storage/kernel-test` enables it, so `map_bar` has no such path
outside the kernel-test image.

### 3.5 Hot-plug

```rust
pub enum BusEvent {
    Arrived(DeviceInfo),
    Removed(DeviceLocation),
    LinkChange(DeviceLocation, LinkState),
}
```

Hot-plug paths:
- **PCIe Native Hot Plug** (slot status interrupts on downstream
  bridges) — subscribe and emit `Arrived` / `Removed`.
- **Firmware-mediated** (ACPI `Notify(0)` / `Notify(1)`) — translate
  into the same events.
- **virtio-mmio / platform-bus injection** — handled the same way
  for virtio transports presented after boot.

As implemented today, hot-plug events flow as `HotplugEvent` via
`hotplug::dispatch_event`; the default dispatcher re-runs
`probe_all` on attach and routes detach to the bound driver's
remove hook (§9.6). The bridge-ISR event source is
`pcie_port` (Linux `pcieport`): a class-06:04 match that wires
the interrupt of a root/downstream port to
`pcie_aer::service_root_ports`, `hotplug::hotplug_isr` and the DPC
service, enables AER root-error reporting on root ports and Slot
Control `HPIE|PDC` on hot-plug-capable slots. The interrupt handler
notes and clears what the AER root ports received
(`pcie_aer_source::latch`, Linux `aer_irq`), since a port names the
requester of its first error only, and queues one work item. The
work runs on any CPU and holds `PORT_SERVICE_WORK` while it calls
drivers, so a driver is never probed or removed in the middle of a
recovery. When a port had several errors at once, the functions
below it with an error on record are all recovered (Linux
`find_source_device`).
For a system sleep, `pcie_port::suspend_services(addr)` turns the AER and DPC
interrupts off, and the PME one unless it may wake the system, and notes the serial number of the card in a hot-plug slot,
`resume_noirq_services(addr)` drops the slot events of the resume and returns
`false` when another card is in the slot, and `resume_services(addr)` turns the
services on again and brings a slot up or down that was filled, emptied or
changed in the sleep.
A port gets its interrupt as `pcie_init_service_irqs` chooses it: one MSI, else
the MSI-X entries that its services name (`pcie_message_numbers`), else INTx.
`pcie_pme=nomsi` puts a port with PME on INTx. `set_intx_request(request)` gives
the bus the function that routes a port's pin and installs the handler, which
`narf_power::pci_intx::serve_ports` sets before the ports are probed. The handler
of a shared line looks at the sources of its own port, clears each one that is
raised, queues the same work and answers `IrqStatus::None` if none was. It takes
the slot events out of Slot Status and keeps them for the work, and clears the
interrupt of DPC but not its trigger. A port that gets no interrupt has no
services and keeps its link setup.

`pcie_pme` is the native PME service (Linux v7.4 `drivers/pci/pcie/pme.c`) of a
root port or Root Complex Event Collector whose firmware granted PME through
`_OSC`. The probe turns the PME interrupt off, clears Root Status, marks the port
and the functions whose PME comes through it (those below it, or the integrated
endpoints of the collector, `rcec.c`) as able to wake the system, and turns the
interrupt on. The interrupt handler turns it off and starts a task. The task takes
one message after the other out of Root Status, hands its requester ID to
`set_request_handler`'s handler (`power/`), and turns the interrupt on again. It
waits a second at most for a message that the port calls pending, where Linux has
no limit. In a sleep the interrupt wakes the system (`enable_irq_wake`) if the
port or a function below it may do that, or if the driver of one armed its PME
itself (`pci::pme::armed_by_driver`). It is off otherwise.

Error recovery is `pcie_recovery::do_recovery` (Linux
`pcie_do_recovery` voting: `error_detected` → `mmio_enabled` /
slot-reset → `resume`); `do_recovery_with_flr` backs its reset arm
with per-function FLR (`pci_express::function_level_reset`, PCIe
Base §6.6.2), failing the reset honestly when a subtree function
has no device record, lacks FLR, or times out.
The VMD LTR final fixup (`device_link::vmd_ltr_quirk_write`,
Linux `quirk_intel_vmd` LTR half) also runs from
`pci_fixup_final` before a storage endpoint binds.

### 3.6 Loadable-driver PCI bridge

Separately compiled modules cross the bus boundary through C-ABI callbacks
and opaque integers; `BusDevice`, `MmioRegion`, `DmaBuffer`, and their typed
capabilities remain kernel-owned Rust objects.
Modules can register an exact vendor/device match or an exact PCI class
triple. The class match uses the same per-device capability and module call
gate as the vendor/device match. The bus tries more specific matches first.
Returning `-ENODEV` from a module PCI probe releases its device context
and tries the next matching driver. Other failures terminate that device's
probe sequence.

```rust
pub type ModuleProbeFn = extern "C" fn(dev_token: u64, reserved: u64) -> i32;
pub type ModuleCallbackFn = extern "C" fn(cookie: u64) -> i32;
pub type ModuleTxFn = extern "C" fn(frame: *const u8, len: usize) -> i32;

pub unsafe fn register_module_pci_driver(
    owner: u64,
    name: &str,
    vendor: u16,
    device: u16,
    probe: usize,
) -> i32;
pub unsafe fn register_module_pci_class_driver(
    owner: u64,
    name: &str,
    class: u8,
    subclass: u8,
    prog_if: u8,
    probe: usize,
) -> i32;

pub fn set_module_probe_call_gate(gate: ModuleProbeCallGate);
pub fn set_module_callback_call_gate(gate: ModuleCallbackCallGate);
pub fn set_module_tx_call_gate(gate: ModuleTxCallGate);
pub fn unregister_module_pci_drivers(owner: u64);

pub fn module_pci_enable(owner: u64, dev: u64, bits: u16) -> i32;
pub fn module_bar_map(owner: u64, dev: u64, bar: u8) -> u64;
pub fn module_bar_len(owner: u64, dev: u64, bar: u64) -> Option<u64>;
pub fn module_mmio_read32(owner: u64, dev: u64, bar: u64, off: u64) -> Option<u32>;
pub fn module_mmio_write32(owner: u64, dev: u64, bar: u64, off: u64, val: u32) -> i32;
pub fn module_mmio_wait32(
    owner: u64,
    dev: u64,
    bar: u64,
    off: u64,
    mask: u32,
    expected: u32,
    timeout_ns: u64,
) -> i32;
pub fn module_dma_alloc(owner: u64, dev: u64, len: usize, domain: DomainId) -> u64;
pub fn module_dma_addr(owner: u64, dev: u64, dma: u64, off: u64) -> Option<u64>;
pub fn module_dma_write(owner: u64, dev: u64, dma: u64, off: u64, src: &[u8]) -> i32;
pub fn module_dma_read(owner: u64, dev: u64, dma: u64, off: u64, dst: &mut [u8]) -> i32;
pub fn module_dma_wait8(
    owner: u64,
    dev: u64,
    dma: u64,
    off: u64,
    mask: u8,
    expected: u8,
    timeout_ns: u64,
) -> i32;
pub fn module_dma_free(owner: u64, dev: u64, dma: u64) -> i32;
pub fn module_dma_alloc_mapped(
    owner: u64,
    dev: u64,
    len: usize,
    addr_bits: u32,
    domain: DomainId,
) -> Result<ModuleMappedDma, i32>; // { handle, cpu, bus, len }
pub fn module_pci_identity(owner: u64, dev: u64) -> Result<[u8; 16], i32>;
pub fn module_pcie_aspm(owner: u64, dev: u64, aspmc: u16) -> Result<u16, i32>;
pub fn module_msix_enable(owner: u64, dev: u64) -> i32; // -EBUSY when plain MSI is set up
pub fn module_msix_claim(owner: u64, dev: u64) -> Result<u16, i32>;
pub fn module_msi_enable(owner: u64, dev: u64, want: u16) -> Result<ModuleMsiGrant, i32>;
// { count, base_vector, addr, data }; delivery left disabled;
// data is the programmed message data, independent of base_vector under remapping
pub fn module_msi_set_enabled(owner: u64, dev: u64, enabled: bool) -> i32;
pub fn module_irq_set_handler(
    owner: u64,
    dev: u64,
    vector: u16,
    callback: ModuleCallbackFn,
    cookie: u64,
) -> i32;
pub fn module_spawn_poller(
    owner: u64,
    dev: u64,
    callback: ModuleCallbackFn,
    cookie: u64,
) -> i32;
/// Return 1 to yield/re-poll, 0 to sleep 1 ms, otherwise retire.
/// The original module_spawn_poller keeps its nonzero-means-stop contract.
pub fn module_spawn_budgeted_poller(owner: u64, dev: u64, callback: ModuleCallbackFn, cookie: u64) -> i32;
/// Budgeted task polling on a claimed vector, with a 100-ms fallback.
pub fn module_spawn_irq_poller(owner: u64, dev: u64, vector: u16, callback: ModuleCallbackFn, cookie: u64) -> i32;
/// Clear a validated, aligned 32-bit BAR mask register in the hard handler.
pub fn module_irq_mask_on_entry(owner: u64, dev: u64, vector: u16, bar: u64, offset: u64) -> i32;
/// Packet-only synchronous drain, called through the lifecycle/domain gate.
pub fn module_netif_set_rx_drain(owner: u64, dev: u64, ifindex: u32, callback: ModuleCallbackFn) -> i32;
/// Zero speed/duplex means unknown; duplex 1=half, 2=full; down clears both.
pub fn module_netif_set_link_info(owner: u64, dev: u64, ifindex: u32, carrier: bool, speed: u32, duplex: u32) -> i32;
/// Opt into nonblocking FIFO copy TX; ring_len in 3..=4096, capacity ring_len-1.
pub fn module_netif_enable_tx_queue(owner: u64, dev: u64, ifindex: u32, ring_len: u32) -> i32;
pub fn module_netif_tx_complete(owner: u64, dev: u64, ifindex: u32, packets: u32, bytes: u64) -> i32;
pub fn module_netif_tx_quiesce(owner: u64, dev: u64, ifindex: u32) -> i32;
pub fn module_netif_tx_reset(owner: u64, dev: u64, ifindex: u32, running: bool) -> i32;
pub fn module_netif_register(
    owner: u64,
    dev: u64,
    mac: [u8; 6],
    tx_callback: ModuleTxFn,
) -> Result<u32, i32>;
/// Deregister one module-owned interface (explicit counterpart of
/// `module_netif_register*`): takes it out of the bus context and the net
/// registry. The unload sweep still tears down an interface the module
/// never deregisters, via `teardown_device_ctx`.
pub fn module_netif_unregister(owner: u64, dev: u64, ifindex: u32) -> i32;
pub fn module_netif_rx(
    owner: u64,
    dev: u64,
    ifindex: u32,
    frame: &mut [u8],
) -> i32;
/// Whether `owner` holds a probe context for `dev` whose device cap still
/// validates. Sinks outside the bus (the module block sink in
/// `narf-modules`) gate registration on it.
pub fn module_device_live(owner: u64, dev: u64) -> bool;
/// Terminal non-reentrant copy only: retain context presence and the exact
/// expected grant under the context lock. Never execute firmware or invoke
/// a host/module callback inside `publish`.
pub fn module_device_publish<T>(
    owner: u64,
    token: u64,
    expected: Cap<BusDeviceCap, Write>,
    publish: impl FnOnce() -> T,
) -> Result<T, i32>;
/// Told `(owner, token)` whenever a module's PCI or USB device context is
/// retired (unplug, reprobe, declined probe, unload), outside every
/// context lock, before the context's DMA buffers or transfers go away.
pub type ModuleContextRetiredHook = fn(owner: u64, token: u64);
pub fn set_module_context_retired_hook(hook: ModuleContextRetiredHook);
pub fn module_context_retired(owner: u64, token: u64);
```

The pollers and interrupt tasks of a module run on any CPUs, but call into it
one at a time: each holds `module_upcall_turn(owner)` for one upcall, never
across a wait. Interrupt tasks and IRQ pollers are irq threads of their vector
(`narf_interrupts::irq_thread`); a poller without a vector keeps the CPU that
`narf_net::napi::polled_pump_spec` picks. For a module that is loaded during
boot they start once the initcalls are done
(`narf_scheduler::run_after_initcalls`): they may drive a driver's start, which
needs firmware of the root filesystem.

IRQ pollers reserve the claimed vector's callback slot and the device's single
poller slot together. Return 1 yields and repolls; 0 waits for an IRQ or the
100-ms fallback; any other value retires both callback reservations. The
kernel compares a pre-poll IRQ counter after creating the wait, and defers a
poll if an already-observed hard handler is still in flight. This prevents
lost notifications and rearming ahead of the hard mask write. No module code
runs in hard IRQ context. The optional mask registration validates the live
capability, claimed vector, BAR handle, alignment and full four-byte range.

The RX drain hook survives as kernel code but looks up only live device
contexts. It snapshots callback/capability information, drops the registry
lock, then enters the module lifecycle/domain gate. Removed contexts are no
longer dispatched; a copied callback racing unload is rejected by the gate.
Drains may reclaim TX and copy/deliver RX, but must not run firmware, reset,
PHY transactions or hardware waits. Modules serialize completion/reset and
release that exclusion before delivering RX, so a synchronous network wait
inside delivery can drain again. Link metadata validates owner, capability
and ifindex and never changes administrative IFF_UP.

The queued-TX opt-in validates owner, device capability and ifindex for
every operation, attaches `TxBackpressure`, and retains connection charges
in a bounded kernel FIFO. The per-interface admission lock covers the short
module enqueue callback and accounting publication. An opted-in callback
must never wait, pump tasks, deliver RX or invoke completion/recovery exports.
It returns 0 only after enqueue, -EAGAIN without enqueue when full. A
completion must match the FIFO packet/byte counts; mismatches return -EINVAL
without consuming records. Completion/reset wakes TCP outside all queue
locks. Quiesce closes admissions and drains callbacks before hardware reset;
reset requires quiesce, discards charges, then reopens only after hardware
recovery succeeds. A failed reset/teardown permanently closes the host queue,
wakes waiters and releases charges independently of DMA retention. The module
must serialize completion and recovery; no module function pointer is called
outside the existing lifecycle/domain gate.

The module subsystem installs all three call gates. They resolve `owner` to the
module's load-time domain and enter that domain before invoking module text.
Datapath contexts retain the per-device capability and reject every operation
whose per-CPU callback owner does not match. Unload runs the module exit hook,
then removes all matches, callbacks, and contexts for `owner` before module
text is unmapped. DMA handles are revocable, bounds checked, and allocated in
the effective load-time domain; the module never receives their CPU mapping.
MSI-X hard handlers remain in FRAME and only claim/account the interrupt; an
in-tree executor task observes `fire_count` and invokes module callbacks
through the domain/lifecycle gate. After each successful IRQ callback the
worker cooperatively yields before checking for another interrupt, so a
continuously advancing vector cannot keep multiple callbacks inside one
executor poll. Counter changes remain coalesced and the idle path still waits
for an IRQ or its 10-ms teardown fallback. The worker constructs its IRQ
wait before rechecking the earlier `fire_count` observation: a dispatch
between that observation and construction bypasses parking immediately,
while a dispatch after construction completes the existing wait. This
preserves the interrupt-to-owned-work notification used by Linux reference
`b90c984d615e8ce2af96f5b1411a962d83fed2ad`,
`drivers/net/wireless/ath/ath11k/pcic.c::ath11k_pcic_ce_interrupt_handler`
and `ath11k_pcic_ext_interrupt_handler`, with
`kernel/softirq.c::__tasklet_schedule`; NARF uses its own lifecycle-gated
counter/wait bridge rather than copying Linux C. Poller callbacks use the same
task-context path. Teardown function-masks and disables MSI-X, clears command-register
bits, disables and detaches each handler, calls `synchronize_irq`, frees
vectors, unregisters the module netif, and only then revokes/frees DMA and
device capabilities. MMIO/DMA wait helpers use the scheduler's responsive,
deadline-bounded polling primitive rather than module-local spin loops.
Network TX crosses a permanent in-tree trampoline and the TX call gate; RX is
a synchronous bounded copy into the named interface's stack ingress path.

### 3.7 VMD domains: MEMBAR apertures and MSI remapping

An Intel VMD bridge hides its children behind two apertures — the
bridge's BAR2 (`MEMBAR1`) and BAR4 (`MEMBAR2`) — and intercepts
their interrupts. The bus crate models each bridge as a *VMD
domain* (`vmd_domain`, `vmd_irq`), registered by the VMD driver at
probe time, before the children are installed into the registry:

```rust
pub struct MembarWindow { pub base: u64, pub size: u64, pub reserve_head: u64 }
pub struct VmdDomainInfo {
    pub segment: u16, pub bridge: BusAddr,
    pub membar1: Option<MembarWindow>, pub membar2: Option<MembarWindow>,
    pub msix_entries: u16, pub first_vec: u16,
}
pub fn register_vmd_domain(info: VmdDomainInfo) -> Result<(), VmdDomainError>;
pub fn unregister_vmd_domain(segment: u16) -> Option<VmdDomainInfo>;
pub fn membar_window_of(segment: u16, phys: u64, len: u64) -> Option<u8>;
pub fn allocate_vmd_mmio(segment: u16, size: u64, align: u64) -> Option<u64>;
```

MEMBAR semantics (issue #933 item 3). Programmed child BAR values
are already host addresses — there is no translation on the path —
so the domain's content is containment and allocation:

- `assign_unprogrammed_bars` draws a VMD child's assignments from
  its bridge's aperture (first-fit over unoccupied gaps, MEMBAR1
  before MEMBAR2), never from the host MMIO pool, and treats a BAR
  holding an address outside the aperture as unprogrammed.
- `map_bar` / `map_bar_control` refuse a VMD child's BAR that does
  not decode inside the aperture.
- MEMBAR2's head (`0x2000`, or `0x2010` on MEMBAR-shadow parts) is
  reserved for the bridge's own MSI-X table and is never allocated
  to a child. Programmed BARs are noted as occupied when observed
  (assignment and mapping both note), so allocations route around
  ranges firmware or an earlier probe already claimed.

MSI remapping (issue #933 item 4). The VMD driver programs the
bridge's own MSI-X table with one host vector per entry, clears
VMCONFIG's `MSI_RMP_DIS` bit, and registers the entries with
`vmd_irq::register_bridge_domain`, which installs a demux handler
on each bridge vector. Child drivers see no API change:
`MsixTable::activate_vector` and `activate_msi` check whether the
device lives on a registered VMD segment and, if so, substitute
the remap message — the standard MSI address base carrying the
*bridge entry index* in the destination field, data zero (the
Linux `vmd_compose_msi_msg` shape) — and record the
(child vector → bridge entry) mapping. Entry policy follows Linux
`vmd_next_irq`: NVMe-class children (`class >> 8 == 0x0108`) get
the least-loaded entry at or above `first_vec + 1`; all other
classes share the `first_vec` entry (`1` on client parts, where
entry 0 stays free; `0` elsewhere). When a bridge vector fires,
the demux re-dispatches each recorded child vector through
`interrupts::dispatch::on_irq`; an entry with no children reports
spurious. Legacy MSI collapses onto one entry, as the remap
ignores message data — MSI's only per-vector signal.

System sleep: `narf_power::vmd_pm` gives the bridge of the built-in driver and of
the module its callbacks. In the suspend the bridge vectors lose their demux
(`vmd_suspend`); in the resume `enable_msi_remapping` clears `MSI_RMP_DIS` again
and the demux comes back (`vmd_resume`). The children keep their entries. The
bridge is the parent of the functions on the root bus of its domain
(`device_link::pci_parent_in`), so they suspend before it and resume after it.

### 3.12 Loadable wireless host services

`module_wireless::register(&'static Host)` installs a permanent family host,
identified by family and protocol version. Bus retains no firmware/wireless
Rust dependency. Its `open/submit/poll/cancel/close` adapters accept opaque
module owner, exact probe-device token, session/operation ids and copied byte
slices. The five `narf_wireless_*` C exports (§modules ABI) obtain owner from
the module call gate, never from a module-supplied argument. Open borrows the
existing device context's exact `Cap<BusDeviceCap, Write>`; every subsequent
operation invokes that same current grant and checks its slot/generation
against the current context. No address lookup claims an ungranted device.

Session ids never repeat in a boot. One service may own a module/device at
a time; a different owner, token, stale session, unsupported family/version,
or request over4096 bytes fails before native work. Replies are bounded to
65536 bytes, retained in host memory, and copied during a final current
device invocation while exact service/context presence is held. Host hooks
run outside bus registry locks. A kernel-only non-reentrant copy closure lets
the native host hold its receive epoch through the actual module-byte copy.
`-EAGAIN` is pending; `-ENOBUFS` reports required size and
retains a completed reply. Cancellation requests never release native DMA.
Closing remains reachable after revocation and removes the exact old session.
Device teardown calls the permanent host's close hook before revoking the
probe grant; the host must withdraw publication and retain uncertain native
work/storage independently of unloadable module text.

`driver_match::module_pci_driver_registered(vendor, device)` is a read-only
exact-match query. MT76's permanent engine declines its ordinary built-in
probe when an explicit module match exists, allowing that frontend to bind
through its own probe grant. This query never detaches an existing binding.
The permanent native host's discovery bypasses that preference check, while
still refusing to alias an already bound radio.

### 3.12a Loadable USB class-driver registration

Bus sits below the USB stack, so module USB matches go through one
permanent host the USB class registry installs at boot:

```rust
pub mod module_usb {
    pub const MATCH_VENDOR_PRODUCT: u16 = 1 << 0; // Linux USB_DEVICE_ID_MATCH_DEVICE
    pub const MATCH_INT_CLASS: u16 = 1 << 1;
    pub const MATCH_INT_SUBCLASS: u16 = 1 << 2;
    pub const MATCH_INT_PROTOCOL: u16 = 1 << 3;
    pub const DRIVER_RESET_RESUME: u16 = 1 << 4;  // no match: Linux usb_driver.reset_resume
    pub const DRIVER_SUPPORTS_AUTOSUSPEND: u16 = 1 << 5; // no match: usb_driver.supports_autosuspend
    pub const DRIVER_DISABLE_HUB_INITIATED_LPM: u16 = 1 << 6; // no match: the field of the same name
    pub struct ModuleUsbMatch { pub vendor_id: u16, pub product_id: u16,
        pub class: Option<u8>, pub subclass: Option<u8>, pub protocol: Option<u8>,
        pub reset_resume: bool, pub supports_autosuspend: bool,
        pub disable_hub_initiated_lpm: bool }
    impl ModuleUsbMatch {
        pub fn from_flags(flags: u16, vendor: u16, product: u16,
            class: u8, subclass: u8, protocol: u8) -> Result<Self, i32>;
    }
    pub struct Host {
        pub register: fn(owner: u64, name: &'static str, m: ModuleUsbMatch,
                         probe: ModuleProbeFn) -> i32,
        pub unregister: fn(owner: u64),
    }
    pub fn register(host: &'static Host) -> Result<(), i32>; // one host; other = -EBUSY
    pub unsafe fn register_module_usb_driver(owner: u64, name: &str,
        m: ModuleUsbMatch, probe: usize) -> i32;            // no host = -ENODEV
    pub fn unregister_module_usb_drivers(owner: u64);
    pub fn call_module_usb_probe(owner: u64, probe: ModuleProbeFn, dev_token: u64) -> i32;
}
```

`from_flags` rejects no match flag, unknown flags and a vendor/product match on the
reserved VID 0. A module USB probe only ever runs through
`call_module_usb_probe`, i.e. the same module probe call gate as PCI
(§3.6): no gate installed means `-ENODEV`, never a direct call into module
text. The loader calls `unregister_module_usb_drivers` beside
`unregister_module_pci_drivers`, after the exit hook and before unmapping.

**Transfer datapath.** Once a probe accepts a device the module drives it
through a second permanent hook table, also installed by the USB stack:

```rust
pub mod module_usb {
    pub const MAX_TRANSFER: usize = 4096;          // one xHCI endpoint page
    pub const MAX_CONFIG_DESCRIPTOR: usize = 4096;
    pub const MAX_CONFIGURE_ENDPOINTS: usize = 30; // DCI 2..=31
    pub struct Completion { pub callback: Option<ModuleCallbackFn>, pub cookie: u64 }
    pub struct Datapath {                         // all fields are fn pointers
        pub config_descriptor, pub configure, pub control, pub transfer,
        pub poll, pub cancel, pub serial_register, pub serial_tx, pub serial_rx,
        pub wait, pub context_live, pub take_reset, pub rebind,
        pub autopm_get, pub autopm_get_now, pub autopm_put, pub needs_remote_wakeup,
    }
    pub fn register_datapath(d: &'static Datapath) -> Result<(), i32>; // other = -EBUSY
    pub fn config_descriptor(owner: u64, token: u64, out: &mut [u8]) -> (i32, usize);
    pub fn configure(owner: u64, token: u64, endpoints: &[u8], done: Completion) -> Result<u64, i32>;
    pub fn control(owner: u64, token: u64, setup: [u8; 8], data: &[u8], done: Completion) -> Result<u64, i32>;
    pub fn transfer(owner: u64, token: u64, endpoint: u8, data: &[u8], len: usize,
                    done: Completion) -> Result<u64, i32>;
    pub fn poll(owner: u64, token: u64, urb: u64, out: &mut [u8]) -> (i32, usize);
    pub fn cancel(owner: u64, token: u64, urb: u64) -> i32;
    pub fn serial_register(owner: u64, token: u64, family: u32, kick: Completion) -> Result<u32, i32>;
    pub fn serial_tx(owner: u64, token: u64, port: u32, out: &mut [u8]) -> Result<usize, i32>;
    pub fn serial_rx(owner: u64, token: u64, port: u32, data: &[u8]) -> Result<usize, i32>;
    /// Poll one callback-less bulk/interrupt request inline until terminal
    /// (0; collect with `poll`) or `timeout_ns` (1 ns..=1 s) passes.
    pub fn wait(owner: u64, token: u64, urb: u64, timeout_ns: u64) -> i32;
    pub fn context_live(owner: u64, token: u64) -> bool;
    /// Whether the device was reset and set up again since the last call.
    pub fn take_reset(owner: u64, token: u64) -> bool;
    /// Unbind the device from its driver and probe it again.
    pub fn rebind(owner: u64, token: u64);
    /// `usb_autopm_get_interface`: ends once the device is awake, with length 1
    /// if it was reset for that.
    pub fn autopm_get(owner: u64, token: u64, done: Completion) -> Result<u64, i32>;
    /// The same for a caller that cannot await: 1 after a reset, 0 or an errno.
    pub fn autopm_get_now(owner: u64, token: u64) -> i32;
    pub fn autopm_put(owner: u64, token: u64) -> i32;
    pub fn needs_remote_wakeup(owner: u64, token: u64, on: bool) -> i32;
    pub fn call_module_usb_callback(owner: u64, cb: ModuleCallbackFn, cookie: u64) -> i32;
}
```

Every request is kernel-owned and gets a never-reused id. `poll` returns
`-EAGAIN` while pending, `(-ENOBUFS, required)` while retaining a result
too large for `out`, otherwise the terminal status, consuming the id. With
no datapath installed every call is `-ENODEV`; a token with no context for
`owner` is `-ENODEV`. Bus validates only shapes (endpoint 0, zero or
oversize lengths, empty endpoint lists); contexts, endpoint attributes and
transfers belong to the USB stack (`drivers/usb` §3).
`call_module_usb_callback` is the module callback gate (§3.6): it refuses
once the module is no longer Live.

### 3.13 DMA configuration

`dma::configure_masked(&BusDevice, mask) -> Result<DmaDevice, IoError>`
configures the requester and negotiates streaming/coherent masks together.
The controller retains its result for allocations, refills, resets and resume.
Power transitions and bus-master ordering remain explicit in PCI probe.

```rust
/// Linux `of_dma_configure` + `of_reserved_mem_device_init`.
pub fn dma::configure(device: &BusDevice) -> Result<narf_io::DmaDevice, IoError>;
/// Devicetree half for a PCI function (`default_coherent` = arch
/// `dma_default_coherent`; arm64 false).
pub unsafe fn dma::pci_from_dt(blob: &[u8], domain: u16, devfns: Option<&[u8]>,
                               default_coherent: bool) -> Result<DmaDevice, IoError>;
```

A PCI function's `DmaDevice` starts with Linux's PCI default masks,
`DMA_BIT_MASK(32)` for both (`pci_setup_device`), until its driver calls
`dma_set_mask_and_coherent` (`io/` §3). x86_64 is always coherent with no
pools (Linux x86 `dev_is_dma_coherent` is constant true). aarch64 PCI functions take their host bridge node's
`of_dma_is_coherent` (non-coherent by default and for an unresolved
`dma-mem` interconnect parent), the function node's `memory-region[0]`
`shared-dma-pool` as device pool, and — non-coherent without one — the
`linux,dma-default` pool; both are mapped by `narf_io::CoherentPool::reserved`.
Linux leaves `of_reserved_mem_device_init` to drivers; NARF calls it here
because it cannot remap RAM non-cacheable, so a pool is the only
non-coherent backing. A DTB-less aarch64 boot (QEMU `virt` fallback) stays
coherent; aarch64 boots carry no ACPI, so `_CCA` has no source. Non-PCI
devices on a Devicetree boot return `NotMapped` (no node association yet).

### 3.14 P2P DMA topology

```rust
/// The registry tree for `narf_io::p2pdma`: `pci_upstream_bridge`, ACS
/// Control redirect bits, the root bus as host bridge and its first
/// function (00.0 or a Root Port), and the AMD Zen CPU rule.
pub struct p2pdma::LiveTopology;
/// Linux `pci_p2pdma_distance`: `None` is -1.
pub fn p2pdma::distance(provider: &BusDevice, client: Option<&BusDevice>) -> Option<u32>;
pub fn p2pdma::map_type(provider: &BusDevice, client: &BusDevice) -> narf_io::p2pdma::P2pMapType;
```

These reads are passive fabric metadata taken without the peers' device
capabilities, like `pci::upstream_bridge_commands`; nothing changes ACS.

### 3.15 PCI driver shutdown

```rust
/// Linux `system_state` at `device_shutdown()`.
pub enum SystemState { Restart, PowerOff }
/// Linux `pci_driver::shutdown`.
pub type PciShutdownFn = fn(device: BusDevice, cap: Cap<BusDeviceCap, Write>, state: SystemState);
/// Companion registry keyed by match name (like `register_remove`).
pub fn register_pci_shutdown(name: &'static str, shutdown: PciShutdownFn);
/// `device_shutdown()` for bound PCI functions; returns the hooks run.
pub fn shutdown_bound_pci_devices(authority: &Cap<BusRegistryCap, Grant>,
                                  state: SystemState) -> Result<usize, CapError>;
```

`shutdown_bound_pci_devices` walks the recorded bindings (§9.6) newest
first — Linux shuts devices down in reverse probe order — and invokes each
bound match's shutdown hook with the bound device, a freshly minted
`Cap<BusDeviceCap, Write>` (the probe mint) and the target state, which
Linux drivers read from the `system_state` global (a halt powers off in
NARF, so it reports `PowerOff`). A match without a hook is skipped (no
`drv->shutdown`); bindings stay recorded. Bindings and hooks are copied
out first, so no bus lock is held while a driver runs; hooks must be
bounded and must not sleep on the scheduler. `PciMatch` itself carries no
shutdown field, so existing match literals are untouched. The walk is run
by `narf_power::system::reboot` / `power_off` after the legacy
`register_shutdown_hook` list (`power/` §3.6).

### 3.16 Device wakeup flags

```rust
/// Linux `drivers/base/power/wakeup.c` / `include/linux/pm_wakeup.h`.
pub enum wakeup::WakeupError { NotCapable /* -EINVAL */, Exists /* -EEXIST */, AuthorityRevoked }
pub fn wakeup::device_set_wakeup_capable(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice,
                                         capable: bool) -> Result<(), WakeupError>;
pub fn wakeup::device_wakeup_enable(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice)
    -> Result<(), WakeupError>;
pub fn wakeup::device_wakeup_disable(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice)
    -> Result<(), WakeupError>;
pub fn wakeup::device_set_wakeup_enable(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice,
                                        enable: bool) -> Result<(), WakeupError>;
pub fn wakeup::device_init_wakeup(cap: &Cap<BusDeviceCap, Write>, device: &BusDevice,
                                  enable: bool) -> Result<(), WakeupError>;
pub fn wakeup::device_can_wakeup(device: impl Into<WakeupDevice>) -> bool;
pub fn wakeup::device_may_wakeup(device: impl Into<WakeupDevice>) -> bool;
// wakeup sources and the power/wakeup* sysfs group:
pub struct wakeup::WakeupStats { event_count, active_count, relax_count, expire_count,
    wakeup_count, active, total_time_ns, max_time_ns, last_time_ns, timer_expires_ns }
pub enum wakeup::WakeupDevice { Bus(BusAddr), Platform(&'static str /* dev_name */),
    Acpi(&'static str /* dev_name */), Usb(UsbName), I2c(&'static str /* dev_name */) } // From<&BusDevice>
pub fn wakeup::platform_device_init_wakeup(name: &'static str) -> Result<WakeupDevice, WakeupError>;
pub fn wakeup::platform_device_set_wakeup_capable(name: &'static str) -> WakeupDevice; // no source yet
// a USB device, by its place: bus, root port, route string. Displays as its dev_name (`1-2.3`).
pub fn wakeup::UsbName::new(bus: u8, root_port: u8, route: u32) -> UsbName;
// starts anew at each new device; `enable` counts only for a capable one
pub fn wakeup::usb_device_init_wakeup(name: UsbName, capable: bool, enable: bool) -> WakeupDevice;
pub fn wakeup::usb_device_remove_wakeup(name: UsbName);
pub fn wakeup::i2c_wakeup_device(name: &str) -> WakeupDevice;                          // keeps the name for good
pub fn wakeup::i2c_device_init_wakeup(device: WakeupDevice, enable: bool);
pub fn wakeup::pm_wakeup_event(device: impl Into<WakeupDevice>, msec: u32);
pub fn wakeup::pm_wakeup_hard_event(device: impl Into<WakeupDevice>);
pub fn wakeup::wakeup_stats(device: impl Into<WakeupDevice>) -> Option<WakeupStats>;
pub fn wakeup::wakeup_source(device: impl Into<WakeupDevice>) -> Option<(u32, String)>; // ws->id, ws->name
pub fn wakeup::wakeup_sources() -> Vec<(WakeupDevice, u32)>;
pub type wakeup::ClassHook = fn(WakeupDevice, u32 /* ws->id */, bool);                  // /sys/class/wakeup
pub fn wakeup::set_class_hook(hook: ClassHook);
// /sys/kernel/debug/wakeup_sources: header, sources newest first, then
// `deleted` (destroyed sources' sums, wakeup_source_record).
pub fn wakeup::wakeup_sources_stats_text() -> String;
pub fn wakeup::set_events_check_enabled(enabled: bool);
pub fn wakeup::wakeup_show(device: impl Into<WakeupDevice>) -> String;
pub fn wakeup::wakeup_store(device: impl Into<WakeupDevice>, buf: &[u8]) -> Result<(), WakeupError>;
pub type wakeup::SysfsHook = fn(&BusDevice, bool);
pub fn wakeup::set_sysfs_hook(hook: SysfsHook);
// wake IRQs (drivers/base/power/wakeirq.c):
pub fn wakeup::dev_pm_set_wake_irq(cap, device, vector: u8) -> Result<(), WakeupError>; // -EEXIST
pub fn wakeup::dev_pm_clear_wake_irq(cap, device) -> Result<(), WakeupError>;
pub fn wakeup::device_wake_irq(device: &BusDevice) -> Option<u8>;
pub fn wakeup::device_wakeup_arm_wake_irqs();      // dpm_suspend_noirq
pub fn wakeup::device_wakeup_enable_wake_irqs();   // dpm_suspend_noirq, after suspend_device_irqs
pub fn wakeup::device_wakeup_disarm_wake_irqs();   // dpm_resume_noirq
// a wake IRQ that is no vector of its own, such as a GPIO pin:
pub trait wakeup::WakeLine { fn set_wake(&self, on: bool) -> bool; fn enable(&self); }
pub fn wakeup::dev_pm_set_wake_line(device: WakeupDevice, line: Arc<dyn WakeLine>) -> Result<(), WakeupError>; // -EEXIST
pub fn wakeup::dev_pm_clear_wake_line(device: WakeupDevice);
// device PM QoS flags (drivers/base/power/qos.c):
pub const pm_qos::PM_QOS_FLAG_NO_POWER_OFF: u32;
pub enum pm_qos::PmQosFlagsStatus { Undefined, None, Some, All }
pub struct pm_qos::DevPmQosFlagsRequest;           // update(flags); Drop = remove
pub fn pm_qos::dev_pm_qos_add_request(device: &BusDevice, flags: u32) -> DevPmQosFlagsRequest;
pub fn pm_qos::dev_pm_qos_flags(device: &BusDevice, mask: u32) -> PmQosFlagsStatus;
pub fn pm_qos::no_power_off(device: &BusDevice) -> bool;
```

Per bus device (keyed by `BusAddr`) the module keeps `can_wakeup` and
whether a wakeup source is attached. Enabling needs `can_wakeup`
(`-EINVAL`) and fails `-EEXIST` when a source is already attached
(`device_wakeup_attach`); disabling a non-capable device is a no-op;
clearing `can_wakeup` keeps the source, so `device_may_wakeup` (capable and
attached) follows the capability. `pci::pme::pm_init` sets the capability
for a PME-capable function; drivers enable it from ethtool WoL; the PCI PM
layer (`power/` §3.5a) reads `device_may_wakeup`. Mutations check the
device capability's epoch; queries need none.

A platform device (`WakeupDevice::Platform`) is on no bus, so the registry has
no capability for it. The code that creates it calls
`platform_device_init_wakeup`, which is `device_init_wakeup(dev, true)`, and
after that only its `power/wakeup` file changes it.
`platform_device_set_wakeup_capable` leaves it `disabled` until the file, or the
driver, enables it. These are `alarmtimer.0.auto` (`power/` §3.3), `rtc_cmos`
(`drivers/` §3.13), the ACPI buttons and lids (`drivers/` §3.16) and the PS/2
ports `serio0` and `serio1` (`drivers/input/`).

An attached source carries `struct wakeup_source`'s statistics, reset with
the source. `pm_wakeup_event(dev, msec)` is `pm_wakeup_ws_event`: the event
is counted (`wakeup_count` too while `events_check_enabled`), an inactive
source activates, and it relaxes at once for `msec == 0`, else when its
timer expires (`pm_wakeup_timer_fn`: `expire_count`), evaluated at the next
event or read and by one shared timer armed for the earliest active
source's expiry. Every deactivation wakes `wakeup_count_wait_queue`
(`wakeup_count::arm_wait` / `disarm_wait`), on which a blocking
`/sys/power/wakeup_count` read waits for no event in progress.

Such an event ends a suspend only if userspace saved the event count before
(`pm_save_wakeup_count`). `pm_wakeup_hard_event(dev)` ends it in any case
(`wakeup_count::pm_system_wakeup`): it counts in `pm_abort_suspend`, which
`pm_wakeup_pending()` reads and `pm_wakeup_clear()` resets when a suspend begins,
and calls the hook of `set_s2idle_wake`, which wakes the CPU that waits in
suspend-to-idle. An interrupt of a wake-armed line does the same
(`pm_system_irq_wakeup`; `pm_wakeup_clear()` installs the hook in
`narf_interrupts::wake`). `pm_system_cancel_wakeup()` takes one wakeup back.
`acpi_pm_wakeup_event(name)` is a hard event only while `acpi_s2idle_wakeup()`
is set, that is, while suspend-to-idle handles ACPI events
(`set_acpi_s2idle_wakeup`).

`wakeup_show` / `wakeup_store` are `power/wakeup`
(`enabled` / `disabled`, an empty line or `-EINVAL` without the
capability; the store claims the device through the bus registry's own
authority). A capability change calls the installed `SysfsHook`
(`dpm_sysfs_wakeup_change`), with which sysfs merges or removes the
group. Each attached source holds a `ws->id` (`wakeup_ida`: the lowest free
id, released with the source) and is named `dev_name(dev)`
(`wakeup::wakeup_source(device) -> Option<(u32, String)>`,
`wakeup::wakeup_sources()`); the installed `ClassHook`
(`wakeup::set_class_hook`, `wakeup_source_sysfs_add` / `_remove`) gives it
`/sys/class/wakeup/wakeup<id>` (`filesystem/` sysfs: `name`, the counts,
`active_time_ms`, `total_time_ms`, `max_time_ms`, `last_change_ms`,
`prevent_suspend_time_ms`, `device` and `subsystem` links). `registry::init`
runs `pci::pme::pm_init` for every enumerated PCI function
(`pci_init_capabilities` → `pci_pm_init` at `pci_device_add`), so a
PME-capable function is wakeup-capable, PME off, from enumeration rather than
from driver probe.

A device's wake IRQ (`dev_pm_set_wake_irq`) is armed with `enable_irq_wake`
by `device_wakeup_arm_wake_irqs` when the device may wake, which the
`device_pm` fan-out (`power/` §3.5) runs before the noirq suspend phase;
`device_wakeup_disarm_wake_irqs` after the noirq resume undoes exactly the
vectors that were armed (Linux re-evaluates `device_may_wakeup`; NARF's
resume side also runs after suspends that never armed). The pin of a GPIO
controller is a `WakeLine` instead (`dev_pm_set_wake_line`), armed and disarmed
at the same places. Its driver has it off in the sleep, so
`device_wakeup_enable_wake_irqs` turns the armed ones on, once the vectors wake
the system (`IRQCHIP_ENABLE_WAKEUP_ON_SUSPEND` in `suspend_device_irq`). A level
that came meanwhile then wakes it at once. `pm_qos` keeps
`DEV_PM_QOS_FLAGS` requests per device; `dev_pm_qos_flags` is
`__dev_pm_qos_flags` (undefined without a request, else NONE / SOME / ALL of
the union against the mask). ACPI device PM caps the D-state at D2 and the
PCI ACPI platform refuses D3cold (`-EBUSY`) under `PM_QOS_FLAG_NO_POWER_OFF`;
a wake IRQ makes `_S0W` give the S0 wake D-state (`acpi_dev_pm_get_state`).

### 3.17 Device links and the probing device

```rust
/// Linux drivers/base/core.c stateless device links.
pub const DL_FLAG_STATELESS: u32;  pub const DL_FLAG_PM_RUNTIME: u32;  pub const DL_FLAG_RPM_ACTIVE: u32;
pub enum device_link::DeviceLinkError { SameDevice, Dependent /* device_is_dependent */, Unsupported }
pub fn device_link::device_link_add(consumer: BusAddr, supplier: BusAddr, flags: u32)
    -> Result<DeviceLink, DeviceLinkError>;
pub fn device_link::device_link_remove(consumer: BusAddr, supplier: BusAddr) -> bool;
pub fn device_link::{suppliers_of, consumers_of}(addr: BusAddr) -> Vec<BusAddr>;
pub fn device_link::links() -> Vec<DeviceLink>;
pub fn device_link::pci_fixup_final(dev: &BusDevice);       // once per device, before probe
pub fn device_link::async_suspend_quirked(addr: BusAddr) -> bool;
pub fn device_link::enter_probe(addr: BusAddr) -> ProbeScope;   // probe_all, around each probe
pub fn device_link::probing_device() -> Option<BusAddr>;        // this CPU's innermost probe
pub fn pci::is_multifunction(device: &BusDevice) -> bool;
```

A link says the consumer needs its supplier working. `narf_power`'s
`device_pm` suspends a consumer before its supplier and resumes it after
(`power/` §3.3). Only stateless links exist: `DL_FLAG_STATELESS` is
required and managed-link flags are refused (`Unsupported`). A second add of
a pair takes a reference and ORs in the new flags; `device_link_remove`
drops one. A link onto itself, or onto a device that already depends on the
consumer through links or the PCI bridge hierarchy (`device_is_dependent`),
is refused. `DL_FLAG_PM_RUNTIME` is recorded, but runtime PM does not follow
links.

`probe_all` runs `pci_fixup_final` for each PCI function once before its
candidates probe. These are the `pci_fixup_final` quirks of
drivers/pci/quirks.c that shape system sleep: `quirk_gpu_hda` (ATI, AMD and
NVIDIA HD-audio function 1), `quirk_gpu_usb` (ATI and NVIDIA xHCI function
2) and `quirk_gpu_usb_typec_ucsi` (ATI and NVIDIA UCSI function 3). Each one
links the function to the slot's function 0 when that is a display-class
device (`pci_create_device_link`, `STATELESS | PM_RUNTIME`; the follow-up
`pm_runtime_allow` is left to the driver). `quirk_jmicron_async_suspend`
marks multi-function JMicron IDE / AHCI functions (and 0x2362 / 0x236f),
which `device_pm` then keeps synchronous. `probe_all` also wraps each probe
in `enter_probe`. `probing_device` names the device of the innermost probe
on the calling CPU, so `device_pm` registrations made in a probe belong to
that device.

### 3.18 Operating performance points (OPP)

```rust
/// Linux drivers/opp/core.c + of.c.
pub struct opp::OppTable;  pub struct opp::Opp { rates, bandwidth, level, supplies, turbo, suspend, available, dynamic, required, .. }
pub enum opp::OppError { Invalid, Range, Exists, NoDevice, NoEntry, NoData, Busy }   // errno()
pub enum opp::OppEvent { Add, Remove, Enable, Disable, AdjustVoltage }
impl OppTable {
    pub fn new() -> Arc<Self>;  pub fn from_freqs(&[u64]) -> Result<Arc<Self>, OppError>;
    pub fn add_dynamic(&self, OppData) -> Result<(), OppError>;  pub fn remove(&self, freq: u64) -> bool;
    pub fn {enable, disable}(&self, freq: u64) -> Result<(), OppError>;  pub fn adjust_voltage(..);
    pub fn find_freq_{ceil, floor}(&self, freq: u64) -> Result<Opp, OppError>;
    pub fn find_freq_exact(&self, freq: u64, available: bool) -> Result<Opp, OppError>;
    pub fn {count, suspend_freq, opps, max_clock_latency_ns}(&self);
    pub fn {set_supported_hw, set_prop_name, set_clk_count, set_path_count, set_required}(..);
    pub fn xlate_required(src: &OppTable, dst: &OppTable, src_opp: &Opp) -> Result<Opp, OppError>;
    pub fn {register_notifier, unregister_notifier}(..);
}
pub fn opp::of::add_table(blob: &[u8], dev_path: &str) -> Result<Arc<OppTable>, OppError>;
pub fn opp::of::add_table_indexed(blob, dev_path, index, configure: impl FnOnce(&OppTable)) -> ..;
```

A device's frequency / level / bandwidth points, ordered by key (rates,
then peak bandwidth, then level) with Linux's duplicate rule (an identical
available point is dropped, `-EBUSY` as success; another voltage is
`-EEXIST`). Lookups skip points of the other availability and miss with
`-ERANGE`. Adds, removes, enable / disable and voltage changes run the
table's notifiers with no lock held. `of::add_table` reads the device node's
`operating-points-v2` table (available children; `opp-hz`, `opp-peak-kBps` /
`opp-avg-kBps`, `opp-level`, `opp-supported-hw`, `opp-microvolt` single or
triplet, `opp-microamp`, `opp-microwatt`, their `-<prop_name>` variants,
`turbo-mode`, `opp-suspend`, `clock-latency-ns`, `required-opps`) or the v1
`operating-points` pairs with `voltage-tolerance`. An `opp-shared` table is
built once. A table with no supported point is `-ENOENT`. Tables only
describe points: there is no common clock, regulator or interconnect
framework, so the caller programs the point it picks. `narf_power::devfreq`
(`power/` §3.4b) is the consumer.

### 3.19 Devicetree CPU nodes (`bus::of_cpu`)

`of_cpu` reads the boot DT's `/cpus` nodes for the per-CPU firmware
projections (cpuidle states, cacheinfo, `cpu_capacity`): `boot_blob()`,
`for_each_cpu` / `with_cpu(blob, aff)` (a CPU node matched by its `reg`
MPIDR in `mpidr_aff` packing, `arch_match_cpu_phys_id`), `compact_hwid`
(arm64 `arch_compact_of_hwid`), `phandles`, `next_cache`
(`of_find_next_cache_node`), `with_phandle` and `walk_cpu_map`
(`parse_dt_topology`'s `cpu-map` order and validation). `FdtBuilder` writes
small v17 blobs for fixtures.

`bus::of_bus` is the child walk of a serial or SPI controller:
`available_children(blob, parent)` returns each enabled direct child
(`for_each_available_child_of_node`) as an `OfChild` with its `OfNode`
(blob and full path), `compatible` strings and copied properties
(`prop`, `flag`, `u32`, `u32s`, `alias`), so the bus core creates devices
with no walk in progress.

### 3.20 PCI state behind the sysfs PCI files

```rust
pub enum PciOpError { Invalid, NoDevice, Busy, NoMemory, Exists, Io, NotSupported /* ENOTTY */, Permission }
pub fn pci_name(PcieAddr) -> String;  pub fn find_pci_device(name: &str) -> Option<BusDevice>;
// pci_events: add / remove / bind / unbind / driver-set changes, emitted with no bus lock held.
pub enum pci_events::PciEvent { Added(BusDevice), Removed(BusDevice), Bound(BusDevice, &'static str),
                                Unbound(BusDevice, &'static str), DriversChanged }
pub fn pci_events::set_hook(fn(&PciEvent));
// pci_link: pci_speed_string, LNKCAP/LNKCAP2/LNKSTA decoding.
pub fn pci_link::{max_link_speed, current_link_speed}(&BusDevice) -> Option<&'static str>;
pub fn pci_link::{max_link_width, current_link_width}(&BusDevice) -> Option<u32>;
pub fn pci_link::bus_speeds(bridge: &BusDevice) -> (u8, u8);
// pcie_get_speed_cap / pcie_get_width_cap (enum pci_bus_speed, lanes).
pub fn pci_link::{speed_cap, width_cap}(&BusDevice) -> u8;
// pcie_bandwidth_available: the limiting link's LNKSTA (speed, width)
// up to the root; narrowest_link is its fold, speed_mbps PCIE_SPEED2MBS_ENC.
pub fn pci_link::bandwidth_available(&BusDevice) -> (u8, u8);
pub fn pci_link::narrowest_link(impl IntoIterator<Item = (u8, u8)>) -> (u8, u8);
pub const fn pci_link::speed_mbps(speed: u8) -> u32;
// pci_configure_ltr's ltr_path for firmware-enabled LTR; ltr_chain its fold.
pub fn pci_link::ltr_path(&BusDevice) -> bool;
pub fn pci_link::ltr_chain(impl IntoIterator<Item = (bool, bool)>) -> bool;
// pci_driver_core: device lock, driver_override, dynamic IDs, bind / unbind.
pub fn pci_driver_core::device_lock(BusAddr) -> Result<DeviceLockGuard, PciOpError>;
pub fn pci_driver_core::device_trylock(BusAddr) -> Option<DeviceLockGuard>;
pub fn pci_driver_core::{driver_override_show, set_driver_override}(..);
pub fn pci_driver_core::{new_id, remove_id, bind, unbind, drivers_probe}(..) -> Result<(), PciOpError>;
pub fn pci_driver_core::{driver_names, bound_driver, can_unbind}(..);
pub fn pci_driver_core::{drivers_autoprobe, set_drivers_autoprobe}(..); // bus drivers_autoprobe
pub fn pci_enable::{enable_count, enable_store}(..);          // enable_cnt
pub fn pci_reset::{reset_supported_at_add, reset_method_show, reset_method_store, reset_function, reset_store}(..);
pub fn pci_reset::set_acpi_reset_hook(fn(&BusDevice, probe: bool) -> Result<(), PciOpError>);
pub fn pci_reset::register_reset_hooks(driver: &'static str,
    prepare: fn(BusDevice, &Cap<BusDeviceCap, Write>) -> Result<(), PciOpError>, // Err: reset refused
    done: fn(BusDevice, &Cap<BusDeviceCap, Write>));
pub fn pci_remove::{remove, rescan_all, rescan_device_bus}(&Cap<BusRegistryCap, Grant>, ..);
pub fn pci_bus_reset::{reset_subordinate_store, reset_bridge}(&Cap<BusRegistryCap, Grant>, ..);
pub fn pci_resources::{record, resources, find_resource}(..);  // sized BARs + ROM, recorded once
pub fn pci_resources::sized_bar(BusAddr, idx: u8) -> Option<(u64, u64)>; // what read_bar last sized
pub fn pci_resource_io::resource_io(start, end, offset, buf, write) -> Result<usize, ResourceIoError>;
pub fn pci_rom::size_at_enumeration(&[BusDevice]);              // boot + rescan, before any bind
pub fn pci_rom::{rom_size, rom_resource, rom_enabled, rom_write, rom_read}(..);
pub fn pcie_aer_stats::{has_aer, is_rootport, dev_correctable, dev_fatal, dev_nonfatal, rootport_totals}(..);
pub fn iommu_group::{groups_active, group_id, groups, type_show, type_store, reserved_regions}(..);
pub fn vgaarb::{is_vga, default_device, boot_vga, set_firmware_framebuffer, set_integrated_gpu_hook}(..);
pub fn pci_slot::slots() -> Vec<PciSlot>;                      // address / max / cur bus speed
pub fn pci_state::save_state(&Cap<BusDeviceCap, Write>, &BusDevice) -> Result<SavedPciState, PciError>;
pub fn pci_state::restore_state(&Cap<BusDeviceCap, Write>, &BusDevice, &SavedPciState) -> Result<(), PciError>;
pub fn pci_state::{suspend_ptm, resume_ptm, clear_root_pme_status, disable_enabled_device,
    reenable_device, port_power, is_port_function}(..);
pub fn pci_osc::ports_disabled() -> bool;                      // pcie_ports=compat
pub fn pci_firmware::set_acpi_name_hook(fn(&BusDevice) -> Option<AcpiName>);
pub enum pci_fixup::Pass { Header, Final, ResumeEarly, Resume }   // enum pci_fixup_pass
pub fn pci_fixup::run(Pass, &BusDevice);                         // pci_fixup_device
pub fn pci_ready::wait_for_secondary_bus(&Cap<BusDeviceCap, Write>, bridge: &BusDevice, delay_ms: u64) -> bool;
pub fn pci_ready::answers(&BusDevice) -> bool;                   // the test of pci_dev_wait
pub fn pci_ready::retrain_link_above(&Cap<BusDeviceCap, Write>, &BusDevice) -> bool;  // pcie_failed_link_retrain
pub fn amd_smn::{read(PhysAddr, u32) -> Option<u32>, write(PhysAddr, u32, u32) -> bool};
pub fn iosf_mbi::find() -> Option<Mailbox>;   // the units inside a Bay Trail or Cherry Trail
impl iosf_mbi::Mailbox {                      // iosf_mbi_read, _write, _modify
    pub fn read(&self, port: u8, op: u8, offset: u32) -> Option<u32>;
    pub fn write(&self, port: u8, op: u8, offset: u32, value: u32) -> Option<()>;
    pub fn modify(&self, port: u8, op: u8, offset: u32, value: u32, mask: u32) -> Option<()>;
}
```

`pci_fixup` holds the fixups of drivers/pci/quirks.c and arch/x86/pci/fixup.c
that write registers which the firmware programs again when the system leaves a
sleep: the mode of AMD and JMicron SATA controllers, Ricoh's MMC function, the
HD-audio function of NVIDIA GPUs, the MSI mapping of HyperTransport, boot
interrupts, the enhanced atomics of Phoenix and Strix, and others. `Header` runs
in the enumeration, before the class of the function is read, `Final` before a
driver binds, and the other two in the resume. `pci_ready` waits for the
functions below a bridge that got its power back. A link that stays down is
trained at 2.5 GT/s and then at full speed, once.

`pci_state` is `pci_save_state` and `pci_restore_state`: the 64-byte header of
an endpoint or a bridge and the control registers of PCI Express, LTR, L1
substates (with the port above), PCI-X, DPC, AER, PTM, ACS, ATS, virtual
channels, resizable BARs, SR-IOV, MSI and MSI-X, written back in Linux's order.
A state with bus mastering on is refused while DMA is closed to the function.

The rest is the state Linux keeps in `struct pci_dev` for its sysfs files;
`filesystem/` §3.9 formats it. `enable_cnt` counts a driver's decode
enable (`pci::set_command`), sysfs `enable` writes and one reference per
enabled function below a bridge. `driver_override` alone decides a match
when set; otherwise dynamic IDs (`new_id`) and then the static table match.
`bind`, `unbind`, `drivers_probe`, `remove`, `rescan` and the device lock
follow `drivers/base/bus.c`, `drivers/base/dd.c` and `drivers/pci/remove.c`
/ `probe.c`, with one difference: a driver bound without a remove path (no
`register_remove` hook and not a loadable module) keeps its device, so
`unbind`, `remove` of its subtree and a reset without its
`register_reset_hooks` answer `-EBUSY`. Rescan re-walks the ECAM host
windows boot enumeration recorded (VMD domains excluded), adds only new
functions, assigns their unprogrammed BARs, runs `pm_init`, adds them to an
IOMMU group and the VGA arbiter, emits `Added` and attaches a driver.
Removal blocks the requester and releases its default IOMMU domain
(Linux `iommu_deinit_device`) before the registry record goes; a
teardown failure keeps the function registered. Rescan likewise tears
down any stale default domain a re-added BDF still carries before
probing it, so a new generation never inherits old mappings. Requesters
firmware maps onto one SMMU StreamID share one IOMMU group.
That attach, and the hot-plug dispatcher's, is `device_initial_probe`:
skipped while the bus's `drivers_autoprobe` is off. `bind`,
`drivers_probe` and `new_id` attach regardless, as in Linux. Boot probing
runs before userspace can turn the flag off.
`reset_function` takes the upstream bridge's and the function's device
locks, runs the driver's prepare hook, saves the header and PCIe control
registers and MSI / MSI-X state, tries the enabled methods in order
and restores. `device_specific` is `pci_dev_specific_reset` over the
`pci_dev_reset_methods[]` entries for devices NARF drives
(`nvme_disable_and_flr` for Samsung `144d:a804`, `delay_250ms_after_flr`
for `8086:0953`, `8086:0a54` and `025e:f1ac`, `reset_qualcomm_wlan` for
WCN6855 `17cb:1103`); `cxl_bus` is never available (no CXL). The `bus`
method refuses functions Linux marks `PCI_DEV_FLAGS_NO_BUS_RESET`
(`quirk_no_bus_reset`, `quirk_nvidia_no_bus_reset`: Atheros AR9xxx /
QCA988x, WCN6855 / WCN7850, SDX62 / SDX65, ASM1164, DG1 and others).
`PciOpError::TimedOut` is `-ETIMEDOUT`.
`reset_bridge` is `pci_try_reset_bridge` without hotplug-slot resets: it
refuses (`-ENOTTY`) a bus where the bridge or any function below is
no-bus-reset, try-locks the bridge and every function below (`-EAGAIN`,
`PciOpError::Again`, when one is held), asks each bound driver's prepare
hook (a driver without hooks is `-EBUSY`, nothing touched), saves and
disables every function, pulses Secondary Bus Reset, waits 100 ms and for
the first function on the secondary bus, and restores in bus order,
waiting below each restored bridge.
Nothing a sysfs populate asks for writes the device: ROM BARs are sized
only at enumeration (`registry::init`, and a rescan before it attaches
drivers), reset methods are probed once per function by reading
capabilities (again once when the ACPI `_RST` provider arrives), and the
ACPI `_DSM` device name is evaluated once per function.
IOMMU groups exist only while the IOMMU translates per domain
(`IommuMode::PerDomain`); they follow `pci_device_group` (DMA alias to the
root, ACS-isolated paths, multifunction peers) without ACS quirks or DMA
alias masks. The VGA default follows `vga_is_boot_device` on the decode
state recorded at enumeration, matching the firmware framebuffer against
the recorded BARs (x86 only). AER counters are incremented where the
existing AER service decodes errors.

### 3.21 VL805 firmware-load quirk (`bus::vl805`)

```rust
pub const vl805::{PCI_VENDOR_ID_VIA, PCI_DEVICE_ID_VIA_VL805}; // 1106:3483, Linux pci_ids
pub fn vl805::is_vl805(vendor: u16, device: u16) -> bool;
pub fn vl805::dev_addr(bus: u8, devfn: u8) -> u32; // NOTIFY_XHCI_RESET address word
pub fn vl805::register_firmware_notifier(fn(u32) -> Result<(), ()>);
pub fn vl805::init_vl805(&BusDevice) -> vl805::Outcome;
```

Linux `quirk_rpi4_vl805` / `rpi_firmware_init_vl805`: a VL805 whose
firmware-version config dword (`0x50`) reads zero after the PCIe
host's PERST# pulse gets a `RPI_FIRMWARE_NOTIFY_XHCI_RESET`
property through the registered notifier (the VideoCore mailbox
driver registers it when the DT firmware node is linked and
`dma-ranges` is stated), a 200 µs startup wait, and a version
re-read. Non-zero version, no notifier (non-Pi machine, ACPI
boot), and notify failure all proceed to xHCI bring-up, as in
Linux. Enumeration and IRQ delivery for the VL805 are generic
PCI class binding plus the brcmstb internal MSI controller /
DT `interrupt-map` INTx route; there is no DT/ACPI node, power
domain, or regulator for the function itself.

### 3.22 Loadable-driver Devicetree datapath (`bus::module_dt`)

```rust
pub unsafe fn module_dt::register_module_dt_driver(
    owner: u64, name: &str, compatible: &str, probe: usize) -> i32;
pub fn module_dt::unregister_module_dt_drivers(owner: u64);
```

A module DT match binds like a built-in `DtMatch`, but the probe
receives a real datapath token, not a registration-only stub: the
trampoline installs a device context (`install_dt_device_ctx`)
with the node's first translated `reg` window ioremapped as BAR
handle 1 and the token equal to the translated `reg` base, so the
module drives the device through the same `narf_mmio_*` /
`narf_dma_*` / `narf_netif_*` / `narf_spawn_*_poller` KABI exports
a PCI module uses. Node properties are read through
`narf_dt_property` / `narf_dt_phandle_property` (only nodes the
module's own node references by phandle) / `narf_dt_phandle`; the
module never receives the blob. A node with no translatable `reg`
(or a window over 16 MiB) is declined before the module is called.
Registration re-walks the boot tree for that compatible only, so a
late-loaded module still binds; bound nodes are never re-probed.
Unregister removes the match and its DT device contexts (netif,
poller, DMA state) after the module's exit hook has quiesced the
hardware. Leaf-framework KABI built on this (clock provider/
consumer, PWM controller, serial publish) lives in
`modules/src/kabi_dt.rs`; provider/controller identity is always
the node's own phandle, never module-supplied.

### 3.23 GS201 PCIe host model (`bus::gs201_pcie`)

```rust
pub fn gs201_pcie::parse_node(blob: &[u8], path: &str) -> Result<Host, Error>;
pub fn gs201_pcie::parse_sysmmu(blob: &[u8], channel: u32)
    -> Result<SysMmuUnit, Error>;
pub fn gs201_pcie::assess_start<S: Seams>(host: &Host, unit: &SysMmuUnit,
    seams: &S) -> Result<StartPlan, Error>;
pub fn gs201_pcie::authorize_dma<S: Seams>(host: &Host, unit: &SysMmuUnit,
    seams: &S, iommu_mode: IommuMode, pool: Option<&RestrictedPool>)
    -> Result<DmaAuthorization, Error>;
pub fn gs201_pcie::enumerate_endpoint(host: &Host, link: &LinkMachine,
    config: &[u32], bar_masks: [u32; 6], window: &mut BarWindow)
    -> Result<EndpointPlan, Error>;
pub fn gs201_pcie::register_dt_driver();
```

The Pixel 7 (panther) `samsung,exynos-pcie-rc` channel 1
(`0x14520000`, Gen2 x1 after the board overlay) host model
(#5689): DT-generic parsing of the eight named `reg` windows,
`ranges`, vendor `use-*` string booleans, `*-supply` regulators,
PERST#/WLAN GPIOs, `interrupt-map` INTx routing and raw
`clocks`/`power-domains`/`phys`/`resets` specifiers (all absent
on panther, recorded as absent). The per-channel
`samsung,pcie-sysmmu` unit is associated by `ch-num` /
`pcie-vid-num`, not by phandle. Link start is seam-gated
(supplies, clocks, power domains, PHY, GPIO, SysMMU domain,
interrupt plan — in that order, first blocker named) and the
link-training state machine enforces ordering, a caller-supplied
poll budget, DT speed/width caps and the core one-retrain
downgrade policy. DMA authorisation requires `use-sysmmu`, a
channel-matched unit, a ready SysMMU seam, per-domain IOMMU
translation and a non-overlapping restricted pool; there is no
identity-DMA path. Register semantics are not established by
evidence, so the model never dereferences MMIO: config access
goes through a bounds-checked seam whose default refuses, and
the DT probe records the host and returns `NotDriven`
fail-closed. Every refusal carries a `FailureClass`. Round-3 depth:
`enumerate_endpoint` is the pure function-0 decode/allocation half —
link-up gated, absent/non-type-0 header refused, BAR sizing masks
decoded (32/64-bit, I/O BARs refused) and allocated from the outbound
window with rollback on refusal, bounded standard-capability walk
(loop/escape refused), INTx pin routed through the host map. Bus
mastering starts off and `enable_bus_master` requires a live link
plus a channel-matched `DmaAuthorization`, so enumeration alone never
grants DMA. `EndpointPlan::teardown` parks bus mastering first and
releases the BAR allocations idempotently, but only under the
caller's confirmed DMA quiescence — parking alone does not prove DMA
stopped, so an unquiesced teardown retains the allocations for
retry; a torn-down plan is terminal and cannot re-enable mastering.

## 4. Invariants & safety properties

- The device registry is read-mostly and uses RCU for lookups.
- At most one driver holds `Cap<BusDevice, _>` per device (the
  framework enforces).
- BAR maps honour caching type (prefetchable vs. not).
- IOMMU group membership is consistent — removing one device from a
  group without quiescing its peers is disallowed.
- Hot-plug removal waits for the owning driver's quiesce before
  actually unmapping. **Quiesce timeout is 500 ms (configurable).**
  After timeout, `bus/` forcibly deactivates the domain — the Frame
  clears the domain's PKS rights so subsequent BAR access faults —
  and revokes the `Cap<BusDevice, _>` regardless of driver
  acknowledgement. This bounds the worst case for an unresponsive
  driver; cleaner driver code never hits the timeout.
- **ECAM window is mapped exclusively into the claiming driver's
  domain.** During enumeration each function's ECAM window lives in
  `DOMAIN_BUS`; on `claim()`, the framework remaps it into the
  driver's domain with the bus-side mapping torn down. Two drivers
  cannot simultaneously read/write the same function's config space.
  This is the only sound way to expose config-space writes (MSI-X
  enable, capability programming) to a driver while keeping `bus/`
  out of the per-config-write path.
- **Every use of `Cap<BusDevice, _>` goes through `Cap::invoke`**
  (see `capabilities/` §3–§4). A hot-removed device has its object
  epoch bumped; any cached `Cap<BusDevice, _>` in a driver returns
  `Err(Revoked)` on next use. Drivers must not reach around the
  capability to the underlying device pointer.

## 5. Architecture notes

### x86_64
- PCIe: ECAM base from ACPI MCFG, 4 KiB per function.
- Legacy config access (`0xCF8` / `0xCFC`) only for *very* old CPUs
  — NARF doesn't support these.
- MSI / MSI-X vector allocation via LAPIC vector space coordinated
  with `interrupts/` (UIPI receivers where the driver is UIPI-enabled).
- **ACS check during enumeration.** PCIe Access Control Services
  must be present on every bridge in a path before P2P DMA is
  allowed across that path. `bus/` walks the bridge chain on each
  device and records an `acs_clean: bool` in `DeviceInfo`.
  Devices behind ACS-absent bridges are denied `Cap<BusDevice, P2pDma>`
  outright — without ACS, peer-to-peer DMA bypasses the IOMMU and
  the isolation claim is void.

### aarch64
- PCIe: ECAM base from devicetree `reg` property or ACPI MCFG on
  SystemReady platforms.
- MSI via GICv3 ITS; `msi-parent` devicetree node points to the ITS.
- Platform-bus devices enumerated from devicetree's `/soc` subtree,
  with `compatible` strings keyed against the driver registry.

## 6. Dependencies

- **Consumes:** `memory/` (config-space maps, BAR maps), `arch/`
  (MMIO access), `boot/` (ACPI/DT pointers), `interrupts/`
  (MSI-vector allocation), `io/` (IOMMU group bootstrap),
  `capabilities/`, `rcu/` (registry reads), `tracing/` (hot-plug
  events).
- **Provides to:** `drivers/` framework (device discovery + claim
  flow).

## 7. Stage assignment

| Stage | Lands                                                             |
| ----- | ----------------------------------------------------------------- |
| 2     | Boot-time PCIe ECAM walk; MMIO discovery from ACPI/DT; device registry with claim API. |
| 3     | MSI-X allocation path; PCIe Native Hot Plug; IOMMU-group coordination with `io/`. |
| 4     | Thunderbolt / PCIe switch awareness; ACPI notify integration; virtio-mmio runtime injection for VMs. |

## 6a. CXL Component Register Block + CCI mailbox

`cxl/` is a clean-room codec for the CXL Component Register Block
mailbox plus the Component Command Interface (CCI). References
(public-only):

- **Compute Express Link (CXL) Specification, Revision 3.1** — CXL
  Consortium. Public document. §8.2.8 (Component Register Block:
  RCRB / DVSEC for CXL 1.1+ devices, Memory-Mapped Component
  Registers). §8.2.9.1 (Mailbox Capabilities + Control + Status
  + Background Command Status registers, with Payload Size encoded
  as a log2 byte count). §8.2.9.2 (Mailbox Command Format —
  opcode | input length | command payload | return code | output
  length | output payload). §8.2.9.5 Component Command Set table
  8-44 (Identify, Background Operation Status, Get FW Info,
  Get Timestamp / Set Timestamp, Health Info, Get Supported Logs,
  Get Log).

Surfaced:
- `pack_command_register` / `unpack_command_register` for the
  64-bit Command register (low 16 = opcode, bits 36..16 = 21-bit
  input payload length).
- `pack_status_register` / `unpack_status_register` for the
  Background flag + return code + vendor-extended-status fields.
- `BackgroundStatus` for the Background Command Status register
  (percentage 0..100, complete bit, return code, vendor extended).
- `IdentifyResponse::parse` covering FW revision / max msg size /
  component type / VID/DID/SubsysVID/SubsysDID / 64-bit serial.
- `get_log_input` builder (UUID + 4-byte offset + 4-byte length).
- `HealthInfo::parse` covering Health/Media status bytes,
  life-used %, device temperature, dirty-shutdown count, and
  corrected volatile / persistent error counts.
- DVSEC vendor 0x1E98 + Component Register Locator DVSEC ID 0x0008
  surfaced as constants.

## 7a. PCIe DOE (Data Object Exchange)

`pci_doe/` is a clean-room codec for the PCIe DOE Extended
Capability. References (public-only):

- **PCI Express Base Specification, Revision 6.0** — PCI-SIG.
  §6.30 Data Object Exchange (DOE) Extended Capability: cap-id
  0x002E, register layout (DOE Capabilities / Control / Status /
  Write Mailbox / Read Mailbox), 2-DWORD object header (Vendor ID
  in DWORD 0 low 16 bits, Data Object Type in DWORD 0 bits 23..16,
  Length in DWORD 1 bits 17..0 with the special-case 0 = 2^18).
- **PCI Express Base Specification, Revision 5.0** — first ratified
  DOE; layout matches the 6.0 wording.
- **DMTF DSP0274 SPDM** — defines the SPDM-over-DOE wrapper.
- **PCI-SIG public Vendor ID list** — 0x0001 (PCI-SIG) is the
  vendor used for the DOE Discovery protocol.

The codec is bus-agnostic — it produces / consumes the DWORD stream
the host writes to the Write Mailbox and reads from the Read Mailbox.
The MMIO bring-up and Status-bit polling live in the consumer driver
(SPDM, CXL IDE).

## 7b. PCIe IDE (Integrity & Data Encryption)

`pci_ide/` is a clean-room codec for the IDE Extended Capability
plus the IDE_KM key-management protocol. References (public-only):

- **PCI Express Base Specification, Revision 6.0** — PCI-SIG.
  §6.33 Integrity & Data Encryption (IDE) Extended Capability:
  cap-id 0x0030, capability + control + per-stream register
  blocks (Stream Capabilities / Control / Status — Stream Enable,
  Aggregation, PCRC, Algorithm = AES-GCM-256 / AES-GMAC-256,
  Selected, TC, Stream ID), per-RID association blocks for
  Selective Streams. §6.33.4 IDE_KM message format carried over
  DOE (vendor 0x0001, type 0x07): KEY_PROG / KP_ACK / K_SET_GO /
  K_SET_STOP / K_GOSTOP_ACK / KEY_QUERY / K_QUERY_RESP, plus the
  Stream Selector word (Stream ID + Sub-Stream PR/NPR + Key Set
  A/B + Direction Rx/Tx).

The codec is bus-agnostic — it produces the bytes the host writes
into a DOE message body. The MMIO Stream-register read/write
plumbing is the consumer driver's responsibility.

## 8. Open questions

- ~~**ACPI interpreter**~~ **Resolved (v0.2): NARF will not execute
  AML.** Hardware enumeration uses ACPI tables MADT, MCFG, SRAT,
  FADT, and HPET (parsed without AML execution) plus devicetree on
  aarch64. DSDT parsing for `_CRS` resource routing is deferred to
  post-1.0 with an explicit compatibility note in `arch/` open
  questions. Platforms that require AML for basic device discovery
  (some pre-2018 desktop boards, certain embedded ACPI-on-aarch64
  systems) are unsupported in Stage 1–4.

## 9. Match-table dispatcher

The dispatcher is the single point that binds a `BusDevice` to
a driver. Static-linked and dynamically-loaded drivers feed
into the same table.

### 9.1 Match entry types

```rust
pub enum MatchEntry {
    Pcie       { vendor: u16, device: u16, class: Option<u32> },
    VirtioMmio { device_id: u32 },
    AcpiHid    { hid: &'static str },
    DtCompat   { compat: &'static str },
    Catchall,                       // explicit "I'll match anything"
}
```

### 9.2 Specificity ordering

When multiple registrations could match a given device:

1. **Specificity**: `(vendor, device, class)` > `(vendor,
   device)` > `(vendor)` > `Catchall`. Class-only matches
   slot between vendor+device and vendor-only.
2. **Driver version** (newer wins) — supports live upgrade
   per `drivers/spec` §17.7.
3. **SDK minor** (newer wins) — when two driver versions are
   tied, prefer the build against a newer SDK.
4. **Registration order** (earlier wins) — final
   deterministic tie-break.

The dispatcher maintains the table in specificity order; lookup
is linear in the number of entries matching the device's bus
type. With hundreds of drivers this is still microseconds; the
table can be promoted to a hash on (vendor, device) if it
becomes hot.

### 9.3 Probe outcomes

After mint + `Driver::probe(env)`:

- `Ok(())`: binding committed; device removed from candidate
  list. Match dispatcher records `instance_id`.
- `Err(NotForMe)`: this driver declines (e.g. virtio-blk
  driver inspecting the device's `device_id` register and
  finding it's not actually blk despite the PCI ID match).
  Caps minted for probing are revoked; device returns to
  candidate list, next-most-specific match attempted.
- `Err(other)`: driver bound but failed init. Device is left
  in `FailedBind` state; tracing event emitted; no further
  match attempts (would-be infinite-loop on broken devices).
  `failed_pci_devices()` counts the devices left this way; the
  boot header shows the count.
- `Err(NotDriven(reason))`: the device is known and works, and
  stays unbound on purpose, because no driver exists yet or
  firmware keeps it. Attempts end as for `other`, but
  `failed_pci_devices()` does not count it.

### 9.4 Hot-plug retroactive matching

When a driver registers (statically at boot or dynamically at
load), the dispatcher walks the existing device registry and
attempts probing for any device that previously had no match.
This is what lets a module load late and pick up its devices.

### 9.5 Devices appended during the walk

A probe may append devices to the registry while `probe_all` is
walking it — bridge drivers do this: the Intel VMD probe
enumerates the functions behind the bridge and appends them
under a synthetic segment (issue #933). The walk therefore
iterates by index over a refreshable snapshot: when the walk
catches up with the snapshot it re-reads the registry and
continues over the appended tail, so devices appended by an
earlier probe in the same call are attempted exactly once each before the
call returns. The walk follows registry order with one exception. Within
each batch, PCI network controllers (base class 0x02, any subclass)
matched by loadable modules take their probe slots in
module registration order (normally the order in `modules_load=`). Ports
matched by the same module retain PCI order. This lets dynamic `eth%d`
names follow driver load order. Other device slots and per-device driver
arbitration are unchanged.

The registry is append-only during a walk — probes append
through `append_devices`; `install` remains an enumeration /
test-setup operation — so the already-walked prefix never
reorders and no device is attempted twice by one call. This
preserves the staged-initcall boot ordering (a bridge
registered at `Stage::Device` has its children bound by the
same walk that binds the bridge) and the hot-plug dispatcher's
semantics (§3.5): an Attach that appends a bridge sees the
bridge's children bound by the same re-run, not by a later
event.

### 9.6 Detach / remove hooks

`probe_all` records every binding it commits — the device plus
the name of the match that claimed it, including bindings for
devices appended during the walk (§9.5), which are recorded by
the same commit path and are detachable the same way. A driver
whose devices need real teardown registers a remove hook per
match name (`register_remove(name, PciRemoveFn)`, a companion
registry: `PciMatch` itself carries no remove field, so the ~90
in-tree match literals are untouched). `detach(authority, addr)`
drops the binding record and, when the bound match name has a
hook, invokes it with the bound device and a freshly minted
`Cap<BusDeviceCap, Write>` (the same mint as probing). Detach is
cap-gated on the registry authority and reports whether a
binding existed; a hookless driver is simply unbound.

The default hot-plug dispatcher's `Detach` arm routes here:
`HotplugEvent::Detach { addr }` → `detach` under the bootstrap
registry authority. Ordering invariant for future enumeration
work: a device must be detached *before* its record leaves the
registry — `detach` mints the hook's cap through the registry,
so a device removed first would silently skip its teardown.

The binding record is also readable as a snapshot:
`bound_devices()` returns every `(device, driver name)` pair
currently recorded, taken under the same lock as `bound_count()`.
The bus crate cannot depend on sysfs, so the snapshot — not a
callback into sysfs — is the publication path for the generic
driver-bind projection: the filesystem layer reads it to publish
`/sys/bus/pci/drivers/<driver>/` plus each device's `driver`
symlink (Linux driver-core shape, `lspci -k`'s "Kernel driver in
use"). A binding removed by `detach` leaves its published links
behind until the next sysfs populate; stale-link removal on
detach is a follow-up, not part of the snapshot contract.

### 9.7 VMD remap cleanup on detach

`detach` also releases the device's VMD remap mappings
(`vmd_irq::release_device`, §3.7) whenever a binding is dropped:
a detached child's vectors must never be dispatched to again, and
the bridge entries' load accounting must not keep counting a gone
device. The release runs before the remove hook, so a hook that
re-programs the device cannot resurrect a stale mapping. Detaching
the *bridge* (its own remove hook) unregisters the whole domain —
resource windows and IRQ domain together; child bindings are
unaffected, but their remap mappings are dead from that point and
are dropped with the IRQ domain.

## 10. `Cap<BusDevice, _>` mint protocol

Resource bundle minted at probe binding (`drivers/spec` §7.2
step 6), every cap badged with the bound `instance_id`:

| Cap                        | Rights granted | Purpose                       |
| -------------------------- | -------------- | ----------------------------- |
| `Cap<BusDevice, Read>`     | config-space read, BAR map | Driver discovers device      |
| `Cap<BusDevice, Write>`    | + config-space write       | Capability programming, MSI-X enable |
| `Cap<BusDevice, Dma>`      | + DMA bus mastering        | Allocate `Cap<DmaBuffer,_>`  |
| `Cap<BusDevice, P2pDma>`   | + P2P DMA across bridges   | Only granted if ACS clean     |
| `Cap<MsiXTable, Write>`    | program MSI-X table        | Required for `enable_msix`    |
| `Cap<IrqVector, Read>`     | call `wait_for_irq`        | Per-vector after `enable_msix` allocates |
| `Cap<IommuContext, Read>`  | per-driver IOMMU domain    | Bound by `io/` for DMA        |

Rights are additive (each subsumes the prior). A driver that
only needs read access to config space (a passive enumerator)
gets `Cap<BusDevice, Read>` and can derive nothing further.

The cap bundle is **non-transferable** between driver
instances (`capabilities/spec` §8) — instance A cannot pass
its `Cap<BusDevice, _>` to instance B even within the same
driver crate.

## 11. Resolved decisions

### 11.1 Config-space access policy (resolved)

**Decision (was open):** the driver gets a direct-mapped cap
to **its own** config space (the 4 KiB ECAM page); read/write
go through MMIO accessors that route through the cap's badge
check (`Cap<BusDevice, Write>` → can write).

Two security-sensitive fields are **redirected through `bus/`**
even with `Write` rights:

- **ACS bits** (Access Control Services) — flipping ACS could
  enable peer-to-peer DMA bypassing the IOMMU. Only `bus/` may
  modify; drivers that need ACS reconfiguration request it via
  `Cap<BusDevice, BusReconfigureAcs>` (a privileged cap held
  only by the bus admin process).
- **ATS enable bit** — modified only via the `enable_ats` op
  in `io/spec` §9.1, which validates IOMMU readiness.

Other config-space writes (vendor-specific registers,
device-specific capabilities) are direct: drivers know best
how to drive their own devices.

### 11.2 NUMA discovery ownership (resolved)

**Decision (was open):** **`bus/` parses NUMA**, not `memory/`.
ACPI SRAT and DT `numa-node-id` are device-topology tables; they
fit naturally with the rest of bus enumeration. `memory/`
consumes the parsed `NumaNodeId` per page-frame allocation but
doesn't own the source-of-truth.

`bus/` exports `cpu_node(cpu_id)` and the per-`BusDevice`
`numa: Option<NumaNodeId>` field. `memory/` and `io/` consume
both. `scheduler/` consumes `cpu_node` for stealing locality.

### 11.3 Legacy PCI / legacy IRQ (resolved)

**Decision (was open):** **deferred to a separate
`drivers/legacy-pci` crate at Stage 5+**. Stage 1–4 supports
PCIe-only and PCIe-presented-as-PCI (QEMU q35, modern hardware
with legacy compatibility modes). True legacy PCI (no ECAM,
8259 PIC, IDE/UHCI controllers) is not in the critical path
for hundreds-of-drivers scaling; it's a niche per-platform
thing.

The legacy support, when it lands, is a separate driver crate
that registers its own match table for vendor IDs known only
in legacy form. The framework doesn't need awareness; the
crate does its own probing and capability minting using the
same cap kinds.

## 12. ABI versioning

`bus/` exports tagged at `@v0`:

- `MatchEntry` enum layout — frozen at v1.0.
- `BusDevice` struct field set — additions are minor bumps.
- `BusEvent` variants for hot-plug — adding variants is a
  minor bump (callers must use exhaustive match with a
  fall-through `_ => {}` arm; the SDK's exported enum is
  `#[non_exhaustive]`).
- Cap badge layout — part of cap-ABI, follows
  `CAP_ABI_MAJOR`.

Currently `BUS_ABI_MAJOR = 1`, `BUS_ABI_MINOR = 0`.

## 13. Open questions

(none — all v0.1 questions resolved in §11)

# drivers (framework) — Specification

> Status: **v1.0** (Stage 3 → 4 design lock).

## 1. Purpose & scope

**Owns:**

- The **stable Driver SDK** that every driver compiles against —
  trait, capability types, IRQ surface, MMIO accessors,
  registration macro.
- **ABI versioning** — per-symbol versioning that lets the kernel
  evolve internals without breaking out-of-tree or third-party
  drivers, modelled on `userspace/`'s syscall versioning.
- **Module artifact format** — signed ELF blobs carrying match
  tables, dependency lists, SDK-version metadata, and a digital
  signature.
- **Manifest format** — workspace-level declarative selection of
  which drivers ship statically in the kernel image, which build
  to loadable modules, and which are disabled per profile.
- **Loader + lifecycle** — sign-verify, ABI-check, relocate,
  init, register, quiesce, unload.
- **Capability lifecycle** — every resource a driver holds is a
  cap minted at load by the loader and revoked at unload.
- **Match + dispatch table** — uniform across statically-linked
  and dynamically-loaded drivers.
- **Dependency graph** — module deps with topo-sorted load order.
- **Out-of-tree workflow** — vendors and third parties build
  against the SDK without forking the kernel.
- **User-mode hosting** — the same Driver trait runs in-kernel
  or in a sandboxed user-mode domain; only the loader differs.

**Does NOT own:**

- Bus enumeration (`bus/`) — drivers consume `Cap<BusDevice,_>`,
  they don't walk PCIe themselves.
- DMA buffer allocation (`io/`) — drivers consume `Cap<DmaBuffer,_>`.
- IRQ vector allocation (`interrupts/`) — drivers consume
  `Cap<IrqVector,_>` and use `wait_for_irq()`.
- Per-driver protocol (NVMe, virtio, etc.) — that's each driver
  crate's job.
- Domain allocation policy (`memory/`'s PKS/MTE domain
  multiplexing).

## 2. Design principles

The framework optimises for **scaling to hundreds of drivers**
across a multi-decade kernel lifetime. Five principles drive every
decision:

1. **The SDK is the boundary.** Drivers see only what `narf-driver-sdk`
   re-exports. Internal kernel APIs (`narf-memory::frame::ALLOC`,
   private bus methods, etc.) are not visible. This is the single
   load-bearing decision: it's what lets internals churn freely
   without breaking existing drivers, and it's what makes
   user-mode driver hosting a swap-the-loader change instead of
   a re-architecture.

2. **Each driver is a Cargo crate.** Compilation parallelism,
   incremental builds, and out-of-tree drivers are first-class.
   No mega-crate.

3. **Static and dynamic loading share the same shape.** A driver
   crate emits both a `staticlib` (linked into the kernel image)
   and a `cdylib`-equivalent loadable module from the same
   source. The build manifest selects per-image which path each
   driver takes.

4. **Capability-typed everything.** A driver receives caps for
   every resource it touches; the loader mints them at load and
   revokes at unload. No driver can outlive its caps and no cap
   outlives its driver. This makes unload safety mechanical
   rather than vigilant.

5. **Mirror existing kernel patterns.** ABI versioning mirrors
   `userspace/syscall.rs`'s syscall versioning. Cap revocation
   mirrors the existing `Cap<T,R>` revocation flow. RCU grace
   periods mirror `narf-rcu` already in use elsewhere. Loader
   relocations share `userspace/`'s ELF + relocation engine
   (Shiva-inspired model — see Open Questions).

## 3. SDK boundary

Module network adapters treat `TxMeta::more` as an optional batching hint:
plain-frame PCI/USB callbacks and the default `Nic::transmit_meta` path may
send each frame immediately. Checksum, TSO and VLAN insertion requests still
require explicit metadata support and are rejected by a plain-frame adapter.

The C module ABI includes `narf_dma_retain_on_teardown(dev, retain) -> i32`,
cap-gated as DMA access. `retain` is 0/1; bad owner/token or invalid values fail.
Modules exposing live ring addresses must set retention first. They may clear
it only after a successful hardware drain/reset, normally from
`narf_module_exit`. A failed drain leaves DMA pinned after context destruction.
IGC's `.ko` follows this contract and shares the built-in register protocol.

HID-over-I2C touchpad publication includes the legacy `BTN_TOOL_FINGER` and
supported `BTN_TOOL_*TAP` capability bits alongside protocol-B slots, matching
the Linux evdev touchpad contract consumed by libinput. PTP X/Y resolution is
derived from HID logical/physical extents and cm/inch unit globals in units/mm;
the single-touch and MT axes carry identical metadata. Unknown or invalid
physical metadata keeps resolution zero. PTP, Elan and RMI touchpad producers
share the finger-tool capability rules; touchscreen nodes retain direct-input
semantics without touchpad finger-tool keys.

PS/2 mouse publication registers the capability set populated for the
negotiated protocol, including I8042 identity, relative X/Y and left/right/middle
buttons for a standard mouse or TrackPoint. The relative and absolute branches
populate the same returned capability set; populated branch-local state must
not be discarded before registering the evdev node. Device bring-up probes
GETID then defaults/disabled state, without requiring an initial power-on BAT.
A missing GETID reply, unsupported ID or unacknowledged final ENABLE does not
publish an initialized mouse. AUX replies are selected by the controller's
source bit; interleaved keyboard bytes take their normal decoder path and
cannot satisfy a mouse command. RESEND retries are bounded, and failed
controller input-buffer waits never issue a write. TrackPoint secondary-ID detection precedes the
fallback reset/wheel knocks and retains the standard three-byte protocol;
recognized variants publish POINTING_STICK, all three buttons and the firmware
identity. The relative decoder accepts TrackPoint source-tag bit values as
Linux does and preserves zero movement bytes regardless of stale sign bits.

### 3.1 The `narf-driver-sdk` crate

A single crate that re-exports the strict subset of kernel APIs a
driver may legitimately depend on. Drivers' Cargo.toml looks like:

```toml
[dependencies]
narf-driver-sdk = { version = "1.4", default-features = false }
```

Nothing else. Depending on `narf-bus`, `narf-memory`, etc.
directly is a build-time error (CI lint + manifest check).

### 3.2 Surface (categorical)

```rust
// re-exported by narf-driver-sdk:

// Driver trait + lifecycle.
pub use narf_drivers::core::{Driver, DriverEnv, DriverError};

// Capability types — by KIND only, not constructors.
pub use narf_capabilities::{Cap, Read, Write, Grant};
pub use narf_bus::caps::{BusDevice, MsiXTable};
pub use narf_io::caps::{DmaBuffer, alloc_coherent};
pub use narf_interrupts::caps::{IrqVector, wait_for_irq};

// Bus / device descriptor accessors (read-only views).
pub use narf_bus::{BusDevice as BusDeviceInfo, DeviceId, BusKind};

// MMIO + queue primitives.
pub use narf_arch::mmio::{read8, read16, read32, write8, write16, write32};

// Async primitives drivers commonly need.
pub use core::future::Future;

// Match + register surface.
pub use narf_drivers::register::{
    DriverRegistration, MatchTable, register_driver, MatchEntry,
};

// Module identity / metadata macros.
pub use narf_driver_sdk_macros::{driver, match_table};
```

What is **deliberately NOT exposed**:

- Frame allocator (`alloc_frame`, `free_frame`) — only via
  `Cap<DmaBuffer,_>` issued by the loader.
- Page tables / `narf-memory` internals.
- Scheduler internals (`spawn`, `run_until_empty`) — drivers
  don't spawn; they implement Future.
- Lock primitives beyond `IrqSafeSpinLock` — and even that is
  re-exported wrapped so its API can stabilise independently.
- The cap registry (`bootstrap_registry_authority`,
  `claim_device_cap`) — caps arrive in `DriverEnv`, drivers
  don't claim.

### 3.3 SDK enforcement

CI gate (`xtask check-driver-isolation`) verifies that every crate
under `drivers/` has only `narf-driver-sdk` (and its declared
sub-crate dependencies) in its dep tree. The gate has zero
allowlist exceptions. Adding a new symbol to the SDK is an
**Interface-class PR** per `process/` §4 — explicit ABI design
review.

### 3.4 Dual-build placement and the current module bridge

The additive C export `narf_netif_register_with_context(dev, mac, tx, out_ifindex)`
requires `NetIface:Write` and registers
`extern "C" fn(dev: u64, frame: *const u8, len: usize) -> i32`. The kernel
passes the original device token on every transmit through the same
capability check and module lifecycle/domain gate as the legacy
`narf_netif_register` export. The legacy callback signature remains supported.
Drivers supporting several devices in one module image must resolve their
state by this token; module identity or PCI vendor/device IDs alone cannot
select a device instance.

An in-tree dual-build driver declares one static registration path for the
kernel image and one C-ABI registration path for a `.ko`. A driver with
multiple PCI matches can use `register: path => i32` in `narf_driver!`.
The first registration error reaches the loader, which removes all matches
installed by that module before its init failed. Built-in code and
resource placement remain compile-time choices (e1000 assigns coherent rings
to `DomainId::DRIVER_0`); no loader parameter can change them. For a runtime-loaded module,
`target_domain=` is an author hint and the holder of `CAP_SYS_MODULE` may pass
`domain=<name>` to `init_module` / `finit_module` to choose the effective
driver domain. The loader rejects `DomainId::FRAME` for every runtime module.

An external composition may provide the built-in retention edge and invoke a
crate entry at a declared init stage. With a `domain` field, that entry accepts
the selected `DomainId`, making placement a build-time image property. Module
components instead retain the C ABI and receive per-image load placement via
`modules_domains=path=domain,...`; `modules_domain` is the global fallback.

The current staged device ABI uses opaque `u64` handles. Kernel-owned contexts
hold the real device capability, BAR mappings, and owner `ModuleId`; no
`repr(Rust)` object crosses the module boundary. Kernel-to-module callbacks
must use the module call gate, which enters the effective load-time domain and
publishes the owner in per-CPU state. Module-to-kernel datapath calls validate
that owner before using the retained capability. The current e1000 slice
exposes PCI command enable, bounded 32-bit BAR MMIO, and opaque coherent-DMA
handles with bounded copy access. It also exposes kernel-owned MSI-X discovery,
vector allocation, deferred IRQ callbacks, and a 1-ms task-context poller.
Hard IRQ handling stays in FRAME; module callbacks are admitted only while the
module is Live, pinned for the call, and entered in the operator-selected
domain. The e1000 module path now programs persistent copy-mode RX/TX rings,
registers an unload-safe Ethernet interface, sends through a domain-gated TX
callback, and delivers copied RX frames through a cap-gated ingress export.
Responsive MMIO/DMA wait exports keep reset and descriptor-completion polling
inside the scheduler bridge rather than in module-local spin loops.

`narf_pci_firmware_query(dev, source, key, out, out_len, out_needed)` requires
`BusDevice` at symbol resolution and the calling module's live, exact PCI
probe context at every call. Source 1 selects the twelve fixed Intel Wi-Fi
ACPI objects, source 2 the Intel Wi-Fi `_DSM` revision 0 with function
0..255 and an empty argument package, and source 3 one of seventeen fixed
Intel Wi-Fi EFI name/GUID pairs. The stable selectors and kernel-free decoder
are in `modules/src/kabi_pci_firmware_abi.rs`. ACPI/DSM run through
`power::pci_firmware::PciMetadata`, including its delegated Power invocation,
exact endpoint matching and absence/error distinction. No arbitrary path,
GUID, variable name or AML arguments cross this ABI.

Results are either the existing preorder AML quad stream (at most 256 nodes,
depth 4 and 4096 payload bytes, 12288 bytes total) or at most 65536 raw EFI
bytes. Zero `out_needed` means absent. `-28` sets the required length; callers
should allocate the full source budget and make one call, since AML methods
may have side effects. Other errors preserve invalid input (`-22`), foreign
or retired device (`-19`), authority (`-13`), ambiguity (`-76`), firmware
failure (`-5`) and exceeded bounds (`-7`). Calls require task context with no
IRQ lock held. Firmware executes outside the bus context lock; final output
copy uses `module_device_publish` to validate and retain the same current
probe context/grant through publication. BIOS inputs confer no RF authority.

### 3.5 CPU thermal probe admission

The in-tree `hwmon::coretemp::register_msr_driver()` returns
`narf_init::InitResult`: `Ok` after registering a sensor, `NotPresent` for
unsupported CPUs, unreadable optional MSRs or implausible temperature targets.
Its staged initcall forwards that result. Intel vendor identity, basic-leaf
bounds, MSR support and the digital thermal sensor feature are checked before
MSR access. Later sensor reads repeat admission on the executing CPU and
return unavailable on recoverable MSR faults. Non-x86_64 probes return
`NotPresent` without a hardware access.

`hwmon::k10temp` matches the Linux Data Fabric function-3 IDs for
Renoir/Lucienne, Cezanne, Rembrandt, Raphael/Granite Ridge, Phoenix/HawkPoint,
and Strix Point. These client parts bind node 0 at bus 0, D18F3 and resolve
the AMD D0F0 host bridge in the same PCI segment for SMN access. An absent
root or unreadable package register fails probe; other node layouts are
unsupported. The index/data transaction at PCI offsets 0x60/0x64 is serialized.
All-ones PCI responses are unavailable, not temperatures.

Tctl reads SMN 0x59800, including the range/Tj-select 49 C correction.
`K10tempChip::ccd_offset` selects the family-specific CCD register bank;
only valid discovered CCDs are published. CCD values use their own low-bit
encoding and 49 C bias. Sysfs exposes Tctl and valid TccdN labels; a duplicate
Tdie is omitted when its offset is zero. Internal `read_temp("Tdie")` remains
available for the power-service die-temperature provider. Failed reads yield
`None` (empty sysfs input under the existing hwmon bridge contract).

### 3.6 GSC proxy component hand-off (`narf_drivers::gsc_proxy`)

Linux binds the MEI GSC proxy client to the Intel display driver
through the component framework and the shared ops table of
`include/drm/intel/i915_gsc_proxy_mei_interface.h`; neither driver
links the other. NARF keeps that split in this crate, which both
`narf-drivers-platform` (MEI) and `narf-drivers-gpu` already depend on:

- `trait GscProxyOps: Send + Sync` — `send(&[u8]) -> Result<usize, i32>`,
  `recv(&mut [u8]) -> Result<usize, i32>` (bytes, or a negative errno),
  `connected() -> bool` (`mei_cldev_enabled`).
- `register_master(GscProxyMaster { name, matches, ops }) -> u64` and
  `unregister_master(generation) -> bool` — the MEI side's
  `component_master_add_with_match` / `component_master_del`. One master
  at a time; a stale generation cannot withdraw a newer master.
- `lookup(&DisplayComponent) -> Option<GscProxyBinding>` — the display
  side's bind. `DisplayComponent` carries the PCI segment/bus/device/
  function, vendor and 24-bit class code. The master's `matches`
  (`mei_gsc_proxy_component_match`: Intel, class `0x030000`, bus 0)
  decides, and a master whose client is no longer connected is not
  returned. `GscProxyBinding::{send, recv, connected}` forward to the
  ops; `generation` changes on every re-registration (rebind after
  resume).

The display side looks the binding up whenever it needs the proxy
instead of receiving bind/unbind callbacks. Ops on a binding whose MEI
client has gone away fail with `-ENODEV` without touching hardware, so
holding a stale binding is safe. The MEI implementation, its errnos and
limits are documented in `drivers/platform/src/mei_gsc_proxy.rs` and
`drivers/platform/src/mei.rs`.

### 3.7 Exclusive SPI device transactions

`narf_drivers_spi::SpiBus::claim_device(SpiDeviceConfig)` is an optional
stronger contract, with a default `SpiClaimError::Unsupported` before any
hardware access. The producer atomically installs mode/frequency/CS/wiring
and grants a non-cloneable `Box<dyn SpiDevice>`. It excludes other sessions
and legacy accesses until its own proven retirement. `Busy` denotes a refused
second claim, not a completed hardware stop.

`SpiDevice::transaction(write, read)` keeps one CS assertion across both
phases, writes raw bytes without implicit opcodes/swaps/chunk edges, releases
a shared data pad before receive clocks, deasserts CS on every result and
observes the configured CS-high settling interval. An uncertain retirement
retains the original host/pad owner in quarantine. Session drop is not a
radio/DMA/IRQ stop receipt. The host enforces current capability authority;
the wire contract itself grants no selected firmware/radio authority.

The PL022 and Cadence legacy methods do not implement this contract by
implication. CYW43439 diagnostics require the actual whole-CS/shared-pad
session and refuse the unsupported default.

#### SPI devices and drivers (`narf_drivers_spi::client`)

`registry::register_unique(bus)` creates a `SpiClient` (`struct
spi_device`) for each device firmware describes behind a new controller:

- every enabled child of `SpiBus::of_node()` with a `compatible` and a
  valid `reg` (`of_spi_parse_dt`: CPOL, CPHA, CS_HIGH, LSB_FIRST, 3WIRE,
  lane widths, `spi-max-frequency`, `spi-cs-inactive-delay-ns`);
- every present ACPI `Device` whose `SpiSerialBus` resources all name
  `SpiBus::acpi_companion()` (`acpi_spi_add_resource`), with the
  controller's `translate_acpi_cs`. IDs in `ignore_serial_bus_ids` and
  devices another serial-bus core created are skipped.

`client::add_device` applies `spi_setup`'s checks: the chip select must
exist and be free, mode bits the controller lacks refuse the device except
the multi-lane ones, which are dropped, words are 8 bits, and the clock is
capped at `max_speed_hz`. Devices are named `spi<bus>.<cs>` or `spi-<ACPI
name>` and appear under `/sys/bus/spi/devices`.

`client::register_driver(SpiDriver)` matches as `spi_match_device`: the
Devicetree table, the ACPI table (a `PRP0001` device on its `_DSD`
`compatible`), then `id_table` against the modalias. Order between drivers
and devices does not matter. A probe that returns `ProbeError::Other`
leaves the device for `client::probe_deferred()`.

`SpiClient::claim()` is the driver's `Box<dyn SpiDevice>`. It needs a
controller whose `supports_messages()` holds: `write_then_read` keeps chip
select low from the first byte to the last and releases it on every result,
within `max_message_size()`. The BCM2835, BCM2835 AUX, AMD FCH and Intel
LPSS controllers do. Each transaction programs the device's chip select,
mode and clock under the controller's `registry::BusLock`, so devices share
a bus; `/dev/spidev<B>.0` takes the same lock and is `EBUSY` while a driver
has that chip select. The lock is a spin lock that turns preemption off
and leaves interrupts alone: never take it from an interrupt handler.
The Intel LPSS controller waits up to 500 ms for a message in progress when the
system goes to sleep, then turns the port off and answers `SpiError::Suspended`
(`pxa2xx_spi_suspend`). The late suspend keeps its private registers and turns
its ACPI device off, and the early resume undoes both (`acpi_lpss_suspend`,
`acpi_lpss_resume`).

SPI NOR (`jedec,spi-nor` and Linux's `spi_nor_dev_ids`) and SPI NAND
(`spi-nand`) bind this way (`narf_drivers_storage_mtd::spi_drivers`), as
does the Goodix Berlin touchscreen.

LINUX-GAP: one chip select per device, active low only (a device with an
active-high one is refused), one data line, no `cs-gpios` or CS setup and
hold delays, no `_DEP` wait, no Apple `_DSM`, no `spi<N>` alias
numbers, no device removal, no SPI drivers from loadable modules.

#### Serial devices and drivers (`narf_drivers_serial::serdev`)

UART drivers pass their port and its firmware node to
`serdev::controller_add(uart, node)`. A port gets one `SerdevDevice`: the
first enabled Devicetree child with a `compatible`, or the present ACPI
device whose last resolvable `UartSerialBus` names the port
(`serdev_acpi_devices_blacklist` excepted). The console UART is never a
controller. Devices are created when the first driver registers
(`serdev::register_driver`), since ports register before the ACPI namespace
is scanned; ports added later get theirs at once. `serdev::owns(uart)`
tells the tty layer to make no `/dev/ttyS<N>` for a port with a device.

`narf_bluetooth::serdev_driver` binds Bluetooth chips: Devicetree nodes on
plain H4, and the Broadcom ACPI IDs of `hci_bcm` at the baud rate of their
`UartSerialBus` after their shutdown and device-wakeup GPIOs are driven.

A PCI serial port (`pci_serial`) is in D3 in a system sleep. Its suspend turns
the modem lines and the interrupts off, gives the transmitter 30 ms to empty and
clears the FIFOs; its resume programs the speed, the format, the FIFO, the modem
lines and the interrupts that the tty had set (`uart_suspend_port`,
`uart_resume_port`). The callbacks are in `narf_power::serial_pm`, because
`narf-power` depends on this crate; `pci_serial::set_port_pm` hands it the ports.

A serial port of an Intel LPSS (`intel_lpss`) gets its clock, its reset and its
registers' address from the same module. It sleeps while nobody has it open: who uses
the 8250 of a registry entry takes the handle from `UartInfo::uart_8250` and calls
`registry::opened` before the first access and `registry::closed` after the last one.

LINUX-GAP: no `/sys/bus/serial`, no Apple `baud` property, no DMI table of
tablets whose UART devices are bogus
(`acpi_quirk_skip_serdev_enumeration`), no devices behind PCI UARTs or
UARTs a loadable module publishes.

### 3.8 SMBus transactions, I2C clients and SPD sensors

`narf_drivers_i2c::I2cBus` carries Linux's adapter split:

- `transfer` runs raw I2C messages (`master_xfer`).
- `smbus_xfer(addr, SmbusOp)` runs one SMBus protocol transaction:
  quick, receive/send byte, byte/word data, block read/write.
- `functionality()` returns an `I2cFunc` mask, bit-compatible with
  `I2C_FUNC_*`.

The default `smbus_xfer` is `smbus::emulate`, which builds the messages
`i2c_smbus_xfer_emulated` builds and runs them through `transfer`. The
default `functionality` is `I2cFunc::EMULATED`: raw I2C plus every SMBus
size except quick and block read. SMBus-only hosts override both.

- **piix4** has no raw I2C: `transfer` returns `Unsupported`.
- **i801** reports the sizes its `transfer` mapping executes, without raw I2C.
  - The registers are in BAR 0 if that is memory, and else in BAR 4, which is
    I/O ports. A host whose BAR 4 has no address is refused (`i801_probe`).
  - A transaction that does not end in 200 ms is stopped with `KILL` and fails
    with `Timeout`. After each one the firmware may use the host again
    (`SMBHSTSTS_INUSE_STS`).
  - Once AML below the PCI function uses one of the ports, the host belongs to
    the firmware, and transfers fail with `Busy` (`i801_acpi_io_handler`).
    Without an ACPI device to watch, a host whose ports are in a region of AML
    is refused (`acpi_check_resource_conflict`).
  - A reboot or a power-off gives the firmware its settings back
    (`i801_shutdown`).

`I2cError` maps one-to-one onto Linux errnos:

| `I2cError` | Linux errno |
|---|---|
| `Nack` | `-ENXIO` from an SMBus host, `-EREMOTEIO` from an I2C master |
| `Timeout` | `-ETIMEDOUT` |
| `Busy` | `-EBUSY` |
| `Unsupported` | `-EOPNOTSUPP` |
| `InvalidArgs` | `-EINVAL` |
| `Protocol` | `-EPROTO` |
| `Abort` | `-EIO` (piix4 failed transaction or bus collision) |
| `ArbLost` | `-EAGAIN` |

**The piix4 KERNCZ (`1022:790b`) driver** ports `i2c-piix4.c`:

- **Base discovery.** The SMBus host base comes from PM DecodeEn for
  revision ≥ `0x49`, otherwise from PM `0x2c`/`0x28`. The revision is read
  from config offset `0x08`.
- **PM register access.** Revision ≥ `0x51` reaches the PM registers
  through the `0xFED80300` MMIO window, mapped with `ioremap` because
  sysfs reads run on user page tables. Lower revisions use the
  `0xCD6`/`0xCD7` index/data pair.
- **Adapters.** It registers Linux's adapters under Linux's names:
  `SMBus PIIX4 adapter port 0 at <base>`, `… port 2 at <base>` and, unless
  `\_SB.ASFC` exists, the aux host `… port 1 at <base|0x20>`.
- **Port multiplexing.** The two main-host adapters share one host lock.
  Each of their transactions:
  1. takes the SMBSLVCNT semaphore (500 tries, then `Busy`);
  2. selects its port in PM `0x02` bits 4:3;
  3. runs;
  4. restores the previous selection;
  5. releases the semaphore.
- **IMC handshake.** When LPC `00:14.3` config `0x40` bit 7 reports an
  active IMC, a block transaction is bracketed by IMC mailbox command
  `0x96`. A failed handshake turns notification off for good.

**I2C clients** (`client`) model `struct i2c_client`:

- `new_client_device` rejects the general-call address `0x00` and
  anything over 7 bits (`InvalidArgs`), then occupied addresses (`Busy`).
- `new_scanned_device` probes candidates with `i2c_default_probe`:
  receive byte in `0x30-0x37` and `0x50-0x5f`, quick write elsewhere.
- Client drivers enumerate `clients_of_kind`. A client stays registered
  whether or not a driver binds it.

`spd::register_spd_write_enable` is `i2c_register_spd`. From the SMBIOS
type 17 records it picks the client type:

| Memory types | Client type |
|---|---|
| DDR, DDR2, DDR3, LPDDR, LPDDR2, LPDDR3 | `spd` |
| DDR4, LPDDR4 | `ee1004` |
| DDR5, LPDDR5 | `spd5118` (only on a write-enabled bus) |

It then probes `0x50..0x50+min(slots, 8)` until every populated module
has answered. It does nothing when the memory types are mixed or no slot
is populated. piix4 runs it on main port 0 and on the aux adapter.

**`narf_drivers_hwmon::spd5118`** binds every `spd5118` client at
Stage::Device, after `pci-probe-all`. The probe is `spd5118_i2c_init` plus
`spd5118_common_probe`: MR0:MR1 must read `0x5118` byte-swapped, with a
page-0 repair through MR11, and the hub needs a temperature sensor and a
JEP106-parity-valid vendor. A hub in 16-bit addressing mode is refused.

It publishes:

- `temp1_input`;
- writable `temp1_{lcrit,min,max,crit,enable}`;
- read-only `temp1_{lcrit,min,max,crit}_alarm`, cleared through MR19 on
  read;
- no `temp1_label`.

The hwmon contract behind this is `HwmonDevice::temp_attr_mode` /
`read_temp_attr` / `write_temp_attr` (Linux `is_visible` / `read` /
`write`). It replaces `temp_limits`. Stores parse with `kstrtol`
semantics: `-EINVAL`, or `-ERANGE` via `FsError::OutOfRange`. A driver
error reaches `write(2)` as its Linux errno:

| `HwmonError` | errno |
|---|---|
| `InvalidValue` | `EINVAL` |
| `NoResponse` | `ENXIO` |
| `Timeout` | `ETIMEDOUT`, via `FsError::TransferTimedOut` |
| `Busy` | `EBUSY` |
| `Again` | `EAGAIN` |
| `Io` | `EIO` |

Not ported from Linux spd5118: the nvmem EEPROM view, thermal-zone
registration, and the register cache across suspend.

**Adapters and i2c-dev** (`registry`, `xfer`, `i2c_dev`):

- `registry::add_adapter` / `register_unique` give each bus an
  `I2cAdapter` with the lowest free bus number (`idr_alloc`), `retries`
  (default 0) and `timeout_ms` (default 1000). `del_adapter` drops the
  adapter's clients and nodes, waits until its last `AdapterUser` is gone (an
  open `/dev/i2c-N`, a client that a driver still holds, a `get_adapter`) and
  then frees the number (`i2c_del_adapter`). A caller that cannot sleep goes
  on at once: new transfers fail with ENODEV, and the number stays taken until
  the last user is gone.
  Drivers of every protection domain find and keep a bus, so it is shared
  memory (checked here); one whose controller is a driver's own state enters
  that driver's domain in its methods, as the buses of the GPUs do.
- `I2cBus` gained `master_xfer(&mut [I2cMsg])` (Linux `i2c_msg`, flags
  `msg_flags::I2C_M_*`; the default runs one `transfer` to one 7-bit
  target and refuses zero-length messages, `I2C_M_TEN`, `NOSTART` and
  `RECV_LEN` with `Unsupported`), `adapter_name()` (the Linux
  `adap->name`, e.g. "Synopsys DesignWare I2C adapter", "SMBus I801
  adapter at 0000:00:1f.4"), `sysfs_parent()` (the `/sys/devices` path of
  the parent device) and `linux_errno(I2cError)`.
- `xfer::transfer` is `i2c_transfer` with the arbitration-loss retry
  loop; `xfer::smbus_xfer` is `__i2c_smbus_xfer`: block-length checks,
  native `smbus_xfer` first, then `i2c_smbus_xfer_emulated` (PEC, process
  call, I2C block) when the adapter has `I2C_FUNC_I2C`. Both return
  positive Linux errnos.
- The DesignWare controllers (`amd_fch`, `lpss`) stop in the late suspend and
  run again in the early resume (`dw_pm`, `i2c_dw_dev_pm_ops`), so the devices on
  the bus can use it in their own suspend and resume. The late suspend waits up
  to 100 ms for a transfer in progress, or fails with `Busy`; turns the controller
  off; and puts its ACPI device into the deepest state that the sleep allows
  (`acpi_subsys_suspend_late`). A PCI function goes through
  `pci_pm::register_pci_driver_pm`. An Intel LPSS controller also keeps its
  private registers and is in reset meanwhile. A transfer in the sleep fails with
  `I2cError::Suspended` (`-ESHUTDOWN`), once with a line in the log. The i801
  gives the firmware its `SMBHSTCFG` and `SMBHSTCNT` back in its suspend and
  takes the host over again in its resume (`i801_pm_ops`).
- They have runtime power management (`narf_power::runtime_pm`), with an
  autosuspend delay of 1000 ms. A transfer holds a usage reference, which it takes
  before the bus. An idle controller stops, and its ACPI device goes into the
  deepest state (`acpi_subsys_runtime_suspend`); a PCI function goes into D3hot.
  `power/` of the platform device has the files of it. In a sleep, a
  runtime-suspended controller stays as it is if `acpi_dev_needs_resume` allows
  that. It runs again in the early resume like the others. The controllers of Bay
  Trail and Cherry Trail (`80860F41`, `808622C1`) are resumed before the sleep, and
  so is a PCI function with an ACPI companion. Those of Bay Trail and Cherry Trail
  stop and run again in the noirq phases, as the firmware uses the bus until then
  (`resume_from_noirq`).
- Haswell, Broadwell, Bay Trail and Cherry Trail have the private registers of an
  LPSS controller at 0x800, a clock of 100 or 133 MHz, and need 10 ms after D3
  except on Cherry Trail (`drivers/acpi/x86/lpss.c`). Later ones have them at
  0x200 (`drivers/mfd/intel-lpss.c`).
- The P-Unit of a Bay Trail or Cherry Trail uses the bus to the power chip too
  (`_SEM`, `i2c-designware-baytrail.c`). The driver gets the bus from it
  (`narf_power::iosf_mbi`) for a transfer and whenever it programs the controller.
  Such a controller is never stopped at run time.
- An LPSS controller that sleeps on these two chips takes the DMA controllers of the
  LPSS with it if it is the last one, and wakes them before itself
  (`narf_power::lpss_iosf`).
- The PSP uses the bus of an `AMDI0019` too (`amdpsp`,
  `i2c-designware-amdpsp.c`). A transfer gets it from the PSP and keeps it for
  100 ms. While the PSP uses it, the CPU asks again every 25 ms, for up to 10 s.
  The late suspend and the early resume get it for their own registers and give
  it back at once, so the PSP has it in the sleep. If the PSP fails to answer,
  the CPU takes the bus for its own from then on. A machine has one such
  controller; another one is not driven. The messages go through
  `narf_drivers_psp::platform_access`, by mailbox on Renoir and Cezanne (root
  complex 1022:1630) and by doorbell on later ones. Without a PSP that takes
  them, the controller gets no driver yet (`-EPROBE_DEFER`). It is offered again
  each time that a PCI walk bound a device
  (`narf_bus::register_deferred_probe`).
- Each adapter is published as `/sys/devices/<parent>/i2c-<N>` (`name`,
  0200 `new_device` / `delete_device`, `uevent`, `subsystem`), the link
  `/sys/bus/i2c/devices/i2c-<N>`, the class device
  `/sys/class/i2c-dev/i2c-<N>` (`name`, `dev` = `89:<N>`, `uevent`) with
  `/sys/dev/char/89:<N>`, and `/dev/i2c-<N>` (char 89:N, 0600 root:root).
  Clients appear as `<N>-<addr %04x>` with `name`, `modalias`
  (`i2c:<name>`) and `uevent` (`MODALIAS=`). Links are relative as
  `kernfs_get_target_path` makes them (the class device's `device` is
  `../../../i2c-<N>`); `i2c_dev::adapter_sysfs_path(adapter)` is the
  adapter's directory. The DesignWare LPSS / FCH adapters sit under the
  controller's platform device, `adapter_parent::designware_parent(hid,
  handle)`: `acpi_platform_device` bound to `i2c_designware`
  (`dw_i2c_acpi_match` ids) or `intel-lpss` (`intel_lpss_acpi_ids`), else
  the ACPI device's existing physical node, else none (LINUX-GAP: no
  `i2c_designware.<id>` MFD cell under `intel-lpss`).
  `I2cBus::acpi_companion()` names an adapter's ACPI node (default
  `None`): the DesignWare LPSS / FCH controller's node; for i801 the
  companion of its PCI function (`acpi_use_parent_companion`,
  `adapter_parent::pci_function_companion(path)`, the object the function
  was bound to); for each piix4 port that companion's child with `_ADR`
  `hw_port_nr` (main ports 0, 2; aux 1; `acpi_preset_companion`,
  `adapter_parent::preset_companion(parent, addr)`). The adapter directory
  is bound to it (`firmware_node` / `physical_node`, `acpi_device_notify`)
  while published. Registering such an adapter runs
  `acpi::register_devices` (`i2c_acpi_register_devices`): every scanned
  `Device` that is present or functional, not `LNXVIDEO`, not in
  `ignore_serial_bus_ids`, and whose first resolvable non-zero
  `I2cSerialBus` names the companion gets a client through
  `client::new_acpi_client_device(bus, addr, AcpiBoardInfo { name, handle,
  irq })`, once per ACPI device. The client is named `i2c-<ACPI name>`,
  takes the companion's `acpi:` modalias, is bound to it (`firmware_node` /
  `physical_node`) until unregistered, and keeps the `_CRS` interrupt
  (`AcpiIrq`: first Interrupt / IRQ descriptor, else first GpioInt).
  The initial enumeration evaluates `_CRS` once per boot. A selected owner
  that runs `_INI` later can retry with `acpi::register_device(handle, items)`
  using its fresh `_CRS`: a zero address cached before initialization does
  not permanently suppress the client. The retry checks current status,
  reuses the scanned object's stable name and all normal enumeration
  checks, matches a registered adapter's companion, and leaves existing
  clients unchanged. It does not evaluate unrelated devices.
  `client::find_client(bus, addr)`,
  `client::find_acpi_client(handle)` and `i2c_dev::client_sysfs_path(client)`
  look clients up. The device filter, the interrupt and the enumerated mark
  (`acpi_device_set_enumerated`) are `narf_aml::serial_bus`, shared with the
  SPI and serdev cores. LINUX-GAP: no `_DEP` wait, no 10-bit clients,
  `PRP0001` names, or DMI skip quirks.
- `/dev/i2c-<N>` implements `read`, `write` (8192-byte cap) and
  `I2C_RETRIES`, `I2C_TIMEOUT`, `I2C_SLAVE`, `I2C_SLAVE_FORCE`,
  `I2C_TENBIT`, `I2C_FUNCS`, `I2C_RDWR` (≤ 42 messages), `I2C_PEC`,
  `I2C_SMBUS` with `i2cdev_ioctl`'s checks and errnos. `I2C_SLAVE` is
  `EBUSY` while a bound client (`I2cClient::mark_bound`, set by a client
  driver's successful probe) owns the address.
- **Gate:** opening `/dev/i2c-<N>` needs `CAP_SYS_RAWIO` in addition to
  the file mode (Linux checks the mode only). The descriptor reaches every
  target on the bus with no driver in between, so NARF treats it like
  other raw device channels.
- Gaps: `I2C_TIMEOUT` bounds only the core retry loop (controller
  drivers keep fixed completion budgets); ten-bit and slave-mode
  `new_device` addresses are refused with `ENOSYS`; an SMBus-only
  adapter's `read`/`write` fail with `EINVAL` instead of `EOPNOTSUPP`.

### 3.9 AMD PMF static power slider (`narf_drivers_platform::amd_pmf`)

`amd_pmf` ports the static-slider ("SPS") part of Linux
`drivers/platform/x86/amd/pmf`.

**Binding.** It binds the first present (`_STA` bit 0) ACPI device whose
HID is one of `AMDI0102`, `AMDI0103`, `AMDI0105`, `AMDI0107` or `AMDI0108`.
`AMDI0100` binds only with `amd_pmf.force_load`, which is parsed like
`param_set_bool`. The root complex `00:00.0` must be Rembrandt, Phoenix or a
1Ah M20H/M60H part.

**Intel PMC core.** `intel_pmc_core` (Linux `intel/pmc/core.c`) binds on
TGL-L / ADL-P / RPL-P (`tgl_reg_map`) and ADL-S / RPL / RPL-S / BTL
(`adl_reg_map`). PWRMBASE is the LPIT SLP_S0 counter address less the map's
counter offset, else `0xFE000000`. `Pmc` reads it through `Regs`
(`read32`/`read8`/`write32`) and backs `/sys/kernel/debug/pmc_core/`:
`slp_s0_residency_usec`, `pch_ip_power_gating_status`, `ltr_show`,
`ltr_ignore`, `ltr_restore`, `package_cstate_show`,
`substate_residencies` and `lpm_latch_mode`. The LPM status registers,
`substate_requirements` (ACPI `_DSM`) and the suspend-time LTR ignore are
not ported.

**SMU mailbox.** `amd_smu` holds the mailbox that `amd_pmc` and `amd_pmf`
share:

- the window is reached through SMN `0x13B102E8`/`EC`, plus `0x10000`, over
  a 4 KiB page;
- the protocol is `amd_*_send_cmd` with a 1 s response timeout and
  `usleep_range(13, 50)` between response reads (`readx_poll_timeout`);
- `SmuError::{Timeout, Busy, Unknown, Failed}` cover the response codes;
- `SmuMailbox` is `read32`, `write32`, `now_ns`, `set_wait_mode(WaitMode)`
  and `usleep_range(min_us, max_us)`. `WaitMode::Sleep` sleeps on an
  hrtimer (a stackful task, interrupts on, outside any handler);
  `WaitMode::Spin` waits on the raw counter, with interrupts as they are.
  `WaitMode::current()` picks one, and `amd_smu::lock(&Mutex, mode)` takes
  a driver's mailbox mutex the same way.

PMF's registers in that window are message `0xA18`, argument `0xA58` and
response `0xA78`. SMN reads go through `narf_bus::amd_smn::read`, the single
locked index/data path (`amd_smn_read`). k10temp and amd_pmc use it too.

**Probe.** Probe reads these APMF functions:

| Function | Name | Use |
|---|---|---|
| 0 | `VERIFY_INTERFACE` | interface version, notification mask, supported-function bitmap (bit `n-1` = function `n`) |
| 1 | `GET_SYS_PARAMS` | heartbeat interval |
| 9 | `STATIC_SLIDER_GRANULAR` | the power-limit tables |

Every buffer is checked as `apmf_if_call_store_buffer` checks it. The
tables come in two forms:

- **Interface v1:** six limit sets, one per source (AC/DC) and mode
  (performance / balanced / power-saver).
- **Interface v2:** per-(source, mode) indices into the 16-entry
  `APTS(1, i, 0)` table.

The log line names the version, the bitmap, and the advertised functions
this driver does not handle.

**`amd-pmf` platform-profile backend.** The choices are `low-power`,
`balanced` and `performance`. It starts in `balanced`, and probe pushes
that slider's limits.

A profile change follows `amd_pmf_profile_set`:

1. tell the BIOS through `OS_POWER_SLIDER_UPDATE` (function 8; slider bits
   `DC_BEST_PERF`..`AC_BETTER_BATTERY`);
2. push the table row to the SMU:
   - **v1:** `SET_SPL`, `FPPT`, `SPPT`, `SPPT_APU_ONLY`, `STT_MIN` and the
     Q8.8 APU/HS2 skin limits;
   - **v2:** `SET_PMF_PPT`, `PMF_PPT_APU_ONLY`, `STT_MIN` and the two skin
     limits.

SMU rejections are logged, and the rest of the row is still sent, as in
Linux.

**Power-source changes.** An AC transition (`narf_power::ac` events, now
raised by ACPI `Notify(ACPI0003, 0x00/0x01/0x80)`) re-pushes the row for the
new source, then re-tells the BIOS. The power source follows
`power_supply_is_system_supplied`: on AC if any adapter is online, or if
there is no adapter at all.

**Heartbeats.** A v1 BIOS with a non-zero interval gets the function-4
heartbeat every interval until a call fails. A BIOS with function 16 gets
the v2 load heartbeat.

**Locking.** Mailbox batches hold the mailbox mutex (`dev->lock`); no
interrupt-masking lock spans a mailbox wait. No AML method runs under it,
and AML is evaluated with no lock held. A `platform_profile` write runs
its batch in the system call, sleeping in the waits. The AC notify (inside
the SCI drain task's poll) and a profile change from a task poll (HP's
Fn-P cycle) cannot sleep, so their SMU push goes to a coalescing stackful
worker. The worker reads the profile and the power source when it runs.
The probe takes the mutex uncontended.

**Deviations from Linux.**

- If a table is advertised but unreadable, no limits are pushed. Linux
  copies an uninitialised buffer in that case.

**Not ported:**

- Auto Mode and CnQF (their transitions and the metrics table);
- Smart PC (it needs the PSP TEE);
- SBIOS request notifications;
- suspend/resume heartbeats;
- the debugfs `current_power_limits`;
- the hidden `quiet` / `balanced-performance` choices, which have no slot in
  the single-backend list.

### 3.10 HID transports (`narf_input::hid_device`)

A HID transport registers every device it binds with the transport-neutral
registry `narf_input::hid_device` (`register(HidInfo, Arc<dyn
HidTransport>)`, Linux `hid_add_device`; the transport is shared memory, as
hidraw calls it from system calls), hands every input report to
`HidDevice::report_in` before parsing it, and calls `unregister` on unbind.
The filesystem publishes each registered device as `/dev/hidrawN` plus its
`/sys/bus/hid` device (filesystem spec §3.3.4).

**Contract for `HidInfo::sysfs_parent`.** The path below `/sys` of the
transport device the HID device hangs off — for USB the interface,
`devices/pci0000:00/<root port>/<controller>/usbN/N-P/N-P:C.I`, without a
leading `/` or `/sys/`. The publisher get-or-creates the path (it does not
need the transport's kobjects to exist first) and puts
`BBBB:VVVV:PPPP.NNNN/` under it. Empty means "no sysfs node": the publisher
uses the platform parent `/sys/devices/platform/narf-hid`. A transport that
removes its own kobjects on unplug should `unregister` first, so the HID
device's `remove` uevents precede the parent's, as in Linux.

**I2C-HID** (`narf_input_driver::i2c_hid_transport`). The bind pump
registers each device once its report descriptor parses, with the identity
`__i2c_hid_core_probe` gives it: `BUS_I2C`, the HID descriptor's
vendor/product, `bcdVersion` as the version, `HID_NAME` `"<ACPI name>
VVVV:PPPP"` and `HID_PHYS` `"i2c-<ACPI name>"`, the ACPI name being
`acpi_device_set_name`'s `"<_HID>:%02x"` instance (`SYNA8018:00`). There is
no I2C sysfs tree yet, so `sysfs_parent` is empty. The pump tees every
input report it reads and unregisters when it exits.

`I2cHidTransport` drives its own `I2cHidDriver` over the device's bus and
descriptor:

- `output_report` is `i2c_hid_output_report`: a plain output report to
  `wOutputRegister`, `-ENOSYS` when `wMaxOutputLength == 0` (hidraw then
  falls back to SET_REPORT);
- `raw_request` is `i2c_hid_raw_request`: SET_REPORT for Feature and Output
  reports (`-EINVAL` for Input, or when `buf[0]` is not the report ID),
  GET_REPORT for Feature and Input (`-EINVAL` for Output), report 0's ID
  stashed by hand.

`I2cHidDriver` frames requests as i2c-hid does: report IDs of 15 and up as
the `0x0F` sentinel plus a third byte; no ID byte for report 0; GET_REPORT
as one write + repeated-START read sized to the transfer buffer, which is
`i2c_hid_start`'s `max(HID_MIN_BUFFER_SIZE, longest report + ID + 2)`;
data longer than the buffer is `-EINVAL`, and a response for another report
ID `-EINVAL`. I2C timeouts are `ETIMEDOUT`; every other bus failure is
`EIO` (`HidIoError` has no `EREMOTEIO`/`EAGAIN`/`EBUSY`/`EPROTO`).

Recognized Precision Touchpad or touchscreen profiles take precedence over
vendor RMI/Elan probes; a standard multitouch device must not receive vendor
mode commands merely because its vendor ID or ACPI name matches.

HID input and RESET completion use receive-only I2C transactions. RESET
powers the device on first, accepts only a zero-length completion and polls
cooperatively with a one-second deadline per reset attempt. The selected
PNP0C50 device's `_INI` runs before `_CRS` and `_DSM` so firmware can supply
the descriptor register and GPIO pin.

AMD GPIO uses level bit8, polarity bits9..10, enable/unmask bits11/12,
pulls20/21 and RW1C status28/29. Configuration waits boundedly for debounce
to settle while delivery is masked. Dispatch reads the controller summary,
clears status after the handler and sends GPIO master EOI. Level interrupts stay masked after dispatch until the async consumer calls
`GpioController::rearm_irq(pin)` after draining the source, as with a threaded
one-shot IRQ. The HID and SMBus RMI pumps retain and unregister their GPIO lines on exit;
both rearm level delivery after reading their respective transport.
Reserved register
slots are rejected as `InvalidPin` even when below the MMIO-derived pin count.

A machine may have a second AMD bank, the RGPIO, with pins 256 to 271 in a window
of its own. The `_DSD` property `pinctrl-resource-names` tells which memory window
of the `_CRS` it is ("rgpio"). Its status register (0xf4) has a bit for each pin.
The bank interrupts, sleeps and wakes the system through the same controller; it is
left out if the main window does not hold exactly 256 registers.

`GpioController::set_irq_wake(pin, on)` is `enable_irq_wake` for the interrupt of
a pin. By default it arms the controller's vector. The AMD controller also sets
the pin's wake bits for S0i3 and S3 (13 and 14), which its probe has cleared on
every pin, and with `_AEI` also the one for S4. In the late suspend it saves the
register of each pin in use and masks each interrupt without a wake bit
(`amd_gpio_suspend`; for a hibernation the S4 bit counts). It also turns the
debounce filter of the pin off, which can keep it from waking the system. The
early resume writes the registers back. What an ACPI method or `rearm_irq` sets
in between is kept. `WakePin` makes a pin the wake IRQ of the device behind it
(`bus/` §3.16): the PM core arms it after the late suspend and turns it on, so
that a level which came meanwhile wakes the system at once. An I2C client is a
wakeup device (`I2cClient::init_wakeup`), with a `power/wakeup` file, while its
driver has such a pin. With `pm_debug_messages` the LPS0 check before each wait names the pins that
have an interrupt pending.

### 3.11 hwmon registration (`narf_drivers_hwmon::registry`)

`register_device(Arc<dyn HwmonDevice>) -> HwmonId` is Linux
`hwmon_device_register_with_info`: the device takes the lowest free id
(`hwmon_ida`), which is the `N` of `/sys/class/hwmon/hwmon<N>`. The device is
shared memory (`narf_lib::sync::shared_arc`): sysfs and the thermal governor
call it, each in its own domain. Channels are
numbered as Linux's `hwmon_attr_base`: `in<N>` from 0, `temp<N>` / `fan<N>`
/ `pwm<N>` from 1.
`hwmon_device_register_with_info(RegisteredSensor, dev)` also records the
name / description snapshot under that id. The sysfs bridge
(`sysfs_bridge::populate_hwmon_class`, Stage::Late) publishes every device
registered before it; from then on `register_device` publishes the node
itself, so a device probed later (a hot-plugged or late-bound PCI function)
appears at once. `unregister_device(HwmonId) -> bool` is
`hwmon_device_unregister`: the device and its snapshot leave the registry,
the node is removed, the id is free for the next registration; `false` for
an unknown id. A driver whose Linux counterpart uses
`devm_hwmon_device_register_with_info` calls it from its remove path.
`devices()` keeps registration order; `devices_with_ids()` pairs each with
its id. Each published node emits Linux's `device_add` / `device_del`
uevents: KOBJ_ADD once its attributes exist (bridge population or late
registration), KOBJ_REMOVE before `unregister_device` removes it
(`SUBSYSTEM=hwmon`, `DEVPATH=/class/hwmon/hwmon<N>`). The thermal hand-off
(`cooling::register_hwmon_cooling_devices`, Stage::Late) registers every
controllable fan as a `narf_power::thermal::CoolingDevice`; a device
registered after it hands its fans over at registration, and
`unregister_device` takes them back (`unregister_cooling_device`, Linux
`thermal_cooling_device_unregister`).
`notify::hwmon_notify_event(HwmonId, HwmonSensorType, attr, channel)` is
Linux `hwmon_notify_event`: the attribute is the type's template
(`attr` is the `hwmon_<type>_*` index, numbered from `hwmon_attr_base`),
-EINVAL for an unknown device or attribute; a published node gets
`sysfs_notify` on the attribute and a KOBJ_CHANGE uevent with
`NAME=<attribute>` (`filesystem::sysfs::kobject_emit_uevent_env`); a
temperature also updates the channel's thermal zone. A device with
`HwmonDevice::register_tz()` (`HWMON_C_REGISTER_TZ`; jc42, spd5118,
dell_smm) and `of_node_phandle()` (`hdev->of_node`) registers temperature
channel `j` as sensor `j` of its node (`thermal_of`:
`hwmon_thermal_register_sensors` over `thermal_of_zone_register`): the first
available `/thermal-zones` child whose `thermal-sensors` names it becomes a
`narf_power::thermal` zone (critical ← first critical / hot trip, warning ←
first passive / active trip), read at registration, every `polling-delay` /
`polling-delay-passive` ms when nonzero and on `hwmon_notify_event`; a
channel without one logs "temp<n>_input not attached to any thermal zone".
Unregistering stops the reads (the generic registry has no zone removal).

### 3.12 ACPI EC debugfs (`narf_drivers_platform::ec`)

When `ec::init` finds a real EC (ECDT or a `PNP0C09` device, not the legacy
0x66/0x62 fallback) it creates `/sys/kernel/debug/ec/ec0` (Linux
`drivers/acpi/ec_sys.c`): `gpe` (0444, `0x%08x` of the GPE it enabled,
`0xffffffff` without one), `use_global_lock` (0444, `Y` / `N`: the
namespace EC's `_GLK`, always `N` for an ECDT boot EC as in Linux's
`ec_parse_device`) and `io`, the 256-byte EC space read a byte at a time
through the EC transaction gate. With `_GLK` set,
`narf_aml::oregion::set_ec_global_lock(true)` makes every EC transaction —
the driver's, the `narf_aml::ec` facade's and AML EmbeddedControl field
access — take the ACPI global lock before the gate, failing after
`ACPI_EC_UDELAY_GLK` (1000 ms; `acquire_ec_txn_gate` returns
`EcTxnTimeout`). An EC command follows Linux's timing: 500 ms for an attempt,
five attempts (`aml/specification/synchronization.md`). `io` is 0400 and a write is `EINVAL`
unless the command line has `ec_sys.write_support=1` (then 0600 and writes
go through `AcpiEc::write_byte`). `/sys/class/ec/ec0` is unchanged.

### 3.13 RTC hardware (`narf_drivers_platform::{rtc_cmos, rtc_pl031}`)

The `rtc-cmos` initcall (x86_64, Stage::Subsys) registers the CMOS RTC
as `rtc0`'s `narf_filesystem::rtc_class::RtcHardware` when an FADT exists
and its IAPC_BOOT_ARCH does not set `NO_CMOS_RTC`. It ports rtc-cmos:
`cmos_read_time` / `cmos_set_time` (the calendar as the RTC keeps it,
local time included; ERANGE past 2099 with a FADT century byte, past
2069 without), `cmos_validate_alarm` (one day; one month with the FADT
`DAY_ALRM` index; one year with `MON_ALRM` too), `cmos_set_alarm` (BCD or
binary, `0xff` "don't care", written outside the update cycle), and the
CMOS time read with the FADT `CENTURY` index (`narf_acpi::FadtPm` carries
`day_alarm`, `month_alarm`, `century`, `fixed_rtc`, `no_cmos_rtc`). IRQ 8
is not routed, so the alarm always uses Linux's `use_acpi_alarm` path:
arming sets `RTC_EN` (after clearing `RTC_STS`), disarming clears it, and
the SCI's handler runs `rtc_handler` → `cmos_interrupt` → the class core's
timer work. `RTC_EN` is also what wakes s2idle and S3 (`rtcwake`). The
platform device `rtc_cmos` is a wakeup device: `rtc_handler` reports a hard
wakeup event, which ends a suspend that has begun, in the handler itself
because the CPU that waits in s2idle runs no task. `cmos_suspend` turns the
alarm interrupt off if `rtc0/device/power/wakeup` is `disabled`, and
`cmos_resume` puts back the alarm and its interrupt if the firmware changed
them. The clock is `pm_trace`'s store as well (`power/`): the driver hands it
the time found at boot and writes its traces, and `cmos_read_time` fails with
`EIO` while the clock holds one. The class core keeps its own REALTIME
hrtimer for the same instant, so an alarm is delivered at runtime even
where `FIXED_RTC` keeps the RTC out of PM1. `name` reads
`rtc_cmos rtc_cmos` (the platform-device name; NARF has no PNP bus).

On aarch64 the `rtc-pl031` initcall (Stage::Subsys,
`narf_drivers_platform::rtc_pl031`) binds the boot devicetree's first
enabled `arm,pl031` node: `reg` translated through the parent buses'
`ranges`, the AMBA peripheral id (the DT `arm,primecell-periphid` or the
PrimeCell id registers) matched against `pl031_ids` (the ARM part only;
the ST derivatives are not bound), the first interrupt resolved by
`narf_interrupts::of_irq` to a GIC SPI and requested as a
`shared_intx::SharedLine` action armed for wake. `Pl031` implements
`RtcHardware` (`pl031_read_time` is RTCDR, `pl031_set_time` writes RTCLR
with ERANGE outside the 32-bit counter, `pl031_set_alarm`:
`RTC_MR = RTCDR + (alarm − now)` re-derived from the counter on every
programming, so a set-time jump is absorbed; `pl031_alarm_irq_enable`),
and its interrupt (`pl031_interrupt`) clears `RTC_BIT_AI` and runs the class
core's timer work. `name` reads `rtc-pl031 <addr>.<node>`
(`of_device_make_bus_id`, e.g. `rtc-pl031 9010000.pl031`). A node without
an interrupt is not bound, leaving `rtc0` without `RTC_FEATURE_ALARM`.

Both drivers, once registered, pass their clock reading to
`narf_time::hctosys::rtc_hctosys` (Linux `rtc_hctosys` for rtc0), which
sets the wall clock and makes `rtc0/hctosys` read 1. On aarch64 that is
the first and only time the wall clock is set from firmware.

### 3.14 Battery hooks and charge control (`narf_drivers_platform::{battery_hook, battery_charge}`)

`battery_hook_register(Arc<dyn BatteryHook>) -> HookId` and
`battery_hook_unregister(HookId)` port `drivers/acpi/battery.c`: a new
hook is offered every published battery and is dropped (removed from every
battery) if one refuses it; a battery published later is offered to every
hook, and a hook that refuses it is unloaded; unregistering an unloaded hook
is ignored. `acpi_bid(&Battery)` is the battery's ACPI device name, which
the vendor hooks compare as Linux compares the power-supply name. Hooks
reach firmware through `trait AcpiMethods { has_method, evaluate }`
(`AmlMethods` is the interpreter) so smokes can supply a method table.
`battery_charge` holds the vendor hooks, each probed from its platform
driver's init and reading the firmware on every access: ThinkPad (HKEY
`BCTG`/`BCCS`/`BCSG`/`BCSS`/`BDSG`/`BDSS`/`BICG`/`BICS`: thresholds, the
`charge_start_threshold`/`charge_stop_threshold` aliases and
`charge_behaviour`, with `battery_quirk_table`), System76 (EC
`GBCT`/`SBCT`), ASUS (WMI `DEVS` on `RSOC`: end threshold only, cached
because the firmware has no read), IdeaPad (`GBMD`/`SBMC` as the
`charge_types` extension), HP (`HPWMI_BATTERY_CHARGE_MODE` as the
`charge_behaviour` extension, on the boards in Linux's quirk table) and
Acer (acer-wmi-battery: `temp` and the health mode as `charge_types`).
For ThinkPad threshold writes, NARF confirms the requested percentage
with a live firmware read. On mismatch it waits 500 ms and reads once
more; a persistent mismatch returns EIO without updating the cached
bound used to validate the opposite threshold. An end threshold of
100% is encoded as zero only on the firmware wire.
Dell (`dell_battery`, dell-laptop's hook on `BAT0` on a
`dell_device_table` machine) adds `charge_types`,
`charge_control_start_threshold` and `charge_control_end_threshold` over
the dell-smbios token layer (`dell_smbios`): `TokenTable` parses every
SMBIOS 0xDA structure (`parse_da_table`, `zero_duplicates`,
`find_token`, `class_is_supported`), and `DellSmbios` runs
`dell_send_request` / `dell_send_request_for_tokenid` (`CLASS_TOKEN_READ`
/ `CLASS_TOKEN_WRITE`, `SELECT_TOKEN_STD`, input[0] the token location,
`USE_TVAL`) through `trait SmbiosBackend`, whose one implementation is
the SMBIOS-over-WMI transport (`dell_laptop::smbios_wmi_invoke`, method 1
with the buffer sized by the WMI descriptor); `dell_smbios_error` maps
output[0]. The layer binds only on a type-11 OEM string `Dell System`,
`Alienware` or `www.dell.com` with the WMI backend bound; the dcdbas SMM
backend is not provided. Samsung Galaxy Books (`samsung_galaxybook`,
HIDs `SAM0426`..`SAM0430`, `SAMB430`, bound by HID from the
`samsung-galaxybook` initcall, `galaxybook_probe_all`)
get the `samsung-galaxybook` extension's `charge_control_end_threshold`:
`SDLS(1)`, the power-management feature enable, then the 21-byte `sawb`
buffer through `CSFI` (`safn` 0x5843, `sasb` 0x7a, `gunm` 0x82, `guds`
0xe9 / 0x91 get / 0x90 set; the reply's length, `rflg` 0xaa and `gunm`
0xff checked), 0 stored for 100. samsung-laptop's `battery_life_extender`
is not ported: it needs the SABI SMI interface, which NARF does not have.

### 3.15 Intel PMC IPC and PMC USB mux (`narf_drivers_platform::{intel_scu_ipc, intel_pmc_mux}`)

`intel_scu_ipc` is the SCU / PMC IPC mailbox (Linux `intel_scu_ipc.c`,
`intel_scu_pltdrv.c`): the first memory resource of each present ACPI
`INTC1026` device (`-ENOMEM` without one) is the register block, one device
registers (`-EBUSY` for a second) with the class device
`/sys/class/intel_scu_ipc/intel_scu_ipc`. `IntelScuIpcDev::command_with_size`
/ `command` / `simple_command` keep Linux's layout (write buffer 0x80, read
buffer 0x90, command `(size << 16) | (sub << 12) | cmd | IPC_IOC`, at most
16 bytes each way, `-EINVAL` past that) and outcomes (`-EBUSY` when the
mailbox is busy at the start, `-ETIMEDOUT` after `IPC_TIMEOUT` = 10 s,
`-EIO` on the error bit). The commands are futures that sleep: they wait
for a `narf_lib` mutex (one command at a time) and sleep 25–100 µs between
status reads (`readx_poll_timeout`), so callers await them from task
context holding no spinlock. The completion IRQ is not requested (status is
always polled).

`intel_pmc_mux` binds each present `INTC105C` device (Linux
`intel_pmc_mux.c`) once the IPC exists (`-EPROBE_DEFER`), at most four
connector child nodes (`-ERANGE`), and the first present IOM of
`INTC1072` / `INTC1079` / `INTC107A` / `INTC10EA` (`-ENODEV`), whose status
register for a port is at `offset + (usb3-port-number - 1) * size`. Each
connector node (`usb2-port-number`, `usb3-port-number`, optional
`sbu-orientation` / `hsl-orientation`) registers `<node>-switch`,
`<node>-mux` (`narf_drivers_extcon::typec_mux`) and a userspace-controllable
`<node>-role-switch` under its platform device `INTC105C:NN`, and debugfs
`usb/intel_pmc_mux/INTC105C:NN/port<usb3 - 1>/iom_status` (0400,
`0x%08x`). The switch records the orientation; the role switch connects
(with UFP, HSL and SBU orientation bits) or disconnects; the mux sends the
safe state, USB connect, the DP / TBT / USB4 alternate-mode requests and DP
HPD, skipping what the IOM status shows is already in effect. Messages are
`PMC_USBC_CMD` (0xa7) with Linux's bytes; a response with the failure bit
is `-EBUSY` (tried three times), with the fatal bit `-EIO`. The role switch
and mux providers are futures that await the IPC (the role-switch class
holds its sleeping `sw->lock` around them; the IPC mutex nests inside it);
the orientation switch only records the orientation.

Both platform devices are created as `acpi_create_platform_device` creates
them: named after their ACPI device (`acpi_bus_sysfs::device_name`), under
the primary physical node of the ACPI parent (else `/sys/devices/platform`),
with `firmware_node` bound to the ACPI device. `acpi_bus_sysfs::init`
(Stage::Subsys `acpi-scan`) runs the namespace scan once, publishes it with
`sysfs::acpi_bus` and installs the PCI function hook that binds every
function (and each root bus's host bridge `pci<seg>:<bus>`) to its
companion: `acpi_find_child_device` by `_ADR` at each hop from the PCI root
whose `_SEG` / `_BBN` names the root bus, never running AML.

### 3.16 AMD 3D V-Cache optimizer (`narf_drivers_platform::amd_x3d_vcache`)

Linux `x3d_vcache.c`: binds every present ACPI `AMDI0101` whose `_DSM`
(`dff8e55f-bcfd-46fb-ba0a-efd0450f34ee`, revision 0) has function 1, and
publishes `/sys/bus/platform/drivers/amd_x3d_vcache/AMDI0101:00/amd_x3d_mode`
(0644). It reads `frequency` or `cache`; writing one of them calls function 1
with 0 or 1, the integer itself as the argument. Another word is `EINVAL`
before the firmware is asked, a failed call is `EINVAL` and keeps the old mode.
The probe sets the mode of `amd_3d_vcache.x3d_mode=` (default `frequency`), and
a resume sets the current one again.

The driver leaves a device and takes it back through
`/sys/bus/platform/drivers/amd_x3d_vcache/{unbind,bind}` (0200, the device's name).
`unbind` removes `amd_x3d_mode`, the links between driver and device and the
device's part in a system sleep, sends the `unbind` uevent and drops the driver's
state; the firmware keeps its mode. `bind` probes again, which sets the mode of the
parameter. A name that is no device of the driver, or for `unbind` one that is not
bound, is `ENODEV`; binding a bound device is `EBUSY`; a failed probe answers with
its own error. The device stays on the platform bus throughout, also when its first
probe fails.

`platform_driver` (private to the crate) holds that part of Linux's driver core
(`bind_store`, `unbind_store`, `device_driver_attach`, `device_driver_detach`) for
any platform driver: it gives `platform_driver_register` its devices with their
probe, and implements `DriverData` for what it keeps per device.

"frequency" ranks the cores of the faster die first, "cache" those of the die
with the larger L3. The firmware changes the CPPC ranking and raises
notification 0x85 on the ACPI processors; `narf_power::amd_pstate` reads it
again and hands it to the scheduler (`sched_set_itmt_core_prio`). What the
ranking means for placement by cache size is in
`scheduler/specification/spec.md` §3.3.

### 3.17 ACPI events in suspend-to-idle (`narf_drivers_platform::{ec, buttons, lid}`)

`ec_s2idle.rs` registers `narf_power::s2idle::S2idleOps` once the SCI handler is
installed (`acpi_s2idle_ops`):

- `prepare`: the SCI becomes a wake interrupt; only the wake GPEs stay on (the
  EC's among them on a machine with an LPS0 device, and those of the devices
  that may wake); the suspend path takes over the deferred ACPI work.
- `wake` (`acpi_s2idle_wake`): a wakeup that is not the SCI's, a latched fixed
  event (power button, sleep button, RTC alarm) and a latched GPE that is not
  the EC's end the sleep. Otherwise the wakeup is taken back, the EC's events
  are fetched and their `_Qxx` methods run in the loop itself. If one of the
  drivers notified there reports a wakeup event, the sleep ends; if none does,
  as for the battery, the charger and temperatures, the SCI is armed again.
- `restore`: what the SCI still has is handled, then the run-time GPEs are on
  again and the drain task gets its work back.

`acpi.ec_no_wakeup` (0644, also set by Linux's DMI list) keeps the EC's GPE off
for the sleep. On a machine without an EC the first GPE with a `\_GPE._Ixx`
method takes the EC's part (`acpi_setup_ixx_gpes`). A driver whose device shares
the SCI's line registers a check with `narf_acpi::wakeup`
(`acpi_register_wakeup_handler`), which ends the sleep if its device woke the
machine. The AMD GPIO controller does, and joins the SCI's vector instead of
routing the line to one of its own.

Each button and lid has a platform device bound to `acpi-button`, with a
`power/wakeup` file that is `enabled` by default (`button_pm`). A press
(`Notify` 0x80 or a fixed event), a wake notification (0x02) and a lid that
reads open at a notification are wakeup events. While the buttons are suspended a
press is only that: no key, no count, no subscriber, and no fixed event or
`Notify` of a button for a loadable module, which is not told of a suspend. They
stay suspended until every device has resumed. The events that came by then, by
the SCI, the EC or a GPIO (`_AEI`), are run first (`ec::serve_events`), as no task
could run them before. Then the power button reports `KEY_WAKEUP` and every lid
is read again. LINUX-GAP: `KEY_WAKEUP` goes to the one "Power Button" input
device.

`amd_pmc` hands the RTC's alarm to Cezanne's PMFW (`amd_pmc_verify_czn_rtc`) when
the sleep can reach S0i3 (`narf_power::s2idle::can_reach_deepest_state`): every
CPU has a deep idle state and graphics has turned the display engine off
(`narf_power::suspend::set_display_engine_off`). The PMFW's timer wakes from S0i3 only. In a
lighter sleep the RTC's own interrupt stays on and wakes the machine. Linux hands
the alarm over in every suspend-to-idle.

## 4. ABI versioning

Modelled directly on `userspace/syscall.rs`'s syscall versioning
(the user's cited reference). Same pattern, different surface.

### 4.1 Per-symbol versions

Each public SDK symbol carries a version tag. Recipe mirrors
`SYS_VERSION_SHIFT` in `userspace/syscall.rs`:

- The kernel exports symbols under **versioned names** in its
  module-load symbol table: `narf_sdk_alloc_coherent@v0`,
  `narf_sdk_alloc_coherent@v1`, etc.
- A driver compiled against SDK 1.0 imports `@v0`. A driver
  compiled against SDK 1.4 imports `@v0` (unchanged) or `@v1`
  (the v1 of any symbol that bumped). The kernel keeps **both**
  versions wired indefinitely — same contract as `v0` syscall
  handlers staying alive forever.
- Adding `@v1` for an existing symbol = a new export +
  `[[symbol]]` entry in the SDK manifest + a recompile of any
  driver that wants to use it. Old drivers continue resolving
  `@v0` against the unchanged code.
- Dropping `@v0` is a breaking change requiring an SDK-major
  bump (see §4.2) and is gated by the same review process as
  removing a syscall.

### 4.2 SDK semver

The SDK crate carries `(major, minor, patch)`:

- **Major** bumps mean an `@v0` was retired (rare, painful, like
  retiring a syscall). All drivers must rebuild against the new
  major; the kernel refuses to load older majors.
- **Minor** bumps add new symbols or new `@vN` versions of
  existing symbols. A driver built against SDK `M.N` runs on any
  kernel with SDK `M.N'` where `N' >= N`.
- **Patch** bumps are pure docs / soundness fixes — no ABI
  impact.

### 4.3 ABI-check on load

Each module artifact carries a `sdk_version: (u16, u16)` field in
its header. The loader checks:

```text
if module.sdk_major != kernel.sdk_major:        REJECT (major mismatch)
if module.sdk_minor >  kernel.sdk_minor:        REJECT (kernel too old)
otherwise:                                       ACCEPT
```

The loader then resolves each symbol the module imports against
the kernel's versioned export table. Unresolved symbols (driver
imports `@v2` of something the kernel only has `@v0`) are a hard
load failure with a useful diagnostic naming the symbol +
versions.

### 4.4 SDK manifest file

`narf-driver-sdk/sdk.toml` is the single source of truth for
what's in the SDK and at what version:

```toml
sdk_major = 1
sdk_minor = 4

[[symbol]]
name     = "alloc_coherent"
versions = [
    { v = 0, since = "1.0", deprecated = false },
    { v = 1, since = "1.3", deprecated = false },  # added DomainId arg
]

[[symbol]]
name     = "wait_for_irq"
versions = [{ v = 0, since = "1.0", deprecated = false }]

# ... one entry per exported function / type / trait method.
```

The CI gate rejects a PR that:
- Removes a symbol or version not marked deprecated for ≥ 1
  minor cycle.
- Adds a symbol without bumping `sdk_minor`.
- Changes a `@vN`'s signature without bumping to `@v(N+1)`.

The SDK Cargo crate is generated from `sdk.toml`; humans don't
hand-edit the re-export file.

## 5. Module artifact format

### 5.1 File layout

Loadable modules are signed ELF wrapped in a `.narfmod`
container. The container is a single binary file with this
layout:

```text
+0x00  magic       = "NARFMOD\0"             (8 bytes)
+0x08  version     = 1                       (u16, container format)
+0x0A  reserved                              (u16)
+0x0C  header_len  = N                       (u32, bytes)
+0x10  header_bytes (N bytes)                — see §5.2
+0x10+N elf_blob  (sig-covered ELF)          — relocatable shared object
+End-256 signature (Ed25519, 64 bytes) + chain (192 bytes)
```

### 5.2 Header (CBOR-encoded for forward compatibility)

```rust
struct ModuleHeader {
    /// Stable identity. Generated once at crate-creation time;
    /// never changes for the same logical driver.
    identity:   Uuid,

    /// Human name (exact crate name).
    name:       String,

    /// Driver version (independent of SDK version; the driver's
    /// own semver).
    version:    (u16, u16, u16),

    /// SDK version this module was built against. Loader uses
    /// this for the §4.3 ABI check.
    sdk:        (u16, u16),

    /// Match table — each entry tells the bus dispatcher when
    /// to instantiate this driver.
    matches:    Vec<MatchEntry>,

    /// Other modules (by identity + min version) this one needs
    /// loaded first.
    depends_on: Vec<Dependency>,

    /// Exposed services this module provides (used to satisfy
    /// other modules' depends_on entries).
    provides:   Vec<ServiceId>,

    /// Permissions the module requests at load. Loader checks
    /// these against the load-authority cap and the system
    /// policy (allowlist by signing key, denylist for
    /// quarantined drivers, etc.). One entry = one CapKind.
    requests:   Vec<CapKind>,

    /// Free-form key/value: build commit, build host, target
    /// triple, optimisation level. Diagnostic only.
    metadata:   BTreeMap<String, String>,
}
```

### 5.3 Signing

Every module ships signed. Three keys, layered:

1. **Vendor key** — issued to a third party (or the kernel's
   own build) by the **kernel CA root**. Signs the actual
   module blob (Ed25519 over header + ELF).
2. **Kernel CA root** — generated once at kernel install /
   image-build time. Signs vendor keys with a 1-year validity
   and a permissions allowlist (which CapKinds vendor keys may
   request).
3. **Boot-time TPM seal** *(optional, hardware-dependent)* —
   the CA root's public key is sealed against a measured-boot
   PCR set so a compromised bootloader can't substitute a
   rogue CA.

Loader verification flow (in order, each step a hard reject):

1. Parse container, extract signature + cert chain.
2. Verify signature against the embedded vendor key.
3. Verify the vendor key's certificate against the kernel CA
   root.
4. Check the cert's `not_after` against `narf_time::wall_clock`
   (skipped if the system clock isn't monotonic-since-attested
   — falls back to "valid at build time" only).
5. Intersect requested `CapKinds` with what the cert authorises.
6. Compute SHA-256 of the verified blob; reject if it appears
   in the **revocation set** (kernel-bundled, updated via signed
   revocation manifest).

`cargo narf sign-module` is the canonical signing tool; it consumes
a vendor private key and emits the `.narfmod`. CI signs all
in-tree drivers with a build-time CA whose cert ships in the
default kernel image.

### 5.4 Unsigned development builds

A boot-time flag (`narf.modules.allow_unsigned=1`, gated on
`KERNEL_BUILD == debug`) enables loading unsigned modules. In
release builds this flag is hardcoded off. CI rejects a release
build that even compiles the relaxation path.

## 6. Manifest format

### 6.1 External composition manifest

`cargo narf build|run|test|image --composition <file>` reads a versioned
manifest that may live outside the checkout. Each `[[component]]` names a
Cargo manifest (and optional package), selects `mode = "builtin"` or
`"module"`, and may select features, default-feature policy, and a domain.
Built-ins additionally select their Rust entry and init stage. Modules may
select autoload, compression, and detached signature/public-key inputs.

```toml
version = 1

[[component]]
manifest = "../acme-net/Cargo.toml"
mode = "builtin"
entry = "register"
stage = "subsys"
domain = "driver2"

[[component]]
manifest = "../acme-storage/Cargo.toml"
mode = "module"
features = ["module"]
default_features = false
domain = "driver3"
autoload = true
signature = "keys/acme-storage.sig"
public_key = "keys/acme-storage.pub"
```

Relative paths resolve from the composition file. Unknown fields and
unsigned modules without explicit development policy are rejected. Generated
integration state lives under `target/narf-compositions/` and never rewrites
the NARF or vendor workspace. Public keys selected for signed module entries
are provisioned into the kernel's generated trust store.

### 6.2 Out-of-tree drivers

A vendor driver lives in its own Cargo workspace. In built-in mode it tracks
NARF's source-level Rust interfaces and exposes a callable registration entry;
the composition overlay links it into the same frame Cargo graph. If a static
domain is declared, the entry accepts that `DomainId`. In module mode it
depends only on code-free macros or its own implementation and imports the
curated C KABI. The module loader applies the same ABI, signature, capability,
dependency, and non-`FRAME` checks regardless of where the crate lives.

### 6.3 Per-driver compile-time manifest

Each driver crate carries a `driver.toml` next to its
`Cargo.toml` declaring metadata that ends up in the §5.2 module
header:

```toml
[driver]
identity = "f8e2c1f0-7c4f-11ee-92b1-7b1a8d02b3e2"  # stable UUID
name     = "virtio-blk"
version  = "1.0.0"

matches = [
    { bus = "pcie", vendor = 0x1AF4, device = 0x1042 },
    { bus = "virtio_mmio", device_id = 2 },
]

depends_on = [
    { service = "virtio-pci-transport", min_version = "1.0" },
]
provides = []

caps_required = [
    "BusDevice", "DmaBuffer", "IrqVector", "MsiXTable"
]
```

The `narf_driver_sdk_macros::driver!` proc-macro reads
`driver.toml`, validates it (CapKind names, UUID format), and
emits both:

- the static-build `inventory!`-style registration the kernel
  picks up at link time, and
- the dynamic-build header bytes embedded in the `.narfmod`
  container.

Same source, same metadata, two outputs.

## 7. Loader + lifecycle

### 7.1 States

A module instance moves through:

```text
LOADED → VERIFIED → RELOCATED → INITIALIZED → REGISTERED → BOUND →
  RUNNING → QUIESCING → UNBOUND → REVOKED → UNMAPPED → DROPPED
```

Each transition is a kernel function returning `Result`. Failures
unwind cleanly: a verify failure releases the loaded blob; an
init failure releases relocations + caps; etc. **No partial
state ever survives a failed transition.**

### 7.2 Load protocol

1. **LOADED.** Caller (boot loader, hot-plug daemon, syscall)
   passes a `Cap<ModuleBlob, _>` referencing the `.narfmod`
   bytes (already in memory, e.g. mmap'd from `/lib/narf/modules/`).
2. **VERIFIED.** §5.3 signing flow. SDK ABI check (§4.3).
   Revocation check.
3. **RELOCATED.** Allocate kernel VM (W^X policy: text RX,
   data RW, no W+X). Copy ELF segments. Resolve relocations
   against the kernel symbol table (`kallsyms` equivalent that
   exports only versioned SDK symbols — non-SDK kernel symbols
   are not resolvable, period). Apply final permissions.
4. **INITIALIZED.** Invoke `module_init()` which the
   `driver!` macro wires up. At this point the module owns
   only its load-handle cap; it has no device caps yet.
5. **REGISTERED.** `module_init()` calls `register_driver()`
   passing its `MatchTable`. The match dispatcher accepts the
   registration and inserts it into the live table.
6. **BOUND.** As bus probe events fire (or, for retroactive
   match, on first probe walk after registration), the
   dispatcher creates a `DriverInstance` per matching device,
   mints the per-instance cap bundle (`BusDevice`,
   `MsiXTable`, `IrqVector`, `DmaBuffer`-allocator,
   per-driver-domain `DomainId`), and calls `Driver::probe(env)`.
7. **RUNNING.** Driver instance is operational.

### 7.3 Unload protocol

Triggered by hot-plug remove, explicit unload syscall, kernel
shutdown, or revocation (e.g. signing key revoked, cert
expired):

1. **QUIESCING.** Loader calls `Driver::quiesce()` per-instance
   (already in `narf-drivers` as `Driver::reset` — extend with
   semantic distinction). Driver stops issuing new ops, waits
   for in-flight ops, releases device-side state.
2. **UNBOUND.** Match dispatcher removes the driver from the
   live table. New probes for matching devices fail-soft (or
   pick up a different match).
3. **REVOKED.** Loader revokes every cap in the instance's
   bundle. Any in-flight kernel-side use of those caps fails
   the cap-check on next access.
4. **UNMAPPED.** RCU grace period waits for any concurrent
   IRQ handler / cap-check holding a reference. After grace,
   loader unmaps the module's text/data, returns frames to
   the allocator.
5. **DROPPED.** Module-handle cap dropped. The module is gone.

**Emergency revoke.** The protocol above assumes the driver can
still quiesce (step 1). A compromised or misbehaving driver
cannot be trusted to quiesce, and a bare cap revoke leaves an
in-flight `invoke` holding the old authority (capabilities/
§9.5). For that case the registry provides
`revoke_and_reset_named`: it revokes the driver's handle and
then drives `Driver::reset()` to halt in-flight operations,
landing the entry in `Quiesced` so unbind can follow. The panic
containment path (§7.4) runs from step 3 (REVOKED) with no
quiesce; wiring it to `revoke_and_reset_named` is a separate
step.

The grace period in step 4 is essential: an IRQ for the device
may have been delivered but not yet entered the dispatch
table (between LAPIC delivery and `on_irq` running). Waiting
one RCU period ensures any such "in flight" IRQ has run to
completion before the code that handles it is unmapped.

### 7.4 Failure containment

A driver panic does **not** crash the kernel. The panic
handler maps the panicking task / IRQ context back to the
owning module instance, marks it `FAILED`, and runs the unload
protocol from step 3 (REVOKED) — caps are revoked immediately;
the device stops being usable. The kernel logs the failure +
backtrace; the module's logs / device-state are preserved in a
post-mortem buffer for inspection.

Optional auto-restart policy lives in the manifest:

```toml
[crate.acme-storage-driver]
on_panic = "auto_restart_with_backoff"   # | "leave_failed" | "kernel_panic"
```

Conservative default: `leave_failed`.

## 8. Capability lifecycle

The §7.2 BOUND step mints the per-instance cap bundle. Every
cap in the bundle:

- Has a TTL keyed to the module instance's lifetime.
- Is revocable via the §7.3 REVOKED step.
- Is **non-cloneable across module-instance boundaries** —
  caps minted for instance A cannot be transferred to instance
  B (the cap-framework's existing rights-lattice handles this).
- Has its descriptor entry tagged with the owning instance, so
  the post-revocation cap-check fails O(1).

This is what makes unload safe by construction: there's no way
for a driver to "leak" a cap past its lifetime. If it tried to
stash a `Cap<DmaBuffer,_>` somewhere, the cap-check on use
fails after revocation and the driver gets back `Err(Revoked)`
exactly like a misbehaving userspace process — but it can't
drag the kernel down with it.

## 9. Match + dispatch

### 9.1 Match table

```rust
pub enum MatchEntry {
    Pcie    { vendor: u16, device: u16, class: Option<u32> },
    VirtioMmio { device_id: u32 },
    AcpiHid { hid: &'static str },
    DtCompat { compat: &'static str },
    Catchall,                 // for "I'll match anything" framework drivers
}
```

A driver's `MatchTable` is a `&'static [MatchEntry]`. Static-
linked drivers' tables are aggregated via `linkme` (the same
mechanism the verification harness uses). Loadable drivers'
tables come from the §5.2 header; the loader merges them into
the same dispatcher state on REGISTER.

### 9.2 Dispatch

The bus dispatcher (in `bus/src/driver_match.rs`) walks the
unified table on every device-discovery event (boot probe,
hot-plug arrival). Most-specific match wins (vendor+device
beats vendor+catchall beats catchall). Ties resolve by SDK
version (newer wins), then by registration order.

### 9.3 Per-instance binding

On match, the dispatcher mints the cap bundle (§8) and calls
`Driver::probe(env)`. Probe failure (`Err(NotForMe)`) returns
the device to the candidate list for the next-most-specific
match. Probe success (`Ok(())`) commits the binding —
subsequent matches for the same device skip past it.

## 10. Dependency graph

Modules declare `depends_on` entries naming **services** by
identity, not other modules by name. A service is a logical
capability — `"virtio-pci-transport"`, `"msi-x-allocator"`,
`"block-device-registry"`. Multiple modules may **provide**
the same service; the first one to register wins (or a tie-
break per matched-device-class).

Loader topo-sorts modules by service deps. Cyclic dep =
load-time reject. Missing dep = the module stays in the
PENDING set; it's retried after every subsequent successful
load. If a dep is never satisfied, the module remains pending
forever (logged at boot summary).

This is what lets you split, e.g., the AHCI HBA driver from
its hot-plug-policy driver, or the virtio-pci transport from
each device personality.

## 11. Distribution & boot integration

- **Kernel image:** the §6 manifest's `static` set is
  `staticlib`-compiled into the kernel binary at link time.
  These drivers exist before any filesystem is mounted; they
  bring up the boot disk + init filesystem.
- **Initramfs / boot image:** `modules` set is laid out under
  `/lib/narf/modules/<name>.narfmod` in the boot image. After
  early init, a kernel-side load daemon iterates the directory
  and loads each in dep-graph order.
- **Runtime hot-plug:** when the bus surfaces a device with no
  matching driver, a kernel-side hook fires the `narf-modload`
  user-space daemon (later — Stage 5+) which can fetch
  signed modules from a configured store (local, network)
  and request load via the loader syscall.

The `Cap<ModuleLoader, Grant>` syscall surface is gated to
the init process and any process holding that cap (typical:
the modload daemon, the system updater).

## 12. User-mode driver hosting

The Driver trait is capability-typed: every resource a driver
touches arrives as a `Cap<X, R>` granted by the loader. This
means the **same driver crate** can run in two execution
environments:

- **Kernel mode:** Driver methods called directly from the
  bus dispatcher; caps grant access to in-kernel resources;
  IRQs delivered via `on_irq` to in-kernel `wait_for_irq`
  futures.
- **User mode:** Driver methods called via an IPC bridge from
  a user-mode runtime; caps are user-space cap-handles
  validated by the kernel on each access; IRQs delivered via
  UIPI to a user-mode waker.

The loader picks which based on the manifest:

```toml
[crate.acme-storage-driver]
host = "kernel"      # | "user-mode-domain" | "vm-isolated"
```

`host = "user-mode-domain"` runs the driver in a sandboxed
user-mode process with caps mediated by the kernel. The
driver source is unchanged; the SDK's `wait_for_irq` impl
is swapped at link time (kernel build → in-kernel impl,
user build → IPC-RPC impl).

`host = "vm-isolated"` is a future option: spin up a tiny
VM, pass the device through via VFIO, run the driver in
the VM. Requires VFIO support which is a separate spec.

This is the long-term play: by designing the SDK boundary
strictly from day one, switching a driver from kernel to
user-mode for isolation is a flag flip + redeploy. Retrofitting
this onto a kernel that didn't plan for it is a multi-year
project (every Linux attempt at user-space drivers has
struggled here).

## 13. Invariants & safety properties

- **No driver holds `Cap<Frame, _>`.** Frame allocator is off
  the SDK surface entirely. DMA-able memory arrives as
  `Cap<DmaBuffer, _>`.
- **Driver panics terminate only that driver instance**, not
  the kernel. (Stage 4 work in `frame/`.)
- **A misbehaving driver cannot starve the global executor** —
  scheduler fairness is enforced via per-domain budget caps.
- **Cross-domain data exchange is via Narf-Rings only.** A
  driver can't hand a raw pointer to another driver / the
  kernel; the cap-framework rejects.
- **Module text is W^X.** Loader sets text RX, data RW; no
  page is ever both writable and executable.
- **An unloaded module's caps fail-closed.** Post-revocation
  cap-check returns `Err(Revoked)` deterministically.
- **ABI version is checked before any module code runs.**
  Mismatch → reject before relocation, before init, before
  any side effect.
- **Signature is verified before any module bytes are
  trusted.** Even SDK-version reading happens after sig
  verify (header bytes are inside the signed region).

## 14. Architecture notes

Per-arch differences surface in **driver crates**, not in the
framework. The framework is fully arch-portable: SDK symbols
that have arch-specific implementations (e.g.
`narf_arch::mmio::read32`) are versioned the same way, with
the kernel exporting the right body per build target. A driver
written against `mmio::read32@v0` runs on x86_64 and aarch64
identically.

The loader's relocation engine handles both ELF64 (x86_64) and
ELF64-aarch64 relocations; the supported relocation types are
the standard PIE subset (R_X86_64_RELATIVE, R_X86_64_GLOB_DAT,
R_X86_64_JUMP_SLOT, etc.). The relocation engine is shared with
`userspace/`'s ELF loader (Shiva-inspired model from Open
Question §16, lifted to here).

## 15. Dependencies

- **Consumes:**
  - `memory/` — kernel VM allocator for module text/data;
    PKS/MTE domain allocation per driver instance.
  - `capabilities/` — cap minting + revocation; the rights
    lattice; cap-kind registry (used to validate manifest
    `caps_required` strings).
  - `interrupts/` — IRQ vector allocator;
    `wait_for_irq` future surface.
  - `io/` — DMA buffer allocator; IOMMU context binding.
  - `ipc/` — Narf-Ring primitive (cross-driver / driver-userspace).
  - `scheduler/` — async executor; per-domain budget enforcement.
  - `crypto/` — signature verification (Ed25519, SHA-256).
  - `bus/` — device discovery; `Cap<BusDevice, _>` claim flow;
    match-table dispatcher.
  - `power/` — runtime-PM hooks for quiesce/resume; D-state.
  - `rcu/` — grace periods for unload safety.
  - `time/` — wall-clock for cert expiry checks.
  - `userspace/` — relocation engine (shared); IPC bridge
    (for user-mode hosting).

- **Provides to:** every concrete driver crate, the boot loader,
  the modload daemon, the system updater, the panic-recovery
  subsystem.

## 16. Stage assignment

- **Stage 3 (now):** §3 SDK boundary, §4 ABI versioning, §5.2
  module header, §6 manifest format, §7 loader lifecycle,
  §8 capability lifecycle, §9 match dispatcher, §13
  invariants. Static-only path: drivers are `staticlib`,
  manifest selects which to link.
- **Stage 4:** §5 full module artifact format including
  signing, §7 dynamic load path, §10 dependency graph,
  §11 distribution.
- **Stage 5+:** §12 user-mode driver hosting, §11 hot-plug
  modload daemon, VM-isolated drivers.

The Stage 3 deliverable is enough to ship hundreds of
in-tree drivers; Stage 4 unlocks third-party / out-of-tree;
Stage 5 unlocks user-mode hosting. Each stage is independently
useful; each commits to the SDK boundary, which is the
load-bearing decision.

## 17. Resolved decisions

These are the policy decisions that round out the spec — each
one was an open question in the v0.1 outline; the resolution is
now the contract.

### 17.1 Symbol versioning: trampolines, not in-function dispatch

**Decision:** versioned symbols are real distinct ELF exports
named via the GNU `.symver` directive (or its
`#[link_name = "alloc_coherent@v1"]` Rust analogue), one ELF
symbol per `(name, version)` pair. The kernel's module symbol
table publishes each as a separate entry. Drivers' relocations
resolve against the specific version they imported, with no
runtime dispatch overhead.

When two versions share an implementation (the new version is
purely an additive parameter that defaults to the old behaviour),
both symbols point at the same function body via aliasing — no
duplication, but they remain independently resolvable so the
kernel can later separate them.

**Rationale:** matches Linux's `EXPORT_SYMBOL_VERSION` /
`MODVERSIONS` model, which has worked across decades of kernel
churn. Inline-dispatch (single function with a version arg)
saves a few kilobytes of `.text` but loses native-debugger
backtrace clarity, breaks single-stepping into a specific
version, and makes the kernel ABI surface invisible to standard
ELF tooling. The cost of a few extra symbol-table entries per
SDK call is irrelevant at hundreds-of-drivers scale.

**Builds:** the SDK build (driven by `sdk.toml`) emits an
`asm` shim file with one `.symver` line per `(symbol, version)`
that the kernel `narf-frame` link picks up. CI verifies every
entry in `sdk.toml` has a matching shim and every shim has a
matching entry.

### 17.2 Per-instance capability quota

**Decision:** each driver instance receives a `Cap<Quota,
Spend>` at BIND time (§7.2 step 6). The quota descriptor is a
hard-bounded multidimensional budget:

```rust
pub struct Quota {
    pub max_dma_bytes:        u64,    // sum of live DmaBuffer extents
    pub max_dma_buffers:      u32,    // distinct DmaBuffer caps
    pub max_irq_vectors:      u8,     // distinct IrqVector caps
    pub max_msix_entries:     u16,    // sum of MsiXTable entries
    pub max_kernel_vm_kb:     u32,    // module text + data + dynamic alloc
    pub max_outstanding_ipc:  u32,    // in-flight Narf-Ring messages
}
```

Every cap-minting SDK call (`alloc_coherent`,
`request_irq_vector`, etc.) charges the quota; exhaustion
returns `Err(QuotaExceeded)` deterministically. No silent
backpressure.

**Defaults** are set per `host` mode (kernel-mode drivers get
larger budgets than user-mode-domain drivers because they share
the kernel address space and can't be killed cheaply). Each
driver's manifest may **request** a higher budget in
`driver.toml`:

```toml
[driver.quota_request]
max_dma_bytes = "16 MiB"
max_irq_vectors = 4
```

The loader compares the request against the **cert allowlist**
(§5.3): vendor certs ship with a max-quota tuple; requests that
exceed the cert's authorisation reject at load. In-tree
drivers' build-time CA cert is permissive; third-party certs
can be more restrictive.

### 17.3 Cross-driver IPC wire format

**Decision:** services declared via `provides` carry a
**three-tuple identity**: `(service_id: Uuid, sdk_minor: u16,
wire_version: u16)`. The wire version is independent of both
the SDK version and the driver-crate version — it tracks the
on-the-wire CBOR schema for the service's IPC.

`depends_on` consumers declare a **range**:

```toml
depends_on = [
    { service = "block-backend", wire_min = 1, wire_max = 3 },
]
```

Loader matches against providers whose `wire_version` is in
range; multiple compatible providers are picked by SDK-minor
freshness.

**Wire format itself** is CBOR over Narf-Rings (CBOR is already
used in `.narfmod` headers, so the encoder/decoder is shared
infrastructure — no new format implementation). Each service's
schema is published in `services/<service-id>/schema.cddl`
alongside its driver crate, version-locked.

Old wire versions stay supported by the provider indefinitely,
exactly like SDK `@v0` symbols. A provider may drop a wire
version only after a 2-minor-cycle deprecation window
(announced in `sdk.toml` deprecation entries).

### 17.4 Restart policy

**Decision:** exponential backoff with a hard ceiling, per
**instance** (not per module — different devices' driver
instances have independent failure histories).

```rust
pub struct RestartPolicy {
    pub strategy:    RestartStrategy,    // None | OneShot | Exponential
    pub initial_ms:  u32,                // first-retry delay
    pub cap_ms:      u32,                // upper bound on retry delay
    pub max_failures: u8,                // before transitioning to Failed-permanent
    pub window_secs: u32,                // sliding window for failure counting
}
```

**Defaults** when manifest sets `on_panic = "auto_restart"`:

```toml
restart = {
    strategy = "Exponential",
    initial_ms = 100,
    cap_ms = 3200,         # 100, 200, 400, 800, 1600, 3200, 3200, ...
    max_failures = 8,
    window_secs = 1800,    # 30 minutes
}
```

After `max_failures` panics within `window_secs`, the instance
transitions to `Failed`-permanent. The kernel surfaces this via
a `BusEvent::DriverFailed { instance, reason }` event the
modload daemon can observe; manual intervention (signed reload
command from a privileged process holding `Cap<ModuleLoader,
Grant>`) clears the failure state.

**State machine** is per-instance and lives in the loader
(not in the driver — drivers can't scribble their own restart
counts). The post-mortem buffer (§7.4) is keyed by instance and
preserves the last `N` failure backtraces for inspection,
where `N` is configurable per-system (default 8).

### 17.5 Devicetree hot-plug

**Decision:** a uniform `Cap<DtOverlay, Apply>` surface that
parallels PCIe Native Hot Plug. Userspace (or a kernel-side
hook responding to a platform-specific notification — e.g.
ACPI _Lxx GPE on x86, GIC SPI on aarch64) submits a signed DT
overlay blob via the loader syscall; the kernel parses it,
validates against the live tree, applies the merge, and fires
`BusEvent::DeviceArrived` for each new node — same dispatcher
the static DT walker feeds.

**Removal** is the symmetric path: a `DtOverlay::Remove(NodeId)`
applies a subtree drop, fires `BusEvent::DeviceRemoved` for
each node in the dropped subtree, and the bus dispatcher
schedules the affected driver instances for unbind via the
§7.3 protocol.

**Validation** rejects overlays that (a) duplicate an existing
node's `phandle`, (b) reference compat strings outside the
overlay's own subtree, (c) declare reg/interrupts overlapping
with already-claimed devices. Overlay signature verification
uses the same cert chain as `.narfmod` modules — DT overlay
publishers are vendor-key-equivalent.

This makes DT hot-plug a sibling of PCIe hot-plug, not a
special case: the bus dispatcher's match table doesn't care
how a device arrived.

### 17.6 Module unload during in-flight syscall

**Decision:** two-phase unload protocol with a configurable
drain timeout.

**Phase 1 — drain.** When unload starts (§7.3 step 1
QUIESCING), the module's published service entries are flipped
to `Unloading`. New IPC calls to the module return
`Err(Unloading)` immediately. In-flight calls continue to
completion. A timer is armed for `drain_timeout_ms` (default
5000). Driver-side `Driver::quiesce()` runs in parallel — it
must not block on its own pending IPC, only on hardware state.

**Phase 2 — force.** When the timer fires, any remaining
in-flight calls have their per-call `Cap<IpcChannel,_>` revoked
synchronously. The blocked caller's syscall return path
observes `Err(Revoked)` and unwinds. The driver's RCU grace
period (§7.3 step 4) waits one full epoch after the last
revocation to ensure no in-flight handler is mid-execution.

**Configuration** is per-module in `driver.toml`:

```toml
[driver.unload]
drain_timeout_ms = 5000
on_drain_timeout = "force"   # | "abort_unload"
```

`abort_unload` returns the module to RUNNING state if drain
times out — useful for "I'm stuck and don't trust force-unload
to be safe" drivers. Default is `force` because the cap-check
machinery makes force-unload mechanically safe.

**Caller-visible contract:** a syscall hitting an unloading
module returns `Err(Unloading)` (drain phase) or
`Err(Revoked)` (force phase). Both are recoverable —
caller can retry, which will then pick up the replacement
module if any (§17.7).

### 17.7 Multi-version coexistence + live upgrade

**Decision:** modules are keyed by `(identity: Uuid,
sdk_version, driver_version)`; multiple registrations with the
same identity but different versions can coexist in the match
dispatcher.

**Match priority** when multiple versions could bind a new
device:

1. Most-specific match (vendor+device beats vendor+catchall).
2. Among equal specificity: newest `driver_version` wins.
3. Tie: registration order (earlier wins; deterministic).

**Live upgrade** flow:

1. Load `vNew` of the module via the §7 protocol. It
   registers alongside `vOld` in the match dispatcher.
2. New device arrivals bind to `vNew` (rule 2 above).
3. Existing `vOld` instances continue running their requests.
4. Operator (or auto-policy) issues
   `request_drain(identity, version=Old)`: dispatcher unbinds
   `vOld` from new matches, signals each `vOld` instance to
   `Driver::quiesce()` after its current request completes.
5. As each `vOld` instance completes its drain, the unload
   protocol (§7.3) reclaims its caps + module text. Note that
   `vOld`'s text stays mapped (RCU-pinned by live instances)
   until the last instance drops; `vNew`'s text is mapped
   independently from load time. The two coexist in kernel VM.
6. Once all `vOld` instances drained, `vOld` module fully
   unloads.

**Constraints:**

- The two versions' SDK majors must match (§4.2). Live upgrade
  across an SDK-major bump is impossible — it requires a
  reboot. This is the "you can't change ABI majors at runtime"
  contract, equivalent to Linux's "kernel binary is immutable
  once booted."
- Two versions sharing the same `provides` service must
  agree on at least one wire-version (§17.3). Otherwise the
  load-time wire-compat check rejects.
- Per-instance state (e.g. NVMe namespace metadata) does not
  migrate between versions — `vNew` instances re-discover
  state from the device. Drivers that need stateful migration
  must publish a `migration` entry in their manifest pointing
  at a per-version migration function; the loader runs it
  during the §17.7-step-4 quiesce. (Stage 5 work; not Stage
  3/4 critical path.)

This makes "deploy a fixed driver" a non-disruptive operation
for the running fleet at scale. The cost is carrying both
versions' module text in kernel VM during the upgrade window —
bounded by the `Quota` (§17.2) and reclaimed automatically
once drain completes.

---

With these resolutions, the spec is complete: there are no
"defer to later" decisions blocking the Stage 3 implementation.
Everything that touches the SDK boundary (which is the only
load-bearing decision in the whole spec) is fixed; everything
else can land as Stage 4/5 features without retroactive ABI
churn.

(Section preserved here as a record of the open-question
state; new genuinely-open issues would be added below.)

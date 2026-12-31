# narf-bluetooth — Bluetooth HCI core

Clean-room implementation of the Bluetooth Host Controller Interface
(HCI) packet layer + USB and H4 UART transport bindings.

## Sources (public only)

Protocol codecs are derived from the public standards below. Since NARF's
2026-05-20 relicense to GPL-2.0-or-later, the hardware-facing transport and
vendor-quirk paths also consult explicitly cited upstream Linux GPL sources.

### HCI

- **Bluetooth Core Specification, version 5.3** — Bluetooth SIG.
  Free download: <https://www.bluetooth.com/specifications/specs/core-specification-5-3/>
  - **Vol 4 Part E** — HCI Functional Specification. §5.4 (packet
    types), §7 (commands & events), §3 (general operation).
  - **Vol 4 Part B** — USB Transport Layer. §2.1 (endpoint mapping),
    §2.2 (packet-type indicator bytes).
  - **Vol 4 Part A** — UART Transport Layer (H4). §2 (packet-type
    indicator + body framing). Used by `h4`.
  - **Vol 4 Part D** — Three-Wire UART Transport Layer (H5). §3
    (4-byte link header + payload), §4 (SLIP escape), §5 (link
    establishment), §6 (CRC-CCITT). Used by `h5` (codec) and
    `h5_transport` (link-establishment state machine, sliding
    window, retransmission — `H5Transport: HciTransport` over a
    byte port; issue #1555).

### L2CAP

- **Bluetooth Core Specification, version 5.3, Vol 3 Part A** —
  Logical Link Control and Adaptation Protocol. §2.1 (CID
  assignments), §3.1 (B-frame layout), §4 (signalling commands),
  §6.6 (segmentation / reassembly).

### HID Profile (Classic BT, distinct from HOGP)

- **Bluetooth SIG, "Human Interface Device (HID) Profile
  Specification"**, Version 1.0, 22 May 2003.
  <https://www.bluetooth.com/specifications/specs/human-interface-device-profile-1-0/>
  - §5.2 — L2CAP fixed PSMs (Control 0x0011, Interrupt 0x0013).
  - §7.4 — HIDP transactions (HANDSHAKE, HID_CONTROL, GET/SET_REPORT,
    DATA, etc.).

### USB HCI transport

- **USB Class Definitions for Wireless Controllers**, v1.0,
  USB-IF, 2007. Class triple `0xE0 / 0x01 / 0x01`.
  <https://www.usb.org/document-library/usb-class-definitions-wireless-controllers-10>
- **Bluetooth Core 5.4 Vol 4 Part B** — endpoint roles + Setup
  packet shape for HCI Commands.

### ATT

- **Bluetooth Core Specification, version 5.3, Vol 3 Part F** —
  Attribute Protocol. §3.3 (PDU layout), §3.4 (opcodes), §3.4.1
  (error codes), §3.4.2 (Exchange MTU).

### GATT

- **Bluetooth Core Specification, version 5.3, Vol 3 Part G** —
  Generic Attribute Profile. §3 (Service / Characteristic /
  Descriptor model), §4.4 (discovery procedures), §3.3.1.1
  (Characteristic Properties bit definitions).
- **Bluetooth Assigned Numbers** — declaration UUIDs (0x2800
  Primary Service, 0x2803 Characteristic, 0x2902 CCC Descriptor)
  and well-known service UUIDs (0x180F Battery, 0x1812 HID, …).

### SMP

- **Bluetooth Core Specification, version 5.3, Vol 3 Part H** —
  Security Manager Protocol. §3.3 (PDU layout), §2.3.5 (LE Secure
  Connections pairing), §2.3.5.1 (pairing-method selection table 2.8),
  §2.3.5.5 (legacy pairing), §2.2.3 and §2.2.4 (its functions c1 and s1),
  §2.3.5.6 (pairing phase 2), §2.2.5 (AES-CMAC), §2.2.6 (f4 confirm
  values, table 2.1), §2.2.7 (f5 MacKey / LTK derivation), §2.2.8
  (f6 DHKey checks, table 2.2), §2.2.9 (g2), §3.6.1 (key
  distribution, Peripheral first), §3.6.4–§3.6.6 (distribution only
  on an encrypted link), §3.6.7 (Security Request), Appendix D (sample
  data pinning the f4/f5/f6 helpers byte-for-byte).

### HFP (Hands-Free Profile)

- **Hands-Free Profile, Version 1.8** — Bluetooth SIG. Public adopted
  profile. §4.2 (service-level connection establishment), §4.34 (BRSF
  feature bit table), §4.4 (CIND / CMER indicator negotiation),
  §4.6 (in-band ringtone), §4.13 (call list / CLCC), table 5.1 (HF +
  AG feature bit columns).
- **ITU-T Recommendation V.250** — public AT command syntax baseline
  (lexer + line termination + basic / extended formats).
- **3GPP TS 27.007** — public AT command set; HFP reuses CIND, CIEV,
  CHUP and the +CME ERROR response shape verbatim.

### AVDTP / A2DP

- **Audio/Video Distribution Transport Protocol Specification,
  Version 1.3** — Bluetooth SIG. Public adopted document.
  §8.4 (Signalling Message format), §8.5 (Signal Identifiers,
  table 8.4), §8.6 (Service Capabilities), §8.20.1 (SEP TSEP
  encoding), §8.20.6 (error codes table 8.27).
- **Advanced Audio Distribution Profile (A2DP), Version 1.4** —
  Bluetooth SIG. Public. §4.3 SBC media-codec capability layout
  (sampling-frequency / channel-mode / block-length / subbands /
  allocation-method bitmasks + 1-byte min/max bitpool).
- **Bluetooth Assigned Numbers** — AVDTP signalling PSM 0x0019,
  Audio/Video Distribution media-type and codec-type registry.

### RFCOMM

- **Bluetooth Core Specification 5.3, Vol 3 Part B (RFCOMM)** —
  Bluetooth SIG. §1 framing model, §2 multiplexer control, §5.1.1
  address byte, §5.1.2 control byte (SABM/UA/DM/DISC/UIH + P/F),
  §5.1.3 EA-coded length indicator, §5.1.4 FCS coverage, §5.4 DLCI
  ↔ server-channel mapping.
- **ETSI TS 07.10** — the underlying multiplexed-serial protocol that
  RFCOMM adapts. Public ETSI document; only the byte layout is
  consumed.

### BNEP / PAN

- **Bluetooth Network Encapsulation Protocol (BNEP) Specification,
  version 1.0** — Bluetooth SIG. Public. §2.4 packet types and header
  compression, §2.5 extension headers, §2.6–2.8 control packets (Setup
  Connection, Filter Net Type, Filter Multi Addr) and their response
  codes.
- **Personal Area Networking Profile, version 1.0** — Bluetooth SIG.
  PANU/NAP/GN service UUIDs (0x1115–0x1117).
- **Bluetooth Assigned Numbers** — BNEP PSM 0x000F.

### HOGP (HID over GATT)

- **HID over GATT Profile Specification, version 1.0** — Bluetooth SIG.
  Adopted profile; defines the HID Service (0x1812) shape: HID
  Information (0x2A4A), Report Map (0x2A4B), HID Control Point
  (0x2A4C), Report (0x2A4D) + Report Reference descriptor (0x2908),
  Protocol Mode (0x2A4E), Boot Keyboard Input/Output Report (0x2A22 /
  0x2A32), Boot Mouse Input Report (0x2A33).
- **HID Service Specification, version 1.0** — Bluetooth SIG.
  §3.1 HID Information field layout, §3.4 Protocol Mode values,
  §3.6 Control Point command bytes, §3.7.1 Report Reference fields.
- **USB-IF Device Class Definition for Human Interface Devices (HID),
  v1.11** — referenced for the boot-protocol report layouts (§B.1
  keyboard, §B.2 mouse) reused on BLE.

### GAP advertising data

- **Bluetooth Core Specification Supplement, Part A — Data Types
  Specification, Version 11** — Bluetooth SIG. Public adopted
  document. §1.3 (advertising data record format: length /
  AD type / payload).
- **Bluetooth Assigned Numbers — Generic Access Profile** —
  Bluetooth SIG. Public registry of AD type codes (Flags = 0x01,
  Service UUID lists 16/32/128 bit, Local Name, Tx Power,
  Manufacturer Specific Data = 0xFF, Service Data, Appearance,
  URI, …).

### Bluetooth Mesh

- **Bluetooth Mesh Profile Specification, Version 1.1** (Sep 2023)
  — Bluetooth SIG. Public adopted document. §3.4.2 Network PDU
  layout (IVI/NID + obfuscated CTL/TTL/SEQ/SRC + encrypted
  DST + Transport PDU). §3.5.2 Lower Transport: unsegmented
  vs segmented Access PDU (SegN/SegO/SeqZero/SZMIC packing).
  §3.7.3 Access-layer Opcode encoding (1 / 2 / 3-byte forms).
- **Bluetooth Mesh Model Specification, Version 1.1** —
  Bluetooth SIG. Public. §4.2.1.1 Composition Data Page 0
  layout (CID/PID/VID/CRPL/Features bitmap + per-element list).

### SDP (Service Discovery Protocol)

- **Bluetooth Core Specification 5.3, Vol 3 Part B (SDP)** —
  Bluetooth SIG. §3 service-record / attribute model, §4 PDU
  formats (PDU Header, ServiceSearchRequest, ServiceAttributeRequest,
  ServiceSearchAttributeRequest), §5.1 DataElement TLV encoding
  (Type Descriptor in high 5 bits, Size Index in low 3).
- **Bluetooth Assigned Numbers** — SDP Service-Class UUIDs and
  Universal Attribute IDs (ServiceClassIDList = 0x0001,
  ProtocolDescriptorList = 0x0004, BluetoothProfileDescriptorList
  = 0x0009, ServiceName = 0x0100). PSM = 0x0001.

### USB transport class

- **USB Class Definitions for Wireless Controllers, Revision 1.0** —
  USB-IF, August 2002.
  Class 0xE0 (Wireless Controller), Subclass 0x01 (RF Controller),
  Protocol 0x01 (Bluetooth Programming Interface).
- **Linux `drivers/bluetooth/btusb.c` and `btqca.c`** — GPL-2.0-only;
  endpoint binding, vendor-family identification, and firmware-name/protocol
  metadata. Consulted under NARF's GPL-2.0-or-later license.

## Public interface

Domain scoping (#4011 S4): the pump task is declared DRIVER_3.
Every access to a controller's core, by the task, a socket's syscall
or a management command, opens a `CoreScope`: the rights of DRIVER_3,
and a shared-allocation window. All of them grow and read the same
lists, so the core's memory is shared, and a payload that a socket
takes is handed over as it is. The registries of the crate
(controllers, transports, sessions, settings, radios, sysfs nodes, and
what `mgmt` keeps for the pump: advertising instances, the accept list,
out of band data, the class, discoverable's time, the link mode) are
`SharedRegistryLock`s, and `transport::register` and
`controller::register_ready_transport` assert that a transport is
shared memory. BNEP net delivery and unregister nest DRIVER_0; the
network stack opens its own window (`net/src/crossing.rs`). The
controller modules (`btintel_pcie`, `btusb`) declare
`target_domain: "input"` (DRIVER_3), so module DMA allocations —
labelled by the caller's current domain at the kabi gate — and the
built-in btintel-pcie coherent rings carry the DRIVER_3 label, not
DRIVER_0 ("net"); btusb allocates no DMA of its own and rides the
USB host controller's.

Controller drivers plug into the public `transport`, `controller` and `pm`
registries. USB Bluetooth lives in `narf-drivers-bluetooth-btusb`. Intel PCIe
Bluetooth lives in `narf-drivers-bluetooth-btintel-pcie` and can bind through
built-in initcalls or `btintel_pcie.ko`. Both PCIe builds share the controller's
DMA rings and firmware setup. The x86_64 `module-only` feature suppresses
built-in PCIe registrations so the module can own the function at boot.

The PCIe module registers its HCI transport after the operational firmware
starts. The Bluetooth host runs the mandatory command sequence in task context
and publishes a ready controller through the same sysfs, mgmt, and pump
registries as a built-in transport. The module uses the fixed BIOS DSBR query
and the firmware registry's owner-scoped blob API. HCI traffic is a bounded
copy of one command, event, ACL or SCO packet across the device ABI. The
transport is withdrawn before retiring the device context on remove or unload.

`btusb.ko` is the generic USB transport over the same export: it reads the
HCI interface's endpoints from the configuration descriptor, sends commands as
class requests on EP0 and ACL data on bulk-OUT, frames events and ACL data
from the interrupt-IN and bulk-IN transfers, and parks the host pump across
system sleep. It registers controllers that speak plain HCI. Ones that need
a vendor firmware download (Intel, Realtek, MediaTek, Qualcomm, Broadcom
patch RAM) are declined and stay with the built-in driver, and SCO is
refused with `-EOPNOTSUPP` because the USB export has no isochronous
transfers. The btusb crate's `module-only` feature keeps the built-in driver
from binding so the module receives USB Bluetooth interfaces.

`btusb_quirks::identify` includes the MT7922 USB alias `0e8d:0616`.
Selecting the MediaTek family requires USB setup to verify runtime chip/ROM
identity and complete firmware/protocol enable before generic HCI commands.

- `controller::bring_up_all(cap)` runs the mandatory synchronous HCI sequence
  for transports registered before the Stage::Late bring-up initcall.
- `h5_transport::H5Transport` implements `HciTransport` over a
  `transport::BytePort`: SYNC / CONFIG link establishment (Vol 4
  Part D §5), sequence numbers + sliding window + retransmission
  (§6, §12 timing). `H5Transport::from_uart_info` rebuilds the
  byte-port handle from a serial registry entry, dispatching on the
  entry's `UartFamily` (PL011 entries get a `Pl011BytePort`, 8250
  entries a `Uart8250BytePort`); `bind_named(name)` establishes the
  link and registers the transport for `bring_up_all`. Boot bind is
  opt-in only: the Stage::Late `bluetooth-h5-boot` initcall binds
  `bt-h5=<uart-name>` (absent, bare, or empty binds nothing) and
  runs before `bluetooth-bringup`. The QEMU virt PL011 is published
  in the serial registry as `PL011-0` so H5 works on ARM boards; a
  PL011 data tty is still a follow-up. H4 landed with its own
  `H4BytePort` trait (#1557); H4 should adopt the shared `BytePort`
  trait and the two transports should share one 8250 adapter.
- `h4_transport::H4Transport` — `HciTransport` over a UART byte port
  (`H4BytePort`: `write_byte` / `read_byte`, implemented for the
  8250/16550 `Uart8250` in `narf-drivers-serial`). H4 framing is the
  existing `h4` codec (Vol 4 Part A §2); the transport demultiplexes
  the single RX byte stream into event / ACL / SCO / ISO queues.
  Intel PCIe (built-in and module) carries type 5 separately from SCO,
  rejecting malformed ISO lengths and dropping the newest packet when
  its 64-entry ISO queue is full.
  H4 and H5 carry ISO separately from SCO. H4 preserves the timestamp
  flag in the handle word; H5 uses its reliable window. Each transport
  stages at most 64 ISO packets, dropping the oldest on overflow.
  The pump fans out type 0x05 to raw HCI sockets in a separate bounded
  queue behind events. This does not implement LE Audio profiles or LC3.
  `h4_transport::bind_uart(name, baud)` looks a port up in the serial
  registry, programs it, and registers the transport, so the Stage::Late
  `bluetooth-bringup` initcall picks it up via `bring_up_all`. Binding
  the console port (`COM1`) is refused. Without `bt-h4=`, the serdev
  drivers of `serdev_driver` bind the UART that the Devicetree or ACPI
  puts a Bluetooth chip behind (`drivers/specification/spec.md` §3.7);
  no other UART is ever bound by itself.
- `nitrous_bcm4389` (issue #5739) is the panther BCM4389 Bluetooth
  seam model: `goog,nitrous` classifies as `NeedsSequencing`, never
  plain H4 (discovery's `-bt`/`bluetooth` rule refuses it today, and
  blind binding would emit HCI into a powered-off, unpatched
  controller). DT admission requires the shutdown/device-wakeup/
  host-wakeup GPIOs; the bring-up state machine refuses HCI-ready
  until power sequencing, the patchram name gate (names-only, never
  guessed, no blobs), BD-address source declaration, and BT-UART
  confirmation have all passed — the `serial_18` APM-UART identity
  is labelled inference until silicon confirms it. SCO is refused
  typed (`Unrouted`) until AoC routing exists. Exynos UART driver,
  GPIO binding, patchram download, and silicon validation are the
  wiring/silicon remainder; bind behaviour is unchanged.
- `controller::register_ready_transport(transport, info)` adopts a controller
  whose late-discovered driver completed that same sequence on a native async
  transport path. Registration is idempotent by transport identity and returns
  the stable `hci<N>` ordinal.
- Detach composition (issue #890): `controller::unregister_controller(index)`
  tears a controller down in full — tombstone the registry slot first
  (the linearization point: from there the controller is invisible to
  every live-only lookup, so an event arriving mid-teardown cannot
  resurrect it), stop + remove the pump (`pump::stop_pump` /
  `pump::remove_pump`, dropping the core with its connection table),
  unregister the transport (`transport::unregister`, by pointer
  identity, so a later `bring_up_all` cannot re-bring-up the dead
  transport), remove the sysfs node
  (`sysfs_bridge::unregister_hci_controller`), answer the mgmt commands
  that still wait with INVALID_INDEX and forget the settings and keys
  (`mgmt::forget_settings`), and publish mgmt
  `INDEX_REMOVED` last. Idempotent: a second detach returns `false`.
  Ordinals are index-stable — detaching never shifts a live
  controller's ordinal; a later registration reuses the first
  tombstoned slot. `controller::controller_count()` counts live
  controllers only; `controller::is_live` / `get_live` /
  `live_indices` are the live-only views mgmt (`READ_INDEX_LIST`
  lists live ordinals), hci_sock, and the pump use, so a detached
  ordinal disappears instead of shifting later ones.
- `sysfs_bridge::register_hci_controller(index, info, connections)` publishes
  a ready controller under `/sys/class/bluetooth/hci<N>` and records its
  kobject for the pump's connection mirroring. `sysfs_bridge::add_connection`
  / `remove_connection` add/drop the `hci<N>:<handle>` per-connection child
  (Linux `hci_conn_add_sysfs` / `hci_conn_del_sysfs`, child name `%s:%d`);
  the index-keyed `add_connection_for` / `remove_connection_for` helpers
  are the pump's entry points and no-op when nothing is published at that
  ordinal.
- debugfs (`debugfs`, Linux `hci_debugfs_create_common`): the
  `bluetooth-sysfs` initcall creates `/sys/kernel/debug/bluetooth/`, whose
  refresh hook keeps one `hci<N>/` per live ordinal (a detached one is
  removed) with `manufacturer`, `hci_version` and `hci_revision` (0444,
  `%llu`, from `ControllerInfo`), `hardware_error` (the last Hardware Error
  event's code, recorded by the pump), `device_id`, `device_list`,
  `blacklist`, `uuids` (unset / empty: mgmt has no command that fills
  them), `blocked_keys`, `remote_oob`, `use_debug_keys`, `sc_only_mode`,
  `dev_class`, `identity`, `random_address`, `static_address` and
  `identity_resolving_keys` in `hci_debugfs.c`'s formats, from
  `ControllerInfo` and `mgmt::debug_state(index)`, and the tunable
  `rpa_timeout` (0644, 30 to 86400 seconds), `force_no_mitm` (0644: pairings
  that this side asks for leave out the MITM bit; EALREADY for the value it has), `min_key_size` and
  `max_key_size` (0644, the bounds of the LE key size that the next pairing
  agrees to, 7 to 16 octets) and, for a controller known to lack Secure
  Connections on BR/EDR, `force_bredr_smp` (0644: the SMP channel of a BR/EDR
  link is there without them). `features`, key stores
  without the fields Linux prints, and every other tunable are not
  created: the bring-up reads no feature pages and the pump's other
  parameters are fixed.
- `pump` — the HCI event/ACL driver task. `pump::notify_controller_ready(index)`
  (called by both registration paths above) registers a per-controller
  `PumpCore`; `pump::enable_spawning()` (Stage::Late `bluetooth-pump`
  initcall) starts a stackful pump task per controller. `pump::pump_once(index)`
  is the fixture-drivable step: events are dispatched (connection tracking,
  LTK-request answering from the in-progress AuthComplete session or
  the bond store, else negative reply, flow control) and fanned out to the raw-HCI socket
  queue (`hci_sock::drain_event` reads it once a pump is active), ACL frames
  are reassembled per connection and routed by CID — ATT to the
  per-controller `GattServer`, SMP to a per-connection SMP session
  (`smp::Responder` for a Pairing Request, from either end of the link,
  `smp::Initiator` when the peer of a Central link sends a Security
  Request that no bond answers or the application calls
  `pump::smp_initiate_pairing`; other PDUs start nothing, and SMP is
  served on LE links only) driven by the production
  `pump::NarfSmpCrypto` (narf-crypto P-256 /
  AES-CMAC / hardware RNG), signalling channels answered per §L2CAP.
  Connection tracking also mirrors into sysfs: connect gains the
  `hci<N>:<handle>` child, disconnect removes it (issue #891).
  `pump::stop_pump(index)` quiesces a controller's task ahead of detach;
  `pump::remove_pump(index)` drops the pump slot outright (the detach
  half — see the detach-composition bullet above).
  GAP central initiation (issue #1312): `pump::central_start_scan(index,
  params)` issues LE Set Scan Parameters (§7.8.10) with LE Set Scan
  Enable(1) (§7.8.11) following on the parameters' Command Complete;
  LE Advertising Reports received while scanning feed the
  `gap::Central` peer table (`pump::central_peers`); `pump::central_connect`
  disables the scan first and issues LE Create Connection (§7.8.12) on
  the disable completion (or directly from Idle), and LE Connection
  Complete lands the connection like any other pump connection.
  `pump::central_phase` exposes the initiator phase. GAP extended
  advertising / scanning (issue #823): `pump::ext_central_start_scan(index,
  params)` issues LE Set Extended Scan Parameters (§7.8.64) with LE
  Set Extended Scan Enable(1) (§7.8.65) following on completion; LE
  Extended Advertising Reports (§7.7.65.13) received while scanning
  feed the `gap::ExtendedScanner` peer table (`pump::ext_central_peers`)
  with fragment reassembly per (address, SID), and LE Scan Timeout
  (§7.7.65.17) ends the scan on its own. `pump::ext_adv_start(index,
  params, data, scan_response)` drives one advertising set through
  Set Extended Advertising Parameters (§7.8.53) → Set Extended
  Advertising Data (§7.8.54) → optional Set Extended Scan Response
  Data (§7.8.55) → Set Extended Advertising Enable(1) (§7.8.56),
  each step only on the previous step's Command Complete; the
  controller-selected Tx power lands on the set
  (`pump::ext_adv_selected_tx_power`), LE Advertising Set Terminated
  (§7.7.65.18) and LE Scan Request Received (§7.7.65.19) land on the
  set's host-side state, and `pump::ext_adv_stop` disables a set.
  `gap::supports_extended_advertising` is the §7.8.3 bit-12 capability
  gate (LE Read Local Supported Features, octet 1 bit 4) the host must
  check before issuing extended commands. Out of scope here: periodic
  advertising (§7.8.61..63) and LE Extended Create Connection (§7.8.66)
  — follow-ups to #823 — and any mgmt/userspace trigger for these
  calls (future lane).
  Pairing initiation (issue #888, MITM methods #818) is
  `pump::smp_initiate_pairing` (LE initiator + bond store, IO
  capability from mgmt); host-initiated disconnect is
  `pump::disconnect` (issue #1527: HCI_Disconnect by handle, reason
  0x13, resolved by the Disconnection Complete event).
- `mgmt` — the Linux Bluetooth Management API
  (`HCI_CHANNEL_CONTROL`, issue #815). `mgmt::handle_from(command, trusted, from)`
  serves the sockets (`mgmt::handle` is the trusted form): a socket that was
  not bound with `CAP_NET_ADMIN` gets the read-only commands Linux marks
  `HCI_MGMT_UNTRUSTED` and PERMISSION_DENIED for the others, READ_COMMANDS
  lists what that socket may use, and the socket layer queues to it only the
  events of `narf_filesystem::bluetooth::mgmt_event_untrusted`. A command that
  Linux ends with an errno instead of a reply, ADD_DEVICE for a BR/EDR device
  that is there already (EEXIST), fails the write(). The socket
  `from` reads of what it has changed in the answer to its command; the event
  goes to the others (`MgmtAudience::AllBut`, Linux `skip_sk`). The late end of
  a command, as of PAIR_DEVICE or DISCONNECT, goes to its socket alone.
  BLOCK_DEVICE and UNBLOCK_DEVICE are told of with DEVICE_BLOCKED (0x0014) and
  DEVICE_UNBLOCKED (0x0015); a link to the peer that is up stays. Set-mode ops issue real
  HCI through the controller transport and record the setting
  only once the controller accepts it: power on/off (HCI_Reset +
  event mask + identity refresh + re-apply of every recorded
  HCI-backed setting), discoverable/connectable
  (HCI_Write_Scan_Enable, with the Linux couplings —
  discoverable-on while connectable-off is REJECTED,
  connectable-off also switches discoverable off; discoverable has a time
  limit and a limited mode, see below),
  fast-connectable (Write_Page_Scan_Type), link-security
  (Write_Authentication_Enable), SSP (Write_Simple_Pairing_Mode),
  LE (Write_LE_Host_Support), secure-conn
  (Write_Secure_Connections_Host_Support, for a controller that does them on
  BR/EDR; it is REJECTED there while Simple Pairing is off; 0x02 is Secure
  Connections Only mode, in which no other pairing is made), bondable (host policy, no HCI command exists).
  While unpowered a setting is recorded and applied on the next
  power-on (the Linux model); power-on re-writes a userspace-set
  name/class and otherwise re-reads the controller's. READ_INFO
  reports the real dev_class / local name / short name (the
  bring-up reads them from the controller; the short name stays
  empty until SET_LOCAL_NAME sets one, of which the other sockets are told
  with LOCAL_NAME_CHANGED at once, powered or not). START_DISCOVERY,
  START_LIMITED_DISCOVERY, START_SERVICE_DISCOVERY and STOP_DISCOVERY
  (`pump_discovery.rs`) take the types Linux takes: 0x06 (LE), an active
  scan of 10.24 s; 0x01 (BR/EDR), an inquiry of 10.24 s; 0x07
  (interleaved), 5.12 s of the first and then 5.12 s of the second.
  Everything else is INVALID_PARAMS, and every refusal echoes the type.
  After an inquiry the devices are asked for their names that CONFIRM_NAME
  says userspace does not know, and then the discovery ends by itself with
  DISCOVERING 0. A connect or pairing over BR/EDR meanwhile cancels the
  inquiry, which ends the discovery, and pages when the cancel has completed
  (no Inquiry Complete follows one, §7.1.2). A reset ends a discovery, an
  inquiry and a page. An advertisement and its scan response are one
  DEVICE_FOUND. A service discovery reports only devices that have the RSSI
  asked for and name one of the UUIDs. SET_SCAN_PARAMS stores the
  parameters of the passive scan (HCI §7.8.10 bounds).
  GET_DEVICE_FLAGS and SET_DEVICE_FLAGS keep per LE peer whether a
  controller that resolves private addresses does so for it, and whether in
  device privacy mode. PAIR_DEVICE (LE, a peer without a link is called first,
  per-pairing IO capability — any of the five §3.5.1 values, so
  MITM methods are reachable) is answered when it has ended: Command
  Complete with SUCCESS, AUTH_FAILED, DISCONNECTED, CANCELLED,
  NOT_POWERED or the reason that the call failed for;
  CANCEL_PAIR_DEVICE (issue #1528)
  completes the pending PAIR_DEVICE with CANCELLED, ends the pairing
  (Pairing Failed, Unspecified Reason, Vol 3 Part H §3.5.5), forgets the keys
  of the peer and ends the link or the page that was made for the pairing
  alone; a cancel with no pending pairing for that peer is INVALID_PARAMS.
  SET_IO_CAPABILITY stores the
  controller-wide IO capability used by responder pairings and
  Security-Request-triggered initiations. Every Just Works pairing
  waits for the user, whoever asked for it, PAIR_DEVICE included:
  USER_CONFIRM_REQUEST with `confirm_hint` 1 and the g2 value. A peer that
  wants to bond is refused (Pairing Not Supported) until SET_BONDABLE.
  Every long term key a pairing makes is reported with NEW_LONG_TERM_KEY
  (0x000a) in the entry LOAD_LONG_TERM_KEYS takes back (types 0x00 and 0x01
  for the keys of legacy pairing, one event for each side's), after the
  peer's identity, if it handed out a valid one, with NEW_IRK (0x0018)
  in the entry LOAD_IRKS takes, and the signing keys of both sides
  with NEW_CSRK (0x0019). `store_hint` is 0 in all of them when the two sides
  did not bond, and for a key under a private address. A failed LE pairing is
  an AUTH_FAILED. A link is
  reported with DEVICE_CONNECTED (0x000b), carrying what the peer
  advertised if this side called it over LE after having seen that, or the
  name and class of a BR/EDR peer as far as they are known then, and with
  DEVICE_DISCONNECTED (0x000c) when it goes. A connect that fails is a
  CONNECT_FAILED (0x000d), unless it was called off over LE. The MITM user
  flows run through mgmt: USER_CONFIRM_REQUEST / USER_PASSKEY_REQUEST /
  PASSKEY_NOTIFY events and USER_CONFIRM_REPLY / NEG_REPLY,
  USER_PASSKEY_REPLY / NEG_REPLY commands; ADD/REMOVE_REMOTE_OOB_DATA
  (`mgmt_oob.rs`) hold what peers have handed out over another channel: for LE
  the P-256 pair (71-byte form, P-192 fields zero), for BR/EDR also or only the
  P-192 pair, with which the IO Capability Request Reply and the Remote OOB
  Data Request are answered. PIN_CODE_REPLY / NEG_REPLY are recognised
  and refused as NOT_SUPPORTED (BR/EDR-only, no legacy pairing
  backend). READ_LOCAL_OOB_DATA has the controller make the data for BR/EDR.
  READ_LOCAL_OOB_EXT_DATA gives the same as EIR records, or for LE those of
  address, role, flags and, with Secure Connections, a fresh hash and
  randomizer. A peer that says in the feature exchange that it has them pairs
  with the key pair that they are about, until the next are read or the
  controller is powered off (`smp::LocalOob`). The sockets that have read such
  data before are told of new with LOCAL_OOB_DATA_UPDATED (0x0026). DISCONNECT (issue #1527, powered-only) is async
  like PAIR_DEVICE — no immediate reply, Command Complete echoing
  the address when the link has ended. A controller that refuses the HCI
  command does not keep the link: the host is done with it (Linux
  `hci_abort_conn_sync`). A peer without a link is DISCONNECTED, and so is a
  second DISCONNECT once the first has ended the link. UNPAIR_DEVICE
  forgets a peer's link key (BR/EDR), or its bond and IRK (LE,
  `pump::unpair`), ends an LE pairing with it that is under way
  (its PAIR_DEVICE completes AUTH_FAILED), stops auto-connecting
  to it, and with disconnect=1 then disconnects it; a peer with
  neither key nor pairing is NOT_PAIRED and stays connected. The parameters of
  a linked peer go when the link ends, unless PAIR_DEVICE has paired with it
  again.
  On a controller without advertising sets (see below)
  SET_ADVERTISING drives the legacy advertising HCI sequence
  (Set Advertising Parameters / Data / Scan Response Data /
  Advertise Enable; mode 0x02 connectable, 0x01 non-connectable
  with a fresh non-resolvable random address when connectable
  is off) and is re-applied on power-on; an advertisement that is
  on the air stops before it changes. The ADVERTISING setting is
  that of SET_ADVERTISING alone. The instances of ADD_ADVERTISING,
  or of ADD_EXT_ADV_PARAMS and ADD_EXT_ADV_DATA
  (`mgmt_instances.rs`), up to five, are on the air by turns while
  SET_ADVERTISING is off, each for its duration (2 s if it has
  none), and one with a timeout goes with an ADVERTISING_REMOVED
  when that is used up. The managed Flags, TX Power, Appearance and
  Local Name records are added for them, and READ_ADV_FEATURES /
  GET_ADV_SIZE_INFO say what is supported (31-byte payloads, or
  251 with sets) with
  the kernel's `tlv_data_max_len` size math.
  The Class of Device is the one that SET_DEV_CLASS gave, or 0 without that,
  and is written at the power-on where the controller has another. While the
  controller is off it is 0, of which a power-off tells
  (`mgmt_class.rs`, Linux `hci_update_class_sync`, `__mgmt_power_off`).
  READ_EXT_INFO has Linux's layout, and a socket that has used it gets
  EXT_INFO_CHANGED for a new class, name or appearance in place of the
  events for each (`mgmt_ext_info.rs`).
  SET_APPEARANCE records
  the appearance, which the next scan response carries; an instance on the air
  that shows it, or a new name, makes way for the next one, and SET_ADVERTISING
  shows a new name at once (`adv_expire_sync`, `set_name_sync`). All this and
  SET_CONNECTABLE, SET_DISCOVERABLE and SET_BONDABLE reach the air during a
  discovery as well, under the random address that the scan holds until its end
  (`hci_update_random_address_sync`).
  SET_BREDR toggles the
  BR/EDR bit with the Linux couplings (unpowered disable also
  clears discoverable/SSP/link-security/fast-connectable,
  powered disable is REJECTED, powered re-enable is REJECTED
  while a static address is set or secure-connections is on).
  SET_STATIC_ADDRESS records a static-random identity address
  (powered is REJECTED, non-ANY needs the static bits) and
  SET_PRIVACY records mode + local IRK (powered is REJECTED);
  power-on programs the random address — an RPA when privacy is
  on, else the static address — and, in a controller with address
  resolution (LE feature LL Privacy), puts this side's own identity and
  key into the resolving list; the peers follow when they are scanned for.
  LOAD_LONG_TERM_KEYS replaces all bonds with the
  accepted LTKs (invalid entries, keys of more than 16 bytes, the debug
  key type and blocked keys skipped; of a shorter key the rest goes to the
  controller as zeroes); LOAD_IRKS replaces the peers' IRKs (one invalid
  entry fails the whole command, blocked keys are skipped) and
  mirrors them into existing bonds. SET_BLOCKED_KEYS replaces the
  list of link keys, LTKs and IRKs that are not to be used,
  whether they are loaded, held already or handed out in a
  pairing. LOAD_LINK_KEYS replaces the link keys (debug
  combination and blocked keys and entries with no BR/EDR address or no
  defined type skipped) and says whether debug keys are kept.
  SET_DEBUG_KEYS (0x002e) says so too, which READ_INFO and NEW_SETTINGS
  show as setting bit 12, and with 0x02 has this side pair with the debug
  key pair of the specification itself: in SMP, and in the controller by
  Write Simple Pairing Debug Mode (Vol 4 Part E §7.6.4) while it is powered
  and does Simple Pairing. A key from a pairing in which either side used
  that pair is a debug key: reported as one (LTK type 0x04; link key type
  0x03, not to be stored), and dropped when the pairing ends unless debug
  keys are kept. A kept LTK is in no sealed image, and a kept link key goes
  with its link.
  Known limits: mgmt issues its HCI synchronously, so while the
  pump task is draining the same transport a completion can be
  consumed by the pump instead (a single command path via the
  pump/CmdQueue is the follow-up); power-off does not drop live pump connections.
  GATT client (issue #1313): `pump::gatt_client_discover_services` /
  `discover_characteristics` / `discover_descriptors` / `read` /
  `write` / `subscribe` issue ATT requests over a central-role
  connection's outbound ACL path, and `pump::gatt_client_services` /
  `characteristics` / `descriptors` / `subscribed` / `last_read` /
  `last_error` / `take_notifications` expose the discovered state.
  Inbound ATT on a central-role connection is demultiplexed to the
  per-connection `gatt_client::Client` (never to the GATT server);
  ATT lock-step holds one outstanding request per connection, and
  discovery loops from the last returned handle until the range end
  or an Attribute Not Found terminator. Out of scope here: MTU
  exchange (default ATT MTU 23 governs), Read Blob / long reads,
  Prepare / Execute writes, and ATT over BR/EDR.
  HOGP wiring (issue #1314): the pump's GATT server mounts the HID
  service (0x1812) as a boot keyboard on every controller —
  `services::mount_hid_service` publishes HID Information
  (bcdHID 1.11, country 0, NORMALLY_CONNECTABLE only, no remote
  wake claim), the HID 1.11 Appendix B.1 boot keyboard Report Map,
  HID Control Point, Protocol Mode (default Report), and boot
  keyboard input/output characteristics — always-mounted like
  GAP/GATT/DIS/Battery, but mount alone does not advertise, and
  the server cannot emit notifications yet, so a central can read
  the map and flip Protocol Mode but receives no input reports
  from this mount. The central half is `hogp_client::HogpClient`,
  built by `pump::hogp_attach` from GATT discovery records:
  `pump::hogp_note_last_read` feeds HID Information / Report Map /
  Report Reference reads, `pump::hogp_protocol_mode_write` (+
  `hogp_note_boot_mode`) selects boot protocol when Protocol Mode
  exists, `pump::hogp_subscribe_targets` yields the CCCD targets
  (NOTIFY wins over INDICATE), and `pump::hogp_route_drained`
  drains the client notification queue into the `narf_input`
  global rings — boot keyboard reports diffed (modifier byte, then
  six-keycode array, rollover suppressed, usages 0x00–0x03 and
  0xE0–0xE7 filtered) via `push_key`, boot mouse reports via
  PointerEvent + ButtonEvent. Report-protocol input Reports are
  staged undecoded (`pump::hogp_take_undecoded`); the Report Map is
  not parsed, evdev DeviceNode registration is not done, and HID
  Control Point / boot output reports are not driven — all
  follow-up.
  AF_BLUETOOTH channel sockets (issue #814): the server side of
  L2CAP/RFCOMM sockets is wired to the pump's existing channel
  servers through the filesystem broker
  (`narf_filesystem::bluetooth`, installed by the `bluetooth-mgmt`
  initcall). `pump::register_listener` / `update_listener` /
  `unregister_listener` take a `BtListener`: an LE or BR/EDR PSM
  served by a Generic staging server, or an RFCOMM server channel,
  with the socket's `BT_SECURITY_*` level and its `listen` backlog
  (`register_psm` / `unregister_psm` are the same at level LOW
  without a backlog limit). Service PSMs (SDP 0x0001, RFCOMM 0x0003)
  and a number that already has a listener refuse with InUse. They
  work also while a pump step has the core. A channel is refused (No
  Resources, or DM for a DLC) once more than `backlog` wait for
  `accept`, as Linux's `sk_acceptq_is_full`, and a SABM for a server
  channel nobody listens on is answered DM.
  Link security (Linux `hci_conn_security`, `l2cap_security_cfm`,
  `rfcomm_check_security`): SDP is open to any BR/EDR link; every
  other BR/EDR service needs encryption with a key of at least 7
  bytes, read with Read Encryption Key Size (Vol 4 Part E §7.5.7)
  after each Encryption Change. A Command Status that refuses an
  authentication or encryption command fails the link the command was
  sent for, and no other; an HCI_Reset leaves none of them waiting. LOW asks nothing of an LE link;
  MEDIUM asks for encryption, HIGH for a key from an authenticated
  pairing, FIPS also for P-256 and 16 bytes. A BR/EDR debug
  key gives the link what programs have asked of it, LOW when none has
  (Linux `conn_set_key`).
  A BR/EDR Connection Request that names this controller's own address is
  rejected (Unacceptable BD_ADDR), and an all-zero link key is neither kept
  nor reported: the link ends (reason 0x05), as soon as it is up if the key
  came before (Linux `hci_conn_request_evt`, `hci_link_key_notify_evt`).
  A BR/EDR request that
  comes before a paired link is encrypted, or before its key length
  is known, is answered Pending (a SABM waits unanswered) while the
  link is authenticated and encrypted, then accepted or refused with
  Security Block; without a stored key it is refused at once. Each
  new peer's LMP features are read after Connection Complete (§7.1.21,
  §7.1.22), and opens wait until they are there: where either end does
  no Secure Simple Pairing (before Bluetooth 2.1), LOW asks nothing of
  the link, and MEDIUM pairs also with a peer that has no key; a peer
  whose stored key is from Simple Pairing counts as doing it whatever
  its features say. A link whose two ends do Simple Pairing is dropped
  (reason 0x05) when its encryption stops (Linux
  `hci_conn_check_link_mode`). On any other, MEDIUM channels stay open
  for 5 s after encryption stops (Linux `L2CAP_ENC_TIMEOUT`) or comes
  back with a key of fewer than 7 bytes, and a MEDIUM DLC sends nothing
  meanwhile; opens at MEDIUM or more that the peer has not answered are
  refused. Channels count with the level the link had. `pump::secure_channel` gives a
  connected L2CAP channel another level and, when asked, has the link
  authenticated or paired again for it; until the link has it,
  `pump::sends_wait` is true and sends report Busy.
  `pump::channel_security` reports a channel's level. A `connect` that
  asks for more while it is under way gets its channel once the link has
  that. While this host does not bond, a pairing by PIN or Simple Pairing
  goes on only where a program here asked for it. An LE pairing whose
  peer leaves a PDU of ours unanswered for 30 s (Linux `SMP_TIMEOUT`)
  and an encryption that fails cost the link (reason 0x05). LE
  requests are refused with Insufficient Encryption or Insufficient
  Authentication. When encryption stops, HIGH and FIPS channels are
  closed. `pump::link_state` reports a link's level, key length and
  whether it is there at all.
  `pump::take_pending_channel` / `pending_channel` claim/peek the
  oldest unclaimed peer-opened channel for a listener's PSM;
  `pump::send_channel` sends one SDU (LE CoC: K-frame segmentation
  against the peer's MPS and credit budget, all-or-nothing;
  BR/EDR generic: one B-frame) and `pump::drain_channel_rx` /
  `channel_rx_pending` drain/peek staged inbound SDUs;
  `pump::disconnect_channel` removes the channel and sends the
  peer a Disconnection Request. RFCOMM: `pump::take_pending_rfcomm`
  / `pending_rfcomm` claim/peek the oldest unclaimed DLC for a
  server channel (DLCI `2*channel+1` per TS 07.10 §5.4, matched
  leniently on the direction bit), `pump::send_rfcomm` /
  `drain_rfcomm_rx` / `rfcomm_rx_pending` move UIH frames on the
  open DLC (C/R follows the DLC side: 1 for an initiator-opened
  DLC, 0 for a responder-opened one), and `pump::close_rfcomm_dlc`
  sends DISC and forgets the DLC (the mux survives). Claims are
  (handle, local CID, DLCI) and are released at every
  channel-removal site, so a reused CID is never shadowed. The
  pump publishes `narf_filesystem::bluetooth::publish_bt_channel_event`
  when a Generic channel opens, data lands on a
  socket-claimable channel or a link ends, and after every step that
  did work, once its core is back in the slot, so parked poll/accept
  waiters re-run their readiness scan. Queue limits: a channel or SCO link
  holds at most its socket's `SO_RCVBUF` for the reader, each frame
  charged 576 beside its length. An LE channel gets credits only for
  what fits; other channels drop and count (`frames_dropped_rx_full`).
  A DLC counts bytes alone, as Linux does: at `SO_RCVBUF` (or 8 times
  that with the charge) it stops its peer with MSC FC, and resumes it
  once a quarter or less is left. A peer that sends 425,984 of charge
  more all the same loses the DLC. The session sends its own MSC when a
  DLC opens. A read takes one frame from these queues
  (`pump::read_channel`, `read_rfcomm`, `read_sco`), and the rest go on
  counting. A socket's send reports Busy while what it has queued for
  transmission reaches its `SO_SNDBUF`, with what waits for a peer that
  has stopped the DLC (MSC FC, FCOff). `pump::channel_ready` is what
  a poll asks: data to read, and less than half of `SO_SNDBUF` in use; a
  channel event follows when a send buffer is down to that. New sockets
  have `net.core.{r,w}mem_default`, RFCOMM ones 50,800 bytes;
  `pump::set_buffers` gives a channel its socket's sizes. Sizes and
  closes that come while a pump step has the core are kept and done when
  it is over, before anything else, and a socket that found the core gone
  is told to look again. A link on which
  the pump's own answers reach 425,984 is disconnected. A link has at
  most 64 channels to the SDP and RFCOMM services; a socket's channels
  are bounded by its backlog. CIDs are handed out in turn, but none that
  is open or that a socket still names, also from an earlier link with
  the same handle. Outbound opens
  (#1532): `pump::connect_secured` (`connect` at level LOW) /
  `connect_ready` / `cancel_connect` (registered
  as the filesystem broker's `bt_connect` / `bt_connect_ready` /
  `bt_cancel_connect`) start-or-poll an outbound LE CoC, BR/EDR
  Connection Request, or RFCOMM SABM/DLC open: the first call
  starts the open and reports Pending — a link below the asked level
  is authenticated and encrypted (BR/EDR, with a pairing that leaves no
  bond at level LOW), or encrypted from its bond or paired, again if its
  key is too weak (LE central), or the central is sent a Security Request
  (LE peripheral), before the request is sent, and a link that
  cannot get there is Refused(Security Block) — a later call completes it
  (Open / OpenRfcomm) or reports the terminal Refused / Failed
  outcome; cancelling drops the record and tears down any
  half-opened channel. Out of scope here: fixed-CID
  sockets (ATT/SMP/signalling stay routed to the pump's own
  server/responder), and SDP-channel sockets (service-owned).
  SCO sockets (issue #814) ride the #817 SCO transport
  (`HciTransport::send_sco` / `recv_sco`, isoch endpoints on USB).
  `pump::sco_connect` starts an outbound setup — over a live ACL
  it issues Setup Synchronous Connection at once (8 kHz TX/RX,
  0xFFFF max latency, the socket's BT_VOICE setting, retransmission
  effort 0x02, all eSCO packet types), otherwise it pages first
  (with R2 and no clock offset if no inquiry has reported it) — and
  `pump::sco_connect_status` polls the outcome: Pending while in
  flight, Connected once the Synchronous Connection Complete
  lands the link (MTU = the controller's SCO MTU, else 60),
  Refused(status) for a controller refusal (0x04 Page Timeout
  surfaces as ETIMEDOUT at the socket layer), Aborted when no
  setup is in flight. At most one pending setup per controller;
  a second connect to a live link is AlreadyConnected, and an
  unmatched Synchronous Connection Complete records an unclaimed
  link a later connect claims. `pump::send_sco` sends one frame
  (oversize → TooBig; an isoch-less transport → Unsupported,
  fail-closed), `pump::drain_sco_rx` / `sco_rx_pending` drain/peek
  staged inbound frames (the packet-status flag is dropped at the
  pump — Linux delivers it as `BT_SCM_PKT_STATUS` ancillary data,
  which NARF has no BT cmsg path for yet), `pump::disconnect_sco`
  issues HCI_Disconnect (reason 0x13), and
  `pump::cancel_sco_connect` drops a pending setup (a page already
  in flight still lands a plain ACL). `pump_once` drains
  `recv_sco` each step; Disconnection Complete drops SCO links
  riding the dead ACL (and the SCO handle itself). Raw HCI
  sockets forward 0x03 SCO data packets to `send_sco`. The socket
  layer (`userspace/src/socket.rs`) is two-phase: the first
  `connect()` returns EINPROGRESS and the syscall parks on
  POLLOUT|ERR|HUP, re-executing into a status poll; SOL_SCO
  SCO_OPTIONS reports the link MTU and SCO_CONNINFO the handle +
  peer class once connected (ENOTCONN before). Inbound SCO accept
  is out of scope — accept still returns WouldBlock.
- `pm` — per-controller power-management state (issue #820). Three
  independent park causes — mgmt power-off, system suspend,
  USB autosuspend — OR into `pm::is_parked`, which gates
  `pump::pump_once` (a parked step never polls the transport but
  still flushes queued outbound ACL, so a queued packet can wake
  the port through the transport's TX-demand resume).
  `pm::suspend_controller` / `pm::resume_controller` are the
  device-PM suspend/resume pair (registered per USB controller by
  the btusb bind as `btusb-hci<N>`, and per PCIe controller by the
  btintel-pcie firmware load as `btintel-pcie`, which resolves the
  HCI index lazily by transport identity — the index only exists
  once `bring_up_all` has run the mandatory HCI bring-up over the
  transport); per H5/UART controller by the `bt-h5=<name>` bind as
  `h5-<uart-name>` (#1580 item 3: suspend parks the pump and sends
  SLEEP (§9.3); resume runs WAKEUP→WOKEN when the peer kept power,
  and otherwise discards the stale link state and re-establishes
  it with SYNC/CONFIG, staying parked if that fails — no
  `SuspendStateHook`, because the link state is in-RAM and stale
  after a peer power cut, so it is re-established, not sealed); `pm::park_autosuspend` /
  `pm::unpark_autosuspend` are the hub idle-suspend park and the
  wake-watch / TX-demand unpark. `mgmt::is_powered` is truthful:
  the `POWERED` setting bit AND NOT parked-for-power (mgmt off or
  system suspend); a runtime (autosuspend) park leaves `HCI_UP`
  alone, as on Linux. `pm::idle_timeout_ms` is the live idle
  policy sysfs `idle_timeout` reports — default 30 000 ms (the USB
  hub autosuspend window), 0 meaning "never autosuspend" — and the
  btusb suspend hook vetoes gating for a 0-timeout controller.
  Reloading PCIe firmware after a power cut across suspend is
  covered since #1660: resume detects the loss (`BOOT_STAGE`
  without `OPFW`), records `firmware_lost`, and stays parked, and
  a supervisor task spawned at firmware-load time observes the
  flag from task context, re-runs `enable_bt` (re-publish CI,
  `MAC_INIT`, wait for ROM) + `fw::setup`, and unparks the pump —
  the transport survives, so the HCI index is kept and
  `register_ready_transport` is not re-run.
  The `idle_timeout` sysfs attribute is writable (#1577): a store
  parses milliseconds (0 = never autosuspend) and calls
  `pm::set_idle_timeout_ms`, rejecting negative / non-numeric /
  out-of-range input with `EINVAL`.
  The PCIe module also parks the published HCI index before its D3 handshake.
  If power loss returns the controller to ROM, its device poller re-arms the
  rings, reloads firmware and resumes the same HCI transport.
- **rfkill** (`rfkill`): every published controller is one `bluetooth`
  rfkill switch named `hciN` in the platform rfkill core (`frame` installs
  the backend), so `/dev/rfkill`, `/sys/class/rfkill` and the airplane key
  reach it, as with Linux `hci_register_dev`. A soft block powers the
  controller off through the mgmt power path and makes `SET_POWERED` and
  `HCIDEVUP` refuse to power it on (`MGMT_STATUS_RFKILLED`, Linux
  `HCI_RFKILLED`); clearing the block powers nothing on. Unregistering the
  controller removes its switch, and a later controller on the same ordinal
  registers a new one.
- **LE identities** (`identity`, `pump`): a controller keeps its peers'
  IRKs, from LOAD_IRKS and from pairings, one per identity address and at
  most as many as one LOAD_IRKS carries. A resolvable private address made
  with one of them stands for that peer's identity address (the address
  seen last is remembered, others go through `ah`, Vol 3 Part H §2.2.2; a
  blocked IRK resolves nothing), as in Linux `hci_get_irk`: a connection,
  its bond, BLOCK_DEVICE, auto-connect, DEVICE_FOUND and every mgmt event
  name the peer by it. A connection also keeps the address used on the air,
  which its pairing is computed over. An address that the controller has
  resolved (address types 0x02 and 0x03) is taken as the identity.
  Connecting to an identity address calls the private address its peer was
  last seen under. A peer that pairs from a private address goes by the
  identity address it hands out (public or static random) from then on. The
  keys of an identity that is held already are replaced when the pairing is
  complete (Linux `hci_add_irk`, `hci_add_ltk`), and a blocked IRK or LTK
  is refused (0x0A). Of two identities with one IRK an address stands for the
  one whose key came last. A bond or IRK that is replaced or removed is
  overwritten.
  This side's own identity is its public address, or the static address
  where that is in use. With privacy (SET_PRIVACY) it scans, connects and
  advertises under a resolvable private address made with its own IRK; in
  mode 0x02 an advertisement shows the identity address while this side is
  discoverable and bondable (Linux `adv_use_rpa`). The address is replaced
  after `rpa_timeout` seconds (900 unless debugfs says otherwise) or a link
  that could not be encrypted: with the next scan or connect, in place when
  that time ends for what SET_ADVERTISING has on the air, for which the passive
  scan is interrupted (Linux `rpa_expired`), for an instance when it begins
  anew, and never under another scan or a connect that is in flight. A discovery
  without privacy scans under a non-resolvable private address. Without a private address to be had, nothing
  goes out in its place.
  A pairing offers IdKey (own IRK and identity address) only with privacy,
  and asks for the peer's once LOAD_IRKS or SET_PRIVACY has been used, as
  Linux `build_pairing_cmd` does (`smp::KeyOffer`).
- **Finding and calling LE peers** (`autoconnect`, `pump_background.rs`; Linux
  v7.4 `hci_update_passive_scan_sync`, `check_pending_le_conn`): a peer that
  a socket connects to, or that ADD_DEVICE named, is looked for with a
  passive scan and called when it is heard, at the address it advertises from
  at that moment. ADD_DEVICE's action says what for: 0x00 reports it, 0x01
  calls it when it advertises to this side, 0x02 whenever it does.
  REMOVE_DEVICE forgets one peer with its parameters, or (zero address, type
  0) all of them, each announced with DEVICE_ADDED (and DEVICE_FLAGS_CHANGED)
  or DEVICE_REMOVED. LOAD_CONN_PARAM stores per-peer connection parameters
  (exact-length framing; non-LE and out-of-range entries skipped; a
  multi-entry load first drops the parameters of peers that were not added).
  The scan goes by the controller's accept list, which holds the peers that
  are looked for, unless the host has to resolve the address of one of them,
  or the list has no room. A controller with LL Privacy resolves the
  addresses of the peers that SET_DEVICE_FLAGS says so of. While somebody
  waits for a peer the scan is continuous (0x0060/0x0060), else it is
  SET_SCAN_PARAMS' or 0x0060/0x0030. Discovery interrupts it, and it goes on
  afterwards. A controller with LE Extended Advertising is driven with the
  extended scan and connect commands. A call that takes longer than 20 s is
  given up. A blocked peer is not called, nor is anybody while LE is off or
  while this side is the peripheral of a link, unless the controller's LE
  states (LE Read Supported States, read at bring-up) combine the two.
  A BR/EDR device is added with action 0x01 alone: it may connect while the
  controller is not connectable, for which the controller looks for pages as
  long as such a device has no link (`mgmt_accept.rs`, Linux
  `hci_update_scan_sync`).
- **Discoverable for a time** (`mgmt_discoverable.rs`; Linux v7.4
  `set_discoverable`, `discov_off`): SET_DISCOVERABLE takes 0 without a
  timeout, 1 with or without one and 2, the limited mode, with one; only a
  powered controller takes a timeout, and none is taken while a call has the
  advertisement off the air (BUSY). The pump keeps the time. When it is over
  the controller answers no inquiry any more, its class and the Flags of
  SET_ADVERTISING no longer say so, and every mgmt socket gets NEW_SETTINGS.
  Another timeout for the same mode is no change and gives no event. In the
  limited mode the controller answers to the limited access code, and to the
  general one if it takes two (HCI_Write_Current_IAC_LAP), the class has bit
  13, and the Flags are 0x01. SET_CONNECTABLE 0 and a power-off end the time.
- **Advertising next to links** (`mgmt_advertise.rs`, `pump_advertising.rs`;
  Linux v7.4 `hci_enable_advertising`, `hci_pause_advertising_sync`,
  `is_advertising_allowed`): SET_ADVERTISING or the instance whose turn it is is put on
  the air by one sequence of commands, which mgmt waits for and the pump sends
  step by step. A link ends the advertisement that the peer connected to, and
  it goes on when that link has ended; a call to a peer takes it off the air
  until the call has ended, which with SET_ADVERTISING on also switches
  SET_DISCOVERABLE off, without an event. SET_ADVERTISING and SET_DISCOVERABLE
  are BUSY until then. Next to a link it is on the air only where the
  controller's LE states combine the two, INVALID_PARAMS otherwise. With
  SET_ADVERTISING on, connect() on an LE socket has its peer connect to this
  side by a directed advertisement (`hci_le_directed_advertising_sync`), for
  at most 40 s; a second connect meanwhile gets EBUSY (`hci_connect_le`).
  Known limit: an extended scan by `pump::ext_central_start_scan` holds the
  passive one up.
  Power-off ends the advertising instances that have a timeout, or all of
  those that have a set, each with an ADVERTISING_REMOVED, and every link (Disconnect with reason 0x15) with its
  DEVICE_DISCONNECTED and completes the pairings that wait for one. A
  DISCONNECT or PAIR_DEVICE that has no end by then is NOT_POWERED.

- **Advertising sets** (`mgmt_adv_sets.rs`, `pump_advertising.rs`; Linux v7.4
  `hci_setup_ext_adv_instance_sync`, `hci_start_ext_adv_sync`,
  `hci_le_ext_adv_term_evt`): a controller with LE Extended Advertising gets
  the extended commands for all that is advertised, and none of those from
  before. SET_ADVERTISING has the set 0 and each instance the one with its
  number; with one set instance 1 has the set 0 while SET_ADVERTISING is off.
  There may be as many instances as sets, all on the air at once, each with up
  to 251 octets of data, a TX power and, by its flags, a secondary PHY. Each set
  goes out under an address of its own. SET_CONNECTABLE, a new name or
  appearance, SET_BREDR and the end of the private address's time reach what was
  put on the air last (`hci_update_connectable_sync`, `adv_expire_sync`,
  `rpa_expired_sync`), the last one with SET_ADVERTISING on; another set has its
  parameters and its address until it is given to the controller again. The data
  of an instance are sent when userspace has given others
  (`hci_set_ext_adv_data_sync`), those of the set 0 each time. The controller ends an instance with a timeout (LE Advertising
  Set Terminated), which then goes with an ADVERTISING_REMOVED, and says which
  set a link came of: that one goes on when the link has ended, and the others
  stay on the air. A call takes all of them off the air, and an instance that
  the controller does not go on with afterwards is removed. REMOVE_ADVERTISING
  for all removes every set (`hci_clear_adv_sets_sync`), the one of
  SET_ADVERTISING as well, which stays on and comes back to the air when it is
  switched on again or SET_CONNECTABLE changes. A directed
  advertisement has the set 0, made anew with an interval of 0 and the data of
  SET_ADVERTISING; the instances make way for its commands and go on next to it
  (`hci_le_ext_directed_advertising_sync`). Where the controller refuses one of
  these commands the connect() fails at once.

- **User channel** (`user_channel.rs`; Linux v7.4 `hci_sock_bind`): a socket on
  `HCI_CHANNEL_USER` has a controller that was off for itself. The pump hands
  its events, ACL, SCO and ISO data to the socket and does nothing else with it,
  rfkill does not block it, and mgmt tells INDEX_REMOVED, does not list it and
  answers INVALID_INDEX for it. When the socket is closed it is off, and mgmt
  tells INDEX_ADDED.

## Scope

### Landed today
- **HCI** (`hci` / `opcode` / `event` / `transport` / `controller`):
  packet codec, Mandatory + LE-basics opcodes, Command Complete /
  Command Status decoders, transport trait + USB class triple, full
  bring-up state machine (Reset → Read Local Version → Read BD_ADDR
  → Read Buffer Size → Set Event Mask). Periodic advertising
  opcodes (§7.8.61..63, §7.8.67..69, §7.8.89..92 sender-side sync
  transfer) + LE Meta subevent parsers
  for Sync Established / Report / Sync Lost (§7.7.65.14..16,
  subevents 0x0E..0x10) and Sync Transfer Received [v1]
  (§7.7.65.21, subevent 0x18, #1575) — a transferred sync adopts
  into `PeriodicSync` with no pending Create Sync.
- **HCI pump** (`pump`): supervised per-controller event/ACL pump task
  composing the layers below into a running system — connection table,
  ACL flow control, raw-socket event fan-out, per-connection L2CAP
  dispatch (ATT → GATT server with default GAP/GATT/DIS/Battery/HID
  services, SMP → Just-Works responder + initiator with bonding
  (§3.6.1 Phase 3 distribution, bond store, re-encryption), LE +
  BR/EDR signalling answers, dynamic CIDs → open channel servers).
  Production `SmpCrypto` via narf-crypto (`NarfSmpCrypto`).
  Periodic advertising (`periodic_adv_*` API, #1560): broadcaster
  parameters / data / enable (§7.8.61..63) and receiver sync
  Create / Cancel / Terminate (§7.8.67..69) with the
  `PeriodicSync` receiver machine (Creating → Synced → Idle on
  Sync Lost / Terminate, fragmented-report reassembly bounded at
  251 bytes) driven by the §7.7.65.14..16 subevents, plus
  transfer adoption from Idle on Sync Transfer Received
  (§7.7.65.21, #1575). Sender-side sync transfer (#1654): Sync
  Transfer (§7.8.89, only for the sync currently held, to a live
  connection), Set Info Transfer (§7.8.90, only while our train is
  Enabled), per-connection (§7.8.91) and default (§7.8.92)
  transfer parameters; all four return Command Complete and the
  outcome is recorded as the pump's last sync-transfer outcome —
  the transfers change no phase.
- **L2CAP** (`l2cap`): CID constants, B-frame codec, ACL fragment
  reassembler that handles the PB-flag rules from Vol 4 Part E §5.4.2,
  signalling-command codec + iterator, dynamic CID allocator, LE
  credit-based connection request/response + flow-control builders
  with §4.23 result codes.
- **L2CAP channel servers** (`l2cap_server`): registry of services by
  `ServiceSpace` (BR/EDR PSM, LE PSM, RFCOMM server channel), each a
  `Listener` with its kind, security level and backlog
  (SDP + RFCOMM pre-registered on BR/EDR, LE services register
  explicitly), bounded receive queues (`RxQueue`), per-connection LE credit-based channels (credit
  accounting with top-up grants, K-frame → SDU reassembly with the
  2-byte length prefix, oversize/over-MPS/overrun → channel drop)
  and BR/EDR channels (SDP / RFCOMM session / generic staging).
  BR/EDR channels configure both directions (Vol 3 Part A §4.4,
  §6.1.1): the pump sends its own Configure Request (MTU 1691, the
  BNEP minimum) on every channel, inbound or outbound, and answers
  the peer's in Basic mode only (ERTM/streaming are countered with
  Basic, MTU below 48 with 48, unknown options listed back). A
  channel is open, socket-claimable and, for an outbound RFCOMM mux,
  ready for its SABM only once both sides accepted; the peer's MTU
  bounds generic sends (`TooBig` beyond it).
  Staged payloads drain via `pump::drain_channel_rx` /
  `pump::drain_rfcomm_rx`; socket/devfs consumer wiring is
  follow-up work, not part of this surface.
- **ATT** (`att`): full opcode constant set + error-code constants
  + PDU codec + builders/decoders for Exchange MTU, Read, Write,
  Handle Value Notification/Indication/Confirmation, Error Response.
- **GATT** (`gatt`): Service / Characteristic / Descriptor record
  types + well-known UUIDs + discovery-request builders and
  response parsers (Read By Group Type for Primary Services, Read
  By Type for Characteristics, Find Information for Descriptors).
  GATT client (`gatt_client` + `pump` wiring, #1313): discovery /
  read / write / CCCD subscription over central-role connections,
  with ATT lock-step, response demultiplexing away from the GATT
  server, and notification/indication intake.
- **SMP** (`smp`): Pairing PDU codec, IO-Capability + AuthReq
  bitfields, pairing-method selector (table 2.8 — OOB when one or
  both sides hold OOB data, table 2.7), LE Secure Connections
  initiator + responder state machines running the full §2.3.5.6
  sequence for **Just Works, Numeric Comparison, Passkey Entry,
  and Out of Band**: f4 Pairing Confirm values (§2.2.6, table
  2.1), f5 MacKey + LTK derivation (§2.2.7), and f6 DHKey Check
  values generated and verified on both roles (§2.2.8, table 2.2);
  confirm / DHKey mismatches abort the exchange (Pairing Failed
  0x04 / 0x0B via the pump). `f4` / `f5` / `f6` / `g2` are the
  specification's formulas, most significant octet first; the
  state machines hold keys and nonces as they are sent, least
  significant octet first (§3.3), and `confirm_value`,
  `derive_mac_key_and_ltk`, `dhkey_check_value` and
  `numeric_comparison_value` turn them round. In Just Works and
  Numeric Comparison (§2.3.5.6.2) only the responder commits: it
  sends its confirm value after its public key, then the
  initiator's nonce and its own cross. Both park after the f5
  derivation with the g2 value (§2.2.9), in either role, and resume
  only on the user's confirm (rejection aborts with Pairing Failed
  0x0C); Passkey Entry (§2.3.5.6.3) runs 20 Confirm/Random rounds,
  one per passkey bit (Z = 0x80 | bit), ending with Na = Na20 /
  Nb = Nb20 for stage 2; Out of Band (§2.3.5.6.4) verifies the
  peer's OOB hash against its public key, exchanges the nonces
  with no confirm values, and uses the OOB randoms as the f6 R
  values. A responder whose user is still typing or comparing
  keeps the one PDU the initiator may send meanwhile; a DHKey Check is
  verified when it comes, and answered on the user's yes. The IO
  capability (and its MITM bit) is configurable
  per session via `with_io_capability`, not hardcoded.
  The feature exchange ends with Pairing Failed where the two sides
  cannot give what is needed (Linux `smp_cmd_pairing_req`,
  `smp_cmd_pairing_rsp`): Authentication Requirements (0x03) when the IO
  capabilities give only Just Works
  while the link needs HIGH (`required_level`) or the peer asks for
  protection against a middleman in its Pairing Request or Security
  Request, unless this side has neither input nor output; Encryption Key
  Size (0x06) when the shorter of the two sizes is below 7 octets
  (`min_key_size` in debugfs), or
  below 16 for FIPS. The LTK has the size agreed on, with zeroes above it.
  What was asked of a link stays asked (`LinkCipher::pending_level`, Linux
  `pending_sec_level`): a peer that was refused does not get the link for
  less by asking again, until a key has been made for it or a bond's key is
  used on it. A legacy pairing lowers it from FIPS to HIGH where this side
  asked for the pairing.
  A response has the MITM, keypress and CT2 bits of its request, and the
  first also when the link needs it; a Pairing Request that answers a Security
  Request has that one's. A PDU that is too short is Invalid Parameters
  (0x0A). Each step takes
  the PDU it waits for (`turn`, Linux `allow_cmd`): any other, a Keypress
  Notification too, is dropped and
  the pairing goes on, but Identity Information, Identity Address Information
  or Signing Information out of turn is Key Rejected (0x0F), and a Pairing
  Failed always ends the pairing, and the link with Authentication Failure.
  A pairing that fails, whose key does not encrypt the link, or whose link
  ends, after it has given a long term key
  leaves the peer without any: the bond from before is gone as well (Linux
  `smp_chan_destroy`).
  Crypto
  primitives injected through `SmpCrypto` trait (P-256 keygen +
  DH, AES-CMAC, RNG); keygen and RNG return `None` without entropy
  and DH returns `None` for a point off the curve. A session draws
  its nonce, key pair and CSRK before its first PDU and fails
  (Pairing Failed 0x08) at the feature exchange when any is missing.
  With a peer that does no Secure Connections, or without SET_SECURE_CONN on
  this side, the same machines run LE legacy pairing (`smp_legacy.rs`,
  §2.3.5.5): `c1` commits to a random of each side, `s1` gives the short term
  key, with a temporary key of zero for Just Works and of the passkey
  otherwise. Just Works waits for the user here too (value 0), a no is
  Passkey Entry Failed (0x01), and a key protected against a middleman is
  HIGH, not FIPS. The link is encrypted with the short term key; each side
  then hands out the LTK, EDIV and Rand it takes as the Peripheral. A link
  whose pairing left such a key changes to it when this side opens a channel
  that asks for more than LOW. A responder that agreed on Secure Connections and gets a legacy
  Confirm goes on with that, for Just Works alone. In Secure Connections Only
  mode all of this is Authentication Requirements (0x03). A BR/EDR link
  without AES-CCM or an authenticated key from P-256 then ends with
  Authentication Failure, and has no channel but SDP's (Linux
  `hci_conn_check_link_mode`).
  Both roles refuse a peer key that is not on P-256 (0x08) or repeats
  their own X coordinate (DHKey Check Failed, 0x0B; not with the debug
  key pair of §2.3.5.6.1, `use_debug_key`) before they answer it, and note
  in `debug_key` that one of the two keys is of that pair. A session
  overwrites its keys when it ends.
- **Bonding** (`bond_store` + pump SMP session): both roles negotiate
  bonding (the bonding bit of both) and Phase 3 key distribution
  (§3.6.1: EncKey, IdKey and Sign, negotiated as the intersection of the two
  sides' distribution bytes, which is what the response names;
  EncKey ignored for LE Secure Connections; LinkKey, offered with Simple
  Pairing and Secure Connections on, has such a pairing give the BR/EDR link
  key as well (`smp_cross_transport.rs`, §2.4.2.4: `h6`, or `h7` when both
  sides set CT2), which is reported with NEW_LINK_KEY and held like one of a
  BR/EDR pairing;
  the other way round, a BR/EDR link with a new key and AES-CCM has its
  central exchange features and identities on the channel 0x0007
  (`smp_bredr.rs`, `pump_bredr_smp.rs`, Linux `bredr_pairing`), where both
  derive the LE long term key from the link key;
  the central is the side that made the link until the two switch roles
  (Role Change, Linux `hci_role_change_evt`). This side asks for the
  central's role of a link that comes in when a listener or HCISETLINKMODE
  wants it and the controller switches roles (`pump_role.rs`,
  `hci_conn_request_evt`), and RFCOMM asks for it on a link that is up
  (`hci_conn_switch_role`);
  `KeyOffer` says what a side offers and asks for). After authentication every
  session, bonding or not, parks at AuthComplete until the link is
  encrypted — distribution PDUs are only legal on an encrypted
  link (§3.6.4–§3.6.6) — then the Peripheral distributes first, then the
  Central, in LTK / EDIV and Rand / IRK / identity-address / CSRK order. A
  completed
  pairing persists in the per-controller `BondStore`
  (the peer's identity address + LTK, its size and the side of a link it
  is for (`KeyRole`: both for SC, one for a legacy key) + EDIV/Rand,
  both zero for SC, + peer IRK / identity address / CSRK). The key of a
  pairing without bonding is held in the same way until it is replaced or
  removed, but is in no sealed image. As in Linux only the keys of one load
  command are limited. LE LTK Requests are
  answered from the in-progress AuthComplete session first, then from the
  store on exact peer + EDIV/Rand match, else negative-replied. The pump
  exposes `smp_initiate_pairing` (application trigger, IO
  capability from mgmt's SET_IO_CAPABILITY store),
  `smp_initiate_pairing_with_io` (per-pairing IO capability, as
  PAIR_DEVICE carries), `smp_user_confirm` / `smp_user_passkey` /
  `smp_user_passkey_cancel` (mgmt user replies), `smp_start_encryption`
  (re-encrypt from a bond), `forget_bond`, `bond_count`, and
  `bond_authenticated`. No ATT-triggered pairing yet (no auth-gated
  attribute exists). The store encodes to a versioned image
  (`BondStore::encode` / `decode`, strict fail-closed) and seals it
  with ChaCha20-Poly1305 (`BondStore::seal` / `unseal`, AAD bound
  to the controller + format version) under an explicitly
  provisioned key (`set_bond_sealing_key`); the pump exposes the
  latest sealed image (`sealed_bonds_image`) and restores from one
  (`restore_sealed_bonds`). Sealing is disabled until a key is
  provisioned, and no driver-domain file-write path exists yet to
  carry the sealed image to disk — those two hookups, plus key
  provisioning, are remainders.
- **GATT server** (`gatt_server`): in-memory attribute database
  with handle assignment + permission flags, request handler that
  answers Read / Write / Read By Type / Read By Group Type / Find
  Information / Exchange MTU per ATT §3.4. Convenience builders
  `add_primary_service` / `add_characteristic` emit the canonical
  Vol 3 Part G declaration shape.
- **GAP** (`gap`): clean-room advertising-data record codec.
  AdIter walks the standard length+type+payload layout (with
  zero-length-as-terminator handling), append_record + builders for
  Flags / Complete Local Name / Tx Power / Manufacturer Specific
  Data / 16-bit Service UUID list / Service Data, decoders for the
  same plus convenience helpers (find by AD type, local_name,
  flags, tx_power, manufacturer_data, service_uuids_16). AD type +
  flags-byte constants per Assigned Numbers. Periodic advertising
  encoders (`PeriodicAdvertisingParameters` / Data / Enable /
  CreateSync, §7.8.61..63, §7.8.67) + the transport-free
  `PeriodicAdvertiser` / `PeriodicSync` state machines.
- **Mesh** (`mesh`): clean-room Bluetooth Mesh codec. Network PDU
  header (9 bytes — IVI/NID + CTL/TTL + 24-bit BE SEQ + SRC + DST),
  Lower Transport segmented Access PDU header (4 bytes — SEG/AKF/AID
  + SZMIC + 13-bit SeqZero + SegO + SegN packing), Access-layer
  Opcode encoder/decoder for all three forms (1-byte 0x01..0x7E /
  2-byte 0x80..0xBF / 3-byte vendor with LE Company ID), Composition
  Data Page 0 header with feature-bit constants (Relay / Proxy /
  Friend / Low Power).
- **SDP** (`sdp`): clean-room Service Discovery Protocol codec.
  PDU header (5 bytes), DataElement TLV encoder/decoder (NIL,
  Unsigned Integer, UUID, Text, Boolean, Sequence with all three
  variable-size-index forms), Universal Attribute ID constants
  (ServiceClassIDList, ProtocolDescriptorList, ServiceName, etc.),
  Service Search Request + Service Attribute Request builders.
  PSM 0x0001 surfaced as a constant.
- **SDP server** (`sdp_server`): request handler against a one-record
  database (Serial Port Profile record on RFCOMM server channel 1):
  Service Search / Service Attribute / Service Search Attribute
  with UUID normalisation through the Bluetooth Base UUID, browse-root
  matching, attribute ranges, and fail-closed errors (unknown handle,
  bad syntax, non-empty continuation, oversize attribute list).
  Never issues continuation state.
- **HFP** (`hfp`): clean-room AT command codec for HFP 1.8. AT line
  tokenizer (basic / write `=` / read `?` / test `=?` forms), HF
  command builders (BRSF, CIND test/read, CMER, CHLD test, CLCC,
  ATA, AT+CHUP), AG response builders (BRSF response, OK, ERROR,
  +CIEV unsolicited indicator, +BSIR, RING). HF + AG feature
  bitmasks (codec negotiation, eSCO S4, enhanced VR, etc.). CSV
  numeric parser for +CIND / +CIEV payloads.
- **AVDTP / A2DP** (`avdtp`): clean-room AVDTP signalling codec.
  Header packing (transaction label, packet type, message type,
  signal id), Stream End Point encode/decode (SEID + In-Use bit +
  media type + TSEP), SBC Media Codec Capability blob (frequency /
  channel-mode / block-length / subbands / allocation-method
  bitmasks + bitpool range), and command builders for Discover /
  Get Capabilities / Set Configuration / Open / Start / Suspend /
  Close. PSM 0x0019 surfaced as a constant.
- **RFCOMM** (`rfcomm`): wire-frame codec for SABM/UA/DM/DISC/UIH
  with both 1-byte and 2-byte EA-coded length indicators, FCS-8 over
  the spec-mandated coverage (header for control frames, address+
  control only for UIH), and a single-DLC initiator state machine
  (Closed → Connecting → Open → Disconnecting). Server-channel ↔ DLCI
  mapping kept as plain const values.
- **RFCOMM responder session** (`rfcomm_session`): one L2CAP
  channel's multiplexer — mux SABM/DISC, per-DLCI open/data/close
  with mirrored DLCIs (no server-channel → DLCI mapping computed),
  C/R flipped on responses, UIH staging per DLC, DM for data on
  closed DLCs. Multiplexer-control UIH commands on DLCI 0
  (PN/MSC/RPN/RLS/FCon/FCOff/Test) are answered with state recorded
  per DLC (modem signals, line status, negotiated MTU, port
  settings, aggregate flow; getters on the session); unknown MCC
  types get NSC, malformed MCCs are dropped, MCCs before mux-open
  get DM, and MCC responses update state unanswered (an MSC response
  repeats our own signals and changes nothing). PN negotiates
  down to no credit-based flow control (CL=0, K=0 — the session
  never returns credits) and MTU ≤ 127.
- **HOGP** (`hogp`): HID-over-GATT profile builder. Composes the
  mandatory HID Service layout (HID Information, Report Map, HID
  Control Point + N Reports each with a Report Reference descriptor
  and CCCD when notify is requested), plus the optional Protocol
  Mode + Boot Keyboard / Boot Mouse Reports for hosts that fall back
  to boot protocol. Boot-report encoders for the canonical 8-byte
  keyboard and 3-byte mouse layouts.
- **USB transport + quirks** (`usb_transport` / `btusb_quirks`): standard
  Wireless Controller class matching, HCI USB framing, vendor-family lookup,
  firmware candidates, and WCN6855 target identity `10ab:9309`. Qualcomm USB
  DFU selects 20-byte (Rome 1.x), 28-byte (Rome 2.x/3.x) or 40-byte
  (WCN6855/WCN785x 2.0) patch headers by ROM, not by OEM USB ID. Board
  ID 0xffff selects the unqualified NVM. MT792x OEM IDs route to WMT,
  where the controller register must identify supported silicon (MT7961,
  MT7922 or MT7925, or MT7663 / MT7668 for the legacy patch path); an OEM
  label alone cannot select a blob.
  Broadcom follows Linux `btusb`/`btbcm`: for the `BTUSB_BCM_PATCHRAM`
  vendors (`BCM_PATCHRAM_VENDORS`) btusb also binds a vendor-class
  0xFF/0x01/0x01 HCI interface and routes it to patchram setup. The patch
  is named from the chip (`bcm_usb_subver_table`) and the USB IDs the
  controller reports through 0xFC5A; with no patch file, or a failed
  download, the controller runs its ROM firmware, as on Linux.
  Realtek follows Linux `btusb`/`btrtl`: every Bluetooth interface of
  vendor 0x0bda and every `BTUSB_REALTEK` OEM row (`REALTEK_USB_IDS`)
  routes to the Realtek loader, which picks the chip from the controller's
  `RTL_CHIP_SUBVER`/`RTL_CHIP_REV` registers and Read Local Version (the USB
  rows of `ic_id_table`), not from the USB ID. An unknown or already-patched
  chip is retried once after the drop-firmware command 0xFC66 and then runs
  without a download ("assuming no firmware upload needed"); a missing
  firmware file, or a missing config on 8723D/8822B, fails the bind.
  The concrete endpoint/DFU
  implementation lives in `narf-drivers-bluetooth-btusb`; late USB discovery
  adopts its completed async bring-up through `register_ready_transport`.
- **BNEP / PAN** (`bnep`): kernel BNEP sessions behind the Linux
  `BNEPCONNADD` / `BNEPCONNDEL` / `BNEPGETCONNLIST` / `BNEPGETCONNINFO` /
  `BNEPGETSUPPFEAT` ioctls on a `BTPROTO_BNEP` socket, as BlueZ's network
  plugin drives them. `BNEPCONNADD` takes a connected classic L2CAP socket,
  needs CAP_NET_ADMIN, and moves its channel into a session with one
  Ethernet net device (`bnep%d` or the requested name) whose MAC is the
  local BD_ADDR. Frames the stack transmits pass the peer's net type and
  multicast filters (default net types IPv4..ARP, RARP..AARP, IPX..IPv6, as
  Linux), are header-compressed against the two link addresses, queued (64
  frames) and sent by the controller's pump while its outbound ACL backlog
  is under 32 packets. Received packets are decompressed back to Ethernet
  (extension headers walked, an 802.1Q tag stripped) and delivered to the
  net stack; control packets are answered (unknown types get Command Not
  Understood). With `BNEP_SETUP_RESPONSE` the kernel answers the peer's
  Setup Connection Request once with success: a request still queued on the
  socket is answered when the session first runs, and if userspace already
  read it the success goes out then instead. Filter ranges are checked
  against the BNEP spec (inverted range → 0x0002, more than 16 net type or
  20 multicast ranges → 0x0003); multicast ranges are kept exact rather than
  Linux's 64-bit hash. The session ends on `BNEPCONNDEL`, when the peer or
  the link closes the channel, or when the controller goes away, and its net
  device goes with it. The device does not yet push its own multicast list
  to the peer (Linux `bnep_net_set_mc_list`).

### Out of scope (deliberate)
- Bluetooth policy daemons. USB vendor firmware loaders (Intel, Realtek,
  Broadcom, MediaTek and Qualcomm) live in the separate btusb driver crate.
- Pairing initiation from the kernel on application policy trigger
  (no upper-layer trigger API yet). Staged channel payloads have no socket/devfs consumer
  yet (drain APIs exist; wiring is follow-up).

## Cap surface

`Cap<Bluetooth, Grant>` — TCB-only mint, authorises transport
registration + admin-class HCI commands (Reset, Set Event Mask).
Per-channel data ops are gated separately once L2CAP lands.

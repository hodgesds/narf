# USB4 NHI and connection manager — specification

## 1. Purpose & scope

Discover Intel and AMD USB4 NHIs, run a native connection manager, enumerate
USB4 routers and establish USB3, DisplayPort and PCIe tunnels. The legacy pure
configuration/topology helpers remain available for callers and tests.

## 2. Assumptions

ACPI `_SB._OSC` must confirm native USB4 support and grant the corresponding
control bits (USB4 `_OSC` capabilities DWORD 2: bit 0 USB3 tunnelling,
bit 1 DisplayPort tunnelling, bit 2 PCIe tunnelling, bit 3 XDomain). The CM
requests USB3, DisplayPort, PCIe and XDomain and proceeds per protocol on
the bits actually granted: a platform that grants USB3/DP but not PCIe
still gets USB3/DP tunnels, and PCIe paths are never programmed without
the PCIe grant. XDomain (host-to-host) services likewise run only under
the XDomain grant.
A controller needs an accessible BAR0 and coherent DMA.
PCI class `0x0c0340` identifies a USB4 NHI, including AMD Pink Sardine. The
number of NHI functions does not determine the number of physical USB-C ports.

A controller whose NHI firmware status (`REG_FW_STS`, bit 0 `ICM_EN`) reports
the legacy firmware connection manager (ICM) enabled is not a native-CM
target: the firmware owns that fabric. Detection samples the status until it
settles (two consecutive equal reads) and any state that will not settle, or
cannot be read, is treated as firmware-owned. The native CM stands down for
such controllers; it never starts, resets, or speaks to the ICM firmware.

## 3. Public interface

The native connection manager constructs its control ring with the NHI's
requester-scoped DMA context. `Ring::new_for(dma, bar, hops, intel)` retains
it; `DataRingPair::new(&dma, ...)` uses it for descriptor and packet buffers.
An XDomain CPU delivery copy uses staging storage. Control/data ring owners
retain mappings through their existing confirmed-stop or quarantine paths.

Domain scoping (#4011 S4): NHI control/data-ring DMA labels
`DomainId::HOST` (4), the per-NHI connection-manager task and the
ring IRQ declare HOST, and the `usb4-nhi` module declares
`target_domain: "host"` (registered in `install_standard_domains`).
Downstream PCIe/USB/DP tunnel devices bind in their own families;
tbnet payload staging labels DRIVER_0 at the net seam.
What the connection manager puts into the router, tunnel, retimer, XDomain and
security registries is read by sysfs and by the drivers behind a tunnel, so
every poll of that task allocates shared memory, and the registries are
`SharedRegistryLock`s.


- `nhi::matches_controller(vendor, device, class)` accepts the USB4 class and
  known Intel NHI IDs; xHCI and PCIe tunnel bridges are separate drivers.
- `topology::domains() -> Vec<Domain>` snapshots live per-NHI router/adapter
  state. Router route strings are meaningful only within their domain.
  Each `Router` publishes its USB4 `version` (ROUTER_CS_4 bits 31:29,
  previously read during scan and discarded) and `Router::generation()`
  (4 for USB4, the Linux `generation` attribute value); each lane
  `Port` publishes `link_generation` (2/3/4 from LANE_ADP_CS_1
  CURRENT_SPEED, Linux `tb_port_get_link_generation`) and
  `link_width` (`enum tb_link_width` values from CURRENT_WIDTH,
  updated to DUAL when the scan bonds the link), with 0 for unknown
  (non-lane adapter or unreadable register — the scan read is
  best-effort and never fails the router). These are the source data
  for the Linux `rx/tx_speed` and `rx/tx_lanes` attributes.
  An unimplemented adapter (its port config read answered with
  `INVALID_CONFIG_SPACE`) is listed as a `Port` of kind
  `topology::TB_TYPE_INACTIVE` (0), with no capabilities, hop ranges or
  credits. It does not fail the router, as in Linux `tb_init_port`.
- The scan bonds a link that came up as two single lanes when both ends
  support it, as Linux `tb_configure_link` does (`tb.c:1249-1250`):
  target width DUAL on both lane adapters and their secondaries, the LB
  bit on the downstream port only, and a 100 ms wait for the bonded
  state. A Gen4 link is left single-width (the asymmetric path is not
  implemented); a failed attempt leaves a working single-width link and
  is retried on the next scan pass. The outcome is published as
  `Port::bonded` on both lane-0 ports and their secondaries.
- `tunnel::displays()`, `tunnel::usb3_tunnels()` and `tunnel::pcie_tunnels()`
  return `TunnelInfo` snapshots with domain, protocol and input/output
  `(route, port)` endpoints. A DP `dprx_done` flag is reported separately from
  tunnel creation. Neither is proof that the GPU has trained an external
  monitor or enabled scanout. A PCIe `TunnelInfo`'s input is the PCIe
  downstream adapter on the nearest ancestor router carrying one; its
  output is the device router's PCIe upstream adapter. Publication of a
  PCIe tunnel is the handoff surface for the tunnelled hierarchy: devices
  behind the device router's PCIe switch enumerate under the NHI's
  companion PCIe bridge through the normal PCI driver path once the bus
  subsystem scans that bridge (runtime rescan of the companion bridge is
  bus-subsystem work, §8).
- `tunnel::granted_controls()` returns the `_OSC` control mask the CM is
  operating under and `tunnel::pcie_tunnelling_granted()` its PCIe bit, so
  "firmware did not grant PCIe control" is observable state, never inferred
  from an empty tunnel list.
- `tunnel::live_tunnel_count()` reports the published live-tunnel count
  across domains, and `tunnel::orphaned_path_domains()` the domains whose
  CM exited with tunnel writes unrolled-back. Together they are the
  state the CM's device-PM handler gates system suspend on (§4).
- `tunnel::suspended_tunnels()` returns the tunnels currently quiesced
  for system suspend (recorded by identity, awaiting replay), and
  `tunnel::replay_failures()` the tunnels whose resume replay failed
  and rolled back. The device-PM handlers only latch requests in this
  state; the per-domain CM task performs the quiesce (journaled
  teardown, hop drain before credit release) and the replay
  (re-activation of the recorded endpoints against the re-scanned
  topology) from its own loop. A peer that vanished across the sleep
  is torn down, not replayed; a failed replay is never published
  live and stays named in `replay_failures()` until a resume retry
  restores it. When the resume scan itself fails — the controller
  reset across suspend and the control channel is dead — the CM
  re-initializes the controller once (`bring_up`, Linux `nhi_probe`
  order) and retries the scan, as Linux `tb_resume_noirq` does
  (tb.c:3173); a healthy channel is never re-initialized, and no
  per-controller list is needed because the trigger is an observed
  dead channel, not a device ID. This hooks into the existing
  resume path; no second resume path exists.
- `xdomain::peers()` returns `PeerInfo` snapshots of the discovered
  peer hosts (domain, route, XDomain UUID, advertised identity and
  services, ThunderboltIP login state, link state, peer MAC and
  transmit path). A peer host appears here once its depth-1 router has
  been probed and its property block fetched and validated; it is
  removed when its router leaves the topology.
- Each peer advertising the Thunderbolt networking service gets a
  netdev named `tbnet<domain>-<n>` registered with the net registry,
  carrying Ethernet frames over ThunderboltIP data frames once the
  mutual login completes and the data transport is bound (§4).
- The tbnet data transport is bound per peer through the control
  channel (`XdChannel::bind_data_link`): an NHI data-ring pair
  (`dataring::DataRingPair`, frame mode, 256 descriptors of 4 KiB)
  at HopIDs allocated per direction from the channel's
  `HopAllocator`, plus the two host-router Hops entries of the
  in-router DMA path. `release_data_link` disconnects the paths and
  drops the transport when the session ends or the peer leaves the
  topology; CM exit disconnects every bound path
  (`Control::release_all_data_links`).
- `sysfs` is the `/sys/bus/thunderbolt` ABI model: domain naming
  (`domain<N>`), device router naming (`<domain>-<dotted route>`,
  host `0-0`, direct device `0-1`, daisy-chained `0-1.2`), retimer
  naming (`<router>:<usb4 port>.<index>`, e.g. `0-0:1.1`), and the
  Linux attribute sets for domains (`security`, `boot_acl`,
  `deauthorization`, `iommu_dma_protection`), device routers
  (`authorized` — hidden when the domain level never admits PCIe —
  `boot`, `device`, `device_name`, `generation`, `key` for
  secure-connect devices, `nvm_version` as `%x.%x`, `rx/tx_speed`,
  `rx/tx_lanes`, `unique_id`, `vendor`, `vendor_name`) and retimers
  (`vendor`, `device`, `nvm_version`, `nvm_authenticate`), rendered
  from snapshot data with ABI-documented formats only.
  `sysfs::publish_domain` publishes the domain/device/retimer
  directories under `/sys/bus/thunderbolt/devices/` from the CM's
  live snapshot after every reconcile pass and before a resume
  replay (idempotent; departed routers are withdrawn, CM exit
  unpublishes; `authorized` and `key` of a withdrawn directory no
  longer act, even through a file held open): `domainX/security`
  reads the live level, `deauthorization` reads 1, and a device
  router's `authorized` is writable — `1` authorizes, `0`
  deauthorizes, key/challenge writes are refused
  `EOPNOTSUPP` until `key` staging lands — alongside
  `vendor`/`device`/`generation`/`boot` and retimer
  `vendor`/`device`/`nvm_authenticate`, plus
  `vendor_name`/`device_name`/`unique_id` when the router carries
  a parsed DROM identity (`Router::identity`, below). Attrs with
  no source data (`boot_acl`, `iommu_dma_protection`, `key`,
  `nvm_version`, link speeds, `tb_nvm`) are omitted, not
  fabricated; PCI parenting, bus symlinks and uevents are §8
  remainder.
- `drom::parse` decodes a router DROM image under Linux
  `drivers/thunderbolt/eeprom.c` rules: exact
  `data_len + TB_DROM_DATA_START` size, revision 3 = USB4 DROM
  (16-byte header, product-descriptor entry 9 supplies
  vendor/device, UID not from the header), other revisions = v1
  (22-byte header, UID CRC8 fatal, header vendor/model), data
  CRC32 mismatch flagged on the identity rather than fatal,
  generic entries 1/2 = vendor/device names, port entries record
  disabled/dual-link state. `Identity::unique_id` renders the
  UID-derived UUID exactly as Linux `tb_switch_set_uuid` +
  `unique_id_show` do. The DROM read transport (USB4 DROM config
  reads / EEPROM bit-bang / EFI property) does not exist yet, so
  scan leaves `Router::identity` as `None` and the identity
  attrs stay omitted until it lands (§8).
- `security` is the authorization policy and its live enforcement
  state: Linux levels (`none`/`user`/`secure`/`dponly`/`usbonly`/
  `nopcie`), per-device `authorized`/`boot`/`key` state and the
  `boot_acl` list model. A domain starts at the Linux software-CM
  level `user` (`security::SOFTWARE_CM_LEVEL`), so a PCIe tunnel —
  the DMA-master path — is programmed only for an authorized device
  router (`security::authorize_device`, the call the sysfs
  `authorized` write makes); DisplayPort and USB tunnels are
  never gated. Reconcile creation, tunnel activation and
  suspend/resume replay all consult `security::admits_tunnel`;
  deauthorization (or tightening the level) tears a live PCIe
  tunnel down on the next reconcile pass and a quiesced one is not
  replayed. Authorization is keyed by (domain, route) and is
  dropped when the router leaves the topology, its subtree is
  unplugged, the device at the route turns out to be another one,
  or the CM exits, so a replacement device never
  inherits it. Every scan compares each device router's UID
  (`Router::uid`, ROUTER_CS_7) with the one recorded at its route,
  as Linux `tb_switch_resume` does on resume: a device whose UID
  changed is removed with its subtree and tunnels and scanned again
  as new. After a sleep (`pm::transitions`) a UID that cannot be
  read counts as changed, and under `secure` a device with a key is
  held: the key challenge does not exist yet (§8), so the staged key
  must be cleared before a plain approval works. The sysfs `authorized` write is the userspace
  authorize path; the flip takes effect on the next reconcile
  pass.
- `register_initcalls()` registers PCI discovery at Device and starts one
  task per natively managed controller at Late. MSI-X wakes the task, with bounded timed
  polling when MSI-X is unavailable. No config transaction holds a spinlock
  across an await.
- `icm::domain_statuses() -> Vec<DomainStatus>` snapshots the per-controller
  firmware-CM detection verdict recorded at CM start: `Native`,
  `FirmwareManaged`, `Unsettled`, or `Unreadable`, with the settled
  `REG_FW_STS` value when one was observed; `icm::firmware_managed_count()`
  reports how many controllers the firmware manages. Detection
  (`icm::classify` over sampled `REG_FW_STS` reads) gates CM start per
  controller, before ring 0 and — when no controller is native — before the
  `_OSC` request is made at all. Stood-down controllers get no ring, no
  config traffic, and no device-PM registration.
- `retimer::scan_link(ctl, route, port)` enumerates the USB4 retimers on a
  trained link over the sideband channel: a Broadcast RT Transaction
  (`ENUMERATE_RE-TIMERS`, USB4 v2.0 §8.3.2.3.2) assigns one-based indices,
  then each index's Vendor/Product/Firmware identity, last/cable status,
  authentication status and Link Configuration register are read back
  through the USB4 Port Capability (`PORT_CS_1`/`PORT_CS_2`, Table 8-13).
  The authentication status is read immediately after enumeration, before
  any Port Operation touches the retimer: the Opcode register carries the
  NVM authentication outcome, and a Port Operation completion would
  overwrite it with a clean 0 (Linux `tb_retimer_scan` reads it the same
  way, "before doing anything else"). Topology scan runs it for every
  link-up lane-0 port and publishes the chain as `Port::retimers`; an
  enumeration or agreement fault is published as the typed
  `Port::retimer_fault`, never folded into the empty-chain state.
  `retimer::sb_read`/`sb_write`/`port_op` are the raw sideband and Port
  Operation primitives underneath; each takes an
  `retimer::SbChannel` (the route/port/capability/target/index addressing
  of one transaction, built by `SbChannel::retimer`/`SbChannel::router`)
  and is generic over the config-space seam, which is therefore public
  as `control::Config` (the module's transaction machinery stays
  crate-private).
- `retimer::nvm_sector_size`, `nvm_write`, `nvm_read` and
  `nvm_authenticate` are the retimer firmware-update surface (64-byte
  Data-register blocks, offset staged in Metadata, authenticate restarts
  the retimer and unassigns its index; the outcome is read with
  `retimer::auth_status` after re-enumeration). Writes and
  authentication are refused for cable retimers.
  `retimer::authenticate_and_rescan` is the post-authentication
  bookkeeping: authenticate followed by `scan_link`, returning the fresh
  chain with each retimer's new `auth_status` recorded. The caller must
  allow the restart to settle first — Linux advises five seconds or more
  (`retimer::AUTH_RESTART_SETTLE_MS`) — and the re-enumeration returns a
  typed error when the retimer has not come back yet.
  `retimer::update_retimer_firmware` is the image-supply
  orchestration: it validates a caller-supplied Intel image (Linux
  `intel_retimer_nvm_validate`), writes its digital section at NVM
  offset 0, authenticates, waits the restart settle, and re-enumerates
  with retries, returning the fresh chain; a nonzero `auth_status` on
  the updated retimer is a typed `AuthenticationFailed`, and non-Intel
  retimers are refused (`UnsupportedVendor`) because no other vendor
  has a validated image layout. There is no in-kernel image store or
  provenance policy — the image comes from the caller, as Linux takes
  it from userspace (fwupd) through the `tb_nvm` sysfs binary
  attribute, and the hardware authenticates the signature.
- `retimer::scan_link_down(ctl, route, port)` is the link-down scan for
  a link with no trained link (Linux `tb_retimer_scan` as driven by the
  offline/rescan flow): `retimer::router_offline_mode` takes the port
  offline (`ROUTER_OFFLINE_MODE`, Metadata 0; `router_online_mode`
  restores it with Metadata 1, both raw opcode writes with no completion
  poll, Linux `usb4_port_set_router_offline`), the Broadcast RT
  enumeration runs, the authentication statuses are read, an inbound
  sideband session is opened on every retimer index
  (`SET_INBOUND_SBTX`, best-effort), the chain is probed, the opened
  sessions are closed in reverse index order (`UNSET_INBOUND_SBTX`,
  best-effort), and the port is brought back online — on failure as well
  as on success. No agreement check runs: there is no trained link to
  agree with, so each retimer's Link Configuration is recorded as read
  and only chain termination is enforced. This is an explicit maintenance
  operation, not part of the periodic topology scan (taking a port offline
  on every pass would suppress hotplug and fight link training); its
  driver is the retimer firmware-update orchestration (issue #1122 item
  1), and the platform retimer power-on step Linux performs first
  (`tb_acpi_power_on_retimers`) has no NARF equivalent yet, so the
  function assumes the retimers are already powered.
- `retimer::margining_caps`, `hw_margin`, `sw_margin`,
  `sw_margin_errors` and `sw_margin_errors_ext` are the lane-margining
  Port Operations (USB4 v2.0 §8.3.2.4: `RDCP`/`RHMG`/`RSMG`/`RDSW`),
  run against an `SbChannel` — the router port itself or one retimer
  on the link. `RDCP` reads three capability dwords from the Data
  register (decoded by `MarginCaps`); the runs stage their parameters
  in Metadata (`MarginParams`: lanes, time, right/high, upper eye,
  BER level for hardware, error-counter operation and voltage/time
  offset for software) and read their results from the Data register
  (`HwMarginResults` for `RHMG`, one dword for `RSMG`); `RDSW`
  returns the standard error counters in the completion Metadata
  (`SwMarginErrors`) and the extended counters in four Data dwords
  (`SwMarginErrorsExt`). No caller wires these into a margining
  workflow yet — the operations are the fixture-proved protocol
  surface, for manufacturing/validation use.

The implementation supports USB4 routers with buffer-allocation parameters,
USB3 tunneling between parent/child routers, PCIe tunnelling between an
ancestor router's PCIe downstream adapter and a device router's PCIe
upstream adapter (path hops in both directions, adapters enabled last via
ADP_PCIE_CS_0 PE), and multiple host-to-device DP tunnels per domain. DP
tunnels run at the negotiated envelope — RBR through HBR3 at the adapters'
common lane count — programmed into both adapters' DP_REMOTE_CAP. A DP IN
adapter advertising bandwidth-allocation mode with a decodable granularity
(250/500/1000 Mb/s) is allocated against: the CM publishes its bandwidth
group — tunnels sharing a first fabric link, charged together with the
USB3 tunnels over that link against the link's raw bandwidth less a 10%
guard band — as GROUP_ID/CM_ID/ESTIMATED_BW in ADP_DP_CS_2, grants the
tunnel its payload in DP_STATUS ALLOCATED_BW, and services later
allocation requests (ADP_DP_CS_8 DR/REQUESTED_BW) through the CM
Acknowledge handshake, granting at most what the group has free. Adapters
without allocation mode are programmed in legacy mode at the full
negotiated envelope. `TunnelInfo` publishes each DP tunnel's negotiated
envelope and live grant (`dp`) and every tunnel's fabric consumption in
Mb/s (`consumed_mbps`), so suspend/resume replay rebuilds a DP tunnel at
its recorded rate. Tunnel programming hard-gates on retimer faults:
`Tunnel::activate` — the choke point for `reconcile`'s USB3, DisplayPort
and PCIe paths and the suspend/resume replay — refuses with
`Error::RetimerFault` before any configuration write when any lane port
the path traverses carries a `Port::retimer_fault`; `reconcile` treats
the refusal per-tunnel (skips that tunnel, programs the rest) and
retries it on later passes, so a fault the next scan clears lets the
path program again. Existing enabled
firmware tunnels are preserved and are not represented as newly owned paths.

## 4. Invariants

Ring-zero descriptors and frames stay allocated until DMA is stopped. Failed
bus-master revocation quarantines the controller's DMA/IRQ ownership. Config
submission and receive/repost operations run through the PCI capability's
`invoke` epoch check; revocation stops new work while teardown still quiesces
the owned hardware. A malformed terminal reply poisons the channel. Config
replies must match route, port, space, offset, length and sequence. Each
configuration read or write is sent up to four times (Linux
`TB_CTL_RETRIES`), each attempt with a fresh sequence number and a 100 ms
wait (Linux `TB_TIMEOUT`), and only a timeout is retried. A late reply
to an earlier attempt cannot satisfy a later one, because the sequence
number differs. A transaction that times out on every attempt returns
`Timeout` and leaves the channel usable, as in Linux. A transaction
cancelled mid-wait poisons the channel, because its reply may still be
in flight. Wire packets carry big-endian DWORDs and CRC32C. A received
control frame is accepted on its length (at least the CRC, a DWORD
multiple, within the 256-byte frame) and its software CRC32C alone, as in
Linux `tb_ctl_rx_callback`; the packet type is the descriptor's EOF PDF.
The descriptor's SOF PDF (on a RAW ring the NHI reports the PDF there too)
and its CRC_ERROR / BUFFER_OVERRUN flags are not consulted.

Capability chains, topology depth, event queues and packet lengths are
bounded. Detach removes the affected subtree before rediscovery, including
replacement hardware at the same route. Tunnel writes are journaled before
submission, rolled back in reverse order, and never replace enabled paths.
Hop pending is read from DWORD 1 and must clear before credits are released.
USB3 bandwidth ownership uses the CMR/HCA handshake in both directions.
Protocol adapters retain vendor-defined ingress credit/flow-control fields.


DP bandwidth groups are never overcommitted: a tunnel's envelope is fitted
under its group's free budget — the first link's budget less every live
tunnel charged to the group, USB3 tunnels included — by stepping the rate
down, then halving the lanes and restarting the rate ladder, before any
path is programmed, and a tunnel that cannot fit even at RBR x1 is refused
unprogrammed. Allocation requests are granted at most the group's free
remainder and never silently dropped; a grant below the request is the
renegotiation signal to the source. DP allocation writes (DP_REMOTE_CAP,
the ADP_DP_CS_2 group/estimate fields, the DP_STATUS grant) are journaled
like every other tunnel write and roll back with the tunnel. A reduced
grant does not reprogram the programmed envelope: the source re-trains
within the granted envelope, conveyed by ALLOCATED_BW and ESTIMATED_BW.
The published tunnel set is the allocation ledger — a tunnel is published
when its activation completes and removed when its teardown completes, so
accounting never charges a half-programmed tunnel and never misses a live
one.

PCIe tunnelling is gated on the
PCIe bit of the `_OSC` grant at both layers: without it, router
configuration never sets ROUTER_CS_5 PTO and `reconcile` never programs a
PCIe path; with it, a device router's PTO is set only when its parent
router carries a PCIe downstream adapter. A PCIe downstream adapter
serves at most one live PCIe tunnel, and a tunnel's origin is the
nearest ancestor router carrying one. The native CM joins the
device-PM fan-out with a state-checked handler: system suspend is refused
(`Busy`) when a domain's CM has exited with tunnel writes unrolled-back,
or when a live tunnel or a logged-in XDomain link has no CM task to look
after it. Live tunnels do not refuse a sleep. In the last suspend phase
(`tb_suspend_noirq`), when every device behind them sleeps, the CM task
drains the DisplayPort paths (hop drain before credit release, via the
journaled teardown) and records them. The USB3 and PCIe paths stay in the
routers, so the devices behind them can wake the system. In the first
resume phase (`tb_resume_noirq`) the CM re-scans
the topology, confirms by UID that each device router is the one it
recorded (§3, `security`), takes down the paths the routers kept, and
replays each tunnel through its original activation path, in its original
order; tunnels of a
device that changed and endpoints
missing from the re-scan are dropped, and a replay that fails rolls
back through its own journal and is named in the replay-failure
registry (the resume handler reports it as `DriverError` and retries it
once; it does not refuse the next sleep). While a
domain is quiescing or quiesced, its CM does not scan or reconcile —
rediscovery never reprograms paths suspend drained.

The host controller itself sleeps in D3, put there by the PCI bus (the
registration names each native NHI, and the NHI may wake the system, as
Linux `nhi_probe` allows). Its registers do not answer then, so each CM task
parks first (`sleep`), as an asynchronous hook ahead of the device phases.
It puts the routers to sleep, the farthest ones first, with wakes for the
links in use and for the USB 3 and PCIe devices behind them (Linux
`tb_switch_suspend`), then stops ring zero, the interrupts and bus
mastering, and touches nothing until the resume hook. After that it brings
the controller up in the probe order, scans, confirms the devices and turns
the wakes off. A task has 10 seconds to park. When its controller does not
stop, the handler refuses the sleep (`Busy`), so no controller loses its
power under a running task.

A domain with live tunnels parks later, for the devices still work over them.
Its task holds still from the hook on. The handlers of the two phases with
interrupts off then have it park and, on resume, bring the tunnels up. No task
runs in those phases, so the handler polls the domain's future itself
(`sleep::drive`), for at most 10 seconds on the way down and 20 on the way up.
A device link from the host interface to each PCIe port that names it in
`_DSD` (`usb4-host-interface`, Linux `tb_acpi_add_links`) puts that port, and
all below it, to sleep first and wakes it last.

The loadable module owns ring zero alone and no tunnels. Its sleep callback
(`narf_register_device_pm`) stops the ring, the interrupts and bus mastering,
and starts them again on resume. The host test `src/module_tests.rs` runs it
against a model of the NHI.

Host-to-host XDomain runs inside the CM task under the XDomain `_OSC`
grant: the engine probes each depth-1 router (a peer host) by UUID
exchange, fetches and validates its property block (fail-closed: strict
per-message lengths, bounded block size, root/directory structure and
payload bounds all checked before any state is taken from it; directories
nest at most 8 deep, as in `tb_property_parse_dir`, and entries that share
directories or data have the block read for 65536 dwords at most), and
answers inbound requests from the same rules — an unknown destination
UUID draws an error response, an out-of-range properties offset draws
silence, and malformed frames are dropped. UUIDs are on the wire in the
byte order of `UUID_INIT` (the first three fields big-endian), and a UUID
answer ends with the route it was asked by, which a peer may leave out.
A peer whose generation
advances restarts its ThunderboltIP session; a properties-changed
notification at the same generation revalidates the view without
dropping the session. Peer errors are absorbed into per-peer state and
never fail the CM loop. The ThunderboltIP login is mutual: the link is
up only once both directions have logged in, after which Ethernet
frames cross fragmented into 4 KiB data frames and are reassembled
under the reference validation rules (strict index order, first
fragment's count and id, any failure discarding the packet in
progress). The data transport follows the session exactly: when the
mutual login completes, the engine binds one through the control
channel — the channel allocates a per-direction HopID pair, starts
and primes the NHI frame-mode data rings (TX `RING_FLAG_FRAME`; RX
`RING_FLAG_FRAME | RING_FLAG_E2E` with the frame-start/end PDF
masks), and only then approves the in-router DMA paths (the NHI
adapter entry at the TX ring HopID forwarding to the lane adapter
at the peer's announced transmit path; the lane entry at the
announced local path `0xf` forwarding to the NHI adapter at the RX
ring HopID, charged the buffer-allocation class credit) — paths
last, so no frame can arrive at an unprimed ring. Data-path
entries, like tunnel entries, are never replaced while enabled; an
occupied entry, an out-of-range announced path, or an exhausted
credit pool refuses the binding, and a failed binding leaves the
login standing with the link down, retried on the next CM pass.
The published link is up only while a transport is bound; when the
session ends or the peer leaves the topology, the paths are
disconnected (hop drain before the saved entries are restored)
before the transport drops and its rings stop. Frames submitted
to a stopped or full data ring are refused and counted, never
posted. Suspend composition: before a domain parks or holds still, the
engine logs out of every session and releases its paths and rings
(`tbnet_suspend`); a peer that does not answer is torn down here alone. After
resume the engine re-reads peer properties and re-logs in, which is the
XDomain half of the replay world (tunnel replay restores paths; XDomain
replay re-establishes sessions). Transport failure
clears public snapshots and attempts owned-path
teardown; a poisoned channel can prevent that teardown, and the orphaned
domain's refusal persists until a CM for it tears the paths down.

The native CM never touches a firmware-managed controller. ICM detection
reads `REG_FW_STS` and nothing else: the register's host-writable ICM
control bits and the ICM mailbox registers are never written, ring 0 is
never started for a stood-down controller, and a controller whose firmware
status will not settle or cannot be read is stood down from rather than
fought over. Detection is per controller — one firmware-managed controller
neither blocks nor is endangered by a native CM on another.

Retimer sideband access is bounded at every layer: one `PORT_CS_1`
transaction waits at most 500 ms for Pending to clear, a Port Operation
at most 500 ms (1000 ms for an NVM block write) to complete, and at most
six retimers are probed per link. A retimer conversation that fails —
no response mid-chain, a refused or structurally wrong reply, an
operation completing `ERR `/`!CMD`/garbage — is a typed
`retimer::Error` in the published snapshot, not a hang, a panic or a
silent empty chain. Lane bonding is verified, not assumed: every
retimer's Phase 3 Link Configuration decision nibble must equal the
router port's own, and a non-empty chain must end in a retimer that
reports itself last; a disagreement is
`Error::BondingDisagreement`/`ChainNotTerminated`, never a silent
downgrade to a single-lane assumption. The first `SET_INBOUND_SBTX` to
a retimer is allowed exactly one No Response retry (the Re-Timer
Specification does not require an RT response to it); all other No
Response outcomes are terminal. NVM writes stage the full 64-byte Data
register per block with zero padding — a block write programs the whole
register — and `NVM_AUTH_WRITE` is issued as a raw opcode write with no
completion poll, because authentication restarts the retimer and
unassigns its index.

## 5. Architecture notes

The transport is shared across x86_64 and aarch64 and uses the bus/DMA/IRQ
abstractions. Intel MSI-X uses automatic interrupt clearing; AMD uses explicit
W1C for the TX/RX ring-zero bits. Physical AMD hardware remains unvalidated.

Controller bring-up in the Late-stage worker follows Linux `nhi_probe`
(`nhi.c:1339-1404`). A USB4 v2 host interface (`REG_CAPS` version
≥ 0x40) has its host router reset through `REG_RESET.HRR` before
interrupt and bus-master setup: 100 ms settle, then up to 500 ms for the
hardware to clear HRR. A timeout is logged and bring-up continues, as in
Linux. A USB4 v1 host interface — AMD Pink Sardine among them — defines
no host-router reset and is never written. Only natively managed
controllers are reset. Next, every ring interrupt is masked and its
latched status is cleared (`nhi_disable_interrupts`: write-1-to-clear at
`REG_RING_INT_CLEAR` on non-Intel NHIs such as AMD, a status read on
Intel). Then come ring-zero MSI-X — with the PCI INTx Disable bit set
while MSI-X is on, as Linux `pci_intx_for_msi` does (`msi.c:745`) —
memory space plus bus mastering (`pci_set_master`, `nhi.c:1389`), and
only then the rings
(`tb_ctl_start`): no ring runs before the function may master the bus. A
ring start that fails revokes bus mastering. If revocation also fails,
the DMA memory stays owned (quarantined). Teardown follows Linux remove:
stop the rings (which turns MSI-X off), mask and clear the interrupts
again, give INTx back if MSI-X was on (`pci_msix_shutdown`), then revoke
bus mastering.

## 6. Dependencies and references

`bus`, `io`, `interrupts`, `capabilities`, `aml`, `scheduler`, `time`, `power`.
Register fields and protocol behavior were checked against local Linux
`/usr/src/linux/drivers/thunderbolt/{pci,nhi,ctl,usb4,path,tunnel,switch,cap,xdomain,tb}.c`,
`nhi_regs.h`, `tb_regs.h`, `tb_msgs.h`, `drivers/net/thunderbolt/main.c`
(the ThunderboltIP data plane: ring parameters, PDF masks, path
approval ordering), and `drivers/acpi/bus.c`. Retimer
sideband registers, `PORT_CS_1` fields and Port Operation FourCCs follow
the USB4 Specification v2.0 (June 2023) Table 4-18, Table 8-13 and
Table 8-64 (§4.1.1.2, §4.1.1.3, §8.3.2), cross-checked against Linux
`sb_regs.h`, `usb4.c` and `retimer.c`; retimer-specific operations
(`SET_INBOUND_SBTX`, the NVM operations) are defined by the USB4
Re-Timer Specification.

## 7. Stage assignment

Stage 5 Silicon. QEMU executes memory-backed ring and config-device models;
it does not emulate an AMD USB4 dock or prove physical monitor output.

## 8. Open work

Hardware validation; firmware tunnel adoption; controller reset recovery after resume
exists (`topology::resume_scan` re-initializes a dead controller and retries the
scan once before replay, #2033) — what remains is silicon evidence of which
controllers actually reset on resume;
link bonding and retimer policy.
Legacy ICM is closed by detect-and-defer (§3): firmware-managed hosts are
stood aside from, and implementing the ICM protocol itself — or adopting
the firmware's tunnels — is out of scope by design, not pending work.
XDomain remainders: data-ring completion harvesting is polled from
the CM pass cadence — no data ring gets its own MSI-X vector yet
and the descriptor INTERRUPT bit is never set, so receive latency
is bounded by the pump interval rather than by an interrupt; the
RX descriptor CRC-error and buffer-overrun flag bits are not
modelled (reassembly validation is the content check); and the
DMA path's buffer-allocation credit uses the class the crate's
tunnel model charges host-originated data paths, where the
reference CM programs XDomain DMA tunnels through the same
`tb_path` machinery (a silicon pass should confirm the class
against the router's parameter table). The
local XDomain UUID is a deterministic derivation from the domain and
router identity (enumeration surfaces no firmware UUID); it is a
stable placeholder, not a provisioned identity.
DP remainders: UHBR (128b/132b) tunnel envelopes, Gen 4 asymmetric link
transitions, and renegotiating the programmed REMOTE_CAP envelope itself
in response to allocation changes (today the source re-trains within the
granted envelope).
Retimer remainders: the firmware-update orchestration exists
(`retimer::update_retimer_firmware`: caller-supplied Intel image,
format validation, write, authenticate, rescan with retries — issue
#1122 item 1), but no userspace ABI yet hands it an image (NARF has
no sysfs surface to attach Linux's `tb_nvm` binary attribute to); the
link-down scan is orchestrated as
an explicit maintenance operation (`retimer::scan_link_down`: router
offline mode plus `SET_INBOUND_SBTX`/`UNSET_INBOUND_SBTX` session
management around a scan before training, port restored online on
failure as well as success) but has no driver yet — the periodic
topology scan still covers trained links only, and the platform
retimer power-on step has no NARF equivalent; post-authentication
bookkeeping is a production function (`retimer::authenticate_and_rescan`,
with the authentication status read before any Port Operation can
overwrite it) awaiting the same image-supply caller; lane margining
Port Operations (`RDCP`/`RHMG`/`RSMG`/`RDSW`) are implemented as a
fixture-proved protocol surface with no caller wiring them into a
margining workflow yet; and `reconcile`
hard-gates tunnel programming on a port's `retimer_fault` (see §3):
a path over a faulted lane port is refused with
`Error::RetimerFault` before any configuration write, per-tunnel,
and retried on later passes once the scan clears the fault.
PCIe remainders: a pre-activation wait for the PCIe adapters' LTSSM
Detect state, and a runtime PCI rescan of the NHI's companion bridge so
tunnelled devices enumerate without a reboot (the CM publishes tunnels;
registering newly appeared PCI devices is a bus-subsystem surface).
Security remainders: filesystem publication of `/sys/bus/thunderbolt`
(the userspace `authorized`/`key`/`boot_acl` write path enforcement
now waits on), the `secure` key-challenge protocol (a plain authorize
under `secure` with a key staged is refused until it exists), DROM /
unique_id identity to key authorization and `boot_acl` on the device
rather than its route (a device that returns, or moves to another port,
needs approval again), and pre-boot ACL admission at first scan.
AMD source encoder setup, firmware loading and link training belong to GPU.
Composed-fixture boundary (issue #1098, `dock_tests`, seam #1188):
the end-to-end dock scenario composes every stage this CM owns —
ICM gate, enumeration with retimer chains, the retimer NVM path,
USB3 + DP + PCIe tunnels under the full `_OSC` grant, the
device-PM suspend/replay cycle, XDomain discovery/login/Ethernet,
and the logged-in-link suspend veto — plus the two cross-crate
stages through test-only optional deps (kernel-test feature) on
the crates that own them, which change no production dependency
of the CM: the USB PD contract is negotiated live by two
production `TcpmPort`s over a fixture cable (stage P; the
detach/reattach proof lives in drivers/usbpd's own back-to-back
test, with the detach-reset fix #1193), USB4 alt-mode entry is
driven through the production entry ports (Discover Identity →
Enter_USB, #1194; link training follows contract-live AND
entry-recorded, never the contract alone), and the USB class-device
cascade runs from the published USB3 tunnel through the
production hub walkers and class-registry matching (stage 3b).
Probe execution itself (control/bulk transfers) stays the USB
programme's xHCI-bound surface, as does the
interface-triple dispatch inside drivers/usb's `match_entry`.

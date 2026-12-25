# USB-C port drivers — specification

## 1. Purpose & scope

Provide firmware-owned UCSI connectors and host-owned Type-C port controller
(TCPC) drivers. UCSI/firmware owns PD policy and the mux on ACPI laptops;
raw TCPC drivers supply the physical transport to `narf_usbpd::tcpc`.

## 2. Assumptions

UCSI requires an enabled ACPI `PNP0CA0`, a valid shared-memory `_CRS`, and
revision-1 `_DSM` read/write functions. PCI NHI enumeration alone does not
establish UCSI availability. Raw TCPC probing is suppressed when a PNP0CA0
exists to avoid competing with firmware for the same controller.

## 3. Public interface

- `dp_gpu_bridge::DpLinkConfig::caps()` derives the training caps a DP
  Alt Mode entry imposes: lanes from the pin assignment (A/C/E 4,
  B/D/F 2) and the per-lane rate ceiling from the Configure signalling
  enum (`DpSignaling`: 1 HBR3, 2 UHBR10, 3 UHBR20; 0/reserved is
  unknown, not unlimited). UHBR13.5's separate Configure bit is not
  carried yet. GPU bridges compose these caps with source and sink
  (DPCD) caps; a bridge that records an entry removes it in
  `exit_dp_mode` so detach cannot leave a stale link to consume.
- `dp_gpu_bridge::DpAltModeGpuBridge::exit_dp_mode(ConnectorId)` stops a
  retained GPU session on detach; the default is a no-op for bridges without
  a retained owner. `notify_dp_exited` snapshots the registry, invokes every
  bridge without the registry lock, and reports failure after delivering
  all exits. Each bridge releases only its own connector session. TCPM DP
  discovery retries a refused stop while detached and resets discovery and
  per-attach dispatch only after exit succeeds; reattach can then configure
  a fresh session. Contract renegotiation alone does not tear down DP.
  Once DP Alt Mode is active, `NotReady`, `EdidUnavailable`, or an empty GPU
  bridge registry keeps a retry state and re-attempts handoff from the bounded
  100 ms task loop. A successful handoff or hard `ModesetFailed` result stays
  latched until detach. Retry state is still an owner for detach purposes, so
  uncertain hardware from an unsuccessful attempt cannot escape its exit hook.
  Dispatch and detach use separate atomically claimed states; detach waits out
  an in-flight entry, and a refused exit restores its prior owner state.

- `ucsi::Transport` supplies bounded version, CCI, control and message accesses.
- `ucsi::Ppm<T>` owns and serializes async reset, initialization, polling and
  mode selection. Known UCSI versions 1.0/1.1/1.2/2.0/2.1/3.0 are accepted.
- `ucsi::connectors()` returns `Connector` snapshots keyed by `(ppm, number)`.
  `available` distinguishes a working PPM from transport failure. Snapshots
  expose connection/data/power state, firmware CAM/SVID/VDO, and orientation
  only when the UCSI version reports it. UCSI numbers are never GPU indices.
- `ucsi::register_observer(Arc<dyn ConnectorObserver>)` delivers the current
  snapshot and changes in task context, with no registry lock held.
- `Ppm::set_mode` requires firmware's alternate-mode override feature,
  validates PPM/connector identity and refreshes connection/mode support.
  Its mode-specific configuration is a Configure VDO, not a lane count.
- UCSI publishes `extcon::typec::FirmwareState` without programming a host mux.
- TCPC bindings publish one `TypecConnector` per binding through BOTH the
  extcon registry and `TYPEC_REGISTRY` at creation (`register_port`); the
  TCPM task mirrors attach, power/data roles, orientation, and DP Alt Mode
  entry/exit into it, and detach clears roles and entered modes. UCSI
  connectors take the same dual-registry creation path, so the Type-C class
  is the single publication path for both producers; a connector is owned
  by exactly one producer and is registered exactly once.
- Existing TCPC drivers register `Arc<dyn Tcpc>`; production I2C drivers retain
  their granted `Cap<I2cBus, Write>` and use capability-checked operations.
- EPR policy (`policy::SinkPolicy::evaluate_epr`,
  `policy::SourcePolicy::evaluate_epr_request`,
  `policy::SourceEprEntry` / `policy::SinkEprEntry`) is opt-in per port
  (`epr_capable`, default off). The source advertises the EPR Mode Capable
  bit on PDO #1 only, resolves EPR positions 8..=11 against `epr_pdos`,
  verifies the EPR_Request PDO copy byte-for-byte, and runs the §6.4.10.1
  entry sequence in `SourcePort` Ready (`EprEntryPending` state) with the
  cable-capability input fed via `SourcePort::set_cable_epr_capability`
  (fail-closed: unknown cable never yields Enter Succeeded). EPR_Request
  handling, EPR exit (re-advertise on SPR contract, Hard Reset on EPR
  contract), and `PortStepOutcome::EprModeEntered` are live on the source
  side; sink-side entry initiation awaits the policy-driven sink engine.
- `altmode_usb4::Usb4EntryPort` drives USB4 entry on a `TcpmPort`
  once its contract is live: source-attached (DFP) ports discover
  the partner and transmit the Enter_USB message on a USB4-capable
  Identity ACK; sink-attached (UFP) ports answer Discover Identity
  and record inbound Enter_USB parameters (`usb4_entered` /
  `entered_eudo`). Production task registration is a follow-up —
  real entry parameters must come from host capabilities and SOP'
  cable discovery, not fixture values.
- `TcpmPort` drives both power-role engines and routes role swaps:
  `initiate_{pr,dr,vconn}_swap` for the source engine,
  `initiate_sink_{pr,dr,vconn}_swap` for the sink engine. A completed
  PR_Swap flips the port-level state (`AttachedSrc` ↔ `AttachedSnk`)
  and the contract is renegotiated from scratch; data role, VConn
  supply, and the negotiated PD revision carry across the swap. The
  source engine negotiates that revision from the sink's Request
  header (`SourcePort::negotiated_rev`, Rev 1.0 refused), stamps it
  on every later header, and in `SRC_READY` answers Get_Revision
  (RMDO) and Get_Source_Cap (caps re-send), accepts
  Alert/Battery_Status, and answers any other control message with
  Not_Supported at Rev 3.0 / Reject below it (Linux tcpm's rule). Sink swap answers are policy-gated by
  the `SinkPolicy` accept flags, wired into the sink engine at
  `TcpmPort` construction (default: reject all).
- `cable_discovery::CableDiscoveryPort` drives SOP' / SOP'' cable discovery
  from a live TCPM port: Discover Identity to SOP' post-contract, chaining to
  SOP'' for an active near plug reporting SOP'' support, with terminal states
  Done / NotPresent / Failed / Unsupported. Ports are registered in
  `CABLE_DISCOVERY_PORTS`; `cable_identity()` exposes the decoded
  `CableIdentity` (near plug plus far plug when obtained; each plug keeps
  the ACK's VDOs — ID Header, Cert Stat, Product, cable VDOs, the cable VDO
  read from the fourth object — and its PD revision) and detach clears
  it. Terminal outcomes are also reported to the EPR entry hook
  (`SourcePort::set_cable_epr_capability`): Done reports the near plug's
  EPR capability, NotPresent / Failed / Unsupported report not-capable,
  and detach clears to unknown. DP Alt Mode discovery waits for `settled_for(connector)` so the two
  post-contract discovery tasks never race on the single TCPC RX FIFO.
  TCPCs with no SOP* transmit path (e.g. firmware-mediated TPS65987) settle
  as Unsupported.
- USB role switches (`usb_role`): a UCSI connector's firmware node is the
  PPM's ACPI child by index or `reg` (`ucsi_find_fwnode`) and its data
  capability comes from GET_CONNECTOR_CAPABILITY; the connector sets the
  role switch that node references as `ucsi_register_port` (no USB data →
  none) and `ucsi_partner_change` do on a connect or partner-type change —
  UFP partners host, DFP partners device, cables and detach none, the class
  data role following. An unavailable PPM changes nothing. TCPM attach,
  detach and DR-swap outcomes set the role as `tcpm_set_roles` does for a
  DRD port; TCPC connectors are DRD with a `dr_set` that requests a DR_Swap
  (`-EAGAIN` before a contract; the swap is requested, not awaited). The
  sink-attach data role is the sink engine's DFP state. The UCSI task
  (`publish`) and the TCPM task (`sync_typec_connector`) await the switch,
  whose provider may sleep; the `typec-usb-role-class` initcall installs
  the executor's `spawn` as the role-switch class's work spawner.
- Type-C switches and muxes (`ucsi_mux`): a UCSI connector drives the
  orientation switch and mode mux its firmware node references in
  `ucsi.c`'s order — at registration with a partner, orientation then USB
  role; on connect, the partner's mode (`TYPEC_STATE_USB` with USB data,
  the audio / debug accessory modes) then the role then the orientation; on
  a partner-type change, mode then role; on disconnect, role none,
  orientation none (UCSI 2.0+ only: 1.x reports none) and the safe state.
  Alternate-mode mux states come through the Type-C bus (below), not from
  here. The switch and mux calls are awaited like the role switch: the
  provider may sleep (the Intel PMC mux waits for the PMC IPC).
- `acpi_glue::acpi_find_child_device(parent, adr, check_children)` is
  `glue.c`'s child-by-`_ADR` lookup with its `_STA` / `_HID` / video
  scoring among duplicates (`acpi_find_child` over `AcpiChildFacts`);
  `acpi_child_nodes(parent)` lists a companion's child nodes in order.
  `dp_gpu_bridge` re-exports `Fwnode` for GPU drivers.
- `fwnode_acpi::install` serves ACPI firmware nodes to
  `narf_drivers_extcon::fwnode`: `_DSD` device properties, child `Device`
  objects, references to devices, `_STA` availability; `_DSD` data subnodes
  (and so ACPI graphs) are not parsed. The `typec-usb-role-class` initcall
  installs it and creates `/sys/class/typec`, `/sys/class/usb_role` and
  `/sys/class/typec_mux` ahead of the port drivers.
- Type-C class devices (`typec_devices`): a UCSI connector registers its
  port with the `TypecCapability` `ucsi_register_port` builds from
  GET_CAPABILITY and GET_CONNECTOR_CAPABILITY, then follows each published
  state as `ucsi_handle_connector_change` does: partner on connect
  (accessory from the partner type, PD from the power mode, the UCSI 2.1
  partner PD revision), cable from GET_CABLE_PROPERTY with its SOP' plug
  when the PPM reports cable and alternate-mode details, SOP and SOP'
  alternate-mode counts, power operation mode; disconnect removes cable
  then partner, an unavailable PPM changes nothing. A TCPC port registers
  with `tcpm_register_port`'s capability (DRP/DRD, Type-C 1.2, PD 3.0,
  orientation aware) and its `dr_set`; attach registers the partner
  (accessory from CC), the power operation mode follows Rp and the
  contract, VCONN follows the engine that owns the attach, an identified
  SOP' cable registers with its plug, and detach removes cable and partner.
- UCSI alternate modes (`ucsi_altmodes`): GET_ALTERNATE_MODES is read for
  the connector at init (up to `num_alt_modes`) and for the partner and
  SOP' plug per connection, deduplicated as `ucsi_altmode_is_duplicate`
  does (`Connector::modes`, `partner_modes`, `plug_modes`). The modes
  register as Type-C class alternate modes: the connector's when the port
  is first available, the partner's once it is registered with a PD
  contract, the plug's with the plug. The partner modes' `active` follows
  the CAM at registration, on a CAM change and on a partner change. The
  partner's modes go first at disconnect. `PpmCommands` /
  `register_ppm(path, ..)` give the alternate-mode operations the PPM's
  command path; `ucsi_acpi` serializes it with its own polls behind one
  async lock.
- UCSI Power Delivery objects (`ucsi_pd`): with `UCSI_CAP_PDO_DETAILS`,
  GET_PDOS is read four PDOs at a time, up to seven. The connector's source
  and sink PDOs are read at init (`Connector::port_pdos`). The partner's
  are read once per connection under a PD contract, source then sink
  (`partner_pdos`, where `None` means a failed read). The connector's
  `pd<N>`, with the PPM's PD revision, registers with the first available
  state and the port links to it. A PD partner's object registers under
  the partner. A failed read stops it as `ucsi_register_partner_pdos`
  does. Otherwise it gets its capabilities and the partner's link. It goes
  first at disconnect.
- DisplayPort over UCSI (`ucsi_displayport`): the connector's DisplayPort
  mode (or NVIDIA VirtualLink) has its VDO completed with DP signalling,
  receptacle and pin assignments C / D / E. Its ops answer the DisplayPort
  driver as `ucsi/displayport.c` does:
  - Enter checks GET_CURRENT_CAM: success for this mode current,
    `-EBUSY` for another;
  - Status Update gets a Status VDO guessed from the capabilities;
  - with `UCSI_CAP_ALT_MODE_OVERRIDE`, Configure sends `SET_NEW_CAM` with
    the Configure VDO and Exit sends `SET_NEW_CAM` to leave;
  - without it, only the first Enter and Configure are answered.
  Answers are sent from class work; `ucsi_displayport_remove_partner` drops
  pending ones.
- DisplayPort Alt Mode driver (`typec_displayport`, `typec_displayport_init`):
  binds partner modes of SVID 0xff01 on the Type-C bus when the port is the
  data host and the pin assignments meet. It runs Enter, Status Update and
  Configure with Linux's pin-assignment choice, and sets the mux to the
  safe state and then `TYPEC_DP_STATE_<pin>` with the Status / Configure
  VDOs. HPD goes to
  `dp_gpu_bridge::drm_connector_oob_hotplug_event(fwnode, connected)`, for
  the connector the port's `displayport` reference names (or the port's
  node). A bridge claims it through `oob_hotplug_event`; the default is
  `NoSuchConnector`. The `displayport/` group has `configuration`,
  `pin_assignment`, `hpd` and `irq_hpd`. Cable-plug (SOP') ops are absent:
  a plug mode is dropped as Linux drops one whose Enter fails.

## 4. Invariants

A single task owns each PPM; the alternate-mode operations' commands take
the same async lock between its polls. Command completion and acknowledgement complete
before another command starts; command errors still receive an ACK. Connector
changes are preserved independently. Transport/ACK failure or cancelled
commands poison the PPM until reset. Shared-memory accesses and all firmware
lengths/connector indices are checked. Failed workers publish unavailable
state, retry reset at bounded intervals, and stop after three failures.

The tasks of a TCPM port (the port itself, cable discovery, DisplayPort
alternate mode) run on any CPU and hold `TcpmPort::lock_work` for each step,
so that one at a time uses the chip, its receive FIFO and the port state.
Linux runs all of them on the port's one `kthread_worker`, under `port->lock`.

PM gates prevent AML/shared-memory access during suspend; in-flight commands
return Busy to the system suspend caller. Resume requests a PPM reinitialization.
No hardware polling holds a spinlock or runs a custom busy-spin loop.

## 5. Architecture notes

The ACPI transport maps firmware RAM write-back, uses volatile little-endian
accesses and fences, and registers an ACPI Notify handler on each PNP0CA0
device (#1218): the handler only sets the owning task's kick flag (it never
issues commands or evaluates AML in Notify context), and the task's poll wait
re-checks the flag every 10 ms, so firmware-signaled events are observed
within ~10 ms. The Notify event value is ignored — Linux's `ucsi_acpi_notify`
likewise ignores it and just re-reads CCI — and polling every 100 ms
(1000 ms after failures) remains as the fallback for platforms whose firmware
never notifies and as the cadence for state drift without a Notify.
The protocol and fake-device tests run on x86_64 and aarch64.

## 6. Dependencies and references

`aml`, `memory`, `scheduler`, `time`, `power`, `drivers/extcon`, `drivers/i2c`,
`usbpd`, `capabilities`. UCSI register layouts/handshakes were checked against
`/usr/src/linux/drivers/usb/typec/ucsi/{ucsi.h,ucsi.c,ucsi_acpi.c,displayport.c}`.
The existing TPS65987 driver references TI SLVUBH2A/SLVSEX0F; FUSB302 references
ON Semiconductor FUSB302B/D and USB Type-C/PD specifications.

## 7. Stage assignment

Stage 5 laptop connector integration. Fake transports test status versions,
command/ACK sequencing, event preservation and failure poisoning. Physical
Lenovo firmware has not been exercised by this change.

## 8. Open work

Broader platform quirks.
GPU source modesetting and native USB4 tunneling are separate subsystems.
EPR follow-ups: EPR_Source_Capabilities / EPR_Sink_Capabilities extended-message
transport (§6.5.15) for EPR contract advertisement after entry; sink-side EPR
entry initiation once the sink engine is policy-driven; EPR keepalive timers
(tSinkEPRKeepAlive / tSourceEPRKeepAlive) and tEnterEPR; VCONN-Swap-during-entry
(the entry machine fails with NotVconnSource when the source is not already
the VCONN supplier).

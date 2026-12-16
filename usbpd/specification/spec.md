# narf-usbpd — USB Power Delivery + Type-C Port Manager

Clean-room implementation of USB-PD message framing and the
Type-C Port Manager (TCPM) sink-role state machine.

## Sources (public only)

All code is derived strictly from the references below. **No GPL
or Linux `drivers/usb/typec/` source material was consulted at any
point.**

### USB-IF specs (download from <https://www.usb.org/document-library>)

- **USB Power Delivery Specification, Revision 3.1, Version 1.8**
  (USB-IF). §6.2.1 (message header), §6.4.1 (Power Data Objects),
  §6.4.2 (Request Data Object), §6.4.4 (Vendor Defined Messages),
  §6.4.9 (EPR_Request Message), §6.4.10 (EPR_Mode Message, EPR
  Mode entry/exit, operation in EPR Mode), §8.3.3 (sink Policy
  Engine state machine).
- **USB Type-C Cable and Connector Specification, Revision 2.2**
  (USB-IF). §4 (CC pin meanings, Rd/Rp termination), §4.5 (port
  attach/detach behaviour).
- **USB Type-C Port Controller Interface Specification (TCPCI),
  Revision 2.0** (USB-IF). §4 (TCPC register interface), §4.4
  (CC sense + role programming).

### VESA specs

- **DisplayPort Alt Mode on USB Type-C Standard, Version 2.0**
  (VESA). §4 (mode discovery sequence, SVID 0xFF01), §6.2
  (DP_Status VDO), §6.3 (DP_Configure VDO), §6.5 (pin assignments
  A..F).

## Scope

### Landed today
- **`message`** — Header encode/decode + CtrlMsg/DataMsg enums
  (full control table through Get_Revision 0x18, incl.
  Not_Supported / Get_Source_Cap_Extended / FR_Swap; reserved
  values decode to `None`), Specification Revision negotiation
  (`SpecRev::negotiate`: lowest common revision, Rev 1.0
  unsupported; `unsupported_reply`: Not_Supported from Rev 3.0,
  Reject before it, per Linux tcpm), and the Revision Message
  Data Object codec (`RevisionDataObject`, RMDO bits 31..16;
  `CURRENT` is Revision 3.1 Version 1.8) for answering
  Get_Revision. Power
  Data Object codec (Fixed/Variable/Battery/Augmented per §6.4.1)
  and Request Data Object codec (§6.4.2). EPR wire types: EPR AVS
  APDO (sub-type 01b, §6.4.1.2.5.2 tables 6.14/6.21), AVS RDO
  (table 6.27), EPR_Mode/EPRMDO (table 6.51) with Enter/Enter
  Acknowledged/Enter Succeeded/Enter Failed/Exit actions, EPR
  Request (0x09) and EPR_Mode (0x0A) data message types, EPR Mode
  Capable bits (Fixed PDO bit 23, RDO bit 22), and 4-bit RDO object
  positions (SPR 1..=7, EPR 8..=11 per §6.4.2.1). EnterUsb decodes
  (0x08) with the Enter_USB Data Object codec (§6.4.9): USB mode,
  DRD flags, cable speed/type/current, PCIe/DP/TBT3/host-present
  flags, strict on reserved field values.
- **`tcpc`** — `Tcpc` trait: `set_role`, `cc_status`, `set_vbus`,
  `set_vconn(enable, VconnPin)`, `set_current_limit`, `poll_alert`
  (default `Unsupported` for chips without the switch or surface),
  `transmit`,
  `receive`, `hard_reset`. CcState/PortRole enums. SOP*-targeted
  I/O via `transmit_sop` / `receive_sop` plus `SopTarget` (Sop /
  SopPrime / SopDoublePrime); the defaults delegate SOP to
  `transmit` / `receive` and report `Unsupported` for SOP' / SOP''.
- **`tcpm`** — Sink-role policy-engine state machine
  (Unattached → AttachWait → Attached → Startup → Discovery →
  WaitCaps → EvaluateCaps → SelectCapability → TransitionSink →
  Ready). Lands a `Contract { object_position, voltage_mv,
  op_current_ma }` on PS_RDY. The sink negotiates the PD revision
  from the Source_Capabilities header (`negotiated_rev`, Rev 1.0
  refused) and stamps it on every header it sends. In `Ready` the
  sink answers
  partner-initiated PR_Swap / DR_Swap / VConn_Swap per the swap
  policy (default: reject all) and can initiate swaps itself; a
  completed PR_Swap flips the port to source role and the contract
  is renegotiated from scratch. Data role, VConn-supplier, and
  negotiated-revision state are port-level properties carried
  across a swap (`set_negotiated_rev`).
- **`vdm`** — VDM header codec (USB-PD §6.4.4), DiscoverIdentity /
  DiscoverSVIDs / DiscoverModes / EnterMode / ExitMode / Attention
  builders plus the DP vendor commands Status Update (16) and
  Configure (17). DP_Capabilities / DP_Status / DP_Configure VDO
  codecs (VESA DP Alt 2.0, Linux `typec_dp.h` layouts).
  `DpAltModeDriver` walks Enter → Status Update → status-driven
  Configure (pin C/D/E selection, multi-function preference),
  handles Attention HPD/IRQ_HPD and exit/switch-to-USB requests,
  and exits the mode on Configure/Status NAK.
  `Usb4EntryDriver` walks Discover Identity → Enter_USB (§6.4.9)
  for USB4 entry, keying on the UFP VDO1 USB4 capability bit, and
  `build_usb4_identity_ack` answers Discover Identity as a
  USB4-capable UFP.
- **`sop_prime`** — clean-room SOP' / SOP'' cable-VDM codec.
  Per USB-PD 3.1 §6.2.1.1.6 the Message Target field of the SOP
  packet header chooses between SOP / SOP' (near plug) / SOP''
  (far plug); §6.4.4.3.1 describes the ID Header VDO + Cable Plug
  product types and §6.4.4.3.1.4–5 cover the Passive / Active
  Cable VDO byte layouts. This module surfaces:
  - Target enum + product-type constants (Passive Cable / Active
    Cable / VPD).
  - `IdHeaderVdo` round-trip (USB host/device flags, UFP/DFP
    product types, modal operation, connector type, vendor id).
  - `PassiveCableVdo` + `ActiveCableVdo1` round-trips for cable
    interrogation responses (latency, termination, max VBUS,
    VBUS current, USB-SS signalling Gen1/Gen2/Gen3, SOP''
    support flag, VBUS-through-cable flag).
  - `discover_identity_request_objects` builder for the 1-DWORD
    Discover Identity request that targets a cable plug.
  - Production driving lives in `drivers/usbpd::cable_discovery`
    (#1215): a per-port state machine sends Discover Identity to
    SOP' once the TCPM contract is live (and to SOP'' when an
    active near plug reports SOP'' support) and exposes the
    decoded `CableIdentity` to policy and connection-manager
    layers.

- **`extended`** — Extended Header codec (§6.2.1.2 table 6-3:
  Data Size bits 0..=8, Request Chunk bit 10, Chunk Number bits
  11..=14, Chunked bit 15; the layout of Linux's `PD_EXT_HDR`),
  the extended message type table (§6.5 table 6-48, incl.
  EPR_Source_Capabilities 0x11 / EPR_Sink_Capabilities 0x12),
  chunked transport (26-byte chunks, 260-byte block cap, sender
  serving chunks by number, reassembler enforcing in-order chunks
  with one message type and Data Size and resetting on any
  desync), the EPR capabilities PDO-list codec (positions
  1..=11, little-endian PDOs), and the wire framing between the
  chunk transport and a TCPC FIFO (`encode_chunk_frame` /
  `encode_request_chunk_frame` / `decode_extended_frame`:
  Extended bit set, Number of Data Objects covering Extended
  Header + chunk data, zero padding; decode is strict on frame
  length, object count, reserved types, and padding). Chunked
  only, matching Linux tcpm:
  an unchunked Extended message is refused for the caller to
  answer Not_Supported. TCPM wiring — sending EPR capabilities
  after EPR entry and answering Request Chunk in the policy
  engine — is the follow-up; the transport is fixture-validated
  only, no hardware exercised.

### Out of scope (deliberate)
- Thunderbolt Alt Mode (Intel-specific spec, not in this crate's
  scope).
- Concrete TCPC drivers — see `narf-drivers-usbpd` for FUSB302.

## Cap surface

`Cap<UsbPd, Grant>` — TCB-only mint, authorises TCPC registration
+ admin operations (port-role swap, request a power contract).
Per-port telemetry reads need only a `Read` cap.

# External connectors — specification

## 1. Purpose & scope

Represent connector orientation, roles, cables and alternate modes; notify
consumers independently of whether PD policy belongs to firmware or the host.

## 2. Assumptions

The registering driver owns the connector. A connector's name is a stable
identity, not a GPU PHY index or NHI function number.

## 3. Public interface

`class::register` publishes an `Arc<dyn ExtconDevice>`. Consumers use lookup,
cable-state reads and `ExtconEventSink` subscriptions. `TypecConnector`
retains the host-controlled TCPC/mux interfaces and adds
`update_firmware(FirmwareState)` for UCSI-owned connectors. That update
publishes USB host/device, DP, USB4 dock and audio-adapter state and clears
entered modes on disconnect. It does not invoke the host mux or synthesize
DP pin assignments from firmware state.
Creation sites publish a `TypecConnector` through BOTH `class::register` and
`typec_class::typec_register`, exactly once per connector object;
`populate_typec_class` reads only `TYPEC_REGISTRY`. `typec_register` has no
dedup, so the exactly-once creation rule is what keeps one `port<N>` per
connector.
Board muxes register under their connector's stable name via
`typec_class::register_mux` (Linux `typec_mux_register`, mux.c:435) and
are looked up by `typec_class::lookup_mux` (Linux
`fwnode_typec_mux_get`, mux.c:320); `typec_class::bind_mux` binds the
registered mux at TCPC publication (`publish_tcpc_connector`, Linux
`tcpm_mux_set`, tcpm.c:1219). A connector with no registered mux keeps
`mux: None` — no mux is invented, and no board wiring is assumed. The
UCSI path never binds: firmware owns the mux there, and Linux UCSI
never touches one (zero `mux` matches in `drivers/usb/typec/ucsi/ucsi.c`).

## 4. Invariants

State updates release the connector lock before subscriber callbacks.
Callbacks are non-blocking. Disconnected firmware state cannot assert a cable.
Host PD/mux operations must not compete with firmware for one connector.

## 5. Architecture notes

Architecture-independent state and notification model.

## 6. Dependencies

`usbpd`, `lib`, allocation. UCSI is a consumer of this crate, not a dependency.

## 7. Stage assignment

Stage 5 firmware Type-C integration alongside existing host PD paths.

## 8. Open work

Board-specific connector-to-GPU wiring and hotplug integration must be
provided by platform discovery; enumeration order is not a wiring map.

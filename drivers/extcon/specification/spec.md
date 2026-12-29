# External connectors — specification

## 1. Purpose & scope

Represent connector orientation, roles, cables and alternate modes; notify
consumers independently of whether PD policy belongs to firmware or the host.

## 2. Assumptions

The registering driver owns the connector. A connector's name is a stable
identity, not a GPU PHY index or NHI function number.

## 3. Public interface

`class::register` publishes an `Arc<dyn ExtconDevice>` in shared memory
(`narf_lib::sync::shared_arc`). Consumers use lookup,
cable-state reads and `ExtconEventSink` subscriptions. Registration is
Linux `extcon_dev_register`: the device becomes `extcon<N>` (lowest free
number, `class::device_id`) under its parent's `extcon/` directory
(`register_with_parent`) or `/sys/devices/virtual/extcon`, with `name`,
`state`, `cable.<i>/{name,state}`, `subsystem`/`device` links, the
`/sys/class/extcon` link and `KOBJ_ADD`; `class::unregister` sends
`KOBJ_REMOVE` and frees the number, and `class::class_init` creates the
class directory at boot. Providers call `class::sync(dev, cable)` after a
cable changes (`extcon_sync`: `KOBJ_CHANGE` with `NAME=` and `STATE=`);
`TypecConnector::update_cable_state` does. Only cables with a Linux
`EXTCON_*` name (`Cable::extcon_name`) are shown; a Type-C connector
supports USB, USB-HOST, DP, HEADPHONE and the (unshown) Thunderbolt dock.
`class::republish_all` (behind `populate_extcon_class`) re-creates nodes a
sysfs reset removed and drops devices cleared from `REGISTRY` directly. `TypecConnector`
retains the host-controlled TCPC/mux interfaces and adds
`update_firmware(FirmwareState)` for UCSI-owned connectors. That update
publishes USB host/device, DP, USB4 dock and audio-adapter state and clears
entered modes on disconnect. It does not invoke the host mux or synthesize
DP pin assignments from firmware state.
Creation sites publish a `TypecConnector` through BOTH `class::register` and
`typec_class::typec_register`, exactly once per connector object, after
`set_capability(TypecCapability)` and `set_dr_set` (Linux
`typec_register_port`). `typec_register` is the Type-C class: it gives the
port the lowest free number, publishes
`/sys/devices/virtual/typec/port<N>` (or `<parent>/typec/port<N>` through
`typec_register_with_parent`) with the attributes `typec_attr_is_visible`
shows, the `subsystem`/`device` links and the `/sys/class/typec` link, and
sends `KOBJ_ADD` (`DEVTYPE=typec_port`, `TYPEC_PORT=port<N>`); registering
the same object twice is a no-op, and `typec_unregister` removes the port
with `KOBJ_REMOVE`. `typec_init` creates the class directory at boot.
`typec::devices` adds the partner, cable and plug devices
(`typec_register_partner` / `_cable` / `_plug`, their `typec_unregister_*`
and `*_set_num_altmodes` / `typec_partner_set_pd_revision`: `-ENODEV`
without a registered port, cable or plug, `-EEXIST` for a second one),
named `port<N>-partner`, `port<N>-cable` and `port<N>-plug<M>` as in
Linux, each with its uevent. `TypecConnector::typec_set_pwr_role`,
`_vconn_role` and `_pwr_opmode` notify the attribute and send
`KOBJ_CHANGE` on a change, as orientation and data role do; a PD opmode
also marks the partner PD capable. `republish_all` (behind
`populate_typec_class`) re-creates nodes a test removed by resetting sysfs.
Board muxes register under their connector's stable name via
`typec_class::register_mux` (Linux `typec_mux_register`, mux.c:435) and
are looked up by `typec_class::lookup_mux` (Linux
`fwnode_typec_mux_get`, mux.c:320); `typec_class::bind_mux` binds the
registered mux at TCPC publication (`publish_tcpc_connector`, Linux
`tcpm_mux_set`, tcpm.c:1219). A connector with no registered mux keeps
`mux: None` — no mux is invented, and no board wiring is assumed. The
UCSI path never binds a board mux: firmware owns PD policy there. It drives
the firmware-node described switch / mux (`typec_mux`, below) instead.

`usb_role` is the USB role switch class (Linux `drivers/usb/roles/class.c`).
`usb_role_switch_register(UsbRoleSwitchDesc)` names a switch
`<name or parent>-role-switch` (`-EEXIST` on a duplicate) and publishes it
under `/sys/devices/virtual/usb_role/` or its parent's `usb_role/`
directory (`SysfsParent::Deferred` waits for `publish_under`), linked from
`/sys/class/usb_role`; `usb_roles_init` creates the class directory.
`UsbRoleSwitch::set_role` / `get_role` (and the `usb_role_switch_set_role`
/ `_get_role` free functions) are async and follow Linux's: `-EOPNOTSUPP` /
`none` once unregistered, a successful set caches the role and sends
`KOBJ_CHANGE`, get reads the provider's `UsbRoleSwitchOps::get` when it
has one. Provider `set` / `get` return futures (`UsbRoleFuture`) and may
sleep; the class awaits them holding `sw->lock`, a `narf_lib::mutex::Mutex`
(Linux's mutex), and holds no spinlock across them. The `role` attribute
exists only with `allow_userspace_control` (Linux's `is_visible`), parses
as `role_store` (role names, or a false `kstrtobool` for none) and waits
through `narf_filesystem::wait_sync`. Class work (a deferred port role)
runs through the spawner the port drivers install
(`install_work_spawner`), in the caller when none is installed.
`fwnode_usb_role_switch_get` / `usb_role_switch_get` find a switch from a
firmware node: a `usb-b-connector`'s parent, graph endpoints, then
`usb-role-switch` references; a described switch that is not registered is
`-EPROBE_DEFER`. `fwnode` holds `Fwnode` (ACPI path, OF path or software
node), the `FwnodeBackend` trait the owning firmware crate installs for ACPI
and OF, software nodes (`software_node_register`, `/sys/kernel/software_nodes`
with the `software_node` device links) and `fwnode_connection_find_match`.
`TypecConnector` carries the port's `Fwnode`, `PortDataCaps`, class data
role (`TypecDataRole`, `typec_set_data_role` semantics: notify and
`KOBJ_CHANGE` on change) and the port driver's `dr_set` (`DrSetFn`, which
returns a `DrSetFuture` and may sleep; `request_data_role` is async);
`set_usb_role(UsbRole)` (async) drives the switch its firmware node names,
and a deferred lookup is completed, once, when the switch registers
(`typec_class::retry_deferred_role_switches` starts
`apply_deferred_role_switches` as class work). `typec::data_role` serves
`data_role` in Linux's bracketed format with `data_role_store`'s checks,
waiting for the swap through `wait_sync`. Port driver ops (`dr_set`, the
role switch, the `TypecMux`) are called with no connector lock held.

`typec_mux` is the Type-C switch / mux class (Linux `drivers/usb/typec/mux.c`).
`typec_switch_register(TypecSwitchDesc)` / `typec_mux_register(TypecMuxDesc)`
name a provider `<name or parent>-switch` / `-mux` (one class namespace,
`-EEXIST` on a duplicate) and publish it under its parent's `typec_mux/`
directory or `/sys/devices/virtual/typec_mux/`, linked from
`/sys/class/typec_mux`, `uevent` `DEVTYPE=orientation_switch` /
`DEVTYPE=mode_switch`; `typec_mux_class_init` creates the class directory.
`fwnode_typec_switch_get` / `fwnode_typec_mux_get` resolve up to three
providers through `orientation-switch` / `mode-switch` connections
(`fwnode_connection_find_matches`; duplicates skipped, a described provider
not yet registered is `-EPROBE_DEFER`, none described is no handle);
`typec_switch_set` / `typec_mux_set` set each in turn, passing over
`-EOPNOTSUPP`. Providers (`TypecSwitchOps` / `TypecMuxOps`) return a
`TypecMuxFuture` and may sleep; the sets are awaited from task context with
no spinlock held, and the class takes no lock around a provider (as Linux).
A provider set through a handle after unregistration is `-ENODEV`. `TypecMuxState` carries `alt` (SVID, object position), `mode`
(`TYPEC_STATE_*`, `TYPEC_MODE_*`, DP / TBT modal states) and typed data
(`TypecDisplayportData`, `TypecThunderboltData`, `EnterUsbData`).
`TypecConnector::typec_set_orientation` / `typec_set_mode` /
`typec_altmode_set_mux` drive the port's switch and mux, found through its
firmware node on first use, and are awaited; a deferred request is applied
when a provider registers, as class work started through the role-switch
class's work spawner (`typec::retry_deferred_typec_muxes` /
`apply_deferred_typec_muxes`; each request claimed once, orientation before
mux state); the recorded orientation follows only a successful set and
notifies `orientation` when it changes.

`typec_retimer` is the Type-C retimer class (Linux
`drivers/usb/typec/retimer.c`). `typec_retimer_register(TypecRetimerDesc)`
names a provider `<name or parent>-retimer` (`-EEXIST` on a duplicate) and
publishes it under its parent's `typec_retimer/` directory or
`/sys/devices/virtual/typec_retimer/`, linked from
`/sys/class/typec_retimer`, `uevent` `DEVTYPE=typec_retimer`;
`typec_retimer_class_init` creates the class directory.
`fwnode_typec_retimer_get` resolves up to three providers through
`retimer-switch` connections (duplicates skipped, a described provider not
yet registered is `-EPROBE_DEFER`, none described is no handle);
`typec_retimer_set` sets each in turn with the mux state vocabulary
(`TypecMuxState`), passing over `-EOPNOTSUPP`. Providers
(`TypecRetimerOps`) may sleep; a set through a handle after unregistration
is `-ENODEV`. `TypecConnector::typec_altmode_set_retimer` drives the
port's retimers, found through its firmware node on first use; a deferred
request is applied when a provider registers, as the mux's is, and
`typec::bus`'s switch set drives mux then retimer
(`typec_altmode_set_switches`).

`typec::altmodes` holds the alternate-mode devices (Linux `class.c`).
`typec_port_register_altmode` / `typec_partner_register_altmode` /
`typec_plug_register_altmode(conn, …, &TypecAltmodeDesc)` return an
`Arc<TypecAltmode>` named `<parent>.<lowest free id>` (`-ENODEV` without the
parent device). A partner or plug mode pairs with the first port mode of its
SVID. The node has `active`, `mode`, `svid`, `vdo`, `priority` (port modes
with mode control), `description` (partner modes) and `mode<K>/`, and links
from `/sys/bus/typec/devices`. Its `uevent` carries `DEVTYPE` / `DRIVER` /
`SVID` / `MODE` / `MODALIAS`. `typec_altmode_update_active` notifies
`active` and sends `KOBJ_CHANGE`. `typec_unregister_altmode` removes the
mode; a partner's or plug's modes also go with that device.
`set_svdm_version`, `set_mode_control`, `typec_partner_set_svdm_version` and
`typec_get_negotiated_svdm_version` hold the port facts. `typec::bus` is the
`typec` bus (Linux `bus.c`). A `TypecAltmodeDriver` registered with
`typec_altmode_register_driver` binds partner modes by SVID when a paired
port mode exists. Binding adds `port` / `partner` / `driver` links and the
driver's `dev_groups` (static `AltmodeAttributeGroup`s, whose stores the
writer awaits), and sends `KOBJ_BIND`; unbinding sends `KOBJ_UNBIND`, and
an active mode returns to the safe state as class work. `TypecAltmodeOps`
(enter, exit, attention, vdm, notify, activate) return boxed futures, `None`
for a missing op. A port driver's SOP' operations are `TypecCableOps`
(enter, exit, vdm), installed on its port modes with
`typec_port_register_cable_ops` and reached from a partner mode through
`typec_cable_altmode_enter` / `_exit` / `_vdm` (plug index 0 = SOP',
1 = SOP''; an active plug's enter and an inactive plug's exit are no-ops,
no cable ops is `-EOPNOTSUPP`, as on UCSI, whose PPM owns SOP').
`typec_altmode_enter` / `_exit` / `_notify` / `_vdm` /
`_attention` call the other side's ops and send the safe or modal state,
with the port mode as `alt`, to the port's mux. A mux that defers is
treated as success, because its state is applied later.
`typec_altmode_schedule_work` starts a driver's deferred work through the
class's work spawner. `typec_altmode_sysfs_notify` wakes a group
attribute's pollers. `typec_cable_altmode_unsupported` reports a cable
that rules the mode out: one that is not e-marked, a USB 2.0-only passive
cable, or an active cable without an SOP' mode. No class lock is held across an op, a driver
callback or a mux set.

`typec::usb_power_delivery` is the `usb_power_delivery` class (Linux
`pd.c`). `usb_power_delivery_register(parent, UsbPowerDeliveryDesc)` adds
`pd<lowest free N>` under a class-device parent or under
`/sys/devices/virtual/usb_power_delivery`, with `revision`, `version` (when
not 0) and `KOBJ_ADD`. `usb_power_delivery_register_capabilities(pd, role,
pdos)` adds `source-capabilities/` or `sink-capabilities/` with one
`<position>:<type>` directory per PDO (fixed, battery, variable, PPS, SPR
AVS; at most 7, ending at a 0 PDO; `-EEXIST` for a role already there).
These directories send no uevents. `usb_power_delivery_link_device` /
`_unlink_device` keep a device's `usb_power_delivery` link.
`typec_port_set_usb_power_delivery` / `typec_partner_set_usb_power_delivery`
link the port or partner, or unlink it on `None`. The port's link is
restored when the port publishes again and dropped when it unregisters.
`typec_partner_usb_power_delivery_register` puts the object under the
partner (`-ENODEV` without one). `typec_init` registers the class.

## 4. Invariants

State updates release the connector lock before subscriber callbacks.
Callbacks are non-blocking. Disconnected firmware state cannot assert a cable.
Host PD/mux operations must not compete with firmware for one connector.

## 5. Architecture notes

Architecture-independent state and notification model.

## 6. Dependencies

`usbpd`, `lib`, `filesystem` (sysfs), `block` (the `FsError::Io` a store
reports for `-EIO`), allocation. UCSI is a consumer of this crate, not a
dependency.

## 7. Stage assignment

Stage 5 firmware Type-C integration alongside existing host PD paths.

## 8. Open work

Board-specific connector-to-GPU wiring and hotplug integration must be
provided by platform discovery; enumeration order is not a wiring map.

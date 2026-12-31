// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Devicetree thermal zones for hwmon temperature sensors: Linux
//! `drivers/hwmon/hwmon.c` (`hwmon_thermal_register_sensors`,
//! `hwmon_thermal_add_sensor`, `hwmon_thermal_get_temp`,
//! `hwmon_thermal_notify`) over `drivers/thermal/thermal_of.c`
//! (`devm_thermal_of_zone_register` → `thermal_of_zone_register`:
//! `of_thermal_zone_find`, `thermal_of_trips_init`,
//! `thermal_of_monitor_init`).
//!
//! A device with [`HwmonDevice::register_tz`](crate::HwmonDevice::register_tz)
//! (Linux `HWMON_C_REGISTER_TZ`) and a Devicetree node
//! ([`HwmonDevice::of_node_phandle`](crate::HwmonDevice::of_node_phandle),
//! Linux `hdev->of_node`) registers temperature channel `j` (`temp<j+1>`)
//! as sensor `j` of its node when it registers: the first available
//! `/thermal-zones` child whose `thermal-sensors` names `<&node j>` (or
//! `<&node>` for `j` 0) becomes a `narf_power::thermal` zone named after
//! the zone node, read through the channel's `read_temp`
//! (`hwmon_thermal_get_temp`). A channel without a zone prints Linux's
//! "temp<n>_input not attached to any thermal zone". The zone is read once
//! at registration (`thermal_zone_device_enable`), every `polling-delay` ms
//! (`polling-delay-passive` ms while above its passive threshold) when that
//! is nonzero, and on `hwmon_notify_event` for the channel
//! (`hwmon_thermal_notify` → `thermal_zone_device_update`).
//!
//! NARF's zones carry one warning and one critical threshold, so the trip
//! table maps as the ACPI bridge's does: critical ← the first `critical` (else
//! `hot`) trip, warning ← the first `passive` (else `active`) trip. Trip
//! hysteresis and `critical-action` are parsed by Linux but have
//! nothing to drive here; `cooling-maps` are parsed and exposed
//! ([`OfZone::cooling_maps`]) so a platform throttling model can
//! bind a trip to its cooling device (on GS201, the matching
//! `exynos-acme` cpufreq domain) without re-walking the tree. Unregistering the hwmon device stops its
//! zones' reads; `narf_power::thermal` has no zone removal, so the zone
//! stays with its last temperature.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use narf_firmware_fdt as fdt;
use narf_lib::sync::SharedRegistryLock;
use narf_power::thermal::ThermalState;

use crate::registry::HwmonId;

type Device = Arc<dyn crate::HwmonDevice + Send + Sync>;

const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const ENODATA: i32 = 61;
const EOVERFLOW: i32 = 75;
const EILSEQ: i32 = 84;

/// Linux `enum thermal_trip_type` in `trip_types[]` order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TripType {
    Active,
    Passive,
    Hot,
    Critical,
}

/// One `trips` child (`thermal_of_populate_trip`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfTrip {
    /// `temperature`, millidegrees Celsius.
    pub temperature: i32,
    /// `hysteresis`, millidegrees.
    pub hysteresis: u32,
    pub kind: TripType,
}

/// The zone `thermal_of_zone_register` registers for a sensor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfZone {
    /// `np->name`: the zone node's name without its unit address.
    pub name: String,
    /// The zone node's full path (`%pOFP`).
    pub path: String,
    pub trips: Vec<OfTrip>,
    /// `polling-delay` / `polling-delay-passive`, ms (absent: 0).
    pub polling_delay: u32,
    pub passive_delay: u32,
    /// `cooling-maps` children, in tree order.
    pub cooling_maps: Vec<OfCoolingMap>,
}

/// One `cooling-maps` child (`thermal_of_cooling_maps_init`): the
/// trip it binds and the cooling device it drives, by phandle, with
/// the `cooling-device = <&dev min max>` state range as written
/// (`0xffffffff` is Linux's `THERMAL_NO_LIMIT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfCoolingMap {
    pub trip_phandle: u32,
    pub cooling_phandle: u32,
    pub min_state: u32,
    pub max_state: u32,
}

impl OfZone {
    /// NARF's `(warn, crit)` thresholds for the trip table (see the module
    /// docs): the ACPI bridge's mapping and fallbacks.
    pub fn thresholds(&self) -> (i32, i32) {
        let first = |k: TripType| {
            self.trips
                .iter()
                .find(|t| t.kind == k)
                .map(|t| t.temperature)
        };
        let crit = first(TripType::Critical)
            .or_else(|| first(TripType::Hot))
            .unwrap_or(i32::MAX);
        let warn = first(TripType::Passive)
            .or_else(|| first(TripType::Active))
            .unwrap_or(crit / 2);
        (warn, crit)
    }
}

fn be32(v: &[u8], at: usize) -> Option<u32> {
    v.get(at..at + 4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
}

fn prop<'a>(props: fdt::PropIter<'a>, want: &str) -> Option<&'a [u8]> {
    props
        .into_iter()
        .find_map(|(name, value)| (name == want).then_some(value))
}

/// Linux `of_property_read_u32` / `_s32`: -EINVAL absent, -ENODATA empty,
/// -EOVERFLOW shorter than a cell; the first cell otherwise.
fn read_u32(v: Option<&[u8]>) -> Result<u32, i32> {
    let v = v.ok_or(EINVAL)?;
    if v.is_empty() {
        return Err(ENODATA);
    }
    be32(v, 0).ok_or(EOVERFLOW)
}

/// Linux `of_property_read_string`: -EINVAL absent, -EILSEQ unterminated.
fn read_string(v: Option<&[u8]>) -> Result<&str, i32> {
    let v = v.ok_or(EINVAL)?;
    let end = v.iter().position(|b| *b == 0).ok_or(EILSEQ)?;
    core::str::from_utf8(&v[..end]).map_err(|_| EILSEQ)
}

/// The node name without its unit address (`of_node_name_eq`).
fn base_name(segment: &str) -> &str {
    segment.split('@').next().unwrap_or(segment)
}

fn path_string(path: &fdt::Path<'_>) -> String {
    let mut out = String::new();
    for i in 0..usize::from(path.depth()) {
        out.push('/');
        out.push_str(path.segment(i).unwrap_or(""));
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// What the walk collects of one `/thermal-zones` child.
#[derive(Default)]
struct RawZone {
    name: String,
    path: String,
    available: bool,
    sensors: Option<Vec<u8>>,
    delay: Option<Vec<u8>>,
    passive: Option<Vec<u8>>,
    /// `Some` once its `trips` child is seen; one entry per trip child:
    /// `(temperature, hysteresis, type)`.
    trips: Option<Vec<RawTrip>>,
    /// One entry per `cooling-maps` child: `(trip, cooling-device)`.
    cooling_maps: Vec<RawCoolingMap>,
}

type RawCoolingMap = (Option<Vec<u8>>, Option<Vec<u8>>);

type RawTrip = (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>);

/// A phandle's node: its path and `#thermal-sensor-cells`.
struct Target {
    phandle: u32,
    path: String,
    cells: Option<u32>,
}

fn collect(blob: &[u8]) -> (Vec<Target>, Option<Vec<RawZone>>) {
    let mut targets = Vec::new();
    let mut zones: Option<Vec<RawZone>> = None;
    let mut zone_depth_open = false;
    let mut in_trips = false;
    let mut in_cooling_maps = false;
    fdt::walk_with_cells(blob, |path, props, _| {
        let depth = usize::from(path.depth());
        if let Some(ph) = fdt::prop_phandle(props) {
            targets.push(Target {
                phandle: ph,
                path: path_string(path),
                cells: prop(props, "#thermal-sensor-cells").and_then(|v| be32(v, 0)),
            });
        }
        // `of_find_node_by_name(NULL, "thermal-zones")`: the root's child.
        let top = path.segment(0).map(base_name);
        if depth == 1 && top == Some("thermal-zones") {
            zones.get_or_insert_with(Vec::new);
            return;
        }
        if top != Some("thermal-zones") {
            zone_depth_open = false;
            return;
        }
        let Some(list) = zones.as_mut() else {
            return;
        };
        match depth {
            2 => {
                let segment = path.last_segment();
                list.push(RawZone {
                    name: String::from(base_name(segment)),
                    path: path_string(path),
                    available: fdt::node_status(props) == fdt::Status::Okay,
                    sensors: prop(props, "thermal-sensors").map(<[u8]>::to_vec),
                    delay: prop(props, "polling-delay").map(<[u8]>::to_vec),
                    passive: prop(props, "polling-delay-passive").map(<[u8]>::to_vec),
                    trips: None,
                    cooling_maps: Vec::new(),
                });
                zone_depth_open = true;
                in_trips = false;
                in_cooling_maps = false;
            }
            3 if zone_depth_open => {
                // `of_get_child_by_name(np, "trips")`: the first one.
                let zone = list.last_mut().unwrap();
                in_trips = base_name(path.last_segment()) == "trips" && zone.trips.is_none();
                if in_trips {
                    zone.trips = Some(Vec::new());
                }
                in_cooling_maps = base_name(path.last_segment()) == "cooling-maps";
            }
            4 if zone_depth_open && in_trips => {
                if let Some(trips) = list.last_mut().and_then(|z| z.trips.as_mut()) {
                    trips.push((
                        prop(props, "temperature").map(<[u8]>::to_vec),
                        prop(props, "hysteresis").map(<[u8]>::to_vec),
                        prop(props, "type").map(<[u8]>::to_vec),
                    ));
                }
            }
            4 if zone_depth_open && in_cooling_maps => {
                if let Some(zone) = list.last_mut() {
                    zone.cooling_maps.push((
                        prop(props, "trip").map(<[u8]>::to_vec),
                        prop(props, "cooling-device").map(<[u8]>::to_vec),
                    ));
                }
            }
            _ => {}
        }
    });
    (targets, zones)
}

/// Linux `thermal_of_get_trip_type` + `thermal_of_populate_trip`.
fn populate_trip(raw: &RawTrip) -> Result<OfTrip, i32> {
    let temperature = read_u32(raw.0.as_deref()).inspect_err(|_| {
        narf_console::klog!("thermal_of: missing temperature property");
    })? as i32;
    let hysteresis = read_u32(raw.1.as_deref()).inspect_err(|_| {
        narf_console::klog!("thermal_of: missing hysteresis property");
    })?;
    let kind = read_string(raw.2.as_deref())
        .and_then(|t| {
            [
                ("active", TripType::Active),
                ("passive", TripType::Passive),
                ("hot", TripType::Hot),
                ("critical", TripType::Critical),
            ]
            .into_iter()
            .find(|(n, _)| t.eq_ignore_ascii_case(n))
            .map(|(_, k)| k)
            .ok_or(ENODEV)
        })
        .inspect_err(|_| narf_console::klog!("thermal_of: wrong trip type property"))?;
    Ok(OfTrip {
        temperature,
        hysteresis,
        kind,
    })
}

/// Linux `thermal_of_monitor_init`'s read: absent is 0.
fn monitor_delay(v: Option<&[u8]>, zone: &str, name: &str) -> Result<u32, i32> {
    match read_u32(v) {
        Ok(d) => Ok(d),
        Err(EINVAL) => Ok(0),
        Err(e) => {
            narf_console::klog!("thermal_of: {}: Couldn't get {}: -{}", zone, name, e);
            Err(e)
        }
    }
}

/// Linux `of_thermal_zone_find(sensor, id)` followed by the zone half of
/// `thermal_of_zone_register` (`thermal_of_trips_init`,
/// `thermal_of_monitor_init`) for the node whose `phandle` is `sensor`, in
/// the flattened Devicetree `blob`. `-ENODEV` (19) without
/// `/thermal-zones` or a matching zone; `-EINVAL` when an available zone
/// has no (or a malformed) `thermal-sensors` list, which ends the search
/// as in Linux; a trip or delay error is that property's errno.
pub fn thermal_of_zone_find(blob: &[u8], sensor: u32, id: u32) -> Result<OfZone, i32> {
    let (targets, zones) = collect(blob);
    let Some(zones) = zones else {
        return Err(ENODEV);
    };
    let target = |ph: u32| targets.iter().find(|t| t.phandle == ph);
    let sensor_path = target(sensor).map_or_else(|| format!("<{sensor:#x}>"), |t| t.path.clone());
    let fail_find = |e: i32| {
        narf_console::klog!(
            "thermal_of: Failed to find thermal zone for {} id={}",
            sensor_path,
            id
        );
        e
    };
    // `for_each_available_child_of_node_scoped(np, child)`.
    for zone in zones.iter().filter(|z| z.available) {
        // `of_count_phandle_with_args(child, "thermal-sensors",
        // "#thermal-sensor-cells")` / `of_parse_phandle_with_args`.
        let list = zone.sensors.as_deref().unwrap_or(&[]);
        let mut entries = Vec::new();
        let mut at = 0usize;
        while at < list.len() {
            let ph = be32(list, at).ok_or(EINVAL).map_err(fail_find)?;
            at += 4;
            let mut args = Vec::new();
            if ph != 0 {
                let cells = target(ph)
                    .and_then(|t| t.cells)
                    .ok_or(EINVAL)
                    .map_err(fail_find)?;
                for _ in 0..cells {
                    args.push(be32(list, at).ok_or(EINVAL).map_err(fail_find)?);
                    at += 4;
                }
            }
            entries.push((ph, args));
        }
        if entries.is_empty() {
            narf_console::klog!("thermal_of: {}: missing thermal sensor", zone.path);
            return Err(fail_find(EINVAL));
        }
        let hit = entries
            .iter()
            .any(|(ph, args)| *ph == sensor && id == args.first().copied().unwrap_or(0));
        if !hit {
            continue;
        }
        // `thermal_of_trips_init`: a `trips` child with children, each a
        // complete trip.
        let trips = match zone.trips.as_deref() {
            Some(raw) => raw.iter().map(populate_trip).collect::<Result<Vec<_>, _>>(),
            None => Ok(Vec::new()),
        }
        .inspect_err(|_| {
            narf_console::klog!(
                "thermal_of: Failed to parse trip points for {} id={}",
                sensor_path,
                id
            );
        })?;
        if trips.is_empty() {
            narf_console::klog!(
                "thermal_of: No trip points found for {} id={}",
                sensor_path,
                id
            );
        }
        let delays = monitor_delay(zone.passive.as_deref(), &zone.path, "polling-delay-passive")
            .and_then(|p| {
                monitor_delay(zone.delay.as_deref(), &zone.path, "polling-delay").map(|d| (d, p))
            })
            .inspect_err(|_| {
                narf_console::klog!(
                    "thermal_of: Failed to initialize monitoring delays from {}",
                    zone.path
                );
            })?;
        // `thermal_of_cooling_maps_init`: a map without a `trip`
        // or a `cooling-device` phandle is malformed and skipped,
        // not fatal to the zone (Linux logs and continues).
        let cooling_maps = zone
            .cooling_maps
            .iter()
            .filter_map(|(trip, cooling)| {
                let trip_phandle = be32(trip.as_deref()?, 0)?;
                let cooling = cooling.as_deref()?;
                Some(OfCoolingMap {
                    trip_phandle,
                    cooling_phandle: be32(cooling, 0)?,
                    min_state: be32(cooling, 4).unwrap_or(0),
                    max_state: be32(cooling, 8).unwrap_or(0),
                })
            })
            .collect();
        return Ok(OfZone {
            name: zone.name.clone(),
            path: zone.path.clone(),
            trips,
            polling_delay: delays.0,
            passive_delay: delays.1,
            cooling_maps,
        });
    }
    Err(ENODEV)
}

// ── hwmon sensors ───────────────────────────────────────────────────

/// One registered sensor zone (`struct hwmon_thermal_data`).
struct SensorZone {
    id: HwmonId,
    /// `tdata->index`.
    channel: u32,
    label: String,
    zone: u32,
    polling_delay: u32,
    passive_delay: u32,
    dev: Device,
    /// The last band `record_temp` reported (`ThermalState as u8`).
    state: AtomicU8,
    stopped: AtomicBool,
}

impl SensorZone {
    /// `thermal_zone_device_update`: `hwmon_thermal_get_temp`
    /// (`read(hwmon_temp, hwmon_temp_input, index)`) into the zone. A failed
    /// read leaves the zone's last temperature.
    fn update(&self) {
        let Some(t) = self.dev.read_temp(&self.label) else {
            return;
        };
        if let Ok(state) = narf_power::thermal::record_temp(self.zone, t) {
            self.state.store(state as u8, Ordering::Release);
        }
    }

    /// The next poll: `polling-delay-passive` while above the passive
    /// threshold (when nonzero), else `polling-delay`; 0 stops polling.
    fn next_delay(&self) -> u32 {
        let normal = self.state.load(Ordering::Acquire) == ThermalState::Normal as u8;
        if !normal && self.passive_delay != 0 {
            self.passive_delay
        } else {
            self.polling_delay
        }
    }
}

static SENSORS: SharedRegistryLock<Vec<Arc<SensorZone>>> = SharedRegistryLock::new(Vec::new());

/// The boot Devicetree, when there is one.
fn boot_blob() -> Option<&'static [u8]> {
    const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
    let phys = narf_bus::boot_dtb()?;
    // SAFETY: the boot path reserved the firmware DTB in RAM covered by the
    // kernel direct map; `discover` validates the header and bounds every
    // slice by the blob's own `totalsize` (capped here).
    unsafe { fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) }
}

/// Linux `__hwmon_device_register`'s `HWMON_C_REGISTER_TZ` step
/// (`hwmon_thermal_register_sensors`) for a device just registered under
/// `id`, over the boot Devicetree.
pub(crate) fn hwmon_thermal_register_sensors(id: HwmonId, dev: &Device) {
    if !dev.register_tz() {
        return;
    }
    let Some(sensor) = dev.of_node_phandle() else {
        return;
    };
    if let Some(blob) = boot_blob() {
        hwmon_thermal_register_sensors_in(blob, id, dev, sensor);
    }
}

/// [`hwmon_thermal_register_sensors`] over `blob` for the sensor node
/// `sensor`: `hwmon_thermal_add_sensor` for every temperature channel with
/// an input (every NARF temperature channel has one). Returns how many
/// channels got a zone.
pub fn hwmon_thermal_register_sensors_in(
    blob: &[u8],
    id: HwmonId,
    dev: &Device,
    sensor: u32,
) -> usize {
    let mut added = 0;
    for (j, label) in crate::sysfs_bridge::temp_labels(dev.as_ref())
        .into_iter()
        .enumerate()
    {
        if hwmon_thermal_add_sensor(blob, id, dev, sensor, j as u32, label) {
            added += 1;
        }
    }
    added
}

/// Linux `hwmon_thermal_add_sensor(dev, index)`: `-ENODEV` from the zone
/// search is "temp<n>_input not attached to any thermal zone"; any other
/// error fails Linux's registration, and is logged here (the device stays
/// registered without the zone).
fn hwmon_thermal_add_sensor(
    blob: &[u8],
    id: HwmonId,
    dev: &Device,
    sensor: u32,
    index: u32,
    label: &str,
) -> bool {
    let zone = match thermal_of_zone_find(blob, sensor, index) {
        Ok(z) => z,
        Err(ENODEV) => {
            // `dev_info(dev, ...)` of the class device.
            narf_console::klog!(
                "hwmon hwmon{}: temp{}_input not attached to any thermal zone",
                id.0,
                index + 1
            );
            return false;
        }
        Err(e) => {
            narf_console::klog!(
                "hwmon hwmon{}: temp{}_input thermal zone: -{}",
                id.0,
                index + 1,
                e
            );
            return false;
        }
    };
    let (warn, crit) = zone.thresholds();
    let cap = narf_power::bootstrap_thermal_authority();
    let zid = match narf_power::thermal::register_zone(&cap, &zone.name, warn, crit) {
        Ok(z) => z,
        Err(e) => {
            narf_console::klog!(
                "thermal_of: Failed to register thermal zone {}: {:?}",
                zone.path,
                e
            );
            return false;
        }
    };
    let s = Arc::new(SensorZone {
        id,
        channel: index,
        label: String::from(label),
        zone: zid,
        polling_delay: zone.polling_delay,
        passive_delay: zone.passive_delay,
        dev: dev.clone(),
        state: AtomicU8::new(ThermalState::Normal as u8),
        stopped: AtomicBool::new(false),
    });
    SENSORS.lock().push(s.clone());
    // `thermal_zone_device_enable`: the first update.
    s.update();
    if s.next_delay() != 0 {
        let poll = s.clone();
        narf_scheduler::spawn(async move {
            loop {
                let delay = poll.next_delay();
                if delay == 0 || poll.stopped.load(Ordering::Acquire) {
                    break;
                }
                narf_time::sleep_ms(u64::from(delay)).await;
                if poll.stopped.load(Ordering::Acquire) {
                    break;
                }
                poll.update();
            }
        });
    }
    true
}

/// Linux `hwmon_thermal_notify(dev, index)`: `thermal_zone_device_update`
/// for each zone of temperature channel `channel`.
pub(crate) fn hwmon_thermal_notify(id: HwmonId, channel: u32) {
    let zones: Vec<Arc<SensorZone>> = SENSORS
        .lock()
        .iter()
        .filter(|s| s.id == id && s.channel == channel)
        .cloned()
        .collect();
    for z in zones {
        z.update();
    }
}

/// The device went (`hwmon_thermal_remove_sensor` with devres): its zones
/// stop reading it.
pub(crate) fn device_unregistered(id: HwmonId) {
    let gone: Vec<Arc<SensorZone>> = {
        let mut g = SENSORS.lock();
        let (gone, keep): (Vec<_>, Vec<_>) = g.drain(..).partition(|s| s.id == id);
        *g = keep;
        gone
    };
    for s in gone {
        s.stopped.store(true, Ordering::Release);
    }
}

/// The `narf_power::thermal` zone of `(id, channel)` (tests, diagnostics).
pub fn sensor_zone(id: HwmonId, channel: u32) -> Option<u32> {
    SENSORS
        .lock()
        .iter()
        .find(|s| s.id == id && s.channel == channel)
        .map(|s| s.zone)
}

/// Forget every sensor zone (stopping its polls). TEST USE ONLY.
#[doc(hidden)]
pub fn __reset_for_test() {
    let sensors = core::mem::take(&mut *SENSORS.lock());
    for s in sensors {
        s.stopped.store(true, Ordering::Release);
    }
}

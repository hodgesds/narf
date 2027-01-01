# Input hardware driver scheduling

## 1. Purpose and scope

Scheduling and wake lifetime for the HID-over-I2C report pump. Event vocabulary,
report decoding, multitouch, button and TrackPoint routing retain their owning
input/HID contracts.

## 2. Assumptions

A bound device has one input pump. Firmware supplies its I2C address and GPIO
resource. GPIO controllers mask a level interrupt until the consumer explicitly
rearms it after servicing the device.

## 3. Public interface

FocalTech FT3658 touch (`focaltech_ft3658`, issue #5685) and the
`gpio-keys` consumer (`gpio_keys`) are host/fixture driver models:
DT admission is fail-closed and DT-generic (no hard-coded banks,
pins, or chip ID; firmware/calibration blobs are refused), SPI
framing/CRC and report decoding reject malformed input atomically,
MT slots render Linux protocol-B evdev, and gpio-keys buttons
resolve against the GS201 pinctrl parse with debounce before any
evdev event. Hardware access goes through SPI/GPIO seams the
wiring slice supplies; silicon validation is owed and disclosed.
FT3658 lifecycle is gated: IRQs are refused until power-on
verifies the chip ID against a silicon-supplied expectation,
and again after suspend/recovery until re-verification; three
consecutive malformed reports escalate to recovery with slots
released. DT admission requires a described chip-select,
12-bit-reachable display coords and the `ts_active`/`ts_suspend`
pinctrl pair when states are described; only `okay`/`ok` enable
a node and the first enabled node wins. `abs_ranges` advertises
the admitted evdev bounds. gpio-keys admission keys duplicates
on resolved controller+bank+pin, batches carry one SYN_REPORT,
suspend drops edges, and resume re-reads levels so a button
held across suspend is re-reported.

Cirrus CS40L26A haptics (`cirrus_cs40l26a`, issue #5738) is the
same shape: DT admission requires the described protection
ceilings and raw LRA tuning cells and refuses firmware blobs,
FF admission takes rumble and sine-periodic effects only within
a stated playback policy cap, and the playback state machine
refuses to drive the LRA until the wiring slice has applied the
DT ceilings unchanged through the abstract bus seam. Register
map, DSP firmware, and IRQ encoding are unknown and not
invented; any IRQ latches a fault until bring-up. Exynos HSI2C
transport, evdev FF registration, and silicon validation are
the wiring/silicon remainder.

AMD SFH `DmaReportBuffers::new_for(dma, domain)` retains the probed MP2
requester for every later report allocation. The legacy `new(domain)` is a
direct-DMA fixture provider and refuses allocation under PerDomain mode.


`i2c_hid_bind::bind_all()` binds each device once and starts its report pump.
Each device binds to the I2C client its adapter's registration created from
ACPI (`client::find_acpi_client`), marked bound while the pump runs; the
client's bus, address and ACPI device name drive the device. After running
the selected device's `_INI`, binding retries ACPI client registration
with its freshly evaluated `_CRS` if the early enumeration made no client
(firmware may initialize a zero slave address in `_INI`). The I2C core
retains adapter-companion matching, address checks and client uniqueness;
existing clients are unchanged and unrelated devices are not initialized.
A device without such a client is not bound. The HID device's sysfs parent is that
client.
With a GPIO IRQ, the pump rearms the line and waits on a per-device queue;
it does not self-wake while the source flag is false. The IRQ publishes the
flag before waking registered consumers. The waiter registers before consuming
and rechecking the flag, making delivery before or during registration durable.
Ready completion and cancellation both remove the waiter; cancellation does not
consume an undelivered source flag. One report read follows each consumed flag.

Without an IRQ, the pump waits 16 ms between report attempts. Existing bounded
bus-error backoff/reset behavior and its immediate recovery retry remain intact.
The no-IRQ fallback is a NARF extension: Linux rejects a missing client IRQ.

The SMBus RMI4 attention pump waits the same way: it sleeps until the
attention GPIO signals, and an attention that arrived during a pass ends the
next wait at once. The AMD SFH and Intel ISH report pumps sleep 5 ms between
two passes, as `amd_sfh_work_buffer` queues itself again with a delay. These
pumps run on any CPU.

In a system sleep the PCI layer puts the function of a sensor hub into D3, and
the pumps keep off its registers from the suspend to the resume. AMD SFH waits
for the answer to each stop and start command. Intel ISH follows `ish_suspend`:
in suspend-to-idle a firmware that answers the notification keeps its function
in D0 and uses D0i3; otherwise the session ends, and the pump builds it again.

The PS/2 mouse recovery task is an irq thread of IRQ 12's vector: it runs on
the CPU that takes the interrupt and moves with it. A re-probe of a PS/2 port
unpublishes the evdev nodes and waits for the handlers of both port interrupts
(`synchronize_irq`) before it drops the nodes, as `serio_pause_rx` keeps the
interrupt out in Linux.

that the bits are finger count — and the keys are advertised under the same
gate; the middle button (`BTN_MIDDLE`, packet byte 0 bit 2 via
`psmouse_report_standard_buttons` on v2/v3/v4 non-buttonpad packets) is
advertised and emitted only when the model has one — a DMI-listed FUJITSU
CELSIUS H730/H760/H780, or a new-IC SMBus host-notify firmware
(`(fw & 0x0f2000) == 0x0f2000` with a non-zero low byte) on a non-buttonpad
pad; on a buttonpad (hw v3/v4) both buttons map to `BTN_LEFT` in the event
stream and `BTN_RIGHT` is cleared from the advertised keys. The v1 middle
bit is deliberately not reported: it is the p3 parity bit, and aliasing it
would flicker a middle press on every other packet.

Synaptics PS/2 button reporting (issue #2838, Linux v7.4-rc5
`drivers/input/mouse/synaptics.c::{synaptics_parse_hw_state,synaptics_parse_ext_buttons,synaptics_report_ext_buttons,synaptics_report_buttons,synaptics_process_packet,set_input_params}`):
the NEWABS packet decode resolves the click bit `(buf[0] ^ buf[3]) & 0x01`
as the primary on ClickPads (BTN_LEFT), as BTN_MIDDLE on middle-button pads
(with `w == 2` packets carrying a signed scroll delta in `buf[1]`), and the
four-button up/down ride on the `(buf[0] ^ buf[3])` bits 0/1 as BTN_FORWARD /
BTN_BACK. Extended buttons decode from bytes 4/5 when the multi-button count
is nonzero and the ExtBit `(buf[0] ^ buf[3]) & 0x02` is set, reporting
`BTN_0+i` interleaved (`BTN_0 + 2i` from the low half, `BTN_1 + 2i` from the
high half); FW 8.1/8.2 (identity `0x801`/`0x802`) report them only with the
ExtBit set, and ext-buttons-stick pads report none on the pad (their buttons
belong to the trackstick pass-through, issue #2845). ForcePad primary is a
50 ms press hold (`z == 0` clears, `w >= 4` + click bit arms, report after
50 ms, latched until liftoff). Scroll deltas accumulate and emit one
BTN_BACK pulse per +4 and one BTN_FORWARD pulse per -4, each pulse a
press/release pair around its own sync, with no position or other buttons
on a scroll packet. Evdev caps follow `set_input_params`: ClickPads advertise
only BTN_LEFT (+ `INPUT_PROP_BUTTONPAD`), middle-button pads add BTN_MIDDLE
and BTN_FORWARD/BACK, four-button pads add BTN_FORWARD/BACK, and `BTN_0+i`
are advertised per the multi-button count unless ext-buttons-stick.
ForcePad detection comes from the PNP-ID match (issue #2841); the
state machine is implemented and fixture-tested.

PS/2 Synaptics PNP/DMI quirks (issue #2841, Linux v7.4-rc5
`drivers/input/mouse/synaptics.c` / `psmouse-base.c` /
`drivers/firmware/dmi_scan.c`): at PS/2 bring-up the driver collects
the AUX port's PNP firmware id (`"PNP: <HID> <CID>..."` from the
`PNP0F13` ACPI node's `_HID` + `_CID`) and the SMBIOS Type 1
manufacturer / product name / version, then applies Linux's quirk
tables — the min/max PNP-ID table (Lenovo `LEN00xx` / `LEN20xx`
rows, first match wins, board-ID ranged), the ForcePad and
TopButtonPad PNP-ID tables, and the Toshiba / OLPC / Cr-48 DMI
tables (substring match per field). A quirked pad reports the
table's axis ranges instead of its queried ones; a Toshiba machine
caps the Synaptics report rate at 40 pps (mode byte and rate
restore); an OLPC XO stays in relative mode (absolute enablement
skipped); a Cr-48 AGM pad takes the tracked full-MT report with
per-contact `ABS_MT_PRESSURE` instead of the semi-MT report. When
either firmware source is absent its quirks simply do not match
and the pad comes up unquirked. The SMBus PNP-ID table and the
InterTouch blocklist are out of scope: NARF does no SMBus
InterTouch bring-up through the PS/2 path.

PS/2 touchpad capabilities (issue #2842, Linux v7.4-rc5
`drivers/input/mouse/synaptics.c::{set_input_params,
set_abs_position_params}` and `elantech.c::elantech_set_input_params`):
a Synaptics pad in absolute mode advertises the queried min/max
(nominal 1472..5472 / 1408..4448 fallback), the queried
resolution, fuzz 8 when the pad reports reduced filtering,
`ABS_TOOL_WIDTH` 0..15 when it reports palm detection, and only
the buttons/tools its capability bits claim (right/middle gated
on clickpad/middle-button, `BTN_TOOL_DOUBLETAP`/`BTN_TOOL_TRIPLETAP`
on multifinger-or-AGM, `BTN_FORWARD`/`BTN_BACK` on four- or
middle-button, `BTN_TOOL_QUADTAP`/`BTN_TOOL_QUINTTAP` on image
sensor). An Elantech pad advertises the default resolution 31,
replaced by the v4 resolution query; `BTN_TOOL_QUADTAP` on v2
and v4 only, `INPUT_PROP_SEMI_MT` on v2, pressure/width when the
firmware reports them (v4 always), the v4 `ABS_MT_TOUCH_MAJOR`
range (`ETP_WMAX_V2 * width`), and no right button on a v3/v4
buttonpad. The middle button follows the queried capability
(Synaptics middle-button bit; Elantech DMI-listed model or
new-IC SMBus host-notify predicate); generic,
Explorer and TrackPoint mice keep the psmouse-base middle
button. The v1 Elantech axis minimum stays 0 by design
(decoders do not subtract the 32-unit edge fuzz).

Wakeup sources (issue #2823, Linux v7.4 `i2c_device_probe` /
`i2c_hid_core_suspend` / `i2c_hid_get_input`): the `_CRS` GpioInt wake bit
(SharedAndWake/ExclusiveAndWake) with a registered IRQ makes the I2C client a
wakeup device, `enabled` in its `power/wakeup` file, with the pin as its wake IRQ
(`bus/` §3.16). Suspend sends SET_POWER(SLEEP) and leaves the pin alone. The PM
core arms it in the noirq phase, if the device may wake the system then, and
disarms it before the resume. An input report on a started non-RMI device, or an
RMI ATTN report, is a wakeup event of the client.

Power of an I2C-HID device (`i2c_hid_acpi`, Linux v7.4
`drivers/hid/i2c-hid/i2c-hid-acpi.c` in the ACPI PM domain): the probe powers the
ACPI device on, reads the descriptor address by `_DSM`, and runs `_PS0`
(`acpi_device_fix_up_power`). After SET_POWER(SLEEP) the late suspend puts the
device into the deepest state that its wakeup setting allows. The normal resume
phase powers it on again, before SET_POWER(ON). A restore from hibernation runs
the `_DSM` once more first. An unbound device is powered off. The shutdown hook
sends SET_POWER(SLEEP), 500 ms at most for a device, and then puts it into
D3cold. On the HP boards 8D9F, 8DA0 and 8DA1 an `ELAN2514` gets its interrupt
route back by `\_SB.SGRA` after each power-on (`i2c_hid_acpi_restore_irq_route`).
SET_POWER(ON) of a resume is sent a second time after 400 us if the device did not
acknowledge it. A device without its adapter is offered again when one more
adapter registered. A touchscreen that follows a panel (`drm_panel_follower`)
is not handled: nothing here has panel followers.

Device matching (issue #2813) keys on the HID descriptor VID:PID and the
report descriptor, never on an ACPI `_HID` prefix. `i2c_hid_quirks::quirks_for`
is Linux `i2c_hid_quirks[]` (`i2c-hid-core.c`, v7.4-rc5) in full; the driver
applies `NO_IRQ_AFTER_RESET` (100 ms sleep instead of the reset-IRQ wait),
`BAD_INPUT_SIZE` (clamp a bogus input length to the bytes read) and
`BOGUS_IRQ` (drop a `0xffff` length) on the transport path, and
`DELAY_WAKEUP_AFTER_RESUME` (1500 ms before the resume wakeup) on the PM
path. `NO_WAKEUP_AFTER_RESET` needs no separate consumer: `reset()` powers
on before RESET and the same-state short-circuit in `set_power` means no
second wakeup is ever sent. `RESET_ON_RESUME` and `NO_SLEEP_ON_SUSPEND` act in
the resume and the suspend (`i2c_hid_pm`), `RE_POWER_ON` at the end of the probe
(`power_on_after_probe`).
`i2c_hid_quirks::is_acpi_blacklisted` is Linux `i2c_hid_acpi_blacklist[]`
(`CHPN0001`, `IDEA5002`); `bind_one` refuses those `_HID`s before any bus
work. Goodix touchscreen `_HID`s (`GDIX1001`, `GDIX1002`, `GDIX1003`,
`GDX9110`, Linux `goodix.c:goodix_acpi_match`) are routed to the Goodix
touchscreen driver, never probed as HID-over-I2C; a Goodix touchpad
(GT7868Q, `0x27C6:0x01E8/0x01E9`) enumerates as generic `PNP0C50` and rides
the PTP branch. Vendor-format classification is table-only for Elan, and
for RMI the table plus the descriptor-based `HID_GROUP_RMI` route
(`hid_rmi::classify_group`: Synaptics VID with a Generic Desktop Pointer
collection and a vendor-page collection, unless a Digitizer Contact ID
input assigns the device to multitouch). Elan matching keys on
(bus, vendor, product) together (issue #2847, Linux v7.4-rc5
`elan_devices[]`, `hid-elan.c:510-517`): the table is exactly Linux's
four rows — HP X2 and HP X2 10 Cover on USB, both carrying
`ELAN_HAS_LED`, and Toshiba Click L9W plus SB974D (0x0400,
`hid-ids.h:475`) on i2c-HID — so a USB-row VID/PID seen on i2c-HID
never binds as Elan with a mute LED, and vice versa. The 0x301A /
0x32C1 rows a previous revision carried are removed: Linux binds
neither (0x301A is a Dell Pixart mouse ID, not an Elan touchpad),
and those devices ride hid-multitouch or generic HID. No
i2c-HID Elan row carries `HAS_LED`, so the i2c-HID pump never
registers a mute LED; the LED-drive machinery is exercised by
fixture with the LED state staged directly.

Elan I2C-HID probe order and failure (issue #2846, Linux
`drivers/hid/hid-elan.c`, v7.4-rc5): `elan_probe` queries the device
parameters first (MAX_X, MAX_Y, RES — `elan_get_device_params`, called
from `elan_input_configured` during `hid_hw_start`) and only then sets
absolute mode (`elan_start_multitouch`, in `elan_probe` after
`hid_hw_start`), the same order the USB path already follows. A failed
parameter query or absolute-mode set fails the probe: the pump exits,
which drops the `HidRegistration` (unregistering the HID device) and
frees the bound path for a later re-bind — the NARF analogue of Linux
`elan_probe` `goto err` → `hid_hw_stop`. There is no fallback to generic
HID: a failed Elan probe never leaves a live generic device, possibly
in mouse-emulation mode after the absolute-mode SET already landed.

Elan report dispatch (issue #2851, Linux `elan_raw_event`,
`drivers/hid/hid-elan.c`, v7.4-rc5) is bus-independent: the i2c-HID
pump decodes 0x81/0x82/0x83 at 8 bytes through the shared USB-format
dispatch (`hid_elan::ElanUsbReportDispatch`, mirroring
`elan_usb_report_input` — 0x82 stashes the first-finger half, 0x83
completes the pair from the stash, which is never cleared) as well as
0x5D at 32 bytes (`ElanReport::decode_i2c`); a wrong-size USB-format
report falls through to the generic branches below.

Once the report descriptor is parsed, the pump computes the HID device group
(`narf_hid::scan_group`, a port of Linux `hid_scan_report`) from the
descriptor's usages plus the descriptor VID:PID and routes on it, never on
the ACPI `_HID` string: RMI vendor sessions only for group RMI, the
hid-multitouch attach only for groups Multitouch / MultitouchWin8. The
pad-vs-screen split inside the multitouch group comes from the descriptor's
top-level Application usage (Digitizer TouchPad vs TouchScreen) — a `GDIX*`
touchscreen takes the touchscreen path and a Goodix PTP touchpad takes the
PTP path by descriptor alone (issue #2822). Bind-time matching (which ACPI
IDs enter the pump at all) is a separate concern; see issue #2813.

ALPS PS/2 touchpad slot tracking (`alps::AlpsDecoder`, Linux
`drivers/input/mouse/alps.c` + `drivers/input/input-mt.c`, v7.4-rc5): the
decoder owns a slot table of `ALPS_MAX_TOUCHES` (4) slots, one tracking id per
live slot, and a monotonic id counter (`input_mt_new_trkid`: `trkid++ &
TRKID_MAX`, `TRKID_MAX` 0xffff). Every Touchpad frame reports per-slot
tracking ids (`AlpsFields::tracking_ids`) and the ids released in that frame
(`released_ids`, Linux `input_mt_drop_unused`); a slot that goes live gets a
fresh id, a slot that stays live keeps its id, and a re-touch never reuses the
previous contact's id. v7/v8 assign contacts to slots by best match (Linux
`input_mt_assign_slots`, dmax 0), so a surviving contact keeps its slot when
the other finger lifts; v3/v4/v5 use fixed positional slots 0/1 and v1/v2/v6
the single slot 0 (Linux semi-MT / single-touch reporting). The v7 slot count
is the non-zero `mt` count (`alps_get_mt_count`), never `fingers` (a MULTI
packet reports 3–6 fingers but only two positions); v8 clamps to 4. v4
intermediate packets carry the previous trio's finger count and contact
positions (Linux `priv->f` persists), so the second touch does not flicker
between trios. The single-touch axes follow the oldest live contact
(`f.st`, Linux `input_mt_report_pointer_emulation`); trackstick and bare-PS/2
packets carry no touchpad frame and leave the slot table untouched.

RMI4 register reads over HID (`HidRmiTransport`, `HidRmiSession`) wait for
their answer among all input reports. A report of another kind that arrives
meanwhile is kept, the newest `RMI_ASIDE_MAX` (16) of them, and `take_aside`
hands it to the pump ahead of the next one, as Linux routes every report when
it comes.

RMI4 / Elan pump tracking ids (issue #2849, Linux
`drivers/input/input-mt.c` + `drivers/hid/hid-elan.c`,
v7.4-rc5): the shared `Rmi4PumpState` (I2C-HID RMI F$11/F$12
and Elan transports) issues a fresh monotonic tracking id per
new contact (`input_mt_new_trkid`: `trkid++ & TRKID_MAX`,
`TRKID_MAX` 0xffff) — a slot that goes live gets a fresh id, a
slot that stays live keeps its id, and a re-touch never reuses
the previous contact's id, on both the global-ring `TouchEvent`
and the evdev `MtContactUpdate`. Every active slot also reports
`ABS_MT_TOOL_TYPE=MT_TOOL_FINGER` (Linux
`input_mt_report_slot_state(..., MT_TOOL_FINGER, active)`).
`build_elan_caps` / `build_rmi_caps` declare the
`ABS_MT_TOOL_TYPE` axis (0..=`MT_TOOL_MAX`) alongside the
`BTN_TOOL_FINGER`..`BTN_TOOL_QUINTTAP` finger-count keys the
touchpad caps already carried.
PS/2 probe hygiene (issue #2833, Linux v7.4-rc5 `drivers/input/mouse/psmouse-base.c` / `synaptics.c`): the device probe gates on GETID (0x00/0x03/0x04/0xff) then RESET_DIS (0xF6); negotiation detects Synaptics exactly once — the enablement never re-detects (`__synaptics_init` never re-detects; Linux's second `synaptics_detect` is reconnect-only) — and sends RESET_DIS immediately before the ALPS try and again plus a full reset before the wheel knocks. The Synaptics hardware query skips MODES when `SYN_ID_FULL < 0x705` (pre-7.5 firmwares encode no board ID) and follows a MODES response with the MEXT bit set by the 0x10 query, recording `ext_cap_10`; the min-coordinates query runs when the pad answers it and either `SYN_EXT_CAP_REQUESTS >= 7` or `SYN_ID_FULL == 0x801` (firmware v8.1 carve-out). A negotiated Synaptics absolute pad runs at the Linux-clamped rate 80, set via the mode byte's HIGH_RATE bit with no `SETRATE` byte on the wire (`synaptics_set_rate`); resolution (SETRES 3) and 1:1 scaling are still restored for every non-Elantech protocol.

Elantech PS/2 reporting (issue #2844, Linux v7.4-rc5 `drivers/input/mouse/elantech.c` + `drivers/input/input-mt.c`): each decoded frame reports the frame `ABS_PRESSURE` / `ABS_TOOL_WIDTH` in the same evdev frame as the protocol-B MT dispatch — v2 from the packet when the firmware reports pressure (127 / 7 for a 2-finger packet), v3 always from the packet, v4 from the oldest live contact via pointer emulation (pressure 0 when no contact is live; width is that contact's trace count, skipped when none is live so the last value persists) — and `ABS_MT_TOUCH_MAJOR` (traces × the queried width) on v4 head packets only; v2/v3 are semi-MT and report no per-slot touch major. The `BTN_TOOL_*` keys come from the hardware finger count through the MT emitter's frame tail (`MtFrameTail.tool_finger_count`), not the live-slot count, so a 3–4-finger semi-MT frame reports `BTN_TOOL_TRIPLETAP` / `BTN_TOOL_QUADTAP`; caps offer `BTN_TOOL_QUADTAP` on hw v2 and v4 only (never v3), and v4 declares `ABS_PRESSURE` / `ABS_TOOL_WIDTH` / `ABS_MT_PRESSURE` unconditionally plus `ABS_MT_TOUCH_MAJOR` (0..15 × width). Trackpoint packets (v3/v4, `(packet[3] & 0x0f) == 0x06`) decode per `elantech_report_trackpoint` — the four signature words, the misreported-coordinate discards, 9-bit two's-complement motion — and report `REL_X` / `REL_Y` plus the stick buttons on a second evdev node, "ETPS/2 Elantech TrackPoint" (bus I8042, vendor 0x0002, product `PSMOUSE_ELANTECH` 14, `POINTER` + `POINTING_STICK`), registered only when the pad reports a trackpoint; without the node the packets are consumed without reporting.

PS/2 pass-through routing (issue #2845, Linux v7.4-rc5
`drivers/input/mouse/synaptics.c` / `elantech.c` /
`psmouse.h`): the trackpoint behind the pad is no longer
dropped. A Synaptics pad advertising `SYN_CAP_PASS_THROUGH`
(capabilities bit 7) diverts pass-through packets — byte 0
`0x84` with the low two bits masked out, byte 3 `0xC4` with
bits 1 and 5 masked out (Linux `synaptics_is_pt_packet`) — to
the serio pass-through port instead of decoding them as
touchpad data (Linux `synaptics_process_byte`); byte 1 is
always forwarded, bytes 4 and 5 once the port is open and the
child is activated, byte 2 as well for a four-byte client
(Linux `synaptics_pass_pt_packet`). The guest speaks the
standard 3-byte PS/2 protocol and reports `REL_X`/`REL_Y` +
`BTN_LEFT`/`BTN_RIGHT`/`BTN_MIDDLE` on the pad's second evdev
node ("TPPS/2 TrackPoint", `isa0060/serio1/input1`, product
`0x000a` = `PSMOUSE_TRACKPOINT`, `POINTER` +
`POINTING_STICK`). NARF's child is a fixed 3-byte stick —
open and activated from registration, with no
`synaptics_pt_activate` equivalent, so the four-byte-client
branch never engages and the guest is never probed. An
Elantech v3/v4 trackpoint packet reports on its own node
("ETPS/2 Elantech TrackPoint", product `0x000e`
= `PSMOUSE_ELANTECH`) — the #2844 registration, not this
pass-through node — via the 9-bit two's-complement decode
with the firmware-misreport guard (Linux
`elantech_report_trackpoint`); a guarded packet reports
nothing. Stick motion also rides the legacy global ring and a
separate trackpoint delta accumulator, and a re-probe drops
the trackpoint node together with the mouse node.

Delivery gating (issue #2824): a report reaches an evdev node only while
someone has it open, as `eventN`, `mouseN`, `mice` or `jsN` — the NARF analogue of Linux `i2c_hid_open` /
`i2c_hid_close` setting `I2C_HID_STARTED` (`drivers/hid/i2c-hid/i2c-hid-core.c`,
v7.4-rc5). The transport-level STARTED gate on bus I/O (issue #2814) is
separate; this gates delivery. The gate is per node and covers only the
evdev-node dispatch: the global-ring feeds (the fb cursor pump's pointer
ring) and the hidraw tee stay live — the ring's consumers are always-open
in-kernel handlers, and the hidraw bridge already drops reports while no fd
is open. A keyboard and its consumer row are not gated, because the console has
every keyboard open (`kbd_connect`). An evdev-only pump (PTP) skips the call while
closed, freezing its diff baseline; pumps that take `Option<&DeviceNode>`
(touchscreen, pen, RMI, Elan) receive `None`, which keeps the shared slot
bookkeeping and global-ring stream advancing and skips only the node
dispatch, so the next frame after open re-reports every live contact.

LED output (issue #2824): the pump registers the LED sink
(`DeviceNode::set_led_sink`) on its keyboard and Elan-mute-LED nodes; an
LED-state change wakes every live I2C-HID pump, and a wake that produces no
input report flushes the pending LED output (diffed against the last driven
state, so an unchanged state touches no bus). LED changes therefore reach
the device on demand — userspace `EV_LED` write, a change of the console's lock
flags, or LED-class brightness write — instead of waiting for the next input report of the
matching class.

A PS/2 keyboard repeats by itself. It gets the rate of its evdev node (`EVIOCSREP`,
`KDKBDREP`) with command 0xF3 when it is reset (250 ms, 33 ms at first) and at every
change (`i8042::on_rep`), one exchange at a time with its LEDs, and the node then says
the step that the keyboard has.

PS/2 resume (issue #2840, Linux v7.4-rc5 `drivers/input/mouse/
psmouse-base.c::{__psmouse_reconnect,psmouse_reconnect}`,
`drivers/input/serio/serio.c::{serio_resume,serio_reconnect_port}`,
`drivers/input/serio/i8042.c::{i8042_start,i8042_pm_suspend,
i8042_pm_resume}`, `drivers/input/mouse/elantech.c::
{elantech_reconnect,elantech_needs_reenable}`): `i8042_mouse::
resume()` re-runs the channel bring-up as a reconnect
negotiation and then applies the four Linux resume steps.
Protocol-change check: the pre-suspend (hardware, protocol) pair
is compared after the bring-up; a mismatch fails the reconnect
and the resume falls back to a full rescan (drop the stale evdev
registration, re-run `init()`, re-register with the new
protocol's capabilities) instead of keeping the old caps.
Reconnect retry: a failed bring-up is retried once (the
synchronous analogue of Linux queueing a full reconnect to
kseriod after a failed fast reconnect); a still-failed bring-up
rescans as well, so at most three bring-up attempts run.
N24 cycle: on a reconnect whose SMBIOS Type-1 vendor/product
matches LENOVO/81AF, an Elantech pad gets the disable (0xF5) /
enable (0xF4) cycle after its info queries and before its
absolute-mode writes; a plain probe never runs the cycle.
Wakeup (`i8042_pm`): the keyboard port `serio0` and the AUX port
`serio1` are wakeup devices, below `/sys/devices/platform/i8042`,
each with a `power/wakeup` file. The keyboard's is `enabled` from
the start where `mem` means suspend-to-idle
(`pm_suspend_default_s2idle`), the mouse's is `disabled`. Suspend
arms the interrupt line of a port that may wake the system
(`enable_irq_wake`) and resume disarms it before any channel
bring-up. Both channels are turned off when the firmware takes over.
In suspend-to-idle the keyboard's stays on, and the mouse's only if
it may wake the system: the controller holds one byte for both, and
an unfetched one of the mouse's would block every key. From the suspend on, a byte
is a wakeup event and is dropped, also the one that woke the
machine (`i8042_pm_resume_noirq`), and the keys that were down are
released first (`input_dev_release_keys`). While the resume talks
to the devices the interrupt handlers do not read the port.

Elan vendor-format caps (issue #2850, Linux v7.4-rc5
`drivers/hid/hid-elan.c`): `build_elan_caps` publishes the
probe-time resolution on the X/Y axes — `res_x_dots_per_mm` /
`res_y_dots_per_mm` from the `ELAN_PARAM_RES` query — as Linux
`elan_input_configured` does with `input_abs_set_res(input,
ABS_X, res_x)` / `ABS_Y` (`hid-elan.c:194-195`); the same
function serves both buses, so the i2c node previously
advertising res 0 left libinput unable to tell the pad's true
resolution. `add_mt_axes` shares the X/Y `AxisInfo` with
`ABS_MT_POSITION_X/Y`, so the MT axes carry the same resolution
(Linux sets it only on `ABS_X` / `ABS_Y`; the MT copy is a
consistent superset, matching the USB path's `elan_caps`).
`convert_resolution` reads the firmware byte through a signed
`char`, as Linux `elan_convert_res(char val)` does
(`hid-elan.c:109-116`): a byte above 127 goes negative before
the `(value * 10 + 790) * 10 / 254` arithmetic, so `0x80`
yields -19 dots/mm (wrapping on the `unsigned int` return);
real firmware bytes are small, so the branch is latent.

Elantech PS/2 probe (issue #2834, Linux v7.4-rc5
`drivers/input/mouse/elantech.c` / `elantech.h`): `negotiate_protocol`
runs the Elantech detect with the machine's DMI quirks
(`ElantechDmiQuirks`, read from firmware SMBIOS Type 1 at probe time;
`negotiate_protocol_with_dmi_quirks` takes them explicitly for tests).
The quirks are exact vendor + product matches: `no_hw_resolution`
(Gigabyte U2442 — hw-v3 register 0x10 is `0x01`, not `0x0b`) and
`force_crc` (nine Fujitsu models — `crc_enabled` is forced on).
`Ps2Transport::sleep_ms` carries the Linux retry delays: 500 ms
(`ETP_PS2_COMMAND_DELAY`) between command retries and 2000 ms
(`ETP_READ_BACK_DELAY`) between register-0x10 read-back tries.
`ElantechInfo` also carries the hw-v4-only query extras: the IC-body
version (`ETP_ICBODY_QUERY`, when `pattern` is nonzero), the product
ID, the trackpoint report-ID change (IC `0x0011` + product
`0x08/0x09/0x0d/0x0e` — a failed switch aborts the probe), the
resolution query (default 31 units/mm), and the trace counts. The
resolution values are stored, not yet advertised on the evdev caps
(issue #2842 owns that).

## 4. Invariants

Exactly one wait future consumes each device's wake source. Pending does not
call wake_by_ref. GPIO callbacks perform only flag publication and the existing
IRQ-safe, drop-free WaitQueue notification; report I/O stays in task context.
No GPIO/table/queue guard crosses an await. The GPIO registration remains owned
by the pump, and its existing teardown unregisters the line. No report/protocol,
button mapping or input-device capability behavior changes.
Pumps, report workers and their power callbacks run in `DomainId::DRIVER_3`.
The devices, transports and queues that evdev, hidraw or the USB supervisor
reach are shared memory. An interrupt handler registers no device: the ALPS
bare PS/2 mouse is registered by the i8042 task, which the first packet wakes,
as Linux does from `dev3_register_work`. The same task is woken for a resync and
a reconnect of the PS/2 mouse.

## 5. Architecture

The waiter is architecture neutral and uses narf_lib::readiness::WaitQueue.
GPIO configuration and rearm remain controller-specific. IRQ waits have no
periodic fallback timer; only devices without a usable IRQ use timer polling.

### hid-generic

`hid_generic` takes the HID devices whose transport calls `HidDevice::bind`:
USB HID on every host controller and `/dev/uhid` (Bluetooth LE among others).
I2C-HID and the USB touch pads and tablets keep their own decoders. As Linux
with `HID_QUIRK_INPUT_PER_APP`, each application collection is one evdev node,
with system and consumer controls joined to a keyboard's; `MULTI_INPUT` makes
it one for each report id, and a device with a driver of its maker has one for
all. The flags `HIDINPUT_FORCE`, `SKIP_OUTPUT_REPORTS`, `BADPAD`, `X_INVERT`,
`Y_INVERT`, `INCREMENT_USAGE_ON_DUPLICATE` and `NOGET` do what they do in
Linux. Usages map to event codes
as in `hidinput_configure_usage`, reports to events as in
`hid_report_raw_event` and `hidinput_hid_event`: array fields by difference
with the report before, `ErrorRollOver` ignored, null-state values skipped, a
hat as two axes, a report cut short read as zeros. Key usages are scancodes for
`EVIOCSKEYCODE`. LED changes go out as one output report by a task. Touch
screens, touch pads and pens use the decoders of `i2c_hid_touch`. A node's
first client opens the device and its last closes it; a device with ordinary
keys is open while it is bound, because the console reads it, and keys down
when it goes away are released there. A pen's tool follows Eraser, Invert, In
Range and Tip Switch in this order, whatever their order in the report. A
wheel with a Resolution Multiplier has it set to its largest value, and
reports `REL_*_HI_RES` in 120ths of a detent. A battery is
`/sys/class/power_supply/hid-<uniq>-battery` below the HID device
(`hid_generic::battery`). A report is decoded with interrupts on;
one that arrives meanwhile waits for it. Fingers that a touch device stops
reporting are released after `STICKY_FINGERS_TIMEOUT_MS`, for the classes that
have it. The differences from Linux are listed at the top of the file.

`hid_generic::special` is what Linux's drivers for single makers' devices do
with usages and reports (`input_mapping`, `input_mapped`, `raw_event`,
`event`): a table of keys for Cherry, Chicony, Topseed, Petalynx, Sunplus,
Monterey, Zydacron, Samsung, Logitech, ASUS and Lenovo devices, the keys of
ThinkPad tablets by their place, `microsoft` for the Natural and Comfort
keyboards, presenters and the Surface Dial, `wheels` for mice with one wheel
usage for two wheels, and `apple` for Fn, the inner number pad and the ISO
layout, with the parameters `hid_apple.{fnmode,iso_layout,swap_opt_cmd,
swap_ctrl_cmd,swap_fn_leftctrl}`. `hid.ignore_special_drivers` turns all of it
off, and `playstation` too.

### PlayStation controllers

`playstation` is Linux v6.8 `drivers/hid/hid-playstation.c`: DualShock 4 (and
its USB dongle), DualSense and DualSense Edge, over USB and Bluetooth.
`hid_generic::probe` offers it every `HidDevice` first, so it gets those of
usbhid on every host controller and those that BlueZ makes through
`/dev/uhid`. A device for which `playstation::handles` is true never gets
hid-generic. With `hid.ignore_special_drivers`, or that quirk of the device,
it is not true, and hid-generic takes the controller as any other game pad.

- **Starting** is a task, because the answers to its feature requests may come
  from a process: address, versions, calibration, then the nodes. Reports that
  come before it is done go to hidraw only. A failure closes the device and
  registers nothing. An address that is already driven is refused, so one
  controller on cable and radio is one controller.
- **Nodes.** The game pad (`BTN_GAMEPAD` layout, `FF_RUMBLE`), "… Motion
  Sensors" (`INPUT_PROP_ACCELEROMETER`, 1024 per degree a second, 8192 per g,
  `MSC_TIMESTAMP` in microseconds) and "… Touchpad" (two slots, button pad).
  Bit 15 of `version` marks the mapping, as in Linux.
- **Output** is one report at a time, made from everything that changed since
  the last one, by a task. Reports over Bluetooth carry a CRC-32 whose seed is
  the transaction's type; one that does not match is dropped.
- **Around it**: `inputN:rgb:indicator` and `inputN:white:player-1..5` (DualSense)
  or `inputN:{red,green,blue,global}` (DualShock 4, whose `global` blinks in
  hardware), `/sys/class/power_supply/ps-controller-battery-<address>`, and
  `hardware_version` and `firmware_version` of the HID device.
- **Removal** unregisters all of it before `HidDevice` unregistration returns.
  If the controller is still starting, or another processor is decoding a
  report of it, that happens as soon as it is done with it.

The differences from Linux are listed at the top of `playstation/mod.rs`.

## 6. Dependencies and provenance

narf_lib readiness/synchronization, narf_time sleep, the GPIO and I2C registries,
and the existing input/HID report pipeline.

Semantic reference: Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad,
`drivers/hid/i2c-hid/i2c-hid-core.c::{i2c_hid_init_irq,i2c_hid_irq,
i2c_hid_core_remove,i2c_hid_core_probe}` (threaded IRQF_ONESHOT delivery,
removal and required IRQ), `kernel/irq/manage.c::{irq_wait_for_interrupt,
irq_finalize_oneshot}` (sleep/rearm), and
`kernel/sched/wait.c::{prepare_to_wait_event,finish_wait}` (registration and
cleanup). NARF expresses these scheduling semantics through its existing Rust
queue primitive; no Linux C code is copied.

## 7. Stage assignment and verification

Stage 5 native laptop input. Compile-only regression fixtures exercise an idle
consumer without self-wakes, IRQ delivery before/after registration, one-time
flag consumption and cancellation without retained wakers or lost input.

## 8. Open questions

The existing pin lookup assumes one GPIO controller. Multi-controller routing
needs a controller identity in that key. The per-device wake allocation retains
its existing static lifetime; waiter cancellation releases task-owned wakers.

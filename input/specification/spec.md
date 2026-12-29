# narf-input — input event types + RMI4 codec

## Sources (public only)

All code is derived strictly from the references below.
**No GPL Linux source consulted.**

### Event ring + key/pointer/scroll types

- `evdev` user-space ABI — Linux's stable user-facing input event
  numbering and key-code conventions (the public ABI documented in
  `linux/input.h`'s comments / userspace-facing portion only — this
  is the *kernel-facing API*, not the kernel's GPL implementation).
  Used as a structural reference for the per-driver translation
  table shape.

### Goodix GT911 (touchscreen)

- **GT911 Programming Guide, Version 0.1** (March 2014) — Goodix
  Technology. Public document distributed by panel integrators
  (Hantick, Waveshare, Adafruit). I²C address pair (0x5D / 0x14)
  determined by INT pin state at reset, 16-bit register addressing.
- **GT911 Datasheet, Revision 0.9** — Goodix. Public.
  §3.5 (I²C protocol). §4.4 (Coordinate Reporting Layout — 5-touch
  data block at 0x814E with 1-byte status + N×8-byte point
  records). §6 (Configuration register block 0x8047..0x80FF with
  the 8-bit checksum at 0x80FF and the 1-byte "config-fresh"
  trigger at 0x8100).

### Synaptics RMI4 (touchpad)

- **Synaptics PS/2 ↔ SMBus + RMI4 Application Note** — Synaptics,
  public PDF (document number "511-000405-01"). Describes the RMI4
  transport layer that ClickPad / Force touchpads expose over
  SMBus. §4.4 Page Description Table walk. §4.5 F$01 Device Control
  control + status registers. §4.6 F$11 2D Touchpad finger
  position packing (12-bit X/Y across two bytes + a shared low-
  nibble byte). §4.10 F$34 Flash Reflash command codes.
- **Synaptics SMBus Touchpad Communication Application Note** —
  rev D, 2008. Public PDF. Covers the SMBus bring-up sequence
  modern Lenovo / Dell / HP laptop touchpads use to switch out of
  PS/2 mode into RMI4.

## Scope

### Landed
- `KeyEvent` / `PointerEvent` / `ScrollEvent` types + `EventRing`
  with the `narf-capabilities`-gated subscriber handle.
- `ButtonEvent` (generic `BTN_*` codes, `btn` module) and
  `SwitchEvent` (binary `SW_*` state changes — tablet mode, dock,
  lid, rfkill-all; `sw` module constants and the
  `InputEvent::Switch` variant, routed through their own
  per-class ring). `SW_*` numbering follows the same public
  evdev UAPI convention as the `btn` / `abs` code tables
  (Linux UAPI, per `LICENSES/exceptions/Linux-syscall-note`).
- `evdev` per-device publication surface: `Router::register_device`
  takes a `DeviceCaps` carrying the device's userspace-visible
  identity — `name`, `phys`, `uniq`, `InputId` (`bustype` / `vendor`
  / `product` / `version`, Linux `struct input_id`) — plus an
  `INPUT_PROP_*` property bitmap (`propbit`), including `POINTING_STICK`
  for a detected relative pointing stick, alongside the existing
  key/rel/abs capability bitmaps and per-axis `AxisInfo` ranges.
  Producers fill the identity from their discovering transport;
  `DeviceCaps::default()` keeps the historical synthetic identity
  (`narf-input`, `BUS_VIRTUAL`, ids 0) for producers not yet plumbed.
- ALPS PS/2 publication (Linux `alps_init` /
  `alps_do_register_bare_ps2_mouse`, `drivers/input/mouse/alps.c`,
  v7.4-rc5): one serio publishes up to three evdev nodes. Dev1 is
  the touchpad (`"PS/2 ALPS TouchPad"`, `isa0060/serio1/input0`,
  absolute/MT caps, `INPUT_PROP_BUTTONPAD` exactly when the
  negotiated flags carry `ALPS_BUTTONPAD`). Dev2 is the trackstick
  (`"AlpsPS/2 ALPS DualPoint Stick"`, `input1`, `BUS_I8042 /
  0x0002 / PSMOUSE_ALPS / proto_version`, `REL_X`/`REL_Y` +
  `BTN_LEFT/RIGHT/MIDDLE`, `ABS_PRESSURE` 0..127 only with
  `ALPS_DUALPOINT_WITH_PRESSURE`, props `INPUT_PROP_POINTER |
  INPUT_PROP_POINTING_STICK`), registered at init for DUALPOINT
  pads. Dev3 is the bare pass-through mouse (`"PS/2 ALPS Mouse"`,
  `input2` with a stick node else `input1`, `BUS_I8042 / 0x0002 /
  PSMOUSE_PS2 / 0`, same relative caps, `INPUT_PROP_POINTER`),
  registered on the first bare packet, by the task that it wakes — the
  packet itself produces no evdev event — except on V2 DUALPOINT pads, where
  bare packets report on dev2 and dev3 is never registered. Buttons:
  left/right/middle follow Linux `alps_report_buttons` on v1/v2 —
  each is reported on the device that last reported it pressed, else
  on the event's device — and are reported directly on their owning
  device on v3+ (pad buttons on dev1, `ts_*` and v6 touchpad buttons
  on dev2, bare buttons on dev2/dev3); forward/back and `BTN_0..BTN_3`
  are dev1-only. The legacy ring still carries a single merged
  PointerEvent. The re-probe hook unregisters dev2/dev3 with dev1.
- `evdev::Router::set_device_change_hook` installs one synchronous
  publication observer. It receives `Added` after insertion and `Removed`
  after removal and reader wakeup, with both router and observer locks
  released. It may query the router, but must not sleep or await. The
  filesystem installs its observer before taking the initial snapshot;
  devices registered later receive the same sysfs discovery topology and
  udev notifications as devices present at boot.
- `evdev` clients: each `Router::open_reader` is one client (Linux
  `struct evdev_client`) with its own event ring, clock, event masks,
  readiness cell and revoked state. `Reader::readiness` is readable while
  that ring holds a frame its `SYN_REPORT` has closed, writable while the
  device exists, and hung up once the device is gone or the client revoked;
  one client's events never wake another. `Reader::read_event` (files) takes
  events of closed frames only, `poll_event` (in-kernel readers) any. A full
  ring is emptied to `SYN_DROPPED` and the newest event. LINUX-GAP: a
  producer that never sends `SYN_REPORT` is never read, where Linux closes a
  frame itself once it holds about as many events as the device can change at
  a time. The grab (`Reader::grab` / `ungrab`) is the device's: while held, only the holder receives events, a second grab is refused even from
  the holder, and it ends with the holder's `Reader`. Masks
  (`set_mask`, `EVIOCSMASK`) drop event types or codes before they are
  queued; the `SYN_REPORT` of an empty frame is not queued either. `set_clock`
  (`EVIOCSCLOCKID`) restamps later events, and empties a non-empty ring to
  one `SYN_DROPPED`. `sync_state` returns a state bitmap and removes the
  queued events it already covers. In-kernel readers start on
  `CLOCK_MONOTONIC`, `/dev/input/eventN` on `CLOCK_REALTIME`. Dispatch may
  run in interrupt context, so rings and masks are allocated on the
  client's side only.
- `evdev` scancode tables: a producer attaches a `Keymap` (Linux
  `dev->keycode[]`) with `DeviceCaps::set_keymap`, which also declares the
  keys it maps. `dispatch_key_with_scan_to_node` reports `MSC_SCAN` and then
  the keycode the *node's* table has for that scancode, so
  `DeviceNode::set_keycode` (`EVIOCSKEYCODE`) takes effect at once, for the
  in-kernel console too (`console_key_for`). A scancode mapped to
  `KEY_RESERVED` reports `MSC_SCAN` alone; one without a row keeps the
  producer's own keycode. `set_keycode` moves the device's key bits with the
  table and releases a held key that no row produces any more, for the
  console as well; the physical release that follows reports `MSC_SCAN`
  alone. A producer that looks the code up itself calls
  `DeviceNode::settle_press` after a press, for a remap in between.
  `DeviceNode::current_caps`, and with it `Router::caps`, include those
  changes and the axis ranges
  `DeviceNode::set_abs` (`EVIOCSABS`) set; `DeviceNode::caps` stays as
  registered. Scancodes are Linux's: for i8042 the set-1 make code, `| 0x80`
  behind an `0xE0` prefix, in a dense 512-entry table (atkbd); for HID
  keyboards over USB and I2C `usage page << 16 | usage`, one row per key
  usage, those without a keycode as `KEY_UNKNOWN`, up to
  `Keymap::MAX_ROWS`.
- `ff` force feedback: `ff::FfDevice` holds a device's effect slots (Linux
  `struct ff_device`), given to `Router::register_device_with` in
  `DeviceOutputs`. A slot belongs to the client that uploaded it
  (`Reader::client_id`); only that client may replace or erase it, and any
  client may play it with an `EV_FF` event. A client that goes
  away leaves its effects with `disown`; `flush_closed`, or the next upload,
  erases them. `upload` and `erase` run one at a
  time per device and may wait on the `FfDriver`; `playback`, `set_gain` and
  `set_autocenter` run with interrupts off and may not. A rumble on a device
  that has only periodic effects is uploaded as a sine. `ff::Memless` is the
  driver for hardware without effect memory: it applies delay, length,
  repeat count, envelope and gain, mixes up to 16 effects and calls
  `RumbleSink::rumble` with the motor levels on every play, stop, gain change
  and step of an envelope, from the caller of `EV_FF` or from the timer. `FF_CONSTANT` is not offered there.
- `evdev` output events: `DeviceOutputs::event` receives each LED change of
  the device and each sound and force-feedback event sent to it as an
  `EvdevEvent` (Linux `input_dev::event`), beside the bitmap hook below. With
  it, `EV_FF` events do not reach `ff::FfDevice`, whose driver is then asked
  for uploads and erases only, and to stop an effect being erased. The same
  sink hears of each reader that opens and closes the device
  (`OutputSink::client_opened` / `client_closed`, Linux `input_dev::open`).
- `joydev` and `mousedev`: a device that Linux's `joydev_match` or
  `mousedev_ids` accepts gets a `Joydev` or a `Mousedev`
  (`DeviceNode::joystick` / `mouse`) at registration, with the lowest free
  number of 16 or 31. The number is free again once the `Removed` observer
  has run. LINUX-GAP: a device past the last number gets none. Both hear
  every event of the device that it declares and that changes something, and
  none while an evdev client holds the grab. Nothing is followed while nobody
  has them open; the first open reads the axes afresh. Opens count as the
  device's (`OutputSink::client_opened`, `DeviceNode::is_open`).
  - `JoystickReader` is one open of a joystick: `struct js_event` records,
    one `JS_EVENT_INIT` per button and axis first and again after falling 64
    events behind, axes scaled by their `struct js_corr`, and the maps and
    corrections the `JSIOC*` requests change, which are the device's.
  - `MouseReader` is one open of a mouse, or of all of them (`open_mice`),
    with its own PS/2, IntelliMouse or Explorer emulation. A read is at most
    one packet or answer. `mice` opens every device while it is open itself,
    later ones as they are registered, and never hangs up.
- `evdev` input filter: `DeviceNode::dispatch_change` is `dispatch` with the
  rules of Linux `input_event`: a key, switch, LED or axis that already has
  the value reported is left out (an MT axis compared in its slot, and
  `ABS_MT_SLOT` sent only before an axis that goes out), as are
  a relative move of 0 and a `SYN_DROPPED`, and an axis is smoothed by its
  fuzz. `/dev/uinput`, hid-generic and the gamepad driver report through it;
  other drivers use `dispatch`, which takes events as they are, LEDs aside.
- `evdev` autorepeat: on a device with `DeviceCaps::add_rep` the input core
  repeats the key that was pressed last while it is held (`EV_KEY` with a value
  of 2, then a `SYN_REPORT` with a value of 1), after the delay and with the
  period of `DeviceNode::rep`. `DeviceCaps::add_hardware_rep` is for keyboards
  that do that by themselves (PS/2). A repeat reaches the console as
  `repeat_key`: a press that changes no modifier. `DeviceNode::set_rep` sends
  clients an `EV_REP` event for each value that changes, and the driver of such a
  keyboard the rate (`DeviceNode::set_rep_sink`), which answers with the one it took.
  While a boot credential prompt reads the keys, none repeats, and a node only
  keeps which are down. `Router::release_keys` lets go of all of them at a suspend.
- The console hears nothing of a device that a client has grabbed
  (`DeviceNode::is_grabbed`, `console_key`, `console_key_for`) and of a key that
  SysRq takes, and has the keys that are held on a device released when the device
  goes. A driver asks for the console's key first, then dispatches the event, and
  tells the console last, so that no repeat follows a release.
- `evdev` LED output surface: `DeviceCaps::ledbit` (declared via
  `add_led`) advertises `EV_LED` codes. The input core owns the
  per-device LED state (`DeviceNode::led_state`, the bitmap
  `EVIOCGLED` returns, indexed by Linux `EV_LED` code):
  `DeviceNode::dispatch` sets/clears bits for `EV_LED` events, those of
  clients and those of `Router::set_leds`, with which the console shows the
  lock keys of the VT in the foreground on every keyboard, in a frame of
  their own, and on one that is registered later. It leaves those of a grabbed
  device alone until the grab ends. An `EV_LED` with the
  state an LED already has is no event. LINUX-GAP: a HID keyboard key mapped to `KEY_RESERVED` still
  reports `MSC_SCAN`.
  On every change, and at once if an LED is on, the core invokes the producer's
  registered LED sink (`DeviceNode::set_led_sink`, a plain `fn(u16)`) — or the
  producer polls `led_state` from its own pump (I2C-HID). evdev
  `write()` on a hardware device accepts *only* a buffer of `EV_LED` and
  `EV_SND` codes the device declares and `EV_FF` events for one with
  effects, with or without the `SYN_REPORT` that closes them (validated
  whole before any dispatch) — the blanket denial of hardware writes
  otherwise stands, so arbitrary input injection stays impossible. Wire
  encodings are producer-local and differ from the core order:
  i8042's Set-LEDs data byte is Scroll/Num/Caps at bits 0/1/2;
  a HID LED Output report follows descriptor usage order.
  The filesystem layer answers `EVIOCGID` / `EVIOCGNAME` /
  `EVIOCGPHYS` / `EVIOCGUNIQ` / `EVIOCGPROP` from these fields and
  synthesises `/dev/input/by-id` / `/dev/input/by-path` aliases and
  the sysfs `name` / `phys` / `uniq` + `PRODUCT=` uevent fields from
  them.
- `evdev::MtEvdevState`: transport-neutral multi-touch emitter
  implementing Linux slot protocol B. The producer resolves wire
  contact ids to MT slots; the emitter owns the wire rules —
  per-slot `ABS_MT_SLOT` / `ABS_MT_TRACKING_ID` (`-1` on release) /
  `ABS_MT_POSITION_X/Y` / `ABS_MT_PRESSURE` / `ABS_MT_TOUCH_MAJOR` /
  `ABS_MT_DISTANCE` (emitted on change, 0 = touching, 1 = hovering,
  only for producers whose class carries the `HOVERING` quirk;
  the axis is declared 0..=1) / `ABS_MT_TOOL_TYPE` (emitted on a
  new contact and on a tool change, only when the update carries a
  tool type and the node declares the axis, range 0..=`MT_TOOL_MAX`),
  single-touch
  `ABS_X`/`ABS_Y` + `BTN_TOUCH` compatibility following the primary
  slot, integrated-button edges, and exactly one `SYN_REPORT` per
  non-empty frame. Deliberate divergence from Linux (issue #2850):
  Linux `elan_report_mt_slot` + `input_mt_report_slot_state`
  re-emit every slot every frame (`hid-elan.c:272-280`, `:319-357`
  at v7.4-rc5), while this emitter suppresses slots whose
  id/position/pressure did not change and emits nothing for a
  no-change frame; the emitted state is identical, only the
  event-stream volume differs. Touchpad nodes declare `BTN_TOOL_FINGER` and supported
  `BTN_TOOL_*TAP` finger-count keys; the emitter updates these on count changes
  and clears them on final release. Nodes without those capabilities, including
  touchscreens, receive no finger-tool events.
  `dispatch_frame_with_tail` takes an optional `MtFrameTail` whose
  fields override the standing rules for one frame only (issue
  #2843, Linux `synaptics_process_packet` tail,
  `drivers/input/mouse/synaptics.c` v7.4-rc5): `primary` for the
  single-touch position (the SGM contact, not the lowest live
  slot), `touch` for `BTN_TOUCH` (the `z` hysteresis, not "any
  contact down"), `pressure` for frame `ABS_PRESSURE`
  (change-gated), and `tool_finger_count` for the `BTN_TOOL_*`
  count (the pad-reported count, which may exceed the live slot
  count). `dispatch_frame` is the no-tail form with the standing
  rules. A tail field left `None` keeps its standing rule. The
  Elantech semi-MT producer (issue #2844) also rides
  `tool_finger_count` with the hardware finger count, so a 3–4
  finger frame reports the right tool keys from one or two live
  slots; its frame pressure/width are direct node events, not
  the tail's change-gated pressure.
- `mt`: multi-touch slot-protocol constants (Linux
  `include/linux/input/mt.h` +
  `include/uapi/linux/input-event-codes.h`, torvalds/linux
  v7.4-rc5): `TRKID_MAX` 0xffff (`input_mt_new_trkid`:
  `trkid++ & TRKID_MAX`), `MT_TOOL_FINGER` 0 / `MT_TOOL_PEN` 1 /
  `MT_TOOL_PALM` 2 / `MT_TOOL_MAX` 0x0f. `MtContactUpdate.tool_type`
  carries the per-contact tool (`Some` when the producer
  distinguishes it, `None` otherwise — the emitter then sends
  nothing for the axis).
- The ALPS PS/2 producer does not use the MT emitter's
  integrated buttons: it passes `(false, false)` for the
  frame's primary/secondary buttons and owns the pad +
  trackstick button state itself — one shared level per
  button, the OR of the pad source and the stick source
  (Linux `alps_report_buttons`,
  `drivers/input/mouse/alps.c` v7.4-rc5) — reporting
  `BTN_LEFT`/`BTN_RIGHT`/`BTN_MIDDLE`/`BTN_FORWARD`/
  `BTN_BACK` plus the v1/v2 `BTN_0..BTN_3` direction buttons
  on change, and the v1/v2 wheel as `REL_WHEEL`. A synthetic
  tap-and-drag lift frame reports position/pressure only,
  never button edges. A separate trackstick evdev device is
  out of scope here; the single node carries the merged
  button level until that device lands.
- `TouchEvent.distance` mirrors Linux `ABS_MT_DISTANCE`: 0 while
  the contact touches the surface, 1 while it hovers in range
  without touching. A hovering contact keeps its slot alive (its
  `state` is `Down` on first sight, `Move` afterwards) and is
  released only by an explicit lift, the `NOT_SEEN_MEANS_UP`
  sweep, or the sticky-finger timeout — never by the hover
  itself. Devices without the `HOVERING` quirk always report 0.
- `goodix`: clean-room GT911 codec. I²C address constants,
  status-byte decoder (buffer-ready / large-detect / have-key /
  4-bit touch count), TouchPoint parser (track-id + LE 16-bit
  X/Y/size), CoordReport multi-finger decoder, command-register
  values (read coord / soft reset / baseline update /
  calibration / screen off), config-block 8-bit checksum builder
  + verifier.
- `rmi4`: Page Description Table entry decoder, Function-Number
  constants for F$01 / F$11 / F$12 / F$30 / F$34 / F$54, F$01
  Device Control byte builder + Device Status decoder, F$11 finger
  parser (12-bit X/Y packing, touch widths) and multi-finger
  Touchpad Report decoder. F$34 command-code constants.
- `hid_device`: the transport-neutral HID device registry (Linux
  `struct hid_device` + `hid_ll_driver`). A transport registers each
  bound device with `register(HidInfo, Arc<dyn HidTransport>)` —
  bus, 32-bit vendor/product/version, country, name/phys/uniq, the
  raw report descriptor (capped at `HID_MAX_DESCRIPTOR_SIZE`) and the
  sysfs path of its transport parent (empty = publisher's platform
  fallback) — tees every input report, unparsed and report ID first,
  into `HidDevice::report_in`, and calls `unregister` on unbind.
  `HidTransport::output_report` is `hid_hw_output_report`
  (`Err(Unsupported)` = no interrupt-OUT path, which makes hidraw fall
  back to SET_REPORT); `raw_request` is `hid_hw_raw_request` with
  `buf[0]` the report ID. `request_output` is `hid_hw_request` of an output
  report as `hid_output_report` makes it, whose first byte is the ID only if
  the report has one. `HidIoError` carries the transport errno.
  `quirks` is `hdev->quirks` as the transport knows it, 0 by default.
  `HidDevice::hw_open` / `hw_close` count users (`hid_hw_open`): the first
  and the last call the transport's `open` / `close`, which default to
  nothing. A transport without input processing of its own calls
  `HidDevice::bind`, which offers the device to the driver installed with
  `set_probe`; a bound `HidDriver` gets every report after the
  subscribers and is dropped on `unregister`. One report runs at a time and one
  that comes meanwhile is lost, as with `driver_input_lock`; `unregister` drops
  the driver after the report that runs. It waits for that if its caller may
  sleep, and leaves the drop to a task if not.
  The one change hook (`set_change_hook`, installed by the
  filesystem's hidraw publisher) sees `Added` / `Removed`, with
  devices registered before it replayed; it runs with no registry
  lock held.
- `hid_scan::scan_group(rdesc, vendor, product)`: Linux
  `hid_scan_report` — the `HID_GROUP_*` a report descriptor implies
  (GENERIC, MULTITOUCH for a non-constant Contact ID input,
  MULTITOUCH_WIN_8 with the Win8 certification feature, SENSOR_HUB,
  VIVALDI, and the Wacom / Synaptics-RMI vendor rules). It is the `g`
  field of the HID device's `MODALIAS`. Malformed items are skipped as
  Linux skips them. LINUX-GAP: no quirk table, so
  `HID_QUIRK_HAVE_SPECIAL_DRIVER` devices are scanned too.
- `current_modifiers()`: a modifier is held until both of its keys are up.
- `key_to_ascii(code, modifiers)` (`keymap`): the US-QWERTY translation
  of the boot credential prompt. A VT translates its keys itself, by its key map.
  Caps Lock inverts Shift for letters only, as Linux's default keymap
  does (`kbd_keycode` flips the shift map for `KT_LETTER` only).
- Secret key entry (`secret`), for a credential prompt that runs in the
  kernel before PID 1. `begin_secret_entry()` returns the single
  `SecretEntry` guard (`None` while another prompt holds it). While it is
  held:
  - every `InputEvent::Key` reaching `push_global` goes to a private
    64-entry queue read by `pop_secret_key()`, not to the key ring;
  - `DeviceNode::dispatch` drops keyboard `EV_KEY` codes (everything
    outside `BTN_MISC..KEY_OK`, 0x100..0x160) and every `EV_MSC` event,
    so no evdev ring keeps a keystroke for a later reader. Pointer
    buttons and other event classes still pass.

  Slots are wiped (volatile stores) as they are popped and when the guard
  drops. A full queue drops the key (`secret_keys_dropped()`); the key
  never falls through to the public ring.
- Keyboard pollers: `register_keyboard_poller(fn())` (at most four, no
  duplicates) and `poll_keyboards()`, which runs each one once with no
  lock held. A controller driver registers a function that moves pending
  bytes through its normal decoder, so a prompt running with interrupts
  masked still receives keys.

### Protection domains

An input device is published from the domain of its driver and read, granted
and closed by system calls. Its node, routes, capabilities and output sinks are
shared memory; `register_device_with` checks the sinks. A HID driver runs in
`DomainId::DRIVER_3`: `hid_device` enters it for `probe`, every report and the
drop, with a shared-allocation window for what the driver registers. Linux has
one kernel address space and no counterpart.

### Out of scope (deferred)
- F$12 next-generation touchpad function (extends F$11 with
  "Sensor Report Format" descriptor — lands when a target Force
  Touch surface needs it).
- Force Touch / haptic-feedback path (Synaptics F$54 self-test +
  F$30 GPIO/LED wiring). Surface kept but not exercised end-to-end.

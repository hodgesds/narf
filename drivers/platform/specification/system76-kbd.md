# System76 keyboard-backlight LED (`system76_kbd`)

## 1. Purpose and scope

The keyboard-backlight half of Linux
`drivers/platform/x86/system76_acpi.c`, as a dual-build crate
(`drivers/platform/system76_kbd`, package
`narf-drivers-platform-system76-kbd`) shaped like `drivers/usb/ftdi`:

- `builtin` (default): the shared definitions (`defs`), the pure
  probe-setup and hotkey state machine (`kbd`) and the quad codec
  (`quad`). Nothing registers. `system76_acpi.rs` in
  `narf-drivers-platform` re-exports `defs::SYSTEM76_ACPI_HID` and keeps
  the battery thresholds.
- `module`: a relocatable `.ko` via `cargo narf build build-module`
  that publishes `system76_acpi::kbd_backlight` through the
  `PlatformDriver` KABI exports and handles the keyboard hotkeys.

## 2. Assumptions

- The machine has the System76 ACPI device (HID `17761776`) with
  `INIT`/`FINI` and either `GKBK` + `GKBB`/`SKBB` or `GKBL`/`SKBL`
  (+ `SKBC` on RGB keyboards). Without the device the module loads and
  binds nothing.
- Method names are relative to the device, as in Linux; the module
  joins them to the probed path (`<device>.<NAME>`, at most 120 bytes
  of device path).
- The namespace is static after boot: registration re-matches
  already-enumerated devices.

## 3. Public interface

- `defs`: `SYSTEM76_ACPI_HID`, `HIDS`, `KBD_LED_NAME`, the method names,
  `KB_LEVELS` (48, 72, 96, 144, 192, 255), `KB_COLORS` (seven colours,
  white first), the notify values 0x80-0x85, and `method_path`.
- `kbd::setup_new(Option<u64>)` / `setup_old(bool)`: the probe
  decision (method pair, kind, maximum, toggle level, whether to write
  white to `SKBC`).
- `kbd::KbdState`: `set_brightness`, `hardware_changed`, and `hotkey`
  for toggle / down / up / colour, each returning the AML write Linux
  makes.
- `module_probe::register() / exit()` (module only).

## 4. Invariants

- `kb_led_set` order: the cache is updated before the write, and a
  failed write leaves the cached value (as Linux).
- `get_brightness` returns the cache, never a fresh read; only notify
  0x80 re-reads the hardware value, and a negative result is ignored.
- Down/up at the lowest/highest level write nothing; with the LED off
  every brightness hotkey restores the toggle level.
- The colour hotkey acts only on RGB keyboards.
- Probe failure after `INIT` unregisters what it registered and calls
  `FINI`; remove unregisters the notify handler and the LED, then calls
  `FINI`.
- Only the first `17761776` device is claimed (the LED name is
  global); later devices are declined with `-EBUSY`.

## 5. Architecture notes (x86_64, aarch64)

- The module builds for both arches; only x86 System76 firmware has
  the device, so on aarch64 it binds nothing.
- No method-exists export: `GKBK` absence is its `-ENODEV`; `SKBC`
  absence is the `-ENODEV` of the `SKBC(0xFFFFFF)` write Linux makes
  right after finding it.
- All module code is panic-free and allocation-free (fixed stack
  buffers, iterator copies, `.get()`), for the `nm -u` gate.
- Callbacks share state through atomics without a lock; a hotkey and
  an LED write racing can lose one cached update, as in Linux.

## 6. Dependencies

- `narf-driver-macros`: `narf_driver!` (`required_caps:
  "PlatformDriver:Write"`, `target_domain: "input"`, fallible
  `register`).
- KABI exports (module only): `narf_register_acpi_driver`,
  `narf_unregister_acpi_driver`, `narf_aml_evaluate_method`,
  `narf_acpi_register_notify_handler`,
  `narf_acpi_unregister_notify_handler`, `narf_led_register`,
  `narf_led_unregister`.
- `drivers/platform/thinkpad_led/src/quad.rs`: included by path.

## 7. Open questions

- Keyboard colour (`SKBC`, Linux's `color` sysfs attribute) needs an
  LED attribute export; until then only the colour hotkey changes it.
- The airplane LED (`GAPL`/`SAPL`, default trigger `rfkill-none`) maps
  onto `narf_led_register` and could join this module.
- The screen-lock key (0x85) needs an input export.
- A `brightness_hw_changed` notification export would let hotkey
  changes reach LED-class listeners.

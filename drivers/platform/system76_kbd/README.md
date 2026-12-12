# drivers/platform/system76_kbd — System76 keyboard backlight (dual-build)

`narf-drivers-platform-system76-kbd` is the keyboard-backlight half of
Linux `drivers/platform/x86/system76_acpi.c`: the
`system76_acpi::kbd_backlight` LED on the System76 ACPI device (HID
`17761776`), and the firmware's keyboard hotkeys.

- **`defs`** (both builds): the HID, the AML method names, the LED name,
  the `kb_levels[]` / `kb_colors[]` tables and the notify values. The
  built-in System76 driver (`narf-drivers-platform`, `system76_acpi.rs`)
  re-exports `SYSTEM76_ACPI_HID` from here.
- **`kbd`** (both builds): the probe setup and the hotkey state machine
  from Linux, with the AML calls lifted out, so it runs under host tests.
- **`quad`** (both builds): the Integer-only AML quad codec, the same
  file as `drivers/platform/thinkpad_led/src/quad.rs` (included by path).
- **built-in build** (default): the shared code only. The built-in
  System76 driver keeps the battery charge thresholds (power_supply is
  not exported to modules) and registers no keyboard LED, so built-in
  behaviour is unchanged and no `*-module-only` hand-off is needed.
- **module build**: a working driver.
  1. `narf_register_acpi_driver` for `17761776`; the probe claims the
     first matching device.
  2. `INIT` (a non-zero result fails the probe, as in Linux).
  3. `GKBK` picks the method pair and the kind: present means
     `GKBB`/`SKBB`, maximum 255, RGB keyboards set to white with
     `SKBC`; absent means `GKBL`/`SKBL`, and `SKBC` decides between
     RGB (maximum 255) and white (maximum 5). There is no method-exists
     export, so a method's absence is the evaluation's `-ENODEV`; the
     `SKBC` probe is the same white write Linux makes after finding it.
  4. `narf_led_register` publishes `system76_acpi::kbd_backlight`; a
     brightness write caches the value and calls `SKBB`/`SKBL`, a read
     returns the cache (`kb_led_get`).
  5. `narf_acpi_register_notify_handler` handles 0x80 (re-read the
     brightness), 0x81 toggle, 0x82 down, 0x83 up and 0x84 colour cycle.
  6. Remove drops the notify handler and the LED (which drives it to 0),
     then calls `FINI`.

  It links nothing but KSYMTAB imports: no allocator, no slicing, and
  fixed stack buffers for the method paths and AML results.

```
cargo narf build build-module --package narf-drivers-platform-system76-kbd \
  --no-default-features --features module
```

Not covered: the keyboard colour is not exposed (the LED exports carry
brightness only, with no `color` attribute); the airplane LED, the
screen-lock key (an input event) and hwmon are not in this module, and
the battery thresholds stay built in. The LED class gets no
`brightness_hw_changed` event for hotkey changes, though reads return the
new value. QEMU has no System76 device, so the checks are the `nm -u`
gate and the host tests (`cargo test -p narf-drivers-platform-system76-kbd`).

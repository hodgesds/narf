# narf-hid

Transport-neutral HID 1.11 codec.

## Sources (public only)

- **HID 1.11** — *Device Class Definition for Human Interface
  Devices*, Version 1.11, 27 June 2001 (USB-IF / usb.org).
  https://www.usb.org/document-library/device-class-definition-hid-111
  - §5.3 — Generic Item Format (short / long item layout, prefix
    byte encoding).
  - §6.2.2 — Report Descriptor.
  - §6.2.2.4 — Main items (Input / Output / Feature / Collection /
    End Collection).
  - §6.2.2.5 — Input/Output/Feature data flags (Constant, Variable,
    Relative, Wrap, NonLinear, NoPreferred, NullState, Volatile,
    BufferedBytes).
  - §6.2.2.6 — Collection types.
  - §6.2.2.7 — Global items (Usage Page, Logical/Physical Min/Max,
    Unit/Unit Exp, Report Size/ID/Count, Push/Pop).
  - §6.2.2.8 — Local items (Usage, Usage Min/Max, Designator,
    String, Delimiter; rules around 4-byte extended-usage form and
    end-of-Main-item local-state reset).
  - §8 — Report Format (LSB-first bit packing, optional 1-byte
    Report ID prefix).
- **HID Usage Tables 1.4** — *USB HID Usage Tables*, 28 May 2020
  (USB-IF). Page + usage constants (§4 Generic Desktop, §10
  Keyboard/Keypad, §12 Button, §15 Consumer, §16 Digitizer).
  https://usb.org/document-library/hid-usage-tables-14
- **HID 1.11 Appendix B.1** — Boot Keyboard reference descriptor,
  used as a fixture in tests/.

Wire semantics derive from the public USB-IF and Microsoft specifications.
Linux usage constants were cross-checked without copying driver implementations.

## Profile decoders

### Precision Touchpad (`ptp`)

Sources:

- **HID Usage Tables 1.4 §16** — Digitizer page (`Touch Pad` 0x05,
  `Configuration` 0x0E, `Finger` 0x22, `Tip Switch` 0x42, `Contact
  ID` 0x51, `Contact Count` 0x54, `Scan Time` 0x56, `Device Mode`
  0x52, `Confidence` 0x47, `Latency Mode` 0x60, etc.).
- **"Windows Precision Touchpad Implementation Guide"**, Microsoft
  public technical documentation. Defines the Required HID
  Top-Level Collections, Configuration TLC, Device Mode semantics
  (0 = Mouse, 1 = Single Input, 3 = Multi-touch).
  https://learn.microsoft.com/en-us/windows-hardware/design/component-guidelines/windows-precision-touchpad-required-hid-top-level-collections
  https://learn.microsoft.com/en-us/windows-hardware/design/component-guidelines/touchpad-windows-precision-touchpad-collection
- **HID 1.11 §6.2.2** — descriptor structure.

Surface:

- `ptp::detect(&ReportDescriptor) -> Option<PtpProfile>` — probes
  for a Touch Pad Application Collection with at least one Tip
  Switch, Contact Count, and (optionally) a Configuration TLC
  carrying Device Mode. Per-contact disambiguation: each Tip
  Switch or repeated per-contact member starts a new contact. Packed
  Variable usages are scalar views at their element bit offsets, so a
  Confidence/Tip Switch Main item contributes both fields to that slot.
  Only fields in the Touch Pad application contribute to its profile.
- `ptp::decode_input(&PtpProfile, &[u8]) -> Result<DecodedReport>`
  — strips the leading Report ID byte, extracts every per-contact
  field plus Contact Count / Scan Time / Button 1.
- `ptp::build_mode_feature_report(&PtpProfile, mode) -> Vec<u8>` —
  produces the Set-Feature wire bytes for putting the touchpad
  into Multi-touch mode (`mode::MULTI_TOUCH = 3`).

`PtpProfile::device_mode_report_bytes` retains the complete selected Feature
report body length. Device Mode is usage0x52 in the Configuration collection;
usage0x60 is Latency Mode and must never receive a mode3 write. The encoder
checks logical bounds and sizes the whole Feature report, including padding.
The Microsoft Configuration collection defines input mode0 as mouse and3 as
Precision Touchpad:
https://learn.microsoft.com/en-us/windows-hardware/design/component-guidelines/touchpad-configuration-collection

Out of scope: hover (no Tip Switch but In Range), pen tablets, and
the Capabilities feature report — none are required for booting +
using a laptop touchpad in Windows-compliant multi-touch mode.

## Surface

- `descriptor::parse(blob) -> ReportDescriptor` — walks a report
  descriptor's Main / Global / Local item state machine, returns
  the ordered Field list, top-level Application Collection
  identifiers, every Usage pending at each Collection open
  (`collections` — the set Linux's `hid_scan_report()` inspects
  for device-group assignment, issue #1718), a flag indicating
  whether any `Report ID` global item appeared, and a flag
  indicating whether any Sensor-page Physical/Application
  Collection opened (`has_sensor_collection` — the
  `HID_GROUP_SENSOR_HUB` signal Linux's `hid_scan_collection()`
  assigns, issue #2794). `ReportDescriptor::is_numbered(kind)` is
  `report_enum->numbered`, `max_report_len(kind)` is
  `hid_find_max_report`. What Linux's `hid_open_report` refuses is refused:
  - `ReportTooLarge`: a Report Size over 256 bits, a Report Count over
    `HID_MAX_USAGES` (12288), or a report body over `MAX_REPORT_BYTES`
    (`HID_MAX_BUFFER_SIZE` less the id), so a driver may allocate by the
    sizes of a parsed descriptor;
  - `Truncated` (also an empty descriptor), `LongItem`,
    `UnknownGlobalItem`, `InvalidReportId` (0 or above 255),
    `InvalidLogicalRange` (a data item whose maximum is below its minimum),
    `UnbalancedEndCollection`, `UnclosedCollection`, `UnbalancedDelimiter`,
    `PushTooDeep` (more than 4), `PushPopUnderflow`, `TooManyUsages`.

  Unknown Main and Local items and items of the reserved type are skipped, a
  range of usages stops at `HID_MAX_USAGES`, only the first delimited set of
  usages counts, and a report's fields past `HID_MAX_FIELDS` (256) are padding.
  `within_limits(max_report)` is for a transport that takes shorter
  reports still. `Field::as_linux` holds
  every usage and usage range in the order declared, under the page Linux
  gives them (a collection's usage too), and the logical and physical ranges
  with a maximum read as unsigned unless the minimum is negative, and the
  usage of the innermost application, physical and logical collection, with
  the place of every logical collection around the field; the older
  `usages`, `usage_min` / `usage_max` and signed maxima stay as they were
  for the decoders written against them.
- `quirks` (Linux `hid-quirks.c`): `ignored(id, details)` is `hid_ignore`,
  asked before a device is started; `lookup(id, version)` is
  `hid_lookup_quirk`, the `HID_QUIRK_*` flags (`quirks::NOGET`,
  `MULTI_INPUT`, ...) of a device by bus, vendor and product.
  `set_dynamic` holds up to `MAX_BOOT_QUIRKS` devices from
  `usbhid.quirks`, which come before the table, and
  `set_ignore_special_drivers` is `hid.ignore_special_drivers`.
  `takes_special_driver(id)` is whether a device may get what one maker's
  driver does.
- `fixup::apply(id, interface, &mut descriptor) -> bool` corrects the report
  descriptors that are wrong in a known way, by a table of bus, vendor,
  products, interface, size, the bytes that must be there and the change. A
  descriptor of another size or with other bytes is left as it is. A
  transport calls it before it parses and registers the descriptor.
- `group::scan_group(descriptor, vendor, product) -> HidGroup` —
  Linux `hid_scan_report()` as a pure function
  (`drivers/hid/hid-core.c:934-998`, v7.4-rc5): assigns Generic /
  Multitouch / SensorHub / MultitouchWin8 / Rmi / Wacom /
  Vivaldi from the descriptor's usages plus the descriptor
  VID:PID, before driver matching (issue #2822). The SensorHub
  branch reads the parser's `has_sensor_collection` flag. One
  deliberate omission vs Linux is documented on the module: the
  Microsoft Power Cover exception (position-dependent,
  unrepresentable in the parsed descriptor).
- `report::extract(field, body) -> Vec<i32>` — runtime report value
  decoder. Accepts the body *after* the optional report-id byte;
  applies sign-extension iff `logical_min < 0`, and reads the first 32 bits of
  a longer element. The length of the body is
  checked before anything is allocated by the field's count.
- `report::pack(field, body, values)` — symmetric encoder for
  Output / Feature reports.
- `report::array_active_usages(field, body)` — convenience for
  array-style Input fields (boot keyboard, simple gamepad): maps
  each non-zero array slot back to its `(usage_page, usage_id)`.
- `usage::*` — selected page/usage constants from HID Usage Tables
  1.4 (Generic Desktop, Keyboard, Button, Digitizer, Consumer,
  Sensor).

## Out of scope

- Transport (USB control / interrupt, i2c-HID, BT L2CAP, GATT) —
  callers feed bytes in and read decoded values out.
- Physical-units / unit-exponent post-processing — exposed verbatim
  on `Field`; consumers interpret.
- HID Class Descriptor (the device-level descriptor that says "I
  have a Report Descriptor of length N") — that's a USB / i2c
  transport detail.

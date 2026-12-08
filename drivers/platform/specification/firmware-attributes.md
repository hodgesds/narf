# Firmware attributes (`/sys/class/firmware-attributes/`)

## 1. Purpose and scope

`src/firmware_attributes/` publishes BIOS settings and BIOS passwords in
the Linux firmware-attributes class
(`Documentation/ABI/testing/sysfs-class-firmware-attributes`), the files
fwupd, GNOME Firmware and the vendor deployment tools use. Two drivers
back it:

- `think_lmi`: Lenovo ThinkPad / ThinkCenter / ThinkStation, device
  `thinklmi` (`drivers/platform/x86/lenovo/think-lmi.c`).
- `dell_sysman`: Dell, device `dell-wmi-sysman`
  (`drivers/platform/x86/dell/dell-wmi-sysman/`).

The class itself (device directories, ksets, links, uevents) is
`narf_filesystem::sysfs::firmware_attributes`
(`drivers/firmware/firmware_attributes_class.c`). x86_64 only.

Out of scope: HP BIOSCFG (`hp-bioscfg`), ASUS armoury, Lenovo
`wmi-other`, Samsung Galaxy Book and coreboot CFR, the other Linux users
of the class.

## 2. Assumptions

- The ACPI namespace is loaded before `Stage::Subsys`. The `acpi-wmi`
  initcall fills the WMI GUID registry from every `PNP0C14` `_WDG`
  (`narf_aml::wmi::enumerate_guids`, Linux `acpi_wmi_probe`), and the
  `firmware-attributes` initcall then probes both drivers.
- Firmware answers in the vendors' documented forms: Lenovo methods
  return status strings, Lenovo `BiosSetting` instances are strings and
  `BiosPasswordSettings` is a buffer; Dell attribute blocks are packages
  and its interface methods return integers.
- Writers hold CAP_SYS_ADMIN.

## 3. Public interface

- `WmiBus` (`has_guid`, `query_block`, `evaluate_method`): the
  `wmi_has_guid` / `wmi_query_block` / `wmi_evaluate_method` surface by
  GUID string. `AmlWmiBus` binds it to `narf_aml::wmi` (`find_guid`,
  `query_block_object`, `evaluate_method_input`: input as an ACPI String
  for `ACPI_WMI_STRING` blocks, else a Buffer).
- `probe_all()`: binds both drivers to `AmlWmiBus`. Think-LMI binds when
  the `BiosSetting` class exists; Dell when an OEM string is
  `Dell System`, `Alienware` or `www.dell.com` and both interface GUIDs
  exist. `think_lmi.debug_support=<bool>` on the command line is the
  module parameter.
- `think_lmi::probe(bus, Config) / remove()`,
  `dell_sysman::probe(bus) / remove()`. A second probe is `EEXIST`; a
  failed probe registers nothing.
- Think-LMI files, as `think-lmi.c` publishes them:
  - `attributes/<setting>/{display_name, current_value (0600),
    possible_values, type}`. The directory is the name up to the first
    `,` with `/` as `\`; `Reserved` and duplicates are skipped.
    `possible_values` comes from `GetBiosSelections` (or the
    `[Optional:…]` section) with `,` turned into `;` and is absent when
    there is none; `type` is `enumeration` when it holds a `;`.
    `current_value` reads the value after the first `,`, cut at `;`.
  - `attributes/pending_reboot`, `save_settings` (`single` / `bulk`;
    `save` commits a bulk batch: `EOPNOTSUPP` in single mode, `ENOENT`
    with nothing staged), and `debug_cmd` (0200, with `DebugCmd` and the
    parameter).
  - `authentication/{Admin, Power-on}` and, with the opcode interface,
    `{System, HDD, NVMe}`: `is_enabled`, `min/max_password_length`,
    `current_password` / `new_password` (0200), `role`, `mechanism`;
    `encoding` / `kbdlang` without the opcode interface; `index` /
    `level` on HDD and NVMe; `certificate`, `signature`,
    `save_signature`, `cert_to_password` (0200) and
    `certificate_thumbprint` on Admin, and on System when the BIOS is
    multi-certificate.
  - Writes send `think-lmi.c`'s argument strings in its order, each
    method twice. Legacy: `"name,value,pw,enc,kbd;"` then save with the
    auth string. Opcode: `WmiOpcodePasswordAdmin:<pw>;`, `"name,value;"`,
    save `""`. Certificate: `"name,value,signature"`, save with the save
    signature. Status strings map through `tlmi_errs`; any other string
    is `EPERM`, a non-string answer `EIO`.
- Dell files, as `dell-wmi-sysman` publishes them:
  - `attributes/<name>/{display_name_language_code, display_name,
    default_value, current_value (0600), dell_modifier, type}` plus
    `dell_value_modifier, possible_values` (enumeration),
    `min_value, max_value, scalar_increment` (integer) and
    `min_length, max_length` (string). `current_value` re-reads the block.
  - `attributes/{reset_bios, pending_reboot}`; `reset_bios` lists
    `builtinsafe lastknowngood factory custom`, the last chosen one
    bracketed.
  - `authentication/{Admin, System}/{is_enabled, min/max_password_length,
    current_password, new_password, role, mechanism}`.
  - Writes are validated as Linux validates them (enumeration values
    case-insensitively, integers by `kstrtoint` base 0 and range with a
    leading `+` dropped, string lengths) and sent as `SetAttribute`
    (method 4), `SetBiosDefaults` (method 3) or the password method
    (method 1): a security area (`u32` type, `u32` length, admin
    password padded to even length), then each string as a `u16` byte
    length and UTF-16LE. Status integers map through `map_wmi_error`.
- `pending_reboot` turns 1, with a `KOBJ_CHANGE` on the class device,
  after Think-LMI's first successful change, and after Dell's first
  completed `SetAttribute` / `SetBiosDefaults` call whatever status it
  returns (`call_biosattributes_interface`). Dell also sends
  `KOBJ_CHANGE` after every password call.
- Errors reach userspace with Linux's errnos, `EOPNOTSUPP` included
  (`FsError::OperationNotSupported`).

## 4. Invariants

- Every store that reaches firmware or changes stored credentials needs
  CAP_SYS_ADMIN (`EPERM` otherwise, before any firmware call). Linux
  checks it only on some Think-LMI stores; NARF checks all of them.
- Passwords and signatures live in `Zeroizing` strings, and every
  argument string or buffer carrying one is zeroed on drop. Unbind wipes
  the stored ones. Nothing logs them.
- One firmware conversation at a time per driver (an owner flag with
  nested executor steps blocked); no spinlock is held across a WMI call.
- A failed probe leaves no class device.

## 5. Tests

`drivers/platform/firmware-attributes` runs both drivers against WMI
method tables that record every call: the class device, Think-LMI layout
and formats, set / bulk save / `pending_reboot` and its uevent, legacy
password authentication, the opcode interface and certificates, Dell
layout and buffers, Dell passwords and `reset_bios`, and the CAP_SYS_ADMIN
gate and read-only files throughout.

## 6. Dependencies

`narf-aml` (WMI registry and evaluation), `narf-filesystem` (sysfs, the
class, capability hook, uevents), `narf-firmware-smbios` (OEM strings,
product serial), `narf-boot` (command line), `narf-scheduler`
(`sleep_pumps::block_nested`), `zeroize`.

## 7. Stage assignment

Stage 5 (Silicon): BIOS settings on the laptop targets.

## 8. Open questions

- The AML evaluator copies its String / Buffer arguments into the
  interpreter's own values, which are not zeroed after the call.
- No test drives `AmlWmiBus` through a real `_WDG` / `WMxx` AML fixture;
  the smokes cover the drivers above the bus.
- HP BIOSCFG is not implemented: seven attribute types in packages and
  buffers, Sure Start audit log and the SPM key provisioning make it a
  driver of its own.

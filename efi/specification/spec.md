# narf-efi

UEFI Runtime Services + variable + time codecs.

## Sources (public only)

- **Unified Extensible Firmware Interface (UEFI) Specification,
  Version 2.10**, August 2022 — UEFI Forum.
  <https://uefi.org/specs/UEFI/2.10/>
  - §4 — EFI System Table layout, table-header signatures + CRC.
  - §3.1.2 — `EFI_LOAD_OPTION` (Boot####) layout.
  - §8.2 — Variable Services (GetVariable / SetVariable /
    GetNextVariableName / QueryVariableInfo) + variable Attributes.
  - §8.3 — `EFI_TIME` and `EFI_TIME_CAPABILITIES`.
  - §8.5 — `ResetSystem` + `EFI_RESET_TYPE`.
  - §10 — Device paths (HD, FilePath, end nodes).
  - §32.4.1 — `EFI_SIGNATURE_LIST` (Secure Boot db / dbx).

- Linux `/usr/src/linux/drivers/firmware/efi/runtime-wrappers.c`,
  `/usr/src/linux/drivers/firmware/efi/vars.c`, and
  `/usr/src/linux/fs/efivarfs/` for runtime serialization, status mapping,
  enumeration bounds, and the filesystem-visible variable ABI.

## Surface

- `time::EfiTime` / `EfiTimeCapabilities` decoders.
- `reset::EfiResetType` enum + EFI_STATUS constants.
- `variable::{attr, encode_name, encode_name_ucs2, decode_name,
  decode_name_ucs2, parse_signature_list,
  Guid, EFI_GLOBAL_VARIABLE, EFI_IMAGE_SECURITY_DATABASE_GUID,
  EFI_CERT_X509_GUID, EFI_CERT_SHA256_GUID,
  LoadOption, HdPartition, LoadOptionError, build_device_path,
  build_device_path_into, validate_device_path, encode_boot_order,
  decode_boot_order, encode_boot_next, boot_variable_name,
  parse_boot_number, LOAD_OPTION_ACTIVE, BOOT_OPTION_ATTRIBUTES}`.
- `system_table::{TableHeader, signature::*, crc32_ieee,
  decode_configuration_table}`.
- `runtime::{install, is_available, get_time, get_variable,
  get_variable_with_attributes, get_next_variable, list_variables,
  set_variable, query_variable_info, reset_system,
  set_virtual_address_map, validate_table, EfiMemoryDescriptor}`
  provides the validated and allocation-bounded dispatch surface.
  The runtime is live on EFI boots: the boot path preserves the
  final EFI memory map (Multiboot2 tag 17 on x86_64, the
  `linux,uefi-*` `/chosen` properties on aarch64), the frame
  performs `SetVirtualAddressMap` through a dedicated firmware
  window and installs the table at its window address. On a
  non-EFI boot no map is preserved and the runtime stays
  unavailable, exactly as before this wiring.

## Out of scope

- BootServices — not callable post-`ExitBootServices`, not used by
  the kernel.

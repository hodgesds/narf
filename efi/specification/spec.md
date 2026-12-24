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
  decode_configuration_table}`. Each `signature::*` constant is the
  table's ASCII signature read as a little-endian `u64` (EDK2
  `SIGNATURE_64`), e.g. `RUNTIME_SERVICES` = `"RUNTSERV"` =
  `0x56524553544E5552`.
- `runtime::{install, is_available, get_time, get_variable,
  get_variable_with_attributes, get_next_variable, list_variables,
  set_variable, set_variable_nonblocking, query_variable_info,
  query_variable_info_nonblocking, reset_system, try_reset_system,
  set_virtual_address_map, validate_table, EfiMemoryDescriptor,
  EFI_ABORTED}`
  provides the validated and allocation-bounded dispatch surface.
  `try_reset_system` returns when the runtime is absent or the firmware
  call comes back (Linux `efi_reboot`), so a restart chain can go on;
  `reset_system` spins instead. The `_nonblocking` calls and
  `try_reset_system` are for the panic path (Linux's
  `efi.set_variable_nonblocking`): they return `EFI_NOT_READY`, or come back,
  when another call is in progress, and allocate nothing. Their variable name
  is UCS-2 with a NUL.
  The runtime is live on EFI boots: the boot path preserves the
  final EFI memory map (Multiboot2 tag 17 on x86_64, the
  `linux,uefi-*` `/chosen` properties on aarch64), the frame
  performs `SetVirtualAddressMap` through a dedicated firmware
  window and installs the table at its window address. On a
  non-EFI boot no map is preserved and the runtime stays
  unavailable, exactly as before this wiring.
  - `set_virtual_address_map(rt, descriptors, descriptor_version,
    virtual_base, virtual_window_size)` tells firmware
    `DescriptorSize` = 40, the stride of the `EfiMemoryDescriptor`
    array it is handed. The boot path copies only each firmware
    descriptor's 40-byte prefix; the firmware's own stride (48 on
    EDK2-derived firmware) describes the original map, not the copy,
    so it is not a parameter.
- `runtime::{CallEnv, CallEnd, set_call_env, disable_after_fault,
  disabled_after_fault}`: every firmware call goes through the
  registered `CallEnv` (Linux `arch_efi_call_virt_setup` /
  `_teardown` around `efi_call_virt_pointer`). The frame registers
  one before installing the table: calls are serialised
  (`efi_runtime_lock`) with preemption off and, on x86_64, the
  caller's FPU state is saved around the call with FCW 0x037F /
  MXCSR 0x1F80 loaded, and firmware #PF/#GP faults are contained
  (`efi_crash_gracefully_on_page_fault`): the call returns
  `EFI_ABORTED` and the runtime is disabled for the rest of the
  boot (`is_available()` turns false; every later call is refused).
  A `CallEnv` is told whether to `wait` and answers `CallEnd::{Completed,
  Faulted, Busy}`; with `Busy` nothing ran.
  Closures handed to the environment own no `Drop` values: an
  aborted call abandons its frame without unwinding.
- `memattr::{MemAttrTable, PagePerms, base_perms, page_perms,
  entry_is_valid, entry_valid_in, table_len, header,
  EFI_MEMORY_ATTRIBUTES_TABLE_GUID, EFI_MEMORY_WB, EFI_MEMORY_RO,
  EFI_MEMORY_XP}` (UEFI 2.10 §4.6.4; Linux
  `drivers/firmware/efi/memattr.c`). Runtime-window permissions:
  runtime code RW+X (its PE images carry `.data`), everything else
  RW+NX, uncached without `EFI_MEMORY_WB` (Linux `__map_region`),
  then per page the first valid Memory Attributes Table entry sets
  writable iff not `RO` and executable iff not `XP`
  (`efi_update_mem_attr`). Tables with version > 2, a descriptor
  size outside [40, memory-map stride] or more than 64k entries are
  ignored, as Linux's `efi_memattr_init` does. The boot handoff
  locates the table before `SetVirtualAddressMap` and keeps it out
  of the page allocator (`narf_boot::memattr`, boot/ §3); the frame
  reads it from there.

- `tcg2::{SpecIdDigestSizes, calc_tpm2_event_size,
  calc_event_log_size, LinuxEventLogPlan, LINUX_EFI_TPM_EVENTLOG_SIZE,
  SPEC_ID_EVENT_MAX, EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2,
  EFI_TCG2_PROTOCOL_GUID, EFI_CC_MEASUREMENT_PROTOCOL_GUID,
  EFI_CC_FINAL_EVENTS_TABLE_GUID}` beside the existing TCG2 log codecs
  (Linux `include/linux/tpm_eventlog.h` `__calc_tpm2_event_size`,
  `drivers/firmware/efi/tpm.c`, `drivers/firmware/efi/libstub/tpm.c`).
  Records are sized against the main log's first entry, which must be a
  log header (PCR 0, `EV_NO_ACTION`, zero SHA-1 digest) carrying the
  Spec ID event. `LinuxEventLogPlan` sizes a `GetEventLog` result (TCG2
  last entry by its digests, TCG 1.2 last entry as `tcpa_event` +
  `event_size`) and the final-events records already logged, and fills
  the `linux_efi_tpm_eventlog` (`size`, `final_events_preboot_size`,
  `version`, `log[]` at byte 9; `sizeof` 12). NARF's UEFI loader builds
  the table with it and the boot handoff (`narf_boot::tpm_eventlog`)
  sizes with the same code, so what is installed is what is read.

## Out of scope

- BootServices — not callable post-`ExitBootServices`, not used by
  the kernel.

# NARF UEFI loader

The x86_64 build is a self-contained EFI application with embedded kernel,
initramfs, and command line. Build it with `cargo narf build efi-image`, run it
through OVMF with `--run`, or require a clean shutdown with `--smoke`.
See [build, install, and run instructions](../../docs/NATIVE_UEFI.md).
Its `.narf` PE section contains a versioned payload manifest; the loader
checks each SHA-256 before parsing the ELF. It reports firmware SecureBoot/
SetupMode while services are live. It uses `narf-boot-protocol` to validate the ELF and emit Multiboot2, then a
position-independent mode bridge enters the existing 32-bit kernel stub.
EFI loader/runtime/boot-services allocations and the complete final descriptor
map are retained. The kernel goes to its link address, or a multiple of
2 MiB higher when firmware owns part of that range.

## aarch64

This `aarch64-unknown-uefi` application is staged as the standard
`EFI/BOOT/BOOTAA64.EFI` removable-media loader by `cargo narf build image
--arch=aarch64`. It loads the NARF ELF from the native-package path
`EFI/NARF/narf-frame`, falling back to `boot/narf-frame` for removable
media. It validates and loads the ELF at its physical `PT_LOAD` addresses,
obtains the standard EFI devicetree configuration table, exits Boot Services,
and enters the kernel with the Linux `x0 = dtb` ABI. The DTB is
header-validated and bounded to 4 MiB, covering the expanded tree published by
current ArmVirt EDK2 firmware. When the firmware-placed DTB overlaps the
kernel load span, the loader copies it to LOADER_DATA pages outside the span
before ExitBootServices and hands the kernel the new address; the kernel
parses the DTB from `x0` first and reserves its range before its allocator
runs, so the relocation preserves the handoff contract.

The linked loader is intentionally unbootable until
`packaging/bind-aarch64-uefi.py` replaces its retained digest placeholder with
the BLAKE2b-512 digest of the exact kernel ELF. The loader hashes the file as it
copies it into place, checks that the headers it planned the load with are the
hashed ones, and refuses any other digest before ExitBootServices. A refusal, for
this or any other reason, gives every page back to the firmware. Signing the bound PE/COFF image therefore extends
UEFI Secure Boot authentication through the non-PE kernel payload.

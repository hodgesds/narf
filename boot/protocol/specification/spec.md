# boot protocol — Specification

## 1. Purpose & scope

Owns safe parsing of the x86_64 kernel ELF's load plan, bounded memory-map
normalization, construction of standard Multiboot2 information bytes, and
the bzImage setup-header layout shared by the kernel `boot_params` parser
and the host kexec image emitter.
Does not allocate physical memory, dereference addresses, or change CPU state.

## 2. Assumptions

Inputs are untrusted bytes. Physical placement and the continued validity of
backing storage are the loader's responsibility. The kernel's existing
Multiboot2 entry requires addresses and its physical entry below 4 GiB.

## 3. Public interface

`BootBundle::parse` validates the version-1 `.narf` PE section. Its 256-byte
header contains the 16-byte `NARF_EFI_BUNDLE\0` magic, u32 version/header size,
u64 total size, three u64 offset/length pairs (kernel, initramfs, UTF-8 command
line), three 32-byte SHA-256 digests, and 80 reserved zero bytes. Parts are
contiguous, eight-byte aligned, and bounded by the total size; the parser
allows trailing PE padding. The archive starts with `070701`, the kernel is
nonempty, and the command line has no NUL and fits `CMDLINE_CAP`. This parser
validates structure; callers must verify digests and kernel format. The loader
verifies all three SHA-256 digests before loading the ELF. Authenticity comes
from the outer PE signature and firmware trust policy.

`ElfImage::parse(&[u8])` validates little-endian x86_64 ELF64 `ET_EXEC`,
bounded program headers, file/memory sizes, address arithmetic, alignment,
nonoverlapping physical segments, and a file-backed executable physical
entry. `segments()` and `segment_bytes()` expose the validated load plan.
`load_start..load_end` includes BSS and page rounding. The load span is capped
at 1 GiB and must remain in `[1 MiB, 4 GiB)`.

`normalize_memory_map(input, output)` sorts and checks regions, merging only
adjacent regions of the same kind. It rejects empty/overlapping/wrapping
regions, insufficient usable RAM, and output capacity overflow.

`Multiboot2Builder` writes little-endian headers, eight-byte tag alignment,
zero padding, and the final terminator into caller-owned bytes. Typed methods
encode command line (type 1), initramfs module (3), normalized memory map (6),
and the complete EFI descriptor map (17). `tag` accepts other protocol tags.
Command lines must fit the kernel's 2048-byte capacity, including NUL. Module
addresses must be page-aligned and representable in the protocol's u32 fields.
EFI descriptor extension bytes are retained with their advertised stride.

`bzimage::read_setup_header` / `write_setup_header` are the single
setup-header reader/writer (protocol 2.12, header at file/zero-page offset
`0x1f1`): `HdrS`/`0xAA55` magic, `XLF_KERNEL_64` required, and the writer
stamps only honest fixed fields (`relocatable_kernel = 1` pref-bounded,
`pref_address = code32_start`, `xloadflags = XLF_KERNEL_64`,
`loadflags = LOADED_HIGH`, loader-filled initrd/cmdline fields zero).
`bzimage::emit_bzimage(elf, out)` flattens a validated ELF behind a
2560-byte setup area — segment bytes at their physical offsets, gaps and
the `.bss` tail zero-filled, `syssize` covering the whole payload,
`init_size` the page-rounded load span — and round-trips the result
through `bzimage::verify_bzimage`, which re-reads the header with the
kernel's reader and checks the honesty fields, exact file sizing, zero
setup area outside the header, and non-padding entries at the payload
base (32-bit) and payload offset `0x200` (64-bit). An ELF off the 2 MiB
placement grid, or with its entry at or below the shim slot, is refused
rather than misdescribed. `bzimage::locate_hole` / `plan_bzimage_load`
are the pure segment-placement core for a kexec source kernel
(source-agnostic over `System RAM` ranges; kernel bottom-up from
`pref_address` below 4 GiB, setup/purgatory below 640 KiB, initrd
top-down under `initrd_addr_max`), fixture-tested against the guest
memmap from #4158; wiring them to a `kexec_load` handler is the
NARF-as-source slice, not claimed here. `kexec::plan_staging`
(#4274) is the staging half of that source slice: given a
validated `kexec_load` segment list, the e820 map, reserved
ranges (neither destination nor staging may touch), and
staging-excluded ranges (the running kernel, which a destination
may overwrite after quiesce but staging may not sit in), it
places one staging buffer per segment plus a purgatory /
zero-page / cmdline control block top-down in usable RAM,
outside every destination so the purgatory copy cannot
overwrite its own source. Destinations must lie wholly inside
one usable e820 range. Pure and fixture-tested; owning the
pages, copying into them, and the quiesce/jump execute step are
the remainder, not claimed here.

## 4. Invariants

No unsafe code or heap allocation. Parsing never authorizes memory access.
Capacity errors never silently truncate input. The loader keeps the kernel,
archive, bridge, information block, and live EFI image reserved. Multiboot2
backing storage is eight-byte aligned and remains accessible after paging
changes. No memory is reclaimed while a kernel borrower can still reference it.

## 5. Architecture notes

x86_64: the native EFI loader returns to 32-bit protected mode and passes the
standard Multiboot2 EAX magic and EBX information pointer to the existing
kernel entry. aarch64 retains its FDT/Linux-compatible ABI and existing loader;
the ELF validator in this crate deliberately rejects aarch64 images.

## 6. Dependencies

Only Rust `core`. Used by `boot` (bzImage header reader), `build/cargo-narf`
and `build/uefi-loader`. Host tests use
`std` solely for fixture construction.

## 7. Stage assignment

Stage 5: native x86_64 source builds and default distribution packages.
Existing Limine media commands and explicit legacy packages remain available.

## 8. Open questions

Native 64-bit handoff, relocatable EFI placement, early-userspace boot policy,
and archive reclamation are follow-ups. EFI runtime descriptors are retained
in tag 17; activating kernel runtime services is a separate contract.

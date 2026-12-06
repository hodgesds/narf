# narf-bootctl

Manage UEFI boot options (`Boot####` / `BootOrder` / `BootNext`) from
within NARF, through the efivarfs file ABI — the same interface Linux
`efibootmgr` uses (`/sys/firmware/efi/efivars`): each variable is a
file `VariableName-<guid>`, reads prepend the four-byte little-endian
attribute word, and writes replace the complete value.

Writes are enabled by default, like Linux — there is no opt-in flag
and the tool never refuses for lack of one.

```text
narf-bootctl [--efivars DIR] list
narf-bootctl [--efivars DIR] add --file PATH --part-uuid GUID
    --part-num N --part-start LBA --part-size BLOCKS
    [--description DESC] [--no-next]
narf-bootctl [--efivars DIR] promote --bootnum XXXX
```

- `list` prints each `Boot####` entry: number, active flag (`A`),
  description, and file path.
- `add` creates a `Boot####` entry for the EFI binary at `PATH` on
  the GPT partition described by `--part-uuid` / `--part-num` /
  `--part-start` / `--part-size`, appends the number to `BootOrder`,
  and sets `BootNext` for a one-shot test boot unless `--no-next`
  is given. An existing entry with the same device path is reused
  instead of creating a duplicate. The partition identity is taken
  from the command line; discovering the ESP is the `narf update`
  orchestrator's job (#3102).
- `promote` moves `BootXXXX` to the front of `BootOrder` — the
  mark-good step a new NARF runs after a successful one-shot boot.
  A failed boot simply never promotes, so the previous entry stays
  usable.

Wire layout reference: the canonical `EFI_LOAD_OPTION` encoder and
device-path builder live in `efi/src/variable.rs` — this tool
re-implements the same layout with fixed-size stack buffers because
userspace binaries have no heap (narf-libc has no global allocator).
The host fixture tests in `efi/src/tests.rs` cover the wire bytes;
keep the two in agreement.

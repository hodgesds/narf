# drivers/usb/storage — USB mass storage (Bulk-Only Transport)

Dual-build crate (`narf-drivers-usb-storage`):

- **Built-in** (default): the BOT/SCSI wire codec only (`src/codec.rs`).
  The built-in binder stays in `narf-drivers-usb::msc`, which takes its
  interface triple and CBW/CSW signatures from this codec. A
  `drivers/usb/msc` smoke checks its encoders against the codec byte for
  byte.
- **Module** (`usb-storage.ko`): `cargo narf build build-module --package
  narf-drivers-usb-storage --no-default-features --features module`. It
  matches BOT interfaces (08/06/50) and drives the stick through the
  `narf_usb_*` exports. Configure and `SET_CONFIGURATION` run from
  completions; SCSI then runs synchronously over callback-less bulk
  requests waited with `narf_usb_wait`. The stick is published as
  `usb-msc<N>` through `narf_blk_*`.

The module handles LUN 0 and READ/WRITE(10) only, at most 4 KiB (or
one larger block) per command, with no BOT reset recovery: a stall or phase error takes the
device offline.

Over a system sleep the kernel holds requests back and waits for the running
one. The module then sends SYNCHRONIZE CACHE, and the sleep is refused if the
stick fails to write (`sd_suspend`). It always sends it, while the built-in
binder asks the mode pages first whether there is a cache. If the stick was
reset over the sleep, it keeps its disk like with Linux `usb-storage`: the
kernel sets the endpoints up again, and the module clears the unit attentions
and waits up to 30 s until the stick is ready. If its medium was changed, it is
probed again.

Build the kernel with `narf-drivers-usb/msc-module-only`
so the built-in binder leaves the stick to the module. The proof is
`cargo narf smoke usb-storage-module-block-smoke`.

Design: `modules/DATAPATH_ABI_DESIGN.md` ("USB transfer datapath",
"Block datapath").

# drivers/usb/pl2303 — Prolific PL2303 USB-serial (dual-build)

`narf-drivers-usb-pl2303` is the second USB-serial driver that works as a
loadable module, built on the same USB transfer datapath as
[`drivers/usb/ftdi`](../ftdi/README.md) (`narf_usb_*` kernel-ABI exports,
`modules/DATAPATH_ABI_DESIGN.md`).

- **`codec`** (both builds): PL2303 request codes (CDC `SET_LINE_CODING` /
  `GET_LINE_CODING` / `SET_CONTROL_LINE_STATE`, vendor register read and
  write), the init register 0x0404, the direct and divisor baud encoders,
  the 7-byte line coding, and the VID/PID list. Pure arithmetic, `const`
  where the module needs it at compile time. The built-in driver in
  `narf-drivers-usb` (`serial::pl2303`) re-exports it, so built-in and
  module program identical values.
- **built-in build** (default): the codec only. PL2303 parts bind through
  the USB stack's serial cascade, which owns `/dev/ttyUSB<N>` and termios
  for every vendor serial family.
- **module build**: a working driver for the ids in `codec::PRODUCT_IDS`
  (VID 0x067B). It is a state machine driven entirely by completion
  callbacks:

  1. probe reads the probed configuration descriptor and picks the first
     vendor-specific interface with a bulk pair (and its interrupt-IN);
  2. endpoint configuration, SET_CONFIGURATION, vendor write 0x0404 = 0,
     vendor write 0x0404 = 1, SET_LINE_CODING 115200 8N1,
     SET_CONTROL_LINE_STATE DTR+RTS (control OUT, one per completion). This
     is the built-in binder's sequence (`serial::port::init_prefix` +
     `configure_plan`), which follows Linux `pl2303_startup`,
     `pl2303_set_line_request` and `pl2303_set_control_lines`;
  3. publishes a module-backed `/dev/ttyUSB<N>` (serial family 2), keeps
     one bulk-IN posted and moves writers' bytes to bulk-OUT on every kick.

  It links nothing but KSYMTAB imports: no allocator, no slice copies, no
  indexing that could panic (cargo narf's `nm -u` gate).

```
cargo narf build build-module --package narf-drivers-usb-pl2303 \
  --no-default-features --features module
```

To hand PL2303 parts to the module, build the kernel with
`narf-drivers-usb/pl2303-module-only`; the built-in cascade then skips the
PL2303 family and the device reaches the module's match.

Not yet: QEMU has no PL2303 model, so there is no end-to-end smoke (the
checks are the `nm -u` gate in CI and the codec's host tests). Termios
changes on the module node are cached, not programmed (the line stays
115200 8N1); the interrupt-IN modem status is not read; the HXN (G-series)
and PL256x register differences in Linux (`VENDOR_WRITE_NREQUEST`, no
0x0404 writes) are not modelled, in either build.

Licence: `codec.rs` and `module_probe.rs` are derived from Linux
`drivers/usb/serial/pl2303.c` and are GPL-2.0-only (see their headers).

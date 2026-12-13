# drivers/usb/cp210x — Silicon Labs CP210x USB-serial (dual-build)

`narf-drivers-usb-cp210x` is the CP210x USB-serial driver, shaped like
`drivers/usb/ftdi` (the reference USB module; see its README and
`modules/DATAPATH_ABI_DESIGN.md`).

- **`codec`** (both builds): CP210x request codes, `SET_LINE_CTL` and
  `SET_MHS` encodings, the `SET_BAUDRATE` / `IFC_ENABLE` builders and the
  VID/PID table. Pure `const` data and `const fn`s. The built-in driver in
  `narf-drivers-usb` (`serial::cp210x`, and `serial::KNOWN_IDS`) re-exports
  it, so built-in and module program identical values.
- **built-in build** (default): the codec only. CP210x parts bind through
  the USB stack's serial cascade, which owns `/dev/ttyUSB<N>` and termios
  for every vendor serial family.
- **module build** (`cp210x.ko`): a working driver for 10C4:EA60 (CP2102 /
  CP2104), EA61 (CP2101), EA63 (CP2103), EA70 (CP2105) and EA71 (CP2108).
  It is a state machine driven entirely by completion callbacks:

  1. probe reads the probed configuration descriptor and picks the first
     vendor-class interface with a bulk pair (multi-port CP2105 / CP2108
     bind their first port, as built in);
  2. endpoint configuration, SET_CONFIGURATION, then IFC_ENABLE, 115200
     baud (`SET_BAUDRATE`), 8N1 (`SET_LINE_CTL`) and DTR/RTS (`SET_MHS`),
     each with `wIndex` = interface, one control request per completion.
     This is the built-in `serial::port::open_plan` sequence and Linux's
     `cp210x_open` / `cp210x_set_termios` / `cp210x_dtr_rts` order;
  3. publishes a module-backed `/dev/ttyUSB<N>` (`narf_usb_serial_register`
     family 3), keeps one bulk-IN posted and moves writers' bytes to
     bulk-OUT on every kick;
  4. on unload sends IFC_ENABLE (UART_DISABLE), as Linux `cp210x_close`.

  It links nothing but KSYMTAB imports: no allocator, no slice copies, no
  indexing that could panic (cargo narf's `nm -u` gate).

```
cargo narf build build-module --package narf-drivers-usb-cp210x \
  --no-default-features --features module
```

To hand CP210x parts to the module instead of the built-in cascade, build
the kernel with `narf-drivers-usb/cp210x-module-only`.

QEMU has no CP210x model, so there is no end-to-end smoke; the checks are
the `nm -u` gate and the codec's host tests (`cargo test -p
narf-drivers-usb-cp210x`).

Not yet: termios changes on the module node are cached, not programmed
(baud stays 115200); only the first port of CP2105 / CP2108 is bound; no
modem-status reporting through TIOCMGET and no flow control (`SET_FLOW`)
for module ports.

## Attribution

`src/codec.rs` and `src/module_probe.rs` are derived from Linux
`drivers/usb/serial/cp210x.c` (GPL-2.0-only; Craig Shelley, Johan Hovold,
Karl Hiramoto, Munir Nassar) and carry its terms; the module declares
`license=GPL-2.0-only`.

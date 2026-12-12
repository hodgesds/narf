# drivers/usb/ch341 — WCH CH340/CH341 USB-serial (dual-build)

`narf-drivers-usb-ch341` is the CH340/CH341 USB-serial driver, built two
ways from one source like `drivers/usb/ftdi`.

- **`codec`** (both builds): the CH341 USB ids, request codes, register
  addresses, LCR bits, the baud divisor (Linux `ch341_get_divisor`) and the
  active-low modem-control word. Pure arithmetic, `const` so the module
  folds it at compile time. The built-in driver in `narf-drivers-usb`
  (`serial::ch341`) re-exports it, and its VID/PID dispatch rows read the
  codec's ids, so built-in and module program identical values.
- **built-in build** (default): the codec only. CH341 parts bind through the
  USB stack's serial cascade, which owns `/dev/ttyUSB<N>` and termios for
  every vendor serial family.
- **module build**: a working driver for `1A86:7523` (CH340), `1A86:5523`
  (CH341), `1A86:7522` (CH340K) and `4348:5523`. It is a state machine
  driven entirely by completion callbacks:

  1. probe reads the probed configuration descriptor and picks the first
     vendor-class interface's bulk pair (and interrupt-IN endpoint, if any);
  2. endpoint configuration, SET_CONFIGURATION, SERIAL_INIT, the two baud
     register writes for 115200, the 8N1 LCR write, DTR/RTS (control OUT,
     one per completion) — the same requests, in the same order, as the
     built-in binder (`serial/port.rs`: `try_bind_serial_already_addressed`
     and `open_plan`);
  3. publishes a module-backed `/dev/ttyUSB<N>` (`narf_usb_serial_register`
     family 0), keeps one bulk-IN posted (CH341 bulk-IN is all payload) and
     moves writers' bytes to bulk-OUT on every kick.

  It links nothing but KSYMTAB imports: no allocator, no slice copies, no
  indexing that could panic (cargo narf's `nm -u` gate).

```
cargo narf build build-module --package narf-drivers-usb-ch341 \
  --no-default-features --features module
```

To hand a CH341 to the module instead of the built-in binder, build
`narf-drivers-usb` with `ch341-module-only`.

Not yet: there is no QEMU smoke (QEMU has no CH341 model); termios changes
on the module node are cached, not programmed (baud stays 115200); the
interrupt-IN modem-status endpoint is configured but not polled, so there is
no modem-status reporting through TIOCMGET for module ports.

Attribution: `src/codec.rs` and `src/module_probe.rs` are derived from Linux
`drivers/usb/serial/ch341.c` (GPL-2.0-only) and carry its copyright notice.

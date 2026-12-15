# drivers/bluetooth/btusb — USB Bluetooth HCI controllers

Driver for USB Bluetooth controllers (interface class 0xE0 / subclass 0x01 /
protocol 0x01). `btusb.rs` covers endpoint discovery, the HCI transport over
the bulk, interrupt and isochronous (SCO) endpoints, hub autosuspend and
remote wakeup, and detach; `btusb_{intel,rtl,bcm,mtk,qca}.rs` the vendor
firmware/setup sequences. The controller registers with the `narf-bluetooth`
host stack as an `HciTransport`. The USB host stack (`narf-drivers-usb`)
reaches this crate only through its `bluetooth_hooks` slots (attach-cascade
binder, wake watch), installed by `register_initcalls`.

Dual-build: the built-in build compiles the real driver. The `.ko` build
(`module_probe.rs`) registers the Bluetooth interface match through
`narf_register_usb_driver`, runs the HCI transport over the `narf_usb_*`
exports (commands on EP0, events on interrupt-IN, ACL on the bulk pair,
framed by `hci_usb.rs`) and publishes each controller with
`narf_hci_register`. It declines controllers that need vendor firmware
setup, which the built-in driver runs, and has no SCO (the USB export has
no isochronous transfers). Build the kernel with this crate's `module-only`
feature so the built-in binder leaves Bluetooth interfaces to the module.

```
cargo narf build build-module --package narf-drivers-bluetooth-btusb \
  --no-default-features --features module
```

- Host stack spec: [bluetooth specification](../../../bluetooth/specification/spec.md)
- USB stack spec: [drivers/usb specification](../../usb/specification/spec.md)

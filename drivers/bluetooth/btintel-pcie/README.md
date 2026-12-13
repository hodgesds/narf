# drivers/bluetooth/btintel-pcie — Intel PCIe Bluetooth controller

Driver for the Intel Bluetooth controllers attached over PCIe (Lunar Lake
onward: BlazarI, Scorpius, Scorpius2). `btintel_pcie.rs` covers probe, CSR
access and MAC bring-up; `btintel_pcie/rings.rs` the TX/RX DMA rings and
context-information block; `btintel_pcie/fw.rs` the version-TLV parse and
firmware download; `btintel_pcie/transport.rs` the `HciTransport` that
registers with the `narf-bluetooth` host stack. x86_64 only (needs the PCIe
bus). The register layout is cited from Linux `drivers/bluetooth/btintel_pcie.c`.

The built-in and module builds share the hardware and firmware implementation.
The module drives the controller through the PCI device ABI, obtains approved
firmware from the kernel registry, and publishes command, event, ACL and SCO
traffic to the kernel's HCI stack. The MS-03 Bluetooth function is
`8086:e376`. The BE211 Wi-Fi function is `8086:e340` and uses `iwlwifi.ko`.

```sh
cargo narf build build-module --arch=x86_64 \
  --package narf-drivers-bluetooth-btintel-pcie --no-default-features --features module
cargo narf build build-module --arch=x86_64 \
  --package narf-drivers-wireless-iwlwifi --no-default-features --features module
```

To boot with both modules owning their functions, select the two module-only
features and include the module crates in the EFI build:

```sh
cargo narf build efi-image \
  --features narf-drivers-bluetooth-btintel-pcie/module-only,narf-drivers-wireless/iwlwifi-module-only \
  --allow-unsigned-modules \
  --module-crate drivers/bluetooth/btintel-pcie \
  --module-crate drivers/wireless/iwlwifi
```

Import the Intel Bluetooth SFI and DDC files and the Wi-Fi firmware and any
matching PNVM with `cargo narf firmware import-firmware`. Select the imported
files with `--initramfs-firmware` when building the EFI image. The Bluetooth
module validates the firmware image type before HCI registration.

`iwlwifi.ko` provides station mode and receive-only monitor mode. Access-point
and P2P roles, monitor injection, and multi-link operation are built-in paths.

- Host stack spec: [bluetooth specification](../../../bluetooth/specification/spec.md)

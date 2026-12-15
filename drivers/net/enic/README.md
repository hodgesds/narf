# drivers/net/enic — Cisco VIC Ethernet NIC

Datapath programme (#3948), slice 1: `src/wire.rs` carries the
grounded vNIC wire formats — BAR0 resource-table discovery,
devcmd1 command encoding/status/error protocol, notify parsing,
ring geometry and WQ/RQ/CQ descriptor codecs — transcribed from
Linux `drivers/net/ethernet/cisco/enic/` and fixture-tested.
The spec is [specification/enic.md](../specification/enic.md).

Probe still refuses honestly (`NotForThisDriver` built-in,
`-ENOSYS` in the `.ko`): there is no TX/RX path until the
BAR/MMIO/DMA bring-up slice completes the firmware
OPEN/INIT/ENABLE sequence, and a half-bound vNIC is worse than
an explicit refusal. The device stays available to the next
claimant in the bus arbitration walk (bus spec §9.3). No Cisco
VIC is in the recorded fleet; no hardware claim is made.

Dual-build: `wire` is pure `core` code compiled into both the
built-in build and the loadable `.ko` (which registers through
the `narf_register_pci_driver` KSYMTAB export), following the
mlx4 shared-engine shape so the module carries the same
encodings the built-in build tests.

- Spec: [drivers/net specification](../specification/enic.md)

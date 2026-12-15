# drivers/net/cxgb4 — Chelsio T4/T5/T6 NIC

Datapath programme (#3950), slice 1: `src/wire.rs` carries the
grounded FW-mailbox admission formats — big-endian command
framing, `FW_HELLO_CMD` MASTER/SLAVE negotiation, capability
mask — transcribed from Linux `t4fw_api.h` and fixture-tested.
The spec is [specification/cxgb4.md](../specification/cxgb4.md).

Probe still refuses honestly: `cxgb4.rs` registers one
vendor-wide PCI match for Chelsio (`0x1425`) whose probe
declines every device with `ProbeError::NotForThisDriver`
(`-ENOSYS` in the `.ko`), so the device stays unbound and
available to other claimants. There is no TX/RX path until the
mailbox transport + SGE slices land; cxgb4 is the largest of
the server-NIC programmes. No Chelsio adapter is in the
recorded fleet; no hardware claim is made.

Dual-build: `wire` is pure `core` code compiled into both the
built-in build and the loadable `.ko`, following the mlx4
shared-engine shape.

- Spec: [drivers/net specification](../specification/cxgb4.md)

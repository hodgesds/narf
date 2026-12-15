# drivers/net/bnxt — Broadcom NetXtreme-C/E NIC

Datapath programme (#3949), slice 1: `src/wire.rs` carries the
grounded HWRM admission formats — request/response framing,
`HWRM_VER_GET`, `HWRM_FUNC_RESET`, `HWRM_FUNC_QCAPS` —
transcribed from Linux `include/linux/bnxt/hsi.h` and
fixture-tested. The spec is
[specification/bnxt.md](../specification/bnxt.md).

Probe still refuses honestly (`NotForThisDriver` built-in,
`-ENOSYS` in the `.ko`): there is no TX/RX path until the
mailbox transport slice completes firmware negotiation and
allocates a datapath, and admission does not widen beyond the
existing BCM57414 match. The device stays available to the
next claimant in the bus arbitration walk (bus spec §9.3). No
NetXtreme-C/E is in the recorded fleet; no hardware claim is
made.

Dual-build: `wire` is pure `core` code compiled into both the
built-in build and the loadable `.ko` (which registers through
the `narf_register_pci_driver` KSYMTAB export), following the
mlx4 shared-engine shape.

- Spec: [drivers/net specification](../specification/bnxt.md)

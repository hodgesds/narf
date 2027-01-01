# drivers/storage/ufs — GS201 UFS glue + rootfs partition policy

Panther (Pixel 7) Wave C, #5687. Host/fixture slice over the generic
UFSHCI codecs in `../core` (`ufs` module). DT-generic
`samsung,exynos-ufs` decode, modelled PHY/clocks/power-domain
bring-up (HCI access gated on the core clock, bootloader rails left
untouched per #5679, DMA fail-closed until the SysMMU lane #5680
attaches), inline-crypto boundary (opaque CCI grants, no key
material in the driver, `userdata` plaintext unavailable), and the
partition policy: never-write list enforced in code, `userdata`
read-only guard, writes confined to one designated sacrificial
rootfs partition at partition and raw-LBA granularity.

Round 3 adds the transfer-descriptor queue model (`queue`):
submission only under attached translation and partition policy
(default nothing writable), PRDT/LBA consistency, bounded slots,
completion read-back validation with quarantine on tamper.

Silicon unrun; the DT probe records the node and touches no MMIO.
Bring-up binds to hardware when the clock (#5677), regulator/PD
(#5679), and SysMMU (#5680) providers land.

- Spec: [`../specification/spec.md`](../specification/spec.md)

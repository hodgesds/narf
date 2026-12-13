# genet — Broadcom GENET v5 Ethernet (BCM2711)

Built-in DT platform driver for `brcm,bcm2711-genet-v5`, the
Raspberry Pi 4 Ethernet MAC (issue #3570, tracker #3565).

Register definitions and the bring-up sequence follow Linux
`drivers/net/ethernet/broadcom/genet/bcmgenet.h` and the U-Boot
GENETv5 driver (`drivers/net/bcmgenet.c`, itself derived from the
Linux driver and tested on the Pi 4): all 256 RX and 256 TX DMA
descriptors (which live in MMIO) are assigned to the default queue
(16), RGMII/RGMII-RXID to the external GPHY, Clause-22 MDIO through
`UMAC_MDIO_CMD`, polled RX/TX (interrupts are parsed from DT but not
yet bound).

Not yet: IRQ/NAPI datapath, multi-queue, checksum offload, WoL/EEE,
loadable-module build, hardware validation. DMA buffers are
allocated below 4 GiB and descriptor addresses are the buffers' DMA
addresses identity-mapped, matching U-Boot on the BCM2711; a DT
`dma-ranges` window that is not identity is not modelled.

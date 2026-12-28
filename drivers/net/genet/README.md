# genet — Broadcom GENET v5 Ethernet (BCM2711)

Built-in DT platform driver for `brcm,bcm2711-genet-v5`, the
Raspberry Pi 4 Ethernet MAC (issue #3570, tracker #3565).

Register definitions and the bring-up sequence follow Linux
`drivers/net/ethernet/broadcom/genet/bcmgenet.h` and the U-Boot
GENETv5 driver (`drivers/net/bcmgenet.c`, itself derived from the
Linux driver and tested on the Pi 4): all 256 RX and 256 TX DMA
descriptors (which live in MMIO) are assigned to the default queue
(16), RGMII/RGMII-RXID to the external GPHY, Clause-22 MDIO through
`UMAC_MDIO_CMD`, and INTRL2 interrupt handling with a NAPI poll.
Both DT interrupts bind masked (`IRQF_NO_AUTOEN`); both INTRL2
instances are masked and cleared in bring-up, only the
default-queue RX/TX DMA-done sources on INTRL2_0 are armed, and
the GIC lines are unmasked last. The hard-IRQ handler masks the
DMA-done bits and clears the latch, the NAPI pump polls under the
shared softirq budget (with its deferral task) and re-arms the
bits on completion. INTRL2_1 (priority queues) stays fully
masked. If the INTRL2_0 line cannot be bound, the sources stay
masked and the pump falls back to timed polling.

TX checksum offload follows Linux `bcmgenet`
(`NETIF_F_HW_CSUM`): the 64-byte status blocks are always
enabled in both directions, every TX buffer carries a zeroed
transmit status block (with `tx_csum_info` and `DMA_TX_DO_CSUM`
when the stack requests L4 checksum offload), and the interface
advertises `tx_checksum` plus ethtool driver info
(`bcmgenet`). RX checksum is not advertised — the receive path
delivers plain slices with no `RxMeta` channel — and GENET has
no hardware TSO in Linux, so TSO/VLAN-insert/SCTP requests are
rejected rather than sent partially offloaded.

A system sleep stops the MAC and powers the PHY down, and resume runs
the bring-up program again (`engine.rs`, which `genet.ko` shares). There
is no Wake-on-LAN, as in Linux on the BCM2711, whose node lacks the
interrupt for it. The PHY keeps the set-up of the firmware, so it does
not go to the deeper IDDQ state that Linux resets it from.

Not yet: multi-queue, RX checksum advertisement, EEE,
link/MDIO interrupts (link is polled), loadable-module build
(blocked on the module DT datapath export), hardware
validation. DMA buffers are allocated below 4 GiB and descriptor
addresses are the buffers' DMA addresses identity-mapped,
matching U-Boot on the BCM2711; a DT `dma-ranges` window that is
not identity is not modelled.

# drivers/crypto — Crypto Hardware Drivers

`drivers/crypto` (`narf-drivers-crypto`) carries the crypto hardware
drivers built into the kernel:

- the AMD CCP (Crypto Co-Processor) v5, which lives in its own crate,
  [`ccp/`](ccp/README.md) (`narf-drivers-crypto-ccp`), so it can also
  build as a loadable module; this crate depends on it, re-exports its
  modules and registers its PCI driver from the `amd-ccp` Stage::Subsys
  initcall, so the built-in kernel binds the CCP as before;
- the Broadcom BCM2711 RNG200 entropy source (`bcm2711_rng200`), bound
  from the devicetree;
- the Arm SMCCC TRNG firmware interface (`smccc_trng`, aarch64), an
  hwrng source when the firmware has one.

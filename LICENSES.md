# Source license notices

NARF's default license is `GPL-2.0-or-later`. The [GNU GPL version 2 text](LICENSE)
also covers files marked `GPL-2.0-only`. Source headers carry SPDX and copyright
notices. [REUSE.toml](REUSE.toml) supplies path-based notices for documentation,
configurations, binaries, and fixtures, including upstream terms for bundled
material with a separate license.

| Identifier or exception | Text |
| --- | --- |
| `GPL-2.0-only`, `GPL-2.0-or-later` | [GNU GPL version 2](LICENSE) |
| `BSD-2-Clause` | [BSD 2-Clause](LICENSES/BSD-2-Clause.txt) |
| `BSD-3-Clause` | [BSD 3-Clause](LICENSES/BSD-3-Clause.txt) |
| `BSD-3-Clause-Clear` | [BSD 3-Clause Clear](LICENSES/BSD-3-Clause-Clear.txt) |
| `CC0-1.0` | [CC0 1.0](LICENSES/CC0-1.0.txt) |
| `ISC` | [ISC](LICENSES/ISC.txt) |
| `MIT` | [MIT](LICENSES/MIT.txt) |
| `NIST-Software` | [NIST Software](LICENSES/NIST-Software.txt) |
| `Linux-syscall-note` | [Linux syscall exception](LICENSES/Linux-syscall-note.txt) |

The additional texts come from [Linux `LICENSES/` at v7.4-rc5](https://github.com/torvalds/linux/tree/v7.4-rc5/LICENSES).
The copyright holders and years for permissively licensed portions are given
in the relevant source headers and notices. The GPU [JPEG notices](drivers/gpu/JPEG-NOTICES)
and [VCN notices](drivers/gpu/VCN-NOTICES) include the notices for their
adapted code and fixtures. Bundled material may include further notices next
to the files it covers.

The Redis server fixture is built from [Redis 7.2.5](https://github.com/redis/redis/tree/7.2.5),
including its [bundled dependencies](https://github.com/redis/redis/tree/7.2.5/deps).
The ML-KEM, ML-DSA and SLH-DSA known-answer subsets under `crypto/src/mlkem/testdata/`,
`crypto/src/mldsa/testdata/` and `crypto/src/slhdsa/testdata/` come from the National
Institute of Standards and Technology's [ACVP-Server](https://github.com/usnistgov/ACVP-Server)
`gen-val/json-files`, selected and re-encoded by NARF contributors; each file's
header records the revision and the modification. The SP 800-90A DRBG vectors in
`crypto/src/drbg_cavp.rs` and `crypto/src/api/drbg_kat.rs` come from NIST's CAVP
DRBG test vectors (CAVS 14.3), likewise selected and re-encoded.
The libdrm modetest fixture comes from [libdrm 2.4.134](https://dri.freedesktop.org/libdrm/libdrm-2.4.134.tar.xz).
The Weston simple-shm sources include their full notices under
[`verification/data/musl-demo/`](verification/data/musl-demo/).
The compiled Wayland fixtures contain [Wayland](https://gitlab.freedesktop.org/wayland/wayland)
and [libffi 3.4.6](https://github.com/libffi/libffi/tree/v3.4.6).

## Linux kernel credits

NARF thanks the Linux kernel contributors whose driver implementations,
interfaces, and designs provide upstream code and technical references for
this project. File headers identify the relevant Linux paths where known.
A header marked “Related Linux source” credits the Linux counterpart for the
same feature or interface. The per-file notices record the copyright and
license terms of upstream material used in NARF.

- [Linux kernel source tree at v7.4-rc5](https://github.com/torvalds/linux/tree/v7.4-rc5)
- [Intel iwlwifi](https://github.com/torvalds/linux/tree/v7.4-rc5/drivers/net/wireless/intel/iwlwifi)
- [AC'97 codecs](https://github.com/torvalds/linux/tree/v6.8/sound/pci/ac97) (`ac97_codec.c`, `ac97_patch.c`, `ac97_pcm.c`, `ac97_proc.c`), [intel8x0](https://github.com/torvalds/linux/blob/v6.8/sound/pci/intel8x0.c), [ens1370/ens1371](https://github.com/torvalds/linux/blob/v6.8/sound/pci/ens1370.c) and [AK4531](https://github.com/torvalds/linux/blob/v6.8/sound/pci/ak4531_codec.c), in `drivers/audio/{ac97,intel8x0,ens137x}/`
- [libata and ata_piix](https://github.com/torvalds/linux/tree/v6.8/drivers/ata) ([`ata_piix.c`](https://github.com/torvalds/linux/blob/v6.8/drivers/ata/ata_piix.c), `libata-core.c`, `libata-eh.c`, `libata-sff.c`, `libata-scsi.c`), in `drivers/storage/ata_piix/`
- [Intel e100](https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/intel/e100.c), in `drivers/net/e100/`
- [Amazon ENA](https://github.com/torvalds/linux/tree/v6.8/drivers/net/ethernet/amazon/ena), in `drivers/net/ena/`, and [dynamic interrupt moderation](https://github.com/torvalds/linux/tree/v6.8/lib/dim) (`dim.c`, `net_dim.c`, [`dim.h`](https://github.com/torvalds/linux/blob/v6.8/include/linux/dim.h)), in `drivers/net/core/src/dim.rs`
- [ASIX USB Ethernet](https://github.com/torvalds/linux/tree/v6.8/drivers/net/usb) (`asix.h`, `asix_common.c`, `asix_devices.c`, `ax88172a.c`, `usbnet.c`), with [phylib](https://github.com/torvalds/linux/tree/v6.8/drivers/net/phy) (`phy.c`, `phy_device.c`, `phylink.c`, `ax88796b.c`, `dp83td510.c`), [`mii.c`](https://github.com/torvalds/linux/blob/v6.8/drivers/net/mii.c) and the [network self-tests](https://github.com/torvalds/linux/blob/v6.8/net/core/selftests.c), in `drivers/usb/src/asix/`
- [hid-playstation](https://github.com/torvalds/linux/blob/v6.8/drivers/hid/hid-playstation.c), in `drivers/input/src/playstation/`
- [Watchdog core](https://github.com/torvalds/linux/blob/v6.8/drivers/watchdog/watchdog_dev.c) and [i6300esb](https://github.com/torvalds/linux/blob/v6.8/drivers/watchdog/i6300esb.c), in `drivers/watchdog/src/{dev,i6300esb}.rs`
- [iTCO_wdt](https://github.com/torvalds/linux/blob/v6.8/drivers/watchdog/iTCO_wdt.c), with the chipset tables of [`lpc_ich.c`](https://github.com/torvalds/linux/blob/v6.8/drivers/mfd/lpc_ich.c) and [`i2c-i801.c`](https://github.com/torvalds/linux/blob/v6.8/drivers/i2c/busses/i2c-i801.c), in `drivers/watchdog/src/{itco,itco_pci}.rs`
- [pvpanic](https://github.com/torvalds/linux/tree/v6.8/drivers/misc/pvpanic), in `drivers/platform/src/pvpanic.rs`
- [vmgenid](https://github.com/torvalds/linux/blob/v6.8/drivers/virt/vmgenid.c), in `drivers/platform/src/vmgenid.rs`
- [LSI Fusion-MPT](https://github.com/torvalds/linux/tree/v6.8/drivers/message/fusion) ([`mptbase.c`](https://github.com/torvalds/linux/blob/v6.8/drivers/message/fusion/mptbase.c), `mptscsih.c`, `mptspi.c`, `mptsas.c`, `lsi/mpi*.h`) and the parallel SCSI transport's domain validation ([`scsi_transport_spi.c`](https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/scsi_transport_spi.c)), in `drivers/storage/mptfusion/`
- [Network block devices](https://github.com/torvalds/linux/blob/v6.8/drivers/block/nbd.c) (`nbd.c`, [`nbd.h`](https://github.com/torvalds/linux/blob/v6.8/include/uapi/linux/nbd.h), [`nbd-netlink.h`](https://github.com/torvalds/linux/blob/v6.8/include/uapi/linux/nbd-netlink.h)), in `drivers/storage/nbd/`
- [VMware PVSCSI](https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/vmw_pvscsi.c) and the SCSI midlayer and disk driver ([`scsi_lib.c`](https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/scsi_lib.c), [`scsi_error.c`](https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/scsi_error.c), [`sd.c`](https://github.com/torvalds/linux/blob/v6.8/drivers/scsi/sd.c)), in `drivers/storage/pvscsi/` and `drivers/storage/core/src/scsi_{cmd,disk,scan}.rs`
- [Realtek rtlwifi](https://github.com/torvalds/linux/tree/v7.4-rc5/drivers/net/wireless/realtek/rtlwifi), [rtw88](https://github.com/torvalds/linux/tree/v7.4-rc5/drivers/net/wireless/realtek/rtw88), and [rtw89](https://github.com/torvalds/linux/tree/v7.4-rc5/drivers/net/wireless/realtek/rtw89)
- [exFAT](https://github.com/torvalds/linux/blob/v7.0/fs/exfat/nls.c) (the recommended up-case table), in `drivers/fs/exfat/src/upcase_table.rs`

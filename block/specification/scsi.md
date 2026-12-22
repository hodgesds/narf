# scsi — T10 SCSI command + sense decoders

> Status: **v0.1**.

Adds a clean-room codec for the T10 SCSI command-block + response
shape that USB Mass Storage / UAS / AHCI / virtio-scsi consumers
share. The driver-specific transport layers (BOT / UAS / SCSI ATA
PASS-THROUGH) build on top of these CDB constructors and response
parsers.

## Sources (public only)

All code is derived strictly from the references below.
**No GPL Linux source consulted.**

- **INCITS T10 SCSI Block Commands - 3 (SBC-3), Revision 36** —
  T10 working group. Public document. §5.10 READ(10), §5.30
  WRITE(10), §5.16 READ CAPACITY(10), §5.16.2 READ CAPACITY(16).
- **INCITS T10 SCSI Primary Commands - 4 (SPC-4), Revision 37** —
  T10 working group. Public. §6.5 INQUIRY (standard 36-byte
  response: device-type byte + RMB flag + version + response-data-
  format + additional-length + 8-byte vendor + 16-byte product
  + 4-byte revision). §4.5.3 (Sense Data fixed format). §4.5.6
  (sense-key enumeration).
- **INCITS T10 SCSI Architecture Model - 5 (SAM-5)** — public.
  §5.3.1 table 9 (status byte values).

## Surface

- CDB builders: `inquiry` (with EVPD flag), `read_capacity_10`,
  `read_capacity_16`, `read_10` / `write_10` (with FUA), `request_sense`.
- Response decoders: `InquiryData::parse` (standard 36-byte form),
  `parse_read_capacity_10`, `parse_read_capacity_16`,
  `FixedSense::parse` covering response code, sense key,
  information bytes, ASC + ASCQ.
- Constants: `OP_*` opcodes, `STATUS_*` status-byte values,
  `SENSE_KEY_*` sense keys, `PDT_*` peripheral device types
  (block / sequential / CD-DVD / enclosure / …).

## Logical units (`block/src/scsi_device.rs`)

Not part of the clean-room codec above: this one follows Linux
`include/scsi/scsi_device.h`, `drivers/scsi/{scsi_common.c,scsi_ioctl.c}`.

A driver whose device takes SCSI commands registers a `ScsiDevice` with
`scsi_device::add` beside its block device, if it has one, and takes it away
with `remove`. Its `ScsiTransport::execute` sends one command, waits for its
end and returns status, host status, residual and sense data (`ScsiResult`);
it never retries. `ScsiDevice::execute` sends a command again while the device
is busy (BUSY, TASK SET FULL), until its timeout has passed. `/dev/sg*` and the `SG_IO` ioctls are its users
(`filesystem/specification/spec.md` §3.3.5). The block layer's own requests do
not come this way. Where the device takes one command at a time (SATA, USB
bulk-only transport) they wait for the end of such a command, in
`BlockDeviceSync::held_back` where the submitter is asynchronous.

`ScsiDevice::check_command` says whether a user may send a command:
`command_allowed` is Linux's list for those without `CAP_SYS_RAWIO`, and a
disk that `disk_policy` protects takes only what `changes_nothing` knows to
leave it as it is.

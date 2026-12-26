# drivers/audio/ac97 — AC'97 codecs

The codec half of AC'97 sound: register access, converters, slots and the
mixer, for any controller driver that implements `BusOps`. Derived from Linux
v6.8 `sound/pci/ac97/` (GPL-2.0-or-later).

- `src/codec.rs` — identification, reset, rates, suspend and resume.
- `src/bus.rs` — up to four codecs on one link, and which of their slots a
  controller's streams get.
- `src/mixer.rs`, `src/control.rs` — the standard controls, with the volume
  ranges probed as Linux does.
- `src/patch.rs`, `src/wolfson.rs`, `src/ids.rs` — what the chips of Analog
  Devices, Realtek, C-Media, SigmaTel, VIA, Wolfson, Conexant and others have
  beyond the standard.
- `src/tune.rs` — corrections for boards that wire a codec oddly.
- `src/card.rs` — the part of a sound card that comes from its codecs.
- `src/proc.rs` — `/proc/asound/cardN/codec97#0/`.
- `src/model.rs` — a codec for tests, of the controllers' drivers too.

Not covered: modem codecs, and turning idle converters off.

- Spec: [audio specification](../../../audio/specification/spec.md) §3.2

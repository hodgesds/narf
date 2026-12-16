# snd-dummy (.ko)

The virtual sound card (Linux `sound/drivers/dummy.c`) as a loadable
module, and the reference consumer of the PCM+mixer KABI
(`narf_snd_card_register` / `SND_OP_*`, `modules/src/kabi_sound.rs`):
it proves the module side of the sound op channel compiles and answers
every op without hardware, which is the shape the HDA/ACP body ports
(#3963) follow.

Loading the `.ko` is the opt-in, as in Linux; the built-in dummy in
`narf-drivers-sound` stays behind `snd_dummy.enable=1`. The card
registers as a virtual device (`dev == 0` — no bus function), is
generation-stamped by the kernel, and unregisters by
`(card, generation)` on exit; the loader's unload sweep retires it if
exit does not. Stream ids the body mints are generation-stamped too: a
stale id from a closed substream never reaches its successor.

PCM behaviour matches the built-in dummy: timer-paced pointer
(fractional-frame exact), playback writes discarded, capture reads
silence, S16_LE at 44.1/48 kHz, mono/stereo, Linux's geometry limits
(64 KiB buffer, 64-byte minimum period, 1..=1024 periods).

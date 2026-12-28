# audio — PCM Audio Subsystem Core

`narf-audio` is NARF's audio core: the kernel-side PCM playback and
capture surface, together with the native hardware engines that drive
real sound controllers. It is backend-agnostic — a stream is a stream
whether it is backed by VirtIO sound in a VM or by a physical HDA
controller on a laptop — and it is the layer the rest of the system
talks to when it wants to make or record sound. Mixing, resampling, and
audio policy are left to a future userspace audio service; this crate
provides the mechanism, not the policy.

Audio is expressed as PCM streams negotiated at open time: a format
triple of sample format (S16/F32/S32 little-endian), channel layout
(mono or stereo for now), and sample rate. Each backend advertises which
formats it supports, and a picker selects the best available output.
Streams carry per-stream buffer pools and a submit / wait / close
lifecycle for moving PCM buffers to and from hardware. The surface is
capability-gated: playback and capture are distinct authorities keyed on
the stream capability's direction, so merely enumerating devices never
starts recording — a design that keeps microphone access explicit.

Beyond the abstract surface, the crate carries the native hardware
engines. These include an Intel/AMD HDA (High Definition Audio)
controller and codec path — CORB/RIRB command rings, stream descriptors,
the codec widget graph, and pin routing driven from BIOS pin defaults —
and the AMD Phoenix ACP 6.3 audio co-processor path for
digital-microphone (PDM) capture. The Realtek ALC codec fixup tables
in `hda::quirks` are consumed by the live path: verified per-chip
coef init (ALC256 family, ALC282/283, ALC897) and verified per-laptop
pin quirks apply at probe/resume; the rescued unverified table is
staged data the live path never consults. Older PCI sound
cards have crates of their own, on the same sound core: AC'97 controllers of
Intel, SiS, nVidia, AMD and ALi chipsets (`intel8x0`) and the Ensoniq
AudioPCI (`ens137x`), which are also what QEMU, VirtualBox and VMware
emulate. The SBC/mSBC
Bluetooth audio codecs also live here. Native PCM and mixer endpoints
are published through `narf-drivers-sound`'s card and file bridge;
VirtIO retains precedence as a backend when present.

The crate depends broadly across the kernel — capabilities, memory and
shared memory, PCI/bus enumeration, ACPI/AML (to confirm ACP identity
and pin configuration), interrupts, firmware loading, the scheduler and
timekeeping, plus `drivers/virtio` and `drivers/sound`. The implemented
native profile is analog HDA plus ACP PDM, with the ATI HDMI codec
side (`hda::hdmi`) for display audio and SoundWire manager + codec
attachment for ACP platforms (audio spec §3.2), with per-vendor
SoundWire codec profiles (RT711 jack, RT1316 smart-amp) selected by
SoundWire ID; non-Realtek codec patch drivers and DSP (SOF)
firmware/topology/IPC execution are out of this profile — there is
no SOF surface in-tree, and a DSP-configured Intel function binds
as legacy HDA with its DSP-owned links unsupported. The crate is `no_std`.

- Spec: [`specification/spec.md`](./specification/spec.md)

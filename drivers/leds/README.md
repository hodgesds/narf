# drivers/leds — LED Class Registry and Drivers

`narf-drivers-leds` is NARF's LED subsystem: the single registry for every LED
device in the machine and the drivers that back them. It plays the role of
Linux's LED class, presenting a uniform brightness-and-trigger model over the
very different ways an LED is actually wired — a GPIO pin, a PWM channel, or a
keyboard indicator reached over HID — and publishing them under the
Linux-compatible `/sys/class/leds/*` hierarchy so existing tooling works.

Every LED registers through a common device contract into a global registry
guarded by an IRQ-safe spinlock, with name-based lookup. On top of that sit the
concrete drivers: GPIO-backed LEDs (with the active-low inversion real boards
need), PWM-backed dimmable LEDs (built on `narf-pwm`), and the keyboard
indicator LEDs — Caps Lock, Num Lock, Scroll Lock — bridged from HID output
reports. A multicolor module adds RGB LEDs with their own registry and color
model.

Two mechanisms make LEDs do more than hold a fixed level. The trigger engine
implements the familiar LED behaviors — Heartbeat, Timer blink, and OneShot —
advancing them at 100 ms resolution each time it is ticked. An LED whose
hardware can blink by itself implements `LedDevice::blink_set` (Linux
`led_classdev::blink_set`): the engine offers it each new Timer rate once and
blinks in software only when it declines. The engine worker
is a background task, started as a late-stage initcall once the scheduler is
up, that both ticks the trigger engine (so timed and heartbeat blinking
actually animate) and drains a command mailbox. That mailbox is the key to
atomic-context callers: a producer can enqueue a brightness, blink, off, or
color command without allocating or blocking, and the worker resolves the
device and performs the slow work (a registry snapshot, hardware color writes)
where sleeping is allowed. This is precisely the path `bpf-leds` uses to let a
BPF program drive an LED.

Triggers can also be loadable modules (Linux triggers are `tristate`).
A module trigger registers a compute callback the engine calls every
tick; one that needs per-LED settings also declares sysfs attributes
(Linux's per-trigger attribute groups, such as the pattern trigger's
`pattern` and `repeat`). The class publishes those attributes on a LED
while that trigger drives it, keeps the written values per LED, drops
them when the trigger changes, and restarts the trigger's phase on
every install and every attribute write. Writing `0` to `brightness`
removes the trigger, as in Linux.

The trigger modules live beside the class, each its own crate built only
as a `.ko`: `audio_micmute/` (`audio-micmute`), `pattern/` (Linux's
`ledtrig-pattern`), `transient/` (Linux's `ledtrig-transient`),
`narf_patterns/` (`ledtrig-narf`, NARF's own `breathe`, `candle`,
`morse`, `pomodoro` and `lighthouse` blink patterns), and four that
follow system state through `narf_led_activity`: `activity/`
(`ledtrig-activity`, CPU load), `cpu/` (`ledtrig-cpu`, `cpu` and one
`cpuN` per CPU), `input_events/` (`ledtrig-input-events`, lit for a
while after input) and `backlight/` (`ledtrig-backlight`, follows the
panel). Their `builtin` builds register nothing and exist only to carry
the maths and its smokes into the kernel-test image.

GPIO and PWM LEDs that the board describes are driven by loadable
drivers too, as Linux's `leds-gpio` and `leds-pwm` are. The kernel keeps
the board description and the hardware: the `gpio-leds` and `pwm-leds`
Devicetree drivers in `fw_leds` decode each child node (name from
`label` or `color:function`, `linux,default-trigger`, `default-state`,
the `gpios` / `pwms` specifier with its polarity, `max-brightness`,
`active-low`) into a table, and register nothing. The modules
`gpio_leds/` (`leds-gpio`) and `pwm_leds/` (`leds-pwm`) list that table,
claim each LED, register it with the class and drive the line or
channel they claimed through `narf_led_fw_drive`; unload turns the LEDs
off and frees the claims.

The crate is the home of the LED device contract itself, which is why the
backlight subsystem imports it rather than defining its own: the keyboard
backlight is registered here as a PWM LED. LEDs come up as `Stage::Device`
initcalls (the class and the sysfs bridge) with the worker deferred to
`Stage::Late`.

`narf-drivers-leds` is `no_std` and `alloc`-backed. It depends on `narf-lib`,
`narf-drivers-gpio`, `narf-pwm`, `narf-init`, `narf-scheduler`, `narf-time`,
and `narf-filesystem` (for the sysfs class), and uses `async-trait`. The
`kernel-test` feature compiles the in-kernel smoke suite over the class,
drivers, triggers, and worker.

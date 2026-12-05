#!/bin/bash
# Image hook for the SDDM greeter end-to-end (`run-greeter.sh`): turn the
# CachyOS smoke image into a CachyOS KDE install that boots to the SDDM
# greeter, as the P14s Gen 5 does, and stage the unit that reports how the
# greeter got onto the screen.
#
# Run by REGEN_cachyos_root_image.sh (CACHYOS_ROOT_HOOK) as the image's root,
# inside its user namespace, with the rootfs path as $1 and before the
# subvolume split. The packages come from run-greeter.sh's
# CACHYOS_ROOT_PACKAGES (sddm, plasma-desktop, cachyos-kde-settings, ...).
set -euo pipefail
R="$1"
HERE=$(cd "$(dirname "$0")" && pwd)

# The greeter configuration is CachyOS's own (cachyos-kde-settings): the
# breeze theme and SDDM's Wayland greeter under `kwin_wayland --drm`. Refuse
# to build an image that would test something else.
conf="$R/usr/lib/sddm/sddm.conf.d/zz-wayland.conf"
if ! grep -q '^DisplayServer=wayland' "$conf" ||
   ! grep -q '^CompositorCommand=kwin_wayland --drm' "$conf"; then
  echo "greeter hook: $conf does not select the kwin_wayland --drm greeter" >&2
  exit 1
fi
for f in /usr/bin/sddm /usr/bin/kwin_wayland /usr/share/sddm/themes/breeze/Main.qml; do
  [ -e "$R$f" ] || { echo "greeter hook: $f is not installed" >&2; exit 1; }
done

# A desktop user, uid 1000 as on the laptop, so the greeter lists a user.
if ! grep -q '^narf:' "$R/etc/passwd"; then
  hash=$(openssl passwd -6 -salt narfcachyos narf)
  echo 'narf:x:1000:1000:NARF:/home/narf:/usr/bin/bash' >> "$R/etc/passwd"
  echo 'narf:x:1000:' >> "$R/etc/group"
  echo "narf:${hash}:19000:0:99999:7:::" >> "$R/etc/shadow"
fi
mkdir -p "$R/home/narf"
chown 1000:1000 "$R/home/narf"

# Boot to graphical.target with SDDM as the display manager
# (`systemctl set-default graphical.target; systemctl enable sddm`).
ln -sfn /usr/lib/systemd/system/graphical.target "$R/etc/systemd/system/default.target"
ln -sfn /usr/lib/systemd/system/sddm.service "$R/etc/systemd/system/display-manager.service"

# The evidence unit. It is a plain service, not a oneshot, so
# graphical.target does not wait for it.
mkdir -p "$R/opt/narf-greeter" "$R/etc/systemd/system/graphical.target.wants"
install -m 0755 "$HERE/greeter-report.sh" "$R/opt/narf-greeter/greeter-report.sh"
install -m 0644 "$HERE/narf-greeter-report.service" \
  "$R/etc/systemd/system/narf-greeter-report.service"
ln -sfn /etc/systemd/system/narf-greeter-report.service \
  "$R/etc/systemd/system/graphical.target.wants/narf-greeter-report.service"

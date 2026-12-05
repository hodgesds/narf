#!/bin/bash
# The LUKS-root facts `cargo narf smoke cachyos-root-smoke --luks` judges.
#
# As the image script's CACHYOS_ROOT_HOOK (`$1` = the rootfs) it installs
# itself as /usr/local/lib/narf/luks-root-report and enables a oneshot unit,
# narf-luks-report.service, that runs it once the boot reached
# cryptsetup.target and local-fs.target. In the guest (`--report`) it waits
# for the root's mapper device unit, then prints what systemd, udev and the
# device-mapper ABI say about the root, one `NARF-LUKS <key> <value>` line
# each, to the console, and ends with NARF-LUKS-REPORT-DONE. It never fails
# the unit: the harness judges the lines.
set -u

if [ "${1:-}" != --report ]; then
  R=${1:?usage: luks_root_report.sh <rootfs> | --report}
  install -D -m 0755 "$0" "$R/usr/local/lib/narf/luks-root-report"
  cat > "$R/etc/systemd/system/narf-luks-report.service" <<'EOF'
[Unit]
Description=NARF LUKS root report
After=cryptsetup.target local-fs.target systemd-udev-trigger.service

[Service]
Type=oneshot
ExecStart=/usr/local/lib/narf/luks-root-report --report
StandardOutput=journal+console
StandardError=journal+console

[Install]
WantedBy=multi-user.target
EOF
  mkdir -p "$R/etc/systemd/system/multi-user.target.wants"
  ln -sfn ../narf-luks-report.service \
    "$R/etc/systemd/system/multi-user.target.wants/narf-luks-report.service"
  exit 0
fi

exec 2>&1
fact() { printf 'NARF-LUKS %s %s\n' "$1" "$2"; }
each() { while IFS= read -r line; do fact "$1" "$line"; done; }

name=$(awk '!/^[[:space:]]*#/ && NF { print $1; exit }' /etc/crypttab)
service="systemd-cryptsetup@$(systemd-escape "$name").service"
device=$(systemd-escape -p --suffix=device "/dev/mapper/$name")
fact crypttab-name "$name"
fact device-unit "$device"

# The device unit appears once udev has processed the mapping's events.
for _ in $(seq 1 120); do
  systemctl is-active -q "$device" && break
  sleep 0.5
done

fact service-state "$(systemctl show -P ActiveState "$service")/$(systemctl show -P SubState "$service")/$(systemctl show -P Result "$service")"
journalctl -b --no-pager -o cat -u "$service" | each service-log
fact device-state "$(systemctl show -P ActiveState "$device")/$(systemctl show -P SubState "$device")"
fact mapper-link "$(readlink "/dev/mapper/$name")"
fact mapper-resolves "$(readlink -f "/dev/mapper/$name")"
fact root-source "$(findmnt -no SOURCE /)"
dm=$(basename "$(readlink -f "/dev/mapper/$name")")
if [ -d "/sys/block/$dm/dm" ]; then
  fact sysfs-dm "$dm name=$(cat "/sys/block/$dm/dm/name") uuid=$(cat "/sys/block/$dm/dm/uuid") dev=$(cat "/sys/block/$dm/dev") slaves=$(ls "/sys/block/$dm/slaves" | tr '\n' ',')"
fi
udevadm info -q property "/dev/mapper/$name" 2>&1 |
  grep -E '^(DEVNAME|DEVLINKS|DM_NAME|DM_UUID|DM_UDEV_PRIMARY_SOURCE_FLAG|DM_UDEV_RULES_VSN|DM_ACTIVATION|SYSTEMD_READY|ID_FS_TYPE|ID_FS_UUID|TAGS)=' |
  each udev
dmsetup info -c --noheadings -o name,major,minor,open,attr,uuid 2>&1 | each dmsetup-info
dmsetup table 2>&1 | each dmsetup-table
cryptsetup status "$name" 2>&1 | each cryptsetup-status
# Mounted: the mapping must refuse removal, as Linux does (EBUSY).
dmsetup remove "$name" 2>&1 | each dmsetup-remove
fact dmsetup-remove-after "$(dmsetup info -c --noheadings -o name "$name" 2>&1)"
echo NARF-LUKS-REPORT-DONE
exit 0

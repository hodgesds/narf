#!/usr/bin/env bash
# Build the NARF panther (Pixel 7) aarch64 rootfs image, host-side.
#
#   build-rootfs.sh --out DIR --authorized-keys FILE [--firmware-staging DIR]
#   build-rootfs.sh --dry-run [--authorized-keys FILE] [--firmware-staging DIR]
#                   validate + print the full build plan, build nothing
#
# Produces in DIR:
#   panther-rootfs.tar    bit-reproducible rootfs tarball (the artifact
#                         whose hash means something across rebuilds)
#   panther-rootfs.ext4   the same tree as an ext4 image sized per the
#                         manifest, ready to write to the designated UFS
#                         partition (see README; this script never touches
#                         a device or a block device)
#   build-info.json       manifest snapshot, cmdline, and sha256 of both
#
# Reproducibility: the Debian archive is pinned to a snapshot.debian.org
# timestamp in manifest.toml and SOURCE_DATE_EPOCH is set to match, so
# mmdebstrap emits a byte-identical tarball for identical inputs. The
# ext4 image is content-identical; e2fsprogs metadata timestamps may
# still vary, which is why the tarball is the reproducibility artifact.
#
# Host prerequisites: mmdebstrap (>= 1.3), debian-archive-keyring,
# e2fsprogs, python3 (>= 3.11). Cross-building arm64 on x86_64 also
# needs qemu-user-static + binfmt registration for package postinsts.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="" KEYS="" FW_STAGING="" DRY_RUN=0
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --authorized-keys) KEYS="$2"; shift 2 ;;
    --firmware-staging) FW_STAGING="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
if [ "$DRY_RUN" -eq 0 ]; then
  [ -n "$OUT" ] && [ -n "$KEYS" ] || {
    echo "usage: $0 --out DIR --authorized-keys FILE [--firmware-staging DIR]" >&2
    echo "       $0 --dry-run [--authorized-keys FILE] [--firmware-staging DIR]" >&2
    exit 2
  }
fi
if [ -n "$KEYS" ]; then
  [ -f "$KEYS" ] || { echo "authorized-keys file not found: $KEYS" >&2; exit 2; }
fi
if [ -n "$FW_STAGING" ] && [ "$DRY_RUN" -eq 0 ]; then
  [ -d "$FW_STAGING/lib/firmware" ] || {
    echo "firmware staging has no lib/firmware: $FW_STAGING" >&2; exit 2; }
fi

# Gate on the manifest invariants, then import them as shell variables.
python3 "$HERE/validate_manifest.py" "$HERE"
eval "$(python3 "$HERE/validate_manifest.py" --print-env "$HERE")"
export SOURCE_DATE_EPOCH

if [ "$DRY_RUN" -eq 1 ]; then
  # Host plan only: no mmdebstrap, no image, no device, no installs.
  # Missing build tools are reported, not fatal -- surfacing them
  # is the point of the dry run (installing is an operator call).
  echo "dry-run: panther rootfs build plan (nothing will be built)"
  echo "base: $SUITE/$ARCH variant=$VARIANT components=$COMPONENTS_CSV snapshot=$SNAPSHOT epoch=$SOURCE_DATE_EPOCH"
  echo "mirror: deb http://snapshot.debian.org/archive/debian/$SNAPSHOT $SUITE $COMPONENTS_CSV"
  echo "packages: $PACKAGES_CSV"
  echo "services: $SERVICES_CSV"
  echo "init: $INIT"
  echo "cmdline: $CMDLINE"
  echo "image: panther-rootfs.tar + panther-rootfs.ext4 (${SIZE_MIB}MiB label=$FS_LABEL uuid=$FS_UUID partition=$PARTITION_LABEL)"
  echo "overlay files:"
  (cd "$HERE/overlay" && find . -type f | sort | sed 's/^/  /')
  if [ -n "$KEYS" ]; then echo "authorized-keys: $KEYS (present)"; else echo "authorized-keys: not supplied (required for a real build)"; fi
  if [ -n "$FW_STAGING" ]; then
    if [ -d "$FW_STAGING/lib/firmware" ]; then
      echo "firmware-staging: $FW_STAGING (lib/firmware present, names only:)"
      (cd "$FW_STAGING/lib/firmware" && find . -type f | sort | sed 's/^/  /')
    else
      echo "firmware-staging: $FW_STAGING (MISSING lib/firmware -- real build would refuse)"
    fi
  else
    echo "firmware-staging: none (D1 image carries no firmware)"
  fi
  missing=""
  for tool in mmdebstrap python3 mkfs.ext4 resize2fs tune2fs e2fsck; do
    command -v "$tool" >/dev/null || missing="$missing $tool"
  done
  if [ -n "$missing" ]; then
    echo "missing host tools for a real build:$missing (install is an operator/Daniel call; not done here)"
  else
    echo "host tools: all present"
  fi
  echo "dry-run: OK (manifest valid, plan above; no image produced)"
  exit 0
fi

for tool in mmdebstrap python3 mkfs.ext4 resize2fs tune2fs; do
  command -v "$tool" >/dev/null || { echo "missing host tool: $tool" >&2; exit 2; }
done

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
KEYS="$(cd "$(dirname "$KEYS")" && pwd)/$(basename "$KEYS")"

# Customize hook: overlay + optional per-device firmware staging. Runs
# host-side with $1 = rootfs dir; no chroot execution.
HOOK="$(mktemp)"
trap 'rm -f "$HOOK"' EXIT
cat >"$HOOK" <<EOF
#!/bin/sh
set -eu
python3 "$HERE/apply_overlay.py" "\$1" \\
  --overlay "$HERE/overlay" \\
  --manifest "$HERE/manifest.toml" \\
  --authorized-keys "$KEYS"
EOF
if [ -n "$FW_STAGING" ]; then
  [ -d "$FW_STAGING/lib/firmware" ] || {
    echo "firmware staging has no lib/firmware: $FW_STAGING" >&2; exit 2; }
  FW_STAGING="$(cd "$FW_STAGING" && pwd)"
  cat >>"$HOOK" <<EOF
mkdir -p "\$1/lib/firmware"
cp -a "$FW_STAGING/lib/firmware/." "\$1/lib/firmware/"
EOF
fi
chmod +x "$HOOK"

# Snapshot-pinned mirrors. Check-Valid-Until off: snapshot Release files
# are frozen in the past by design.
MIRROR="deb http://snapshot.debian.org/archive/debian/$SNAPSHOT $SUITE $COMPONENTS_CSV"
SECURITY="deb http://snapshot.debian.org/archive/debian-security/$SNAPSHOT $SUITE-security $COMPONENTS_CSV"

echo "building $SUITE/$ARCH @ snapshot $SNAPSHOT (epoch $SOURCE_DATE_EPOCH)"
mmdebstrap \
  --arch="$ARCH" \
  --variant="$VARIANT" \
  --components="$COMPONENTS_CSV" \
  --include="$PACKAGES_CSV" \
  --aptopt='Acquire::Check-Valid-Until "false"' \
  --customize-hook="$HOOK \$1" \
  "$SUITE" "$OUT/panther-rootfs.tar" "$MIRROR" "$SECURITY"

# ext4 image from the same bootstrap. mmdebstrap writes ext4 directly
# (ownership preserved via unshare); resize to the manifest size and pin
# label/UUID so root=UUID= in the cmdline fragment always matches.
mmdebstrap \
  --arch="$ARCH" \
  --variant="$VARIANT" \
  --components="$COMPONENTS_CSV" \
  --include="$PACKAGES_CSV" \
  --aptopt='Acquire::Check-Valid-Until "false"' \
  --customize-hook="$HOOK \$1" \
  --format=ext4 \
  "$SUITE" "$OUT/panther-rootfs.ext4" "$MIRROR" "$SECURITY"
e2fsck -fy "$OUT/panther-rootfs.ext4" >/dev/null || true
resize2fs "$OUT/panther-rootfs.ext4" "${SIZE_MIB}M"
tune2fs -L "$FS_LABEL" -U "$FS_UUID" "$OUT/panther-rootfs.ext4" >/dev/null

python3 - "$OUT" "$SUITE" "$SNAPSHOT" "$SOURCE_DATE_EPOCH" "$CMDLINE" \
  "$PARTITION_LABEL" <<'PYEOF'
import hashlib, json, sys
from pathlib import Path
out = Path(sys.argv[1])
info = {
    "suite": sys.argv[2],
    "snapshot": sys.argv[3],
    "source_date_epoch": int(sys.argv[4]),
    "cmdline": sys.argv[5],
    "partition_label": sys.argv[6],
    "artifacts": {},
}
for name in ("panther-rootfs.tar", "panther-rootfs.ext4"):
    data = (out / name).read_bytes()
    info["artifacts"][name] = {
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
    }
(out / "build-info.json").write_text(json.dumps(info, indent=2) + "\n")
print(json.dumps(info, indent=2))
PYEOF
echo "done: $OUT/panther-rootfs.ext4 -> designated partition '$PARTITION_LABEL'"
echo "kernel cmdline fragment: $CMDLINE"

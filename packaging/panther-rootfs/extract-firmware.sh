#!/usr/bin/env bash
# Extract panther firmware from Daniel's own vendor image into staging.
#
#   extract-firmware.sh --vendor-dir DIR --staging DIR
#
# --vendor-dir is an unpacked factory image / vendor partition dump that
# Daniel produced from his own device. This script searches it for the
# basenames listed in firmware.toml, copies exactly one match per entry
# into <staging>/lib/firmware/... at the destination the NARF driver
# requests, and records sha256 hashes in <staging>/firmware-hashes.json.
#
# Hard rules, enforced below:
#   * staging must be OUTSIDE any git worktree — blobs are never committed
#   * a required entry with zero or multiple matches fails the run, so a
#     wrong-revision file cannot be picked silently
#   * optional (later-tier) entries may be absent; they are reported
#   * file contents are never printed, only names and hashes
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENDOR="" STAGING=""
while [ $# -gt 0 ]; do
  case "$1" in
    --vendor-dir) VENDOR="$2"; shift 2 ;;
    --staging) STAGING="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$VENDOR" ] && [ -n "$STAGING" ] || {
  echo "usage: $0 --vendor-dir DIR --staging DIR" >&2; exit 2; }
[ -d "$VENDOR" ] || { echo "vendor dir not found: $VENDOR" >&2; exit 2; }

mkdir -p "$STAGING"
STAGING="$(cd "$STAGING" && pwd)"
# Refuse staging inside a git worktree (walk up looking for .git).
probe="$STAGING"
while [ "$probe" != "/" ]; do
  if [ -e "$probe/.git" ]; then
    echo "refusing: staging $STAGING is inside a git worktree ($probe)" >&2
    echo "firmware blobs must never be committed; stage outside the repo" >&2
    exit 2
  fi
  probe="$(dirname "$probe")"
done

python3 "$HERE/validate_manifest.py" "$HERE" >/dev/null

status=0
hashes="$(mktemp)"
trap 'rm -f "$hashes"' EXIT
while IFS="$(printf '\t')" read -r name dest candidates requirement external tier; do
  if [ "$external" != "-" ]; then
    echo "skip $name ($tier): external via $external, not vendor-extracted"
    continue
  fi
  matches=""
  count=0
  old_ifs="$IFS"; IFS=','
  for cand in $candidates; do
    found="$(find "$VENDOR" -type f -name "$cand" | sort)"
    if [ -n "$found" ]; then
      matches="${matches}${found}
"
      count=$((count + $(printf '%s\n' "$found" | wc -l)))
    fi
  done
  IFS="$old_ifs"
  if [ "$count" -eq 0 ]; then
    if [ "$requirement" = "required" ]; then
      echo "MISSING required $name ($tier): none of [$candidates] in $VENDOR" >&2
      status=1
    else
      echo "absent optional $name ($tier): none of [$candidates] found"
    fi
    continue
  fi
  if [ "$count" -gt 1 ]; then
    echo "AMBIGUOUS $name: $count matches, refusing to guess:" >&2
    printf '%s' "$matches" >&2
    status=1
    continue
  fi
  src="$(printf '%s' "$matches" | head -n 1)"
  dst="$STAGING/$dest"
  mkdir -p "$(dirname "$dst")"
  cp "$src" "$dst"
  sha="$(sha256sum "$dst" | cut -d' ' -f1)"
  printf '%s\t%s\t%s\n' "$name" "$dest" "$sha" >>"$hashes"
  echo "extracted $name ($tier) -> $dest sha256=$sha"
done <<EOF
$(python3 "$HERE/validate_manifest.py" --firmware-list "$HERE")
EOF

python3 - "$hashes" "$STAGING/firmware-hashes.json" <<'PYEOF'
import json, sys
entries = {}
for line in open(sys.argv[1]):
    name, dest, sha = line.rstrip("\n").split("\t")
    entries[name] = {"dest": dest, "sha256": sha}
with open(sys.argv[2], "w") as fh:
    json.dump(entries, fh, indent=2)
    fh.write("\n")
print(f"wrote {sys.argv[2]} ({len(entries)} entries)")
PYEOF
exit "$status"

#!/bin/sh
# Validate eth1/mlx4 external connectivity and the gateway-ARP "wrong subnet"
# theory on the narf box.
#
#   Run as root INSIDE the narf boot:   sh /data/data2/narf/validate-eth1.sh
#
# Results are written to /var/log/net-validate.txt (persists on the shared
# nvme0n1p3 rootfs, so it can be read back under Linux) and printed at the end.
#
# What it establishes:
#  - eth0 (rtl8125) is the control: it already reaches the gateway + internet.
#  - Does the gateway 192.168.1.1 answer eth1 with its CURRENT 192.168.3.x
#    source?  (ip neigh FAILED/INCOMPLETE => gateway never replied = network.)
#  - SUBNET-FIX TEST: give eth1 a temporary in-/24 address (192.168.1.x) and
#    retry.  If external then works via eth1, the only problem was addressing
#    (eth1's .3.x is off the gateway's subnet), and mlx4 is fully fine.
#    If the gateway STILL ignores eth1 from an in-subnet source, it points at
#    MAC/port-level filtering rather than the subnet.

OUT=/var/log/net-validate.txt
GW=192.168.1.1          # the LAN gateway (answers eth0 today)
EXT=8.8.8.8             # external target (no DNS dependency)
TMP=192.168.1.231       # candidate in the gateway's /24 for the fix-test

# Always drop the temp address on exit, even on Ctrl-C / error.
cleanup() { ip addr del "$TMP/24" dev eth1 2>/dev/null; }
trap cleanup EXIT INT TERM

run() {
  echo "===== eth1/mlx4 external validation ($(uname -sr)) ====="

  echo; echo "### 1. baseline: link / addr / route / neigh"
  ip -br link; echo; ip -br addr; echo; ip route; echo; ip neigh

  echo; echo "### 2. gateway $GW via eth1 (current 192.168.3.x source)"
  ping -c3 -W2 -I eth1 "$GW"
  echo "-- eth1 neigh for $GW --"
  ip neigh show dev eth1 | grep -F "$GW" || echo "  (no eth1 neigh entry for $GW)"

  echo; echo "### 3. CONTROL: eth0 gateway + external (known-good rtl8125)"
  ping -c3 -W2 -I eth0 "$GW"
  ping -c3 -W2 -I eth0 "$EXT"
  echo "-- eth0 neigh for $GW --"
  ip neigh show dev eth0 | grep -F "$GW" || echo "  (no eth0 neigh entry for $GW)"

  echo; echo "### 4. external $EXT via eth1 (current 192.168.3.x source)"
  ping -c3 -W2 -I eth1 "$EXT"

  echo; echo "### 5. SUBNET-FIX TEST: add in-/24 address to eth1 and retry"
  if arping -D -q -c2 -I eth1 "$TMP" 2>/dev/null; then
    echo "candidate $TMP is free; adding $TMP/24 to eth1"
    if ip addr add "$TMP/24" dev eth1; then
      ip -br addr show dev eth1
      echo "-- gateway $GW via eth1 from in-subnet source $TMP --"
      ping -c3 -W2 -I "$TMP" "$GW"
      echo "-- eth1 neigh for $GW now --"
      ip neigh show dev eth1 | grep -F "$GW" || echo "  (no eth1 neigh entry for $GW)"
      echo "-- external $EXT via eth1 from in-subnet source $TMP --"
      ping -c3 -W2 -I "$TMP" "$EXT"
      echo "removing $TMP/24 from eth1"
      ip addr del "$TMP/24" dev eth1
    else
      echo "could not add $TMP to eth1 (skipping)"
    fi
  else
    echo "candidate $TMP is IN USE, or arping is unavailable; skipping fix-test."
    echo "Edit TMP= in this script to an unused 192.168.1.x and rerun."
  fi

  echo; echo "===== done ====="
}

run >"$OUT" 2>&1
echo "wrote $OUT:"; echo
cat "$OUT"

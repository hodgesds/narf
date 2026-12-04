#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

# Validate eth1/mlx4 gateway ARP and external connectivity on bigminus.
#
#   Run as root INSIDE the narf boot:   sh /data/data2/narf/validate-eth1.sh
#
# Results are written to /var/log/net-validate.txt (persists on the shared
# nvme0n1p3 rootfs, so it can be read back under Linux) and printed at the end.
#
# For a Linux comparison, --arp-only probes from the existing eth1 address
# and prints to stdout without changing addresses or overwriting the NARF log.
# --sockets-only prints the route and TCP/UDP DNS results for both ports.
# --throughput HOST [PORT] measures TCP to a LAN iperf3 server over eth1
# and saves both directions and interface counters to a timestamped log.

OUT=/var/log/net-validate.txt
GW=192.168.1.1          # the LAN gateway (answers eth0 today)
EXT=8.8.8.8             # external target (no DNS dependency)
TMP=192.168.1.231       # candidate in the gateway's /24 for the fix-test

# Observe received gateway ARP on both physical ports during the given command.
# eth0 can see an eth1 broadcast after the switch forwards it. eth1 can see
# the returning unicast. Protocol-specific sockets leave promiscuity disabled.
observe_arp() {
  if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 unavailable; running probe without packet capture"
    "$@"
    return
  fi
  python3 - "$GW" "$@" <<'PY'
import os
import select
import socket
import subprocess
import sys

gateway, *command = sys.argv[1:]
ports = {}
eth1_mac = None
for name in ("eth0", "eth1"):
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
        sock.bind((name, 0x0806))
        ports[sock] = name
        if name == "eth1":
            eth1_mac = sock.getsockname()[4]
    except OSError as err:
        print(f"ARP capture unavailable on {name}: {err}", flush=True)

if not ports:
    os.execvp(command[0], command)

with subprocess.Popen(command) as probe:
    # Drain queued packets once more after the probe consumes its last reply.
    while True:
        finished = probe.poll() is not None
        ready, _, _ = select.select(list(ports), [], [], 0.2)
        for sock in ready:
            frame = sock.recv(2048)
            if len(frame) < 42 or frame[12:22] not in (
                bytes.fromhex("0806 0001 0800 06 04 0001"),
                bytes.fromhex("0806 0001 0800 06 04 0002"),
            ):
                continue
            sender = socket.inet_ntoa(frame[28:32])
            target = socket.inet_ntoa(frame[38:42])
            # Keep eth1's exchange even if the target IP changed in transit.
            if gateway in (sender, target) or eth1_mac in (frame[6:12], frame[:6]):
                op = "request" if frame[21] == 1 else "reply"
                print(f"{ports[sock]} ARP {op} {sender} -> {target}, Ethernet "
                      f"{frame[6:12].hex(':')} -> {frame[:6].hex(':')}, "
                      f"ARP sender {frame[22:28].hex(':')}", flush=True)
        if finished:
            break
sys.exit(probe.returncode)
PY
}

probe_gateway() {
  if [ -z "$1" ]; then
    echo "No global IPv4 address found on eth1; skipping direct ARP"
    return 1
  fi
  echo "-- broadcast ARP via eth1, sender $1, target $GW --"
  observe_arp arping -b -I eth1 -s "$1" -c3 -w4 "$GW"
}

primary_address() {
  ip -4 -o addr show dev eth1 scope global | awk 'NR == 1 {split($4, a, "/"); print a[1]}'
}

probe_sockets() {
  ip -4 route get "$EXT"
  ip -4 route get fibmatch "$EXT"
  for dev in eth0 eth1; do
    ip -4 route get fibmatch "$EXT" oif "$dev"
  done
  if ! command -v python3 >/dev/null 2>&1; then
    echo "python3 unavailable; socket checks skipped"
    return 1
  fi
  python3 - "$EXT" <<'PY'
import os
import socket
import struct
import sys

target = (sys.argv[1], 53)
failed = False
for dev in (None, "eth0", "eth1"):
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        proto = "UDP" if kind == socket.SOCK_DGRAM else "TCP"
        label = f"{proto} {dev or 'unbound'} to {target[0]}:{target[1]}"
        try:
            with socket.socket(socket.AF_INET, kind) as sock:
                sock.settimeout(4)
                if dev:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode() + b"\0")
                sock.connect(target)
                label += f" from {sock.getsockname()[0]}"
                ident = os.urandom(2)
                # One recursive IN NS query for the DNS root.
                query = ident + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + b"\0\0\2\0\1"
                if kind == socket.SOCK_DGRAM:
                    sock.send(query)
                    reply = sock.recv(4096)
                else:
                    sock.sendall(struct.pack("!H", len(query)) + query)
                    with sock.makefile("rb") as stream:
                        size = stream.read(2)
                        if len(size) != 2:
                            raise ValueError("short DNS length")
                        reply = stream.read(int.from_bytes(size, "big"))
                if len(reply) < 12 or reply[:2] != ident or not reply[2] & 0x80:
                    raise ValueError("invalid DNS response")
                print(f"PASS {label} ({len(reply)} bytes, DNS rcode {reply[3] & 15})", flush=True)
        except (OSError, ValueError) as err:
            failed = True
            print(f"FAIL {label}: {err}", flush=True)
sys.exit(failed)
PY
}

probe_throughput() {
  host=$1
  port=${2:-5201}
  src=$(primary_address)
  [ -n "$src" ] || { echo "eth1 needs an IPv4 address"; return 1; }
  command -v iperf3 >/dev/null || { echo "iperf3 is required"; return 1; }
  echo "eth1 TCP throughput to $host port $port from $src on $(uname -sr)"
  ip -4 route get "$host" from "$src" oif eth1 || return 1
  ethtool eth1 2>/dev/null
  result=0
  for streams in 1 4; do
    for direction in send receive; do
      set -- -4 -c "$host" -p "$port" -B "$src" --bind-dev eth1 -P "$streams" -O 2 -t 10 --connect-timeout 4000
      [ "$direction" = receive ] && set -- "$@" -R
      echo "eth1 $direction, $streams TCP stream(s)"
      ip -s link show dev eth1
      iperf3 "$@" || result=1
      ip -s link show dev eth1
    done
  done
  return "$result"
}

if [ "${1-}" = --throughput ]; then
  if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "usage: $0 --throughput LAN_IPV4 [PORT]" >&2
    exit 2
  fi
  log=${THROUGHPUT_LOG:-/var/log/net-throughput-$(date +%Y%m%d-%H%M%S).txt}
  echo "Writing eth1 throughput results to $log"
  probe_throughput "$2" "${3-}" >"$log" 2>&1
  rc=$?
  cat "$log"
  exit "$rc"
fi
if [ "${1-}" = --arp-only ]; then
  probe_gateway "$(primary_address)"
  exit $?
fi
if [ "${1-}" = --sockets-only ]; then
  probe_sockets
  exit $?
fi

added_tmp=no
cleanup() {
  if [ "$added_tmp" = yes ]; then
    ip addr del "$TMP/24" dev eth1 && added_tmp=no
  fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM

run() {
  echo "===== eth1/mlx4 external validation ($(uname -sr)) ====="

  echo; echo "### 1. baseline: link / addr / route / neigh"
  ip -br link; echo; ip -br addr; echo; ip route; echo; ip neigh

  echo; echo "### 2. gateway $GW via eth1 (current 192.168.3.x source)"
  observe_arp ping -c3 -W2 -I eth1 "$GW"
  echo "-- eth1 neigh for $GW --"
  ip neigh show to "$GW" dev eth1
  probe_gateway "$(primary_address)"

  echo; echo "### 3. CONTROL: eth0 gateway + external (known-good rtl8125)"
  ping -c3 -W2 -I eth0 "$GW"
  ping -c3 -W2 -I eth0 "$EXT"
  echo "-- eth0 neigh for $GW --"
  ip neigh show to "$GW" dev eth0

  echo; echo "### 4. external $EXT via eth1 (current 192.168.3.x source)"
  ping -c3 -W2 -I eth1 "$EXT"

  echo; echo "### TCP and UDP DNS round trips with current route metrics"
  probe_sockets

  echo; echo "### 5. Retry with a temporary address in the gateway's /24"
  if arping -D -q -c2 -I eth1 "$TMP" 2>/dev/null; then
    echo "no duplicate reply for $TMP; adding $TMP/24 to eth1"
    if ip addr add "$TMP/24" dev eth1; then
      added_tmp=yes
      ip -br addr show dev eth1
      echo "-- gateway $GW via eth1 from in-subnet source $TMP --"
      observe_arp ping -c3 -W2 -I "$TMP" "$GW"
      echo "-- eth1 neigh for $GW now --"
      ip neigh show to "$GW" dev eth1
      probe_gateway "$TMP"
      echo "-- external $EXT via eth1 from in-subnet source $TMP --"
      ping -c3 -W2 -I "$TMP" "$EXT"
      echo "removing $TMP/24 from eth1"
      cleanup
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

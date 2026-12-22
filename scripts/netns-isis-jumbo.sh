#!/usr/bin/env bash
# IS-IS on a link with a large MTU: `netns-isis.sh` with the link to the peer at
# 9000 (AF_PACKET) or 3000 (AF_XDP). isisd pads its hellos to the MTU, so they are
# long LLC frames (Ethernet type 0x8870), which the FE has to take both ways.
#
# Needs FRR. Run as root, after `cargo build`:  sudo scripts/netns-isis-jumbo.sh [target/debug]
set -euo pipefail
if [[ "${FE_BACKEND:-af-xdp}" == af-packet ]]; then mtu=9000; else mtu=3000; fi
WAN_MTU=$mtu exec "$(dirname "$(realpath "$0")")/netns-isis.sh" "$@"

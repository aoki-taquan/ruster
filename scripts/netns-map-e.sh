#!/usr/bin/env bash
# MAP-E on real Linux: the router is the CE of RFC 7597 Appendix A example 1. It
# NATs the LAN to 192.0.2.18 with PSID 0x34's ports and sends it inside IPv6
# from 2001:db8:12:3400:0:c000:212:34 to the BR, here a Linux ip6tnl in its own
# namespace that routes it on to an IPv4 host.
#
#   lan (192.168.0.10) -- [r-lan | router (CE) | r-wan 2001:db8:ffff:1::2]
#       -- [2001:db8:ffff:1::1 br ip6tnl 2001:db8:ffff::1 | 198.51.100.1] -- net
#
# Run as root, after `cargo build`:  sudo scripts/netns-map-e.sh [target/debug]
# FE_BACKEND=af-packet selects the FE's AF_PACKET backend (af-xdp by default).
set -euo pipefail
backend=${FE_BACKEND:-af-xdp}
bin=$(realpath "${1:-target/debug}")

tag=rsm$$
lan=$tag-lan br=$tag-br net=$tag-net router=$tag-r
work=$(mktemp -d)
pids=()
ce=2001:db8:12:3400:0:c000:212:34

cleanup() {
  for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  for ns in "$lan" "$br" "$net" "$router"; do ip netns del "$ns" 2>/dev/null || true; done
  if [[ "${keep_logs:-}" == 1 ]]; then echo "logs in $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*" >&2
  for log in "$work"/*.log; do echo "== $log"; cat "$log"; done >&2
  exit 1
}
nsx() { ip netns exec "$@"; }

for ns in "$lan" "$br" "$net" "$router"; do ip netns add "$ns"; done
nsx "$router" sysctl -qw net.ipv4.ip_forward=0
for ns in "$lan" "$br" "$net"; do nsx "$ns" ip link set lo up; done

ip link add h0 netns "$lan" type veth peer name r-lan netns "$router"
nsx "$lan" ethtool -K h0 tx off >/dev/null
nsx "$lan" ip link set h0 up
nsx "$lan" ip addr add 192.168.0.10/24 dev h0
nsx "$lan" ip route add default via 192.168.0.1

ip link add b0 netns "$br" type veth peer name r-wan netns "$router"
for dev in r-lan r-wan; do
  nsx "$router" sysctl -qw "net.ipv6.conf.$dev.disable_ipv6=1"
  nsx "$router" ethtool -K "$dev" gro off >/dev/null 2>&1 || true
done
nsx "$router" ip link set r-lan address 02:00:00:00:00:01 up
nsx "$router" ip link set r-wan address 02:00:00:00:00:02 up
# confd --kernel gives the router's kernel its addresses on a TUN; the FE's ports sit
# in a VRF with no addresses, so the kernel leaves their frames to the FE.
nsx "$router" ip link set lo up
nsx "$router" ip link add vrf-ports type vrf table 999
nsx "$router" ip link set vrf-ports up
nsx "$router" ip link set r-lan master vrf-ports
nsx "$router" ip link set r-wan master vrf-ports
nsx "$br" sysctl -qw net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.all.accept_dad=0
nsx "$br" sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
nsx "$br" ethtool -K b0 tx off >/dev/null
nsx "$br" ip link set b0 up
nsx "$br" ip addr add 2001:db8:ffff:1::1/64 dev b0 nodad
# The delegated prefix is routed to the CE.
nsx "$br" ip -6 route add 2001:db8:12:3400::/56 via 2001:db8:ffff:1::2
nsx "$br" ip addr add 2001:db8:ffff::1/128 dev lo
nsx "$br" ip -6 tunnel add mp mode ipip6 local 2001:db8:ffff::1 remote "$ce"
nsx "$br" ip link set mp up
nsx "$br" ip route add 192.0.2.18/32 dev mp

ip link add n0 netns "$net" type veth peer name i0 netns "$br"
nsx "$net" ethtool -K n0 tx off >/dev/null
nsx "$br" ethtool -K i0 tx off >/dev/null
nsx "$net" ip link set n0 up
nsx "$net" ip addr add 198.51.100.10/24 dev n0
nsx "$net" ip route add 192.0.2.0/24 via 198.51.100.1
nsx "$br" ip link set i0 up
nsx "$br" ip addr add 198.51.100.1/24 dev i0

cat > "$work/router.toml" <<'TOML'
[[interface]]
name = "r-lan"
mac = "02:00:00:00:00:01"
ipv4 = "192.168.0.1/24"

[[interface]]
name = "r-wan"
mac = "02:00:00:00:00:02"
ipv6 = ["2001:db8:ffff:1::2/64"]

[map-e]
interface = "map"
inside = "r-lan"
prefix = "2001:db8:12:3400::/56"
rule-ipv6 = "2001:db8::/40"
rule-ipv4 = "192.0.2.0/24"
ea-length = 16
br = "2001:db8:ffff::1"

# One of PSID 0x34's ports, forwarded to the LAN host.
[[map-e.forward]]
protocol = "tcp"
port = 2256
to = "192.168.0.10"
to-port = 2223

[[route]]
prefix = "2001:db8:ffff::/64"
interface = "r-wan"
via = "2001:db8:ffff:1::1"
TOML

run_dir="$work/run"
mkdir -m 0700 "$run_dir"
start() {
  local name=$1; shift
  ip netns exec "$router" "$bin/$name" --run-dir "$run_dir" "$@" >>"$work/$name.log" 2>&1 &
  pids+=("$!")
}
start ruster-fe --backend "$backend" r-lan r-wan
start ruster-ribd
start ruster-neighd
start ruster-confd --kernel "$work/router.toml"

ok=0
for _ in $(seq 1 20); do
  if nsx "$lan" ping -c 1 -W 1 198.51.100.10 >/dev/null 2>&1; then ok=1; break; fi
done
(( ok == 1 )) || fail "the LAN does not reach the IPv4 host through MAP-E"
echo "ok: the LAN pings an IPv4 host through MAP-E"

nsx "$net" python3 -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("198.51.100.10", 8080)); s.listen(1); s.settimeout(10)
c, peer = s.accept(); c.sendall(b"%s %d" % (peer[0].encode(), peer[1])); c.close()
' >/dev/null 2>"$work/server.log" &
pids+=("$!")
for _ in $(seq 1 50); do
  nsx "$net" ss -Hltn "sport = :8080" | grep -q . && break
  sleep 0.1
done
seen=$(nsx "$lan" python3 -c '
import socket
s = socket.create_connection(("198.51.100.10", 8080), timeout=5)
print(s.recv(100).decode())
') || fail "TCP through MAP-E"
read -r address port <<<"$seen"
[[ "$address" == 192.0.2.18 ]] || fail "the IPv4 host saw $address"
# PSID 0x34 with offset 6 and 8 PSID bits: bits 2..9 of the port.
(( ((port >> 2) & 0xff) == 0x34 && (port >> 10) != 0 )) || fail "port $port is not PSID 0x34's"
echo "ok: TCP arrives from 192.0.2.18 port $port, one of PSID 0x34's"

# The router's own IPv4 (from its kernel) goes the same way: NAT turns it into
# 192.0.2.18 and a PSID port, so the BR takes it (RFC 7597 8.1).
nsx "$net" python3 -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("198.51.100.10", 8081)); s.listen(1); s.settimeout(10)
c, peer = s.accept(); c.sendall(b"%s %d" % (peer[0].encode(), peer[1])); c.close()
' >/dev/null 2>"$work/server2.log" &
pids+=("$!")
for _ in $(seq 1 50); do
  nsx "$net" ss -Hltn "sport = :8081" | grep -q . && break
  sleep 0.1
done
seen=$(nsx "$router" python3 -c '
import socket
s = socket.create_connection(("198.51.100.10", 8081), timeout=5)
print(s.recv(100).decode())
') || fail "the router's own TCP through MAP-E"
read -r address port <<<"$seen"
[[ "$address" == 192.0.2.18 ]] || fail "the IPv4 host saw the router as $address"
(( ((port >> 2) & 0xff) == 0x34 && (port >> 10) != 0 )) || fail "the router's port $port is not PSID 0x34's"
echo "ok: the router's own TCP arrives from 192.0.2.18 port $port, one of PSID 0x34's"

# Port forwarding: the IPv4 host reaches the LAN host at one of the CE's ports.
nsx "$lan" python3 -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("192.168.0.10", 2223)); s.listen(4); s.settimeout(15)
c, peer = s.accept()
mss = c.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
c.sendall(b"%s %d\n" % (peer[0].encode(), mss)); c.close()
' >/dev/null 2>"$work/forward-server.log" &
pids+=("$!")
for _ in $(seq 1 50); do
  nsx "$lan" ss -Hlnt "sport = :2223" | grep -q . && break
  sleep 0.1
done
# Without TCP timestamps, so that a socket's segment size is the MSS itself.
nsx "$lan" sysctl -qw net.ipv4.tcp_timestamps=0
nsx "$net" sysctl -qw net.ipv4.tcp_timestamps=0
seen=$(nsx "$net" python3 -c '
import socket
s = socket.create_connection(("192.0.2.18", 2256), timeout=5)
print(s.recv(100).decode().strip(), s.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG))
') || fail "TCP to the forwarded port through MAP-E"
read -r address there here <<<"$seen"
[[ "$address" == 198.51.100.10 ]] || fail "the LAN host saw $address through the forwarded port"
echo "ok: the IPv4 host reaches the LAN host at the CE's forwarded port"
# Both hosts are on links of 1500 and would agree on 1460: the router lowers the
# MSS to what the tunnel carries (1460 - 40), both ways.
[[ "$there" == 1420 ]] || fail "the LAN host got an MSS of $there, not 1420"
[[ "$here" == 1420 ]] || fail "the IPv4 host got an MSS of $here, not 1420"
echo "ok: the MSS of TCP through the tunnel is lowered to 1420 both ways"

echo "PASS ($backend)"

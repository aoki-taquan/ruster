#!/usr/bin/env bash
# NAPT and the firewall on real Linux. The router translates the LAN to its WAN
# address; its firewall lets ICMP and TCP from the LAN out (and their replies in),
# and drops the rest, such as UDP. Two TCP ports and a UDP port of the WAN address
# are forwarded to the LAN host; the firewall lets in one TCP port, the other from
# one outside address only, and the UDP port.
#
#   lan (192.0.2.10) -- [r-lan | router | r-wan 198.51.100.1] -- wan (198.51.100.10)
#
# The WAN host has a route back to the LAN; NAT, not routing, keeps it out.
# Run as root, after `cargo build`:  sudo scripts/netns-nat.sh [target/debug]
# FE_BACKEND=af-packet selects the FE's AF_PACKET backend (af-xdp by default).
set -euo pipefail
backend=${FE_BACKEND:-af-xdp}
bin=$(realpath "${1:-target/debug}")

tag=rsn$$
lan=$tag-lan wan=$tag-wan router=$tag-r
work=$(mktemp -d)
pids=()

cleanup() {
  for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  for ns in "$lan" "$wan" "$router"; do ip netns del "$ns" 2>/dev/null || true; done
  if [[ "${keep_logs:-}" == 1 ]]; then echo "logs in $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*" >&2
  for log in "$work"/*.log; do echo "== $log"; cat "$log"; done >&2
  exit 1
}
nsx() { ip netns exec "$@"; }
# Waits until something in namespace $1 listens on $2 port $3 (ss -ltn or -lun).
listening() {
  for _ in $(seq 1 50); do
    nsx "$1" ss -Hln"$2" "sport = :$3" | grep -q . && return 0
    sleep 0.1
  done
  fail "nothing listens on $3 in $1"
}

for ns in "$lan" "$wan" "$router"; do ip netns add "$ns"; done
link() { # host-ns router-dev router-mac host-ip/len gateway
  ip link add h0 netns "$1" type veth peer name "$2" netns "$router"
  nsx "$router" sysctl -qw "net.ipv6.conf.$2.disable_ipv6=1"
  nsx "$router" ethtool -K "$2" gro off >/dev/null 2>&1 || true
  nsx "$router" ip link set "$2" address "$3" up
  nsx "$1" ethtool -K h0 tx off >/dev/null
  nsx "$1" ip link set h0 up
  nsx "$1" ip link set lo up
  nsx "$1" ip addr add "$4" dev h0
  nsx "$1" ip route add "$5" via "${4%.*}.1"
}
nsx "$router" sysctl -qw net.ipv4.ip_forward=0
link "$lan" r-lan 02:00:00:00:00:01 192.0.2.10/24 default
link "$wan" r-wan 02:00:00:00:00:02 198.51.100.10/24 192.0.2.0/24
# The ports sit in a VRF with no addresses; the router's kernel has its addresses
# on the TUN device confd makes.
nsx "$router" ip link set lo up
nsx "$router" ip link add vrf-ports type vrf table 999
nsx "$router" ip link set vrf-ports up
nsx "$router" ip link set r-lan master vrf-ports
nsx "$router" ip link set r-wan master vrf-ports

cat > "$work/router.toml" <<'TOML'
[[interface]]
name = "r-lan"
mac = "02:00:00:00:00:01"
ipv4 = "192.0.2.1/24"

[[interface]]
name = "r-wan"
mac = "02:00:00:00:00:02"
ipv4 = "198.51.100.1/24"

[nat]
inside = "r-lan"
outside = "r-wan"
ports = "20000-20999"

[[nat.forward]]
protocol = "tcp"
port = 8443
to = "192.0.2.10"
to-port = 2223

# The firewall lets only one outside address in to this one.
[[nat.forward]]
protocol = "tcp"
port = 8444
to = "192.0.2.10"
to-port = 2222

[[nat.forward]]
protocol = "udp"
port = 5353
to = "192.0.2.10"

# The forwarded ports, by the host's address and port.
[[firewall]]
action = "accept"
protocol = "tcp"
ingress = "r-wan"
destination = "192.0.2.10/32"
destination-ports = "2223"

[[firewall]]
action = "accept"
protocol = "udp"
ingress = "r-wan"
destination = "192.0.2.10/32"
destination-ports = "5353"

[[firewall]]
action = "accept"
protocol = "tcp"
ingress = "r-wan"
source = "198.51.100.99/32"
destination = "192.0.2.10/32"
destination-ports = "2222"

[[firewall]]
action = "accept"
protocol = "icmp"
ingress = "r-lan"

[[firewall]]
action = "accept"
protocol = "tcp"
ingress = "r-lan"

# The router's own pings and TCP, as a LAN host's.
[[firewall]]
action = "accept"
protocol = "icmp"
ingress = "rt-default"

[[firewall]]
action = "accept"
protocol = "tcp"
ingress = "rt-default"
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
(( ok == 1 )) || fail "the LAN does not reach the WAN host"
echo "ok: the LAN pings the WAN host"

# The router itself reaches a host on the WAN's subnet through NAT, as a LAN host
# does (from its inside address), with fragments too.
for size in 56 3000; do
  nsx "$router" ping -c 1 -W 2 -s "$size" 198.51.100.10 >/dev/null 2>&1 ||
    fail "the router pings the WAN host ($size bytes)"
done
echo "ok: the router pings the WAN host, fragmented too"

# The WAN host sees the router's address and a port of the range.
nsx "$wan" python3 -c '
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("198.51.100.10", 8080)); s.listen(1); s.settimeout(10)
c, peer = s.accept(); c.sendall(b"%s %d\n" % (peer[0].encode(), peer[1])); c.close()
' >"$work/peer.txt" 2>"$work/server.log" &
pids+=("$!")
listening "$wan" t 8080
seen=$(nsx "$lan" python3 -c '
import socket
s = socket.create_connection(("198.51.100.10", 8080), timeout=5)
print(s.recv(100).decode().strip())
') || fail "TCP from the LAN"
read -r address port <<<"$seen"
[[ "$address" == 198.51.100.1 ]] || fail "the WAN host saw $address"
(( port >= 20000 && port <= 20999 )) || fail "the WAN host saw port $port"
echo "ok: TCP from the LAN arrives from $address port $port"

# The router itself, too, is translated to its address and a port of the range.
nsx "$wan" python3 -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("198.51.100.10", 8081)); s.listen(1); s.settimeout(10)
c, peer = s.accept(); c.sendall(b"%s %d\n" % (peer[0].encode(), peer[1])); c.close()
' >"$work/peer-router.txt" 2>"$work/server-router.log" &
pids+=("$!")
listening "$wan" t 8081
seen=$(nsx "$router" python3 -c '
import socket
s = socket.create_connection(("198.51.100.10", 8081), timeout=5)
print(s.recv(100).decode().strip())
') || fail "TCP from the router"
read -r address port <<<"$seen"
[[ "$address" == 198.51.100.1 ]] || fail "the WAN host saw the router as $address"
(( port >= 20000 && port <= 20999 )) || fail "the WAN host saw the router's port $port"
echo "ok: TCP from the router arrives from $address port $port"

if nsx "$wan" ping -c 2 -i 0.2 -W 1 192.0.2.10 >/dev/null 2>&1; then
  fail "the WAN host pings into the LAN"
fi
# A listener in the LAN, so a refused connection means the firewall.
nsx "$lan" python3 -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("192.0.2.10", 2222)); s.listen(4); s.settimeout(60)
while True: s.accept()[0].close()
' >/dev/null 2>"$work/lan-server.log" &
pids+=("$!")
listening "$lan" t 2222
nsx "$lan" timeout 2 bash -c 'exec 3<>/dev/tcp/192.0.2.10/2222' || fail "the LAN listener"
if nsx "$wan" timeout 2 bash -c 'exec 3<>/dev/tcp/192.0.2.10/2222' 2>/dev/null; then
  fail "the WAN host opens TCP into the LAN"
fi
echo "ok: the WAN host cannot reach into the LAN"

# No rule accepts UDP: the firewall drops it, though NAT would translate it.
nsx "$wan" python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("198.51.100.10", 9999))
s.settimeout(3)
try:
    s.recvfrom(100); print("got")
except socket.timeout:
    print("none")
' >"$work/udp.txt" 2>"$work/udp-server.log" &
udp_server=$!
pids+=("$udp_server")
listening "$wan" u 9999
for _ in 1 2 3; do
  nsx "$lan" python3 -c '
import socket
socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("198.51.100.10", 9999))'
done
wait "$udp_server" || true
[[ "$(cat "$work/udp.txt")" == none ]] || fail "UDP from the LAN passed the firewall"
echo "ok: the firewall drops LAN UDP, which no rule accepts"

# The drops are counted: by reason, and in the firewall's own counts.
counted=""
for _ in $(seq 1 5); do
  show=$(nsx "$router" "$bin/ruster" --run-dir "$run_dir" show 2>/dev/null || true)
  counted=$(grep -E "^drop FIREWALL_DEFAULT_DENIED [1-9]" <<<"$show" || true)
  [[ -n "$counted" ]] && break
  sleep 1
done
[[ -n "$counted" ]] || fail "ruster show has no count of what the firewall dropped: $show"
grep -qE "^firewall denied-default [1-9]" <<<"$show" || fail "ruster show has no firewall counts: $show"
grep -qE "^firewall allowed-new [1-9]" <<<"$show" || fail "the firewall counted nothing it let through: $show"
echo "ok: ruster show counts what the firewall dropped: $counted"

# What NAT holds is counted, and `ruster diff` says what a file does to it:
# nothing for a file that keeps the mappings, and why for one that ends them.
ruster() { nsx "$router" "$bin/ruster" --run-dir "$run_dir" "$@"; }
held=""
for _ in $(seq 1 5); do
  held=$(ruster show 2>/dev/null | grep -E "^nat (tcp|icmp)-mappings [1-9]" || true)
  [[ -n "$held" ]] && break
  sleep 1
done
[[ -n "$held" ]] || fail "ruster show does not count NAT's mappings: $(ruster show 2>&1 | grep '^nat ')"
sed 's/^ports = "20000-20999"/ports = "21000-21999"/' "$work/router.toml" >"$work/other-ports.toml"
out=$(ruster diff "$work/other-ports.toml" 2>&1) || fail "ruster diff: $out"
grep -qE '^NAT: the TCP mappings end \(at most [0-9]+\): the port range changes' <<<"$out" \
  || fail "ruster diff does not say that the NAT mappings end: $out"
out=$(ruster diff "$work/router.toml" 2>&1) || fail "ruster diff: $out"
grep -q '^NAT' <<<"$out" && fail "ruster diff of the file in use says NAT changes: $out"
echo "ok: ruster diff says which NAT mappings a file ends: $(tr '\n' ' ' <<<"$held")"

# Port forwarding: the WAN host reaches the LAN host's port 2223 at the router's
# port 8443, and the LAN host sees who it is.
nsx "$lan" python3 -c '
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("192.0.2.10", 2223)); s.listen(4); s.settimeout(15)
while True:
    c, peer = s.accept(); c.sendall(b"%s\n" % peer[0].encode()); c.close()
' >/dev/null 2>"$work/forward-server.log" &
pids+=("$!")
listening "$lan" t 2223
ask='
import socket, sys
s = socket.create_connection(("198.51.100.1", int(sys.argv[1])), timeout=3)
print(s.recv(100).decode().strip())'
seen=$(nsx "$wan" python3 -c "$ask" 8443) || fail "TCP to the forwarded port"
[[ "$seen" == 198.51.100.10 ]] || fail "the LAN host saw $seen through the forwarded port"
echo "ok: the WAN host reaches the LAN host through the forwarded TCP port"
# The LAN host reaches it at the router's WAN address too (hairpin).
seen=$(nsx "$lan" python3 -c "$ask" 8443) || fail "TCP from the LAN to the forwarded port"
[[ "$seen" == 198.51.100.1 ]] || fail "the LAN host saw itself as $seen"
echo "ok: the LAN reaches the forwarded port at the WAN address"
# A forwarded port still needs the firewall's leave. Port 8444 is forwarded, and a
# rule lets one outside address in: from it the connection opens, from the WAN
# host's own address the SYN is dropped.
nsx "$wan" ip addr add 198.51.100.99/24 dev h0
try='
import socket, sys
try:
    socket.create_connection(("198.51.100.1", 8444), timeout=2, source_address=(sys.argv[1], 0))
    print("open")
except socket.timeout:
    print("dropped")
except OSError:
    print("refused")'
seen=$(nsx "$wan" python3 -c "$try" 198.51.100.99)
[[ "$seen" == open ]] || fail "TCP to the second forwarded port from the address a rule accepts: $seen"
seen=$(nsx "$wan" python3 -c "$try" 198.51.100.10)
[[ "$seen" == dropped ]] || fail "TCP to the second forwarded port from an address no rule accepts: $seen"
echo "ok: the firewall still judges a forwarded port"

nsx "$lan" python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("192.0.2.10", 5353))
s.settimeout(15)
while True:
    data, peer = s.recvfrom(100); s.sendto(peer[0].encode(), peer)
' >/dev/null 2>"$work/forward-udp.log" &
pids+=("$!")
listening "$lan" u 5353
seen=$(nsx "$wan" python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
for _ in range(3):
    s.sendto(b"x", ("198.51.100.1", 5353))
    try:
        data, peer = s.recvfrom(100); break
    except socket.timeout:
        pass
print(data.decode(), peer[0], peer[1])') || fail "UDP to the forwarded port"
[[ "$seen" == "198.51.100.10 198.51.100.1 5353" ]] || fail "UDP through the forwarded port: $seen"
echo "ok: UDP to the forwarded port is answered from it"

echo "PASS ($backend)"

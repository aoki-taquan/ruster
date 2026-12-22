#!/usr/bin/env bash
# Jumbo frames on real Linux: two hosts on links with a large MTU and one on a link
# of 1500, each in its own network namespace, with the router between them.
#
#   host-a (192.0.2.10, large MTU) -- [ra | router | rc] -- host-c (203.0.113.10, large MTU)
#                                          | rb
#                                     host-b (198.51.100.10, MTU 1500)
#
# The large MTU is 9000 with AF_PACKET and 3000 with AF_XDP (one UMEM frame carries
# up to 3826, and a veth pair takes an XDP program up to about 3500).
#
# Run as root, after `cargo build`:  sudo scripts/netns-jumbo.sh [target/debug]
# FE_BACKEND=af-packet selects the FE's AF_PACKET backend (af-xdp by default).
set -euo pipefail
backend=${FE_BACKEND:-af-xdp}
workers=1
fe_extra=${FE_EXTRA:-}
if [[ "$backend" == af-packet ]]; then mtu=9000; else mtu=3000; fi

bin=$(realpath "${1:-target/debug}")
for name in ruster-fe ruster-ribd ruster-neighd ruster-confd ruster; do
  [[ -x "$bin/$name" ]] || { echo "missing $bin/$name (run cargo build)" >&2; exit 2; }
done

tag=rst$$
host_a=$tag-a host_b=$tag-b host_c=$tag-c router=$tag-r
work=$(mktemp -d)
pids=()

cleanup() {
  for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null || true; done
  wait 2>/dev/null || true
  for ns in "$host_a" "$host_b" "$host_c" "$router"; do ip netns del "$ns" 2>/dev/null || true; done
  if [[ "${keep_logs:-}" == 1 ]]; then echo "logs in $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

for ns in "$host_a" "$host_b" "$host_c" "$router"; do ip netns add "$ns"; done
nsx() { ip netns exec "$@"; }

ip link add a0 netns "$host_a" type veth peer name ra netns "$router"
ip link add b0 netns "$host_b" type veth peer name rb netns "$router"
ip link add c0 netns "$host_c" type veth peer name rc netns "$router"
nsx "$router" sysctl -qw net.ipv4.ip_forward=0
for dev in ra rb rc; do
  nsx "$router" sysctl -qw "net.ipv6.conf.$dev.disable_ipv6=1"
  nsx "$router" ethtool -K "$dev" gro off >/dev/null 2>&1 || true
done
# The devices' MTU is the operator's to set, before the FE starts: both ends.
nsx "$router" ip link set ra mtu "$mtu"
nsx "$router" ip link set rc mtu "$mtu"
nsx "$host_a" ip link set a0 mtu "$mtu"
nsx "$host_c" ip link set c0 mtu "$mtu"
nsx "$router" ip link set ra address 02:00:00:00:00:01 up
nsx "$router" ip link set rb address 02:00:00:00:00:02 up
nsx "$router" ip link set rc address 02:00:00:00:00:03 up
nsx "$router" ip link set lo up
nsx "$router" ip link add vrf-ports type vrf table 999
nsx "$router" ip link set vrf-ports up
for dev in ra rb rc; do nsx "$router" ip link set "$dev" master vrf-ports; done

host() { # namespace device address/len gateway address6/len gateway6
  nsx "$1" ethtool -K "$2" tx off >/dev/null
  nsx "$1" sysctl -qw net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.all.accept_dad=0
  nsx "$1" ip link set "$2" up
  nsx "$1" ip addr add "$3" dev "$2"
  nsx "$1" ip route add default via "$4"
  nsx "$1" ip addr add "$5" dev "$2" nodad
  nsx "$1" ip -6 route add default via "$6" dev "$2"
}
host "$host_a" a0 192.0.2.10/24 192.0.2.1 2001:db8:1::10/64 fe80::ff:fe00:1
host "$host_b" b0 198.51.100.10/24 198.51.100.1 2001:db8:2::10/64 fe80::ff:fe00:2
host "$host_c" c0 203.0.113.10/24 203.0.113.1 2001:db8:3::10/64 fe80::ff:fe00:3

config() { # the MTU of ra
  cat <<TOML
[[interface]]
name = "ra"
mac = "02:00:00:00:00:01"
mtu = $1
ipv4 = "192.0.2.1/24"
ipv6 = ["2001:db8:1::1/64"]

[[interface]]
name = "rb"
mac = "02:00:00:00:00:02"
ipv4 = "198.51.100.1/24"
ipv6 = ["2001:db8:2::1/64"]

[[interface]]
name = "rc"
mac = "02:00:00:00:00:03"
mtu = $mtu
ipv4 = "203.0.113.1/24"
ipv6 = ["2001:db8:3::1/64"]
TOML
}
config "$mtu" >"$work/router.toml"

run_dir="$work/run"
mkdir -m 0700 "$run_dir"
declare -A pid_of
start() {
  local name=$1; shift
  # Not through nsx: a function would run in a subshell, and $! would not be the process.
  ip netns exec "$router" "$bin/$name" --run-dir "$run_dir" "$@" >>"$work/$name.log" 2>&1 &
  pids+=("$!")
  pid_of[$name]=$!
}
args_of() {
  case $1 in
    ruster-fe) echo "--backend $backend --workers $workers $fe_extra ra rb rc" ;;
    ruster-confd) echo "--kernel $work/router.toml" ;;
    ruster-ribd) echo "confd:1 routed:20" ;;
    *) echo "" ;;
  esac
}
start_named() { local name=$1; # shellcheck disable=SC2046
  start "$name" $(args_of "$name"); }
stop_named() { kill -9 "${pid_of[$1]}"; wait "${pid_of[$1]}" 2>/dev/null || true; }

fail() {
  echo "FAIL: $*" >&2
  for log in "$work"/*.log; do echo "== $log"; cat "$log"; done >&2
  exit 1
}
ping_ok() { nsx "$1" ping -c 1 -W 1 "$2" >/dev/null 2>&1; }
all_running() {
  local name
  for name in "${!pid_of[@]}"; do kill -0 "${pid_of[$name]}" 2>/dev/null || return 1; done
}

for name in ruster-fe ruster-ribd ruster-neighd ruster-confd; do start_named "$name"; done
for _ in $(seq 1 20); do
  ping_ok "$host_a" 203.0.113.10 && ping_ok "$host_a" 198.51.100.10 \
    && ping_ok "$host_a" 2001:db8:3::10 && break
done
ping_ok "$host_a" 203.0.113.10 || fail "nothing crosses the router"
all_running || fail "a router process exited"

# A packet as large as the links carry crosses whole, with don't-fragment set:
# IPv4 (20 + 8 bytes of headers) and IPv6 (40 + 8).
nsx "$host_a" ping -c 2 -i 0.2 -W 1 -M do -s $((mtu - 28)) 203.0.113.10 >/dev/null \
  || fail "an IPv4 packet of $mtu bytes does not cross"
nsx "$host_c" ping -c 2 -i 0.2 -W 1 -M do -s $((mtu - 28)) 192.0.2.10 >/dev/null \
  || fail "an IPv4 packet of $mtu bytes does not cross back"
nsx "$host_a" ping -6 -c 2 -i 0.2 -W 1 -M do -s $((mtu - 48)) 2001:db8:3::10 >/dev/null \
  || fail "an IPv6 packet of $mtu bytes does not cross"
echo "ok: packets of $mtu bytes cross between the two large links (IPv4 and IPv6)"

# Toward the link of 1500: the router says so, and cuts what may be cut.
out=$(nsx "$host_a" ping -c 1 -W 1 -M do -s 2000 198.51.100.10 2>&1 || true)
grep -qi "frag needed.*mtu = 1500\|message too long.*mtu=1500" <<<"$out" \
  || fail "no Fragmentation Needed with MTU 1500: $out"
nsx "$host_a" ip route flush cache
nsx "$host_a" ping -c 2 -i 0.2 -W 1 -M dont -s 2000 198.51.100.10 >/dev/null \
  || fail "a packet of 2028 bytes is not fragmented toward the link of 1500"
out=$(nsx "$host_a" ping -6 -c 1 -W 1 -M do -s 2000 2001:db8:2::10 2>&1 || true)
grep -qi "packet too big.*mtu=1500\|message too long.*mtu=1500\|mtu: 1500" <<<"$out" \
  || fail "no Packet Too Big with MTU 1500: $out"
echo "ok: toward the link of 1500 the router answers with its MTU and fragments IPv4"

# The router itself takes and answers packets as large as the link.
nsx "$host_a" ping -c 2 -i 0.2 -W 1 -M do -s $((mtu - 28)) 192.0.2.1 >/dev/null \
  || fail "the router does not answer a ping of $mtu bytes"
nsx "$host_a" ping -6 -c 2 -i 0.2 -W 1 -M do -s $((mtu - 48)) 2001:db8:1::1 >/dev/null \
  || fail "the router does not answer an IPv6 ping of $mtu bytes"
echo "ok: the router's kernel answers pings of $mtu bytes"

# An MTU the device does not carry is refused, and the configuration stays.
ruster() { nsx "$router" "$bin/ruster" --run-dir "$run_dir" "$@"; }
config $((mtu + 1)) >"$work/too-large.toml"
out=$(ruster apply "$work/too-large.toml" 2>&1) && fail "an MTU above the device's was taken: $out"
grep -q "carries" <<<"$out" || fail "the refusal does not say what the port carries: $out"
nsx "$host_a" ping -c 2 -i 0.2 -W 1 -M do -s $((mtu - 28)) 203.0.113.10 >/dev/null \
  || fail "the refused configuration changed forwarding"
all_running || fail "a router process exited"
echo "ok: an MTU above the device's is refused: $(grep -m1 carries <<<"$out")"

echo "PASS ($backend)"

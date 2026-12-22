#!/usr/bin/env bash
# BGP in a VRF through FRR: the router speaks BGP in the default VRF and, apart
# from it, in the VRF red (`[[bgp.vrf]]`). red uses the default VRF's addresses
# over again: both WAN ports are 198.51.100.1, and both neighbors are
# 198.51.100.10 and announce 203.0.113.0/24. Each VRF gets its own neighbor's
# route and announces its own LAN: the LAN host reaches only the default
# neighbor's 203.0.113.10, the red LAN host only the red neighbor's 203.0.113.20.
# Withdrawing red's prefix, and taking BGP out of red, leaves the default VRF's
# route alone. No internet is needed.
#
#   lan  (192.0.2.10) -- [r-lan  | default | r-wan  198.51.100.1] -- peer  (198.51.100.10,
#                                                                    AS 65002, 203.0.113.10)
#   rlan (10.9.0.10)  -- [r-rlan | red     | r-rwan 198.51.100.1] -- rpeer (198.51.100.10,
#                                                                    AS 65020, 203.0.113.20)
#
# Needs FRR (apt-get install frr; the distribution's frr service is not used); each
# FRR instance runs in its own mount namespace, as in netns-bgp.sh. Run as root,
# after `cargo build`:
#   sudo scripts/netns-bgp-vrf.sh [target/debug]
# FE_BACKEND=af-packet selects the FE's AF_PACKET backend (af-xdp by default).
set -euo pipefail
backend=${FE_BACKEND:-af-xdp}
bin=$(realpath "${1:-target/debug}")

tag=rsv$$
lan=$tag-lan peer=$tag-peer rlan=$tag-rlan rpeer=$tag-rpeer router=$tag-r
work=$(mktemp -d)
chmod 0755 "$work"
pids=()

cleanup() {
  for pid in ${pids[@]+"${pids[@]}"}; do kill "$pid" 2>/dev/null || true; done
  for side in router peer rpeer; do
    for pid in $(cat "$work/$side"/run/*.pid 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
  done
  wait 2>/dev/null || true
  for ns in "$lan" "$peer" "$rlan" "$rpeer" "$router"; do ip netns del "$ns" 2>/dev/null || true; done
  if [[ "${keep_logs:-}" == 1 ]]; then echo "logs in $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*" >&2
  for log in "$work"/*.log "$work"/*/log/*.log; do
    [[ -e "$log" ]] && { echo "== $log"; tail -n 40 "$log"; }
  done >&2
  exit 1
}
nsx() { ip netns exec "$@"; }
[[ -x /usr/lib/frr/bgpd ]] || fail "FRR is not installed"

# Runs a command in namespace $1 with FRR instance $2's directories.
frr() {
  local ns=$1 side=$2; shift 2
  nsx "$ns" unshare -m sh -c "mount --bind '$work/$side/etc' /etc/frr &&
    mount --bind '$work/$side/run' /run/frr && mount --bind '$work/$side/log' /var/log/frr &&
    exec \"\$@\"" sh "$@"
}
frr_start() { # ns side [zebra options]
  local ns=$1 side=$2; shift 2
  frr "$ns" "$side" /usr/lib/frr/mgmtd -d --log file:/var/log/frr/mgmtd.log >/dev/null 2>&1
  frr "$ns" "$side" /usr/lib/frr/zebra -d "$@" --log file:/var/log/frr/zebra.log >/dev/null 2>&1
  frr "$ns" "$side" /usr/lib/frr/bgpd -d --log file:/var/log/frr/bgpd.log >/dev/null 2>&1
}
for side in router peer rpeer; do
  mkdir -p "$work/$side/etc" "$work/$side/run" "$work/$side/log"
  chown -R frr:frr "$work/$side"
done

for ns in "$lan" "$peer" "$rlan" "$rpeer" "$router"; do ip netns add "$ns"; done
link() { # host-ns router-dev router-mac host-ip/len
  ip link add h0 netns "$1" type veth peer name "$2" netns "$router"
  nsx "$router" sysctl -qw "net.ipv6.conf.$2.disable_ipv6=1"
  nsx "$router" ethtool -K "$2" gro off >/dev/null 2>&1 || true
  nsx "$router" ip link set "$2" address "$3" up
  nsx "$1" ethtool -K h0 tx off >/dev/null
  nsx "$1" ip link set h0 up
  nsx "$1" ip link set lo up
  nsx "$1" ip addr add "$4" dev h0
}
nsx "$router" sysctl -qw net.ipv4.ip_forward=0
link "$lan" r-lan 02:00:00:00:00:01 192.0.2.10/24
link "$peer" r-wan 02:00:00:00:00:02 198.51.100.10/24
link "$rlan" r-rlan 02:00:00:00:00:03 10.9.0.10/24
link "$rpeer" r-rwan 02:00:00:00:00:04 198.51.100.10/24
nsx "$lan" ip route add default via 192.0.2.1
nsx "$rlan" ip route add default via 10.9.0.1
# What each neighbor announces: the same prefix, another host in it.
far() { # ns address
  nsx "$1" ip link add far0 type dummy
  nsx "$1" ip link set far0 up
  nsx "$1" ip addr add "$2/24" dev far0
}
far "$peer" 203.0.113.10
far "$rpeer" 203.0.113.20
nsx "$router" ip link set lo up
nsx "$router" ip link add vrf-ports type vrf table 999
nsx "$router" ip link set vrf-ports up
for port in r-lan r-wan r-rlan r-rwan; do nsx "$router" ip link set "$port" master vrf-ports; done

neighbor_conf() { # side as
  cat >"$work/$1/etc/frr.conf" <<CONF
route-map all permit 10
exit
router bgp $2
 bgp router-id 198.51.100.10
 no bgp default ipv4-unicast
 neighbor 198.51.100.1 remote-as external
 neighbor 198.51.100.1 timers connect 1
 address-family ipv4 unicast
  network 203.0.113.0/24
  neighbor 198.51.100.1 activate
  neighbor 198.51.100.1 route-map all in
  neighbor 198.51.100.1 route-map all out
 exit-address-family
exit
CONF
}
neighbor_conf peer 65002
neighbor_conf rpeer 65020
touch "$work/peer/etc/vtysh.conf" "$work/rpeer/etc/vtysh.conf" "$work/router/etc/vtysh.conf"
chown frr:frr "$work"/*/etc/*
frr_start "$peer" peer
frr "$peer" peer vtysh -b >"$work/peer-boot.log" 2>&1 || fail "the peer's FRR does not take its configuration"
frr_start "$rpeer" rpeer
frr "$rpeer" rpeer vtysh -b >"$work/rpeer-boot.log" 2>&1 || fail "the red peer's FRR does not take its configuration"

cat >"$work/router.toml" <<'TOML'
[[interface]]
name = "r-lan"
mac = "02:00:00:00:00:01"
ipv4 = "192.0.2.1/24"

[[interface]]
name = "r-wan"
mac = "02:00:00:00:00:02"
ipv4 = "198.51.100.1/24"

[[interface]]
name = "r-rlan"
mac = "02:00:00:00:00:03"
ipv4 = "10.9.0.1/24"
vrf = "red"

[[interface]]
name = "r-rwan"
mac = "02:00:00:00:00:04"
ipv4 = "198.51.100.1/24"
vrf = "red"

[bgp]
as = 65001
networks = ["192.0.2.0/24"]
include = "WORK/include.conf"

[[bgp.neighbor]]
address = "198.51.100.10"
remote-as = 65002

[[bgp.vrf]]
name = "red"
as = 65010
networks = ["10.9.0.0/24"]

[[bgp.vrf.neighbor]]
address = "198.51.100.10"
remote-as = 65020
TOML
sed -i "s|WORK|$work|" "$work/router.toml"
# The operator's own FRR settings: quicker sessions for the test. The VRF is
# named by its device in the kernel.
cat >"$work/include.conf" <<'CONF'
router bgp 65001
 neighbor 198.51.100.10 timers connect 1
exit
router bgp 65010 vrf vrf-red
 neighbor 198.51.100.10 timers connect 1
exit
CONF
cat >"$work/reload" <<SH
#!/usr/bin/env bash
exec ip netns exec "$router" unshare -m sh -c "mount --bind '$work/router/etc' /etc/frr &&
  mount --bind '$work/router/run' /run/frr && mount --bind '$work/router/log' /var/log/frr &&
  /usr/lib/frr/frr-reload.py --reload --stdout /etc/frr/frr.conf" >>"$work/reload.log" 2>&1
SH
chmod 0755 "$work/reload"

run_dir="$work/run"
mkdir -m 0700 "$run_dir"
start() {
  local name=$1; shift
  ip netns exec "$router" "$bin/$name" --run-dir "$run_dir" "$@" >>"$work/$name.log" 2>&1 &
  pids+=("$!")
}
start ruster-fe --backend "$backend" r-lan r-wan r-rlan r-rwan
start ruster-ribd confd:1 frr:20:65000
start ruster-neighd
start ruster-confd --kernel "$work/router.toml"
for _ in $(seq 1 50); do nsx "$router" ip link show vrf-red >/dev/null 2>&1 && break; sleep 0.1; done
nsx "$router" ip link show vrf-red >/dev/null 2>&1 || fail "confd made no vrf-red device"
frr_start "$router" router -M dplane_fpm_nl
frr_owner=$(id -u frr)
start ruster-frr --reload "$work/reload" --fpm-owner "$frr_owner" "$work/router/etc/frr.conf"

ruster() { nsx "$router" "$bin/ruster" --run-dir "$run_dir" "$@"; }
routes() { ruster show 2>/dev/null | grep "^route " || true; }
wait_route() { # pattern, present (1) or gone (0)
  for _ in $(seq 1 300); do
    if routes | grep -q "$1"; then [[ $2 == 1 ]] && return 0; else [[ $2 == 0 ]] && return 0; fi
    sleep 0.1
  done
  return 1
}
bgp_of() { frr "$router" router vtysh -c "show bgp vrf all summary" 2>&1 || true; }
wait_route "^route default 203.0.113.0/24 via 198.51.100.10 dev r-wan" 1 ||
  fail "the FE has no route to 203.0.113.0/24 in the default VRF: $(routes) $(bgp_of)"
wait_route "^route red 203.0.113.0/24 via 198.51.100.10 dev r-rwan" 1 ||
  fail "the FE has no route to 203.0.113.0/24 in red: $(routes) $(bgp_of)"
grep -q "^router bgp 65010 vrf vrf-red" "$work/router/etc/frr.conf" ||
  fail "ruster-frr's file: $(cat "$work/router/etc/frr.conf")"
echo "ok: each VRF's FRR session gives its route to that VRF"
echo "    $(routes | grep '203.0.113.0/24' | tr '\n' ' ')"

reach() { # ns address
  for _ in $(seq 1 20); do nsx "$1" ping -c 1 -W 1 "$2" >/dev/null 2>&1 && return 0; done
  return 1
}
reach "$lan" 203.0.113.10 || fail "the LAN host does not reach the default neighbor's 203.0.113.10"
reach "$rlan" 203.0.113.20 || fail "the red LAN host does not reach the red neighbor's 203.0.113.20"
nsx "$lan" ping -c 1 -W 1 203.0.113.20 >/dev/null 2>&1 && fail "the LAN host reaches red's 203.0.113.20"
nsx "$rlan" ping -c 1 -W 1 203.0.113.10 >/dev/null 2>&1 && fail "the red LAN host reaches the default VRF's 203.0.113.10"
echo "ok: each LAN reaches the host behind its own VRF's neighbor, and not the other's"

learned() { frr "$1" "$2" vtysh -c "show ip route bgp" 2>&1; }
for _ in $(seq 1 50); do
  learned "$rpeer" rpeer | grep -q "10.9.0.0/24 .* via 198.51.100.1" && break
  sleep 0.2
done
learned "$peer" peer | grep -q "192.0.2.0/24 .* via 198.51.100.1" ||
  fail "the default neighbor has no route to the LAN: $(learned "$peer" peer)"
learned "$rpeer" rpeer | grep -q "10.9.0.0/24 .* via 198.51.100.1" ||
  fail "the red neighbor has no route to the red LAN: $(learned "$rpeer" rpeer)"
learned "$peer" peer | grep -q "10.9.0.0/24" && fail "the default neighbor learned red's LAN"
learned "$rpeer" rpeer | grep -q "192.0.2.0/24" && fail "the red neighbor learned the default VRF's LAN"
echo "ok: each neighbor learns only its own VRF's LAN"

# The red neighbor withdraws the prefix: red's route leaves, the default one stays.
frr "$rpeer" rpeer vtysh -c "configure terminal" -c "router bgp 65020" \
  -c "address-family ipv4 unicast" -c "no network 203.0.113.0/24" >/dev/null
wait_route "^route red 203.0.113.0/24" 0 || fail "red's withdrawn route stays: $(routes)"
routes | grep -q "^route default 203.0.113.0/24" || fail "the default VRF's route went too: $(routes)"
frr "$rpeer" rpeer vtysh -c "configure terminal" -c "router bgp 65020" \
  -c "address-family ipv4 unicast" -c "network 203.0.113.0/24" >/dev/null
wait_route "^route red 203.0.113.0/24 via 198.51.100.10 dev r-rwan" 1 ||
  fail "red's route does not come back: $(routes)"
echo "ok: a withdrawal in red takes only red's route"

# ruster-frr starts again: zebra sends every route once more, perhaps before
# confd's part says which VRFs there are. Both VRFs' routes are there afterwards.
kill "${pids[4]}"; wait "${pids[4]}" 2>/dev/null || true
start ruster-frr --reload "$work/reload" --fpm-owner "$frr_owner" "$work/router/etc/frr.conf"
for _ in $(seq 1 200); do
  (( $(grep -c "giving them to ribd" "$work/ruster-frr.log") == 2 )) && break
  sleep 0.1
done
(( $(grep -c "giving them to ribd" "$work/ruster-frr.log") == 2 )) || fail "ruster-frr did not take zebra's routes again"
sleep 2
routes | grep -q "^route red 203.0.113.0/24 via 198.51.100.10 dev r-rwan" ||
  fail "red's route is gone after ruster-frr started again: $(routes)"
routes | grep -q "^route default 203.0.113.0/24" || fail "the default VRF's route is gone: $(routes)"
reach "$rlan" 203.0.113.20 || fail "the red LAN host does not reach 203.0.113.20 after ruster-frr started again"
echo "ok: ruster-frr starts again and has both VRFs' routes again"

# Without BGP in red, its route leaves the FE and the default VRF's goes on.
sed '/^\[\[bgp.vrf\]\]/,$d' "$work/router.toml" >"$work/no-vrf.toml"
sed -i '/^router bgp 65010 vrf vrf-red/,/^exit/d' "$work/include.conf"
out=$(ruster apply "$work/no-vrf.toml" 2>&1) || fail "ruster apply without BGP in red: $out"
wait_route "^route red 203.0.113.0/24" 0 || fail "red's route stays without BGP in red: $(routes)"
routes | grep -q "^route default 203.0.113.0/24" || fail "the default VRF's route went: $(routes)"
reach "$lan" 203.0.113.10 || fail "the LAN host does not reach 203.0.113.10 any more"
echo "ok: taking BGP out of red leaves the default VRF's route"

for name in ruster-fe ruster-ribd ruster-neighd ruster-confd ruster-frr; do
  pgrep -f "$bin/$name --run-dir $run_dir" >/dev/null || fail "$name exited"
done
echo "PASS ($backend)"

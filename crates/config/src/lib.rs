//! The router's configuration in its two forms, `ruster.toml` and the lock form.
//!
//! `ruster.toml` is what people write: it may leave out a value that has a default
//! or that follows from other settings. The lock form spells out every parameter;
//! nothing in it is optional, and it carries a format version. [`resolve`] turns
//! the first into the second, [`parse_lock`] reads the lock form and
//! [`Lock::to_text`] writes it. The processes take the lock form only and hold no
//! defaults: those are all here.
//!
//! The lock form holds the defaults and the values that follow from the
//! configuration alone (a VLAN's MTU from its parent's). What depends on values
//! found at run time (the firewall's outside from the default routes, MAP-E's
//! address from the delegated prefix) is still worked out by the process.
//!
//! # `ruster.toml`
//!
//! ```toml
//! routing-daemon = "frr"       # optional, the default; or "bird-rs": the daemon
//!                              # that runs [bgp], [isis], [ospf] and [ospf6]
//!                              # (through ruster-frr or ruster-bird)
//!
//! firewall-filtering = "endpoint-independent"  # optional: who outside
//!                              # may reach an inside host's UDP or TCP port that has a
//!                              # flow out, where no rule decides; the default, or
//!                              # "address-dependent", "address-and-port-dependent".
//!                              # Outside are NAT's outside and the interfaces of the
//!                              # default routes; inside, the other interfaces
//! firewall-outside = ["wan"]   # optional: the outside interfaces, when
//!                              # those are not right (a default route from a routing
//!                              # daemon, say)
//!
//! [[interface]]
//! name = "lan"                 # the FE port (the Linux device name)
//! mac = "02:00:00:00:00:01"
//! mtu = 1500                   # optional, 1500 when left out
//! tcp-mss = "off"              # optional: "auto" lowers the MSS of the TCP connections
//!                              # opened through the interface to what it carries, a
//!                              # number to that (IPv4; 20 less for IPv6). "auto" when
//!                              # left out on a PPPoE session, a tunnel and [map-e];
//!                              # "off" elsewhere
//! enabled = true               # optional, true when left out
//! ipv4 = "192.0.2.1/24"        # optional
//! ipv6 = ["2001:db8:1::1/64"]  # optional; a link-local address is added by itself
//! vrf = "red"                  # optional, "default" when left out
//!
//! [[interface]]                # a WAN port whose IPv4 address a DHCP client finds
//! name = "wan"
//! mac = "02:00:00:00:00:02"
//! ipv4-from = "dhcp-wan"       # optional, instead of ipv4: the source (of kind
//!                              # dhcp-client) that sends the address
//!
//! [[interface]]                # a LAN port numbered from a delegated prefix
//! name = "lan2"
//! mac = "02:00:00:00:00:03"
//! ipv6-from = { source = "dhcp6-wan", subnet = 1 }  # optional: the /64 of subnet
//!                              # ID 1 in the prefix the source (of kind
//!                              # dhcpv6-client) has delegated, with the router at
//!                              # ::1 in it; besides any ipv6 given
//!
//! [[interface]]                # a VLAN sub-interface of lan, after lan
//! name = "lan.10"
//! parent = "lan"
//! vlan = 10                    # 1 to 4094
//! ipv4 = "10.10.0.1/24"        # mac is lan's and mtu lan's less 4 when left out
//!
//! [[interface]]                # an IPv4 in IPv6 tunnel (DS-Lite softwire)
//! name = "dslite"
//! tunnel = { local = "2001:db8:1::2", remote = "2001:db8:ff::1" }
//! ipv4 = "192.0.0.2/29"        # optional; this, the B4's address, when left out
//! # mtu is 1460 and mac 02:00:00:00:00:fe when left out
//!
//! [[interface]]                # an EtherIP tunnel (RFC 3378), only as a bridge member
//! name = "eip0"
//! etherip = { local = "192.0.2.1", remote = "198.51.100.2" }  # IPv4 or IPv6; local
//!                              # is an address of an interface in the default VRF
//! # mac is 02:00:00:00:00:fe and mtu 1464 (IPv4) or 1444 (IPv6) when left out
//!
//! [[interface]]                # frames over SRv6 (RFC 8986), only as a bridge member
//! name = "sr0"                 # wrapped toward segments (H.Encaps.L2) from [srv6]'s
//! srv6-l2 = { sid = "fc00:1::d2", segments = ["fc00:2::d2"] }  # source; packets to
//!                              # the End.DX2 sid (in [srv6]'s locator) bring frames in;
//!                              # reduced = true for H.Encaps.L2.Red
//!
//! [[interface]]                # EVPN over SRv6 (RFC 8986 End.DT2U and End.DT2M), only
//! name = "se0"                 # as a bridge member; the remote SIDs come from the
//! srv6-evpn = { vni = 100, unicast-sid = "fc00:1::e", multicast-sid = "fc00:1::f" }
//!                              # routing daemon (ribd's EVPN tables, by vni)
//!
//! [[interface]]                # a VXLAN network (RFC 7348), only as a bridge member
//! name = "vx100"
//! vxlan = { vni = 100, local = "192.0.2.1", remote = ["198.51.100.2", "198.51.100.3"] }
//!                              # port = 4789 by default; underlay-vrf = "red" routes
//!                              # the outer packets in VRF red (local is an address of it)
//!                              # the remote VTEPs get every broadcast (UDP, 4789 unless port says)
//! # mac is 02:00:00:00:00:fe and mtu 1450 (IPv4) or 1430 (IPv6) when left out
//!
//! [[interface]]                # a PPPoE session, there while the session is up
//! name = "ppp"
//! pppoe = { parent = "lan", source = "pppoe-wan" }  # the source (of kind pppoe)
//!                              # that sends the session and its IPv4 address
//! # mac is the parent's and mtu its less 8 when left out; no ipv4
//!
//! [[interface]]                # a bridge and its own interface (IRB), after its members
//! name = "br0"
//! bridge = { members = ["lan", "lan.10"] }  # ports, VLANs, EtherIP, SRv6 L2, VXLAN
//! ipv4 = "192.0.2.1/24"        # optional: the IRB routes like any interface
//! # mac is the first port's or VLAN's, and mtu the smallest member's, when left out.
//! # In bridge, optional:
//! # aging-time = 300 (seconds a learned address is used without being seen),
//! # max-learned = 4096, static-mac = [{ mac = "02:...", interface = "lan" }]
//! # (on a VXLAN member also vtep = "198.51.100.2", one of its remotes)
//!
//! [map-e]                      # a MAP-E CE (instead of [nat] and a tunnel)
//! interface = "map"            # the tunnel interface it makes
//! inside = "lan"               # the NAT's inside
//! prefix = "2001:db8:12:3400::/56"  # the delegated (end-user) IPv6 prefix, or
//! # prefix-from = "dhcp6-wan"  # the source (of kind dhcpv6-client) that has it
//! rule-ipv6 = "2001:db8::/40"  # the Basic Mapping Rule
//! rule-ipv4 = "192.0.2.0/24"
//! ea-length = 16
//! psid-offset = 6              # optional, 6 when left out
//! br = "2001:db8:ffff::1"
//! mtu = 1460                   # optional, 1460 when left out
//! tcp-mss = "auto"            # optional, as for an interface; "auto" when left out
//! filtering = "endpoint-independent"  # optional, as for [nat]
//!
//! [[map-e.forward]]            # optional, as [[nat.forward]]; `port` must be one
//! protocol = "tcp"             # of the CE's ports (with prefix-from, one that is
//! port = 5136                  # not is left out, and the log says so)
//! to = "192.168.1.10"
//!
//! [[route]]
//! prefix = "0.0.0.0/0"         # or an IPv6 prefix such as "::/0"
//! interface = "wan"
//! via = "198.51.100.1"         # optional; left out for an on-link route
//! vrf = "default"              # optional; the interface may be in another VRF
//!
//! [[route]]                    # look the destination up again in another VRF
//! vrf = "red"
//! prefix = "0.0.0.0/0"
//! lookup-vrf = "default"
//!
//! [[route]]                    # drop the prefix's packets (a longer route still wins)
//! prefix = "10.0.0.0/8"
//! action = "discard"           # silently; "reject": with a Destination Unreachable
//!
//! [[firewall]]                 # forward rules of the default VRF, first match wins
//! action = "accept"            # or "drop"; an accepted flow's replies pass too
//! protocol = "udp"             # "tcp", "udp", "icmp" (IPv4) or "icmpv6" (IPv6)
//! ingress = "lan"              # optional, any interface when left out (and then
//!                              # also what other VRFs look up in this one);
//!                              # "rt-default" is the router itself: as ingress its own
//!                              # packets, as egress the packets to it (SSH, ping, ...)
//! egress = "wan"               # optional
//! source = "192.0.2.0/24"      # optional, any address when left out; IPv4 or IPv6
//! destination = "0.0.0.0/0"    # optional, of the source's family
//! # A tcp or udp rule with neither source nor destination is for IPv4 and IPv6.
//! source-ports = "1024-65535"  # optional, tcp and udp only; any when left out
//! destination-ports = "53"     # optional
//!
//! [icmp-errors]                # optional: the rate limits of the ICMP errors the
//! ipv4-interval-ms = 100       # router sends: one per this per egress and kind
//! ipv6-burst = 10              # (RFC 1812 4.3.2.8), and for ICMPv6 this many at
//! ipv6-interval-ms = 10        # once and one more every this (RFC 4443 2.4(f));
//!                              # these when left out
//!
//! [nat]                        # NAPT of the default VRF
//! inside = "lan"
//! outside = "wan"              # must have an ipv4 address: the public one
//! ports = "1024-32767"         # optional, 1024-32767 when left out
//! external = "198.51.100.2"    # optional; for now only the outside's own address
//! filtering = "endpoint-independent"  # optional, the default, or
//!                              # "address-dependent", "address-and-port-dependent"
//! ipv4-id-rate-limit = true    # optional, the default: datagrams that may be
//!                              # fragmented are dropped above the rate at which
//!                              # their IPv4 IDs stay unique for 120 s (about 550
//!                              # a second to one destination, shared by the LAN);
//!                              # false lets them go (also in [map-e])
//! ports-per-host = 0           # optional: the most public ports one LAN host
//!                              # holds for each of UDP, TCP and ICMP; 0 for none
//! state-per-host = 0           # optional: the most TCP sessions, and outside
//!                              # endpoints of its UDP (not with endpoint-
//!                              # independent filtering) and ICMP, of one LAN host
//!                              # (both also in [map-e]; setting or lowering one
//!                              # drops every NAT flow)
//!
//! [[nat.forward]]              # optional, any number: a port of the outside's
//! protocol = "tcp"             # address that always belongs to a LAN host (port
//! port = 443                   # forwarding); "tcp" or "udp"
//! to = "192.168.1.10"          # the host, and
//! to-port = 8443               # optional: its port; `port` when left out
//!
//! [dns]                        # optional: the DNS server for the LAN (Unbound,
//!                              # through ruster-unbound)
//! upstream = ["192.0.2.53"]    # optional: the servers it forwards every query to;
//!                              # when left out it resolves from the root itself
//! upstream-from = ["dhcp-wan"] # optional: sources whose DNS servers (found at run
//!                              # time) it forwards to as well
//! listen = ["lan.10"]          # optional: the interfaces of the default VRF it
//!                              # answers on; when left out, the inside of [nat] or
//!                              # [map-e] (one of them, or listen, must be given)
//!
//! [[dhcp]]                     # optional: a DHCP server (Kea, through ruster-kea)
//!                              # for one interface; one [[dhcp]] per interface
//! interface = "lan"            # a port or VLAN of the default VRF with an ipv4
//!                              # address, which is the relay's and gives the subnet
//! pool = "192.0.2.100-192.0.2.199"  # the addresses it leases, in the subnet
//! lease-time = 3600            # optional, in seconds; 3600 when left out
//! router = ["192.0.2.1"]       # optional: the routers option; the interface's
//!                              # address when left out
//! dns = ["192.0.2.1"]          # optional: the DNS servers option; when left out,
//!                              # the interface's address if [dns] listens on it,
//!                              # else none
//! punt-rate = 200              # optional: how many DHCP packets a second the FE
//! punt-burst = 100             # hands ruster-kea from the interface, and at once;
//!                              # these when left out
//!
//! [[dhcp6]]                    # optional: a DHCPv6 server (Kea, through
//!                              # ruster-kea) for one interface; one per interface
//! interface = "lan"            # a port or VLAN of the default VRF with a global
//!                              # ipv6 address; the first is the relay's
//!                              # link-address and gives the subnet
//! pool = "2001:db8:1::1000-2001:db8:1::1fff"  # the addresses it leases
//! preferred-lifetime = 3600    # optional, seconds; these when left out
//! valid-lifetime = 7200
//! dns = ["2001:db8:1::1"]      # optional: the DNS servers option; when left out,
//!                              # the interface's addresses [dns] listens on
//! punt-rate = 200              # optional, as in [[dhcp]]
//! punt-burst = 100
//!
//! [[ra]]                       # optional: Router Advertisements (neighd) on one
//!                              # interface; one [[ra]] per interface. They
//!                              # advertise the prefixes of the interface's /64
//!                              # addresses (not link-local), on-link and for SLAAC
//! interface = "lan"
//! max-interval = 600           # optional, seconds; RFC 4861 6.2.1's defaults:
//! min-interval = 198           # 0.33 of max-interval (0.75 below 9 s)
//! router-lifetime = 1800       # 3 times max-interval; 0: not a default router
//! hop-limit = 64
//! managed = false              # M: addresses from DHCPv6
//! other = false                # O: other settings from DHCPv6
//! mtu = 1500                   # an MTU option; none when left out
//! reachable-time = 0           # milliseconds; 0: unspecified
//! retrans-timer = 0
//! valid-lifetime = 2592000     # of each prefix, seconds
//! preferred-lifetime = 604800
//! dns = ["2001:db8:1::1"]      # a Recursive DNS Server option (RFC 8106); when
//!                              # left out, the interface's addresses [dns]
//!                              # listens on, else none
//! dns-lifetime = 1800          # 3 times max-interval
//!
//! [[pppoe]]                    # optional: a PPPoE client (ruster-pppoed) for one
//!                              # source, so for the interface that names it
//! source = "pppoe-wan"
//! user = "user@isp.example"
//! password = "secret"
//! service = ""                 # optional: the service name; empty for any
//! ac-name = "ac1"              # optional: take offers only from this AC
//! ipv6 = true                  # optional, true: run IPv6CP too
//! echo-interval = 10           # optional, 10: seconds between LCP Echo-Requests;
//!                              # 0 for none
//! echo-failures = 3            # optional, 3: unanswered ones that end the session
//! default-route = false        # optional, false: the IPv4 default route out of
//!                              # the session, to ribd as source pppoed
//!
//! [[dhcp-client]]              # optional: the WAN side's DHCP client
//!                              # (ruster-dhcpc) on one port or VLAN
//! interface = "wan"
//! ipv4-source = "dhcp-wan"     # optional: run DHCPv4, sending the lease to this
//!                              # source (of kind dhcp-client); the interface's
//!                              # ipv4-from when left out
//! ipv6-source = "dhcp6-wan"    # optional: run DHCPv6 and ask for a delegated
//!                              # prefix, sending to this source (dhcpv6-client)
//! ipv6-address = false         # optional, false: ask DHCPv6 for an address too
//! default-route = true         # optional, true: to ribd as source dhcpc, the IPv4
//!                              # default route via the router option, and the
//!                              # IPv6 one via the address DHCPv6 replies come from
//! punt-rate = 20               # optional, as in [[dhcp]]; these when left out
//! punt-burst = 20
//! [bgp]                        # optional: BGP in the default VRF, run by the
//!                              # routing-daemon (FRR's bgpd or bird-rs)
//! as = 65001                   # the router's AS number
//! router-id = "198.51.100.1"   # optional: the first ipv4 address of the default
//!                              # VRF's enabled interfaces when left out
//! networks = ["203.0.113.0/24", "2001:db8:5::/48"]  # optional: the prefixes it
//!                              # announces, always (the daemon sees no route of
//!                              # the FE)
//! include = "/etc/ruster/frr-extra.conf"  # optional: settings of the daemon's
//!                              # own form that ruster-frr or ruster-bird adds as
//!                              # they are
//!
//! [[bgp.neighbor]]
//! address = "198.51.100.10"    # not link-local; off the links (multihop)
//!                              # needs settings in `include`; the session carries
//!                              # the unicast routes of its family (IPv4 or IPv6)
//! remote-as = 65002
//! description = "upstream"     # optional
//! evpn = true                  # optional: the session also carries EVPN (bird-rs
//!                              # only) for each bridge with a VXLAN or srv6-evpn
//!                              # member: one VNI a bridge, VNIs up to 65535, and
//!                              # with srv6-evpn only that one VNI
//!
//! [[bgp.vrf]]                  # optional: BGP in another VRF, with its own
//! name = "red"                 # sessions and routes; a VRF some interface is in
//! as = 65010                   # optional: the AS number of [bgp] when left out
//! router-id = "10.9.0.1"       # optional: the first ipv4 address of the VRF's
//!                              # enabled interfaces when left out
//! networks = ["10.9.0.0/24"]   # optional, as for [bgp]
//!
//! [[bgp.vrf.neighbor]]         # as [[bgp.neighbor]], without evpn; an address
//! address = "10.9.0.10"        # reached in this VRF
//! remote-as = 65020
//!
//! [isis]                       # optional: IS-IS in the default VRF, run by the
//!                              # routing-daemon on the TAP rp-<interface>
//! net = "49.0001.1921.6800.1001.00"  # the area, the system ID and NSEL 00
//! level = "level-1-2"          # optional, the default; or "level-1", "level-2"
//!
//! [[isis.interface]]           # a port, VLAN or bridge of the default VRF, of at
//! name = "wan"                 # most 12 characters
//! metric = 10                  # optional, 10 when left out (wide metrics)
//! passive = false              # optional: announce it, but form no adjacency
//!
//! [ospf]                       # optional: OSPFv2 in the default VRF, run by the
//!                              # routing-daemon; [ospf6] takes the same keys for OSPFv3
//! router-id = "198.51.100.1"   # optional: as for [bgp]
//! area = "0.0.0.0"             # optional: the area of the interfaces that name
//!                              # none; the backbone when left out
//!
//! [[ospf.interface]]           # as for isis; for ospf, one with an ipv4 address
//! name = "wan"
//! area = "0.0.0.1"             # optional
//! cost = 10                    # optional, 10 when left out
//! network = "broadcast"        # optional, the default; or "point-to-point"
//! passive = false              # optional
//!
//! [srv6]                       # optional: SRv6 (RFC 8754, RFC 8986), in the default VRF
//! locator = "fc00:1::/48"      # the router's SIDs are in it
//! source = "2001:db8::1"       # the SR policies' outer source; an address given to
//!                              # an interface of the default VRF
//!
//! [[srv6.sid]]                 # a local SID
//! sid = "fc00:1::4"
//! behavior = "End.DT4"         # "End", "End.X", "End.DX4", "End.DX6", "End.DT4"
//!                              # (IPv4 inside), "End.DT6" (IPv6 inside) or "End.DT46"
//! vrf = "red"                  # End.DT4, End.DT6 and End.DT46: the VRF the inner
//!                              # packet goes on in
//! # interface = "wan" and next-hop = "fe80::2" for End.X (default VRF) and End.DX6
//! # (any interface); next-hop an IPv4 address for End.DX4
//! # flavors = ["PSP", "USD"] for End and End.X: any of PSP, USP, USD and NEXT-CSID
//! # (RFC 9800; then csid-structure = [32, 16], the locator block and CSID lengths,
//! # and the SID is the block and one CSID)
//!
//! [[srv6.policy]]              # an SR policy (H.Encaps)
//! prefix = "10.2.0.0/16"       # the route it makes, in its VRF
//! vrf = "red"                  # optional, default
//! segments = ["fc00:2::4"]     # 1 to 8 SIDs, the first first
//! reduced = false              # optional: H.Encaps.Red (the first SID left out of
//!                              # the SRH); with one SID there is no SRH either way
//!
//! [[source]]                   # optional: a daemon that sends confd values found
//!                              # at run time, on confd/source/<name>/source.sock
//! name = "pppoe-wan"           # lower-case letters, digits and -, from a letter
//! kind = "pppoe"               # what it may send: "pppoe" (ruster-pppoed: a
//!                              # session, its IPv4 address and DNS servers),
//!                              # "dhcp-client" (an IPv4 address and DNS servers),
//!                              # "dhcpv6-client" (an IPv6 address, a delegated
//!                              # prefix and DNS servers)
//! sync-wait = 10               # optional: after confd starts, the most seconds
//!                              # it waits for the source to send everything again;
//!                              # by kind when left out (10 for each)
//! ```
//!
//! # The lock form
//!
//! The same settings with every key given. A value there may be none or one of
//! is a list (`ipv4 = []`, `via = ["198.51.100.1"]`, `nat = []`); an empty list
//! means there is none, and for a firewall match, that it matches anything. An
//! interface's `kind` and a route's `target` say what it is.
//!
//! ```toml
//! version = 1
//! firewall-filtering = "endpoint-independent"
//! firewall-outside = "derive"  # NAT's outside and the default routes', or a list
//! map-e = []                   # a [[map-e]] has all of [map-e]'s keys, and
//!                              # mac = "02:00:00:00:00:fe" and ports = "1024-32767"
//!                              # (the NAT's ports when the address is not shared);
//!                              # prefix and prefix-from are lists of none or one
//!
//! [icmp-errors]
//! ipv4-interval-ms = 100
//! ipv6-burst = 10
//! ipv6-interval-ms = 10
//!
//! [[interface]]
//! name = "lan"
//! mac = "02:00:00:00:00:01"
//! mtu = 1500
//! enabled = true
//! vrf = "default"
//! ipv4 = ["192.0.2.1/24"]
//! ipv4-from = []               # none or one source; then ipv4 is empty
//! ipv6 = []
//! ipv6-from = []               # none or one: [{ source = "dhcp6-wan", subnet = 1 }]
//! kind = "port"
//!
//! [[interface]]
//! name = "lan.10"
//! mac = "02:00:00:00:00:01"
//! mtu = 1496
//! enabled = true
//! vrf = "default"
//! ipv4 = []
//! ipv4-from = []
//! ipv6 = []
//! ipv6-from = []
//!
//! [interface.kind.vlan]        # or [interface.kind.tunnel] or [interface.kind.etherip]
//!                              # with local and remote, [interface.kind.vxlan] with
//!                              # vni, local and remote,
//! parent = "lan"               # [interface.kind.pppoe] with parent and source
//! id = 10
//!
//! [[nat]]
//! inside = "lan.10"
//! outside = "lan"
//! ports = "1024-32767"
//! external = []                # the outside's own address
//! filtering = "endpoint-independent"
//! ipv4-id-rate-limit = true
//! ports-per-host = 0
//! state-per-host = 0
//!
//! [[nat.forward]]
//! protocol = "tcp"
//! port = 443
//! to = "192.168.1.10"
//! to-port = 8443
//!
//! [[route]]
//! vrf = "default"
//! prefix = "10.0.0.0/8"
//! target = "discard"           # or "reject"
//!
//! [[route]]
//! vrf = "default"
//! prefix = "0.0.0.0/0"
//!
//! [route.target.forward]       # or [route.target] with lookup-vrf = "red"
//! interface = "lan"
//! via = ["192.0.2.254"]
//!
//! [[firewall]]
//! action = "accept"
//! protocol = "udp"
//! ingress = ["lan"]
//! egress = []
//! source = []
//! destination = []
//! source-ports = []
//! destination-ports = ["53"]
//!
//! [[dns]]                      # none or one
//! listen = ["192.0.2.1"]       # the router's addresses it answers on: those of the
//!                              # listen interfaces (not link-local ones)
//! allow = ["192.0.2.0/24"]     # the clients it answers: their prefixes
//! upstream = ["192.0.2.53"]    # empty: it resolves from the root itself
//! upstream-from = []           # the sources whose DNS servers it uses too (a WAN
//!                              # DHCP client, PPPoE); confd sends what they have
//!                              # now with the part, as upstream-found
//!
//! [[dhcp]]
//! interface = "lan"
//! mac = "02:00:00:00:00:01"    # the interface's: the source of the frames to clients
//! address = "192.0.2.1/24"     # the interface's IPv4 address
//! pool = "192.0.2.100-192.0.2.199"
//! lease-time = 3600
//! router = ["192.0.2.1"]
//! dns = ["192.0.2.1"]
//! punt-rate = 200
//! punt-burst = 100
//!
//! [[dhcp6]]
//! interface = "lan"
//! mac = "02:00:00:00:00:01"
//! link-local = "fe80::ff:fe00:1"  # from mac: the source of the replies to clients
//! address = "2001:db8:1::1/64" # the interface's first global ipv6 address
//! pool = "2001:db8:1::1000-2001:db8:1::1fff"
//! preferred-lifetime = 3600
//! valid-lifetime = 7200
//! dns = []
//! punt-rate = 200
//! punt-burst = 100
//!
//! [[ra]]                       # the prefixes' lifetimes are in [[ra.prefix]]
//! interface = "lan"
//! min-interval = 198
//! max-interval = 600
//! router-lifetime = 1800
//! hop-limit = 64
//! managed = false
//! other = false
//! mtu = []                     # none or one
//! reachable-time = 0
//! retrans-timer = 0
//! dns = []
//! dns-lifetime = 1800
//! prefix-from = []             # the sources whose delegated prefixes it advertises
//!                              # too: the interface's ipv6-from source
//!
//! [[ra.prefix]]                # the interface's /64s, from its addresses
//! prefix = "2001:db8:1::/64"
//! on-link = true
//! autonomous = true
//! valid-lifetime = 2592000
//! preferred-lifetime = 604800
//!
//! [[source]]
//! name = "pppoe-wan"
//! kind = "pppoe"
//! sync-wait = 10
//!
//! [[pppoe]]
//! source = "pppoe-wan"
//! interface = "ppp"            # the session interface that names the source
//! vrf = "default"              # its VRF
//! parent = "lan"               # where the session runs
//! mac = "02:00:00:00:00:01"    # the session interface's MAC address
//! user = "user@isp.example"
//! password = "secret"
//! service = ""
//! ac-name = []
//! ipv6 = true
//! echo-interval = 10
//! echo-failures = 3
//! default-route = false
//!
//! [[dhcp-client]]
//! interface = "wan"
//! vrf = "default"
//! mac = "02:00:00:00:00:02"
//! link-local = "fe80::ff:fe00:2"
//! ipv4-source = ["dhcp-wan"]   # none or one
//! ipv6-source = []             # none or one
//! ipv6-address = false
//! default-route = true
//! punt-rate = 20
//! punt-burst = 20
//! [[bgp]]                      # none or one
//! as = 65001
//! router-id = "198.51.100.1"
//! networks = ["203.0.113.0/24"]
//! include = []                 # none or one
//!
//! [[bgp.neighbor]]
//! address = "198.51.100.10"
//! remote-as = 65002
//! description = []             # none or one
//!
//! [[bgp.vrf]]                  # one per VRF other than default; not written when
//! name = "red"                 # there is none
//! as = 65001
//! router-id = "10.9.0.1"
//! networks = []
//!
//! [[bgp.vrf.neighbor]]         # as [[bgp.neighbor]]
//! address = "10.9.0.10"
//! remote-as = 65010
//! description = []
//!
//! [[isis]]                     # none or one
//! net = "49.0001.1921.6800.1001.00"
//! level = "level-1-2"
//!
//! [[isis.interface]]
//! name = "lan"
//! metric = 10
//! passive = false
//!
//! [[ospf]]                     # none or one; [[ospf6]] the same
//! router-id = "198.51.100.1"
//!
//! [[ospf.interface]]
//! name = "lan"
//! area = "0.0.0.0"
//! cost = 10
//! network = "broadcast"
//! passive = false
//!
//! [[srv6]]                     # none or one
//! locator = "fc00:1::/48"
//! source = "2001:db8::1"
//!
//! [[srv6.sid]]
//! sid = "fc00:1::4"
//! behavior = "End.DT4"
//! vrf = ["red"]                # none or one; so are interface and next-hop
//! interface = []
//! next-hop = []
//!
//! [[srv6.policy]]
//! prefix = "10.2.0.0/16"
//! vrf = "red"
//! segments = ["fc00:2::4"]
//! reduced = false
//! ```
//!
//! Text with another `version` is refused. A later version that removes a
//! parameter or changes its meaning gets a new number.
//!
//! # Standards
//!
//! - RFC 6243: the lock form is the configuration with its defaults reported, as
//!   `report-all` does. Deviation: it is TOML, not a YANG instance.
//! - RFC 8529 (`ietf-network-instance`): an interface or route with no VRF is in
//!   `default`.
//! - RFC 6333 section 5.7: a DS-Lite tunnel with no IPv4 address gets the B4's,
//!   192.0.0.2/29, if no earlier interface of its VRF has that address or its
//!   prefix (so only the first such tunnel of a VRF gets it).
//! - RFC 4861 section 6.2.1: `[[ra]]`'s defaults are the router configuration
//!   variables' (AdvCurHopLimit the IANA value for IPv6, 64). Deviations: below 9 s
//!   MinRtrAdvInterval is 0.75 of MaxRtrAdvInterval, not MaxRtrAdvInterval, which
//!   the same section's upper bound for it refuses; it is at least 3 s. RFC 4862 section 5.5.3: only the
//!   prefixes of /64 addresses are advertised (for SLAAC on Ethernet, RFC 2464). RFC
//!   8106 section 5.1: the DNS servers' lifetime is 3 times MaxRtrAdvInterval.
//! - RFC 6286 section 2.1: a BGP Identifier is a 32-bit number, written as an IPv4
//!   address; the default is one of the router's IPv4 addresses.
//! - RFC 4787 REQ-8 and RFC 5382 REQ-3: NAT and the firewall filter
//!   endpoint-independently by default.

mod bgp;
mod dhcp6;
mod dhcp_client;
mod isis;
mod ospf;
mod ra;
mod resolve;
mod srv6;

use serde::{Deserialize, Serialize};

pub use bgp::{
    frr_part, parse_frr_part, tap_device, Bgp, BgpNeighbor, Connected, EvpnVni, Frr, TAP_PREFIX,
};
pub use bgp::{vrf_device, vrf_table, BgpVrf};
pub use dhcp6::{link_local, Dhcp6, DHCP6_PREFERRED_LIFETIME, DHCP6_VALID_LIFETIME};
pub use dhcp_client::{
    dhcp_client_part, parse_dhcp_client_part, DhcpClient, DHCP_CLIENT_PUNT_BURST,
    DHCP_CLIENT_PUNT_RATE,
};
pub use isis::{Isis, IsisInterface, ISIS_LEVEL, ISIS_LEVELS, ISIS_METRIC};
pub use ospf::{Ospf, OspfInterface, OSPF_AREA, OSPF_COST, OSPF_NETWORK, OSPF_NETWORKS};
pub use ra::{
    parse_ra_part, ra_min_interval, ra_part, Ra, RaPrefix, RA_HOP_LIMIT, RA_MAX_INTERVAL,
    RA_PREFERRED_LIFETIME, RA_VALID_LIFETIME,
};
pub use resolve::resolve;
pub use srv6::{Srv6, Srv6Policy, Srv6Sid};

/// The lock form's version that this ruster reads and writes.
///
/// Raise it when a lock form written by an earlier ruster may no longer read: a key
/// added without a default, a key removed or renamed, a type or a meaning changed.
/// Adding a key with a default, or a new kind of interface or route target, keeps it.
/// [`LOCK_SHAPE`] makes a change of the lock form fail a test until one of the two is
/// set again on purpose.
pub const VERSION: u32 = 1;

/// A fingerprint of the lock form's shape (each key, where it is, and the type of its
/// value), taken from `tests/data/every-key.lock`. The test
/// `the_lock_form_does_not_change_without_a_new_version` in `tests/lock.rs` fails
/// when the lock form changes, and prints the new shape and fingerprint. Then:
///
/// 1. If a lock form of this [`VERSION`] written before the change may not read
///    after it, raise [`VERSION`].
/// 2. Either way, set this to the fingerprint the test printed.
///
/// A new key also goes into `tests/data/every-key.lock` (the test reads it with every
/// key required, and checks that every list in it has an item).
pub const LOCK_SHAPE: u64 = 0x9f48_07a9_d23d_1111;

/// A bridge's ageing time, in seconds (IEEE 802.1Q 8.8.3, the recommended value).
pub const BRIDGE_AGING_TIME: u32 = 300;
/// The most addresses a bridge learns.
pub const BRIDGE_MAX_LEARNED: u32 = 4_096;

/// The MTU of an interface that names none.
pub const MTU: u16 = 1_500;
/// The largest MTU of an interface.
pub const MAX_MTU: u16 = ruster_proto::table::MAX_MTU;
/// The largest MTU of a PPPoE session (RFC 2516 section 7), whatever its parent's.
pub const PPPOE_MTU: u16 = 1_492;
/// What a VLAN tag takes from the parent's MTU.
pub const VLAN_OVERHEAD: u16 = 4;
/// What the PPPoE header takes from the parent's MTU (RFC 2516).
pub const PPPOE_OVERHEAD: u16 = 8;
/// What EtherIP's outer headers take from the MTU of the link below: the inner
/// Ethernet header, the EtherIP header, and IPv4 or IPv6.
pub const ETHERIP_OVERHEAD_IPV4: u16 = 14 + 2 + 20;
pub const ETHERIP_OVERHEAD_IPV6: u16 = 14 + 2 + 40;
/// What VXLAN's outer headers take from the MTU of the link below: the inner
/// Ethernet header, VXLAN, UDP, and IPv4 or IPv6.
pub const VXLAN_OVERHEAD_IPV4: u16 = 14 + 8 + 8 + 20;
pub const VXLAN_OVERHEAD_IPV6: u16 = 14 + 8 + 8 + 40;

/// VXLAN's UDP port when none is given (IANA, RFC 7348 section 5).
pub const VXLAN_PORT: u16 = 4789;

fn vxlan_port() -> u16 {
    VXLAN_PORT
}

fn default_vrf() -> String {
    ruster_proto::table::DEFAULT_VRF.to_owned()
}

/// What an SRv6 L2 interface's outer headers take from the MTU of the link below
/// for `segments` segments: the inner Ethernet header, IPv6, and with two segments
/// or more the Segment Routing Header (without the first with `reduced`).
#[must_use]
pub fn srv6_l2_overhead(segments: usize, reduced: bool) -> u16 {
    let listed = match (segments, reduced) {
        (0 | 1, _) => 0,
        (n, true) => n - 1,
        (n, false) => n,
    };
    let srh = if listed == 0 { 0 } else { 8 + 16 * listed };
    14 + 40 + u16::try_from(srh).unwrap_or(u16::MAX)
}
/// What the outer IPv6 header takes from a tunnel's MTU.
pub const TUNNEL_OVERHEAD: u16 = 40;
/// The MTU of a tunnel or MAP-E that names none.
pub const TUNNEL_MTU: u16 = MTU - TUNNEL_OVERHEAD;
/// The MAC address of a tunnel that names none; it only names the tunnel inside
/// the FE.
pub const TUNNEL_MAC: &str = "02:00:00:00:00:fe";
/// A DS-Lite B4's address when it has none of its own (RFC 6333 section 5.7).
pub const B4_ADDRESS: &str = "192.0.0.2/29";
/// The NAT's ports: below Linux's default ephemeral ports (32768-60999), which the
/// router's own connections use.
pub const NAT_PORTS: &str = "1024-32767";
/// NAT's and the firewall's filtering.
pub const FILTERING: &str = "endpoint-independent";
/// MAP-E's PSID offset (RFC 7597 section 5.1).
pub const PSID_OFFSET: u8 = 6;
/// A DHCP lease's time, in seconds.
pub const DHCP_LEASE_TIME: u32 = 3_600;
/// How many DHCP packets per second, and at once, the FE hands over from one
/// interface. A client sends a few per lease; this leaves room for a LAN of a few
/// hundred starting together, and keeps a flood from one interface off the others'.
pub const DHCP_PUNT_RATE: u32 = 200;
pub const DHCP_PUNT_BURST: u32 = 100;

/// What a PPPoE client does when not told: run IPv6CP, an LCP Echo-Request every
/// 10 s, 3 unanswered end the session.
pub const PPPOE_ECHO_INTERVAL: u32 = 10;
pub const PPPOE_ECHO_FAILURES: u32 = 3;

/// The kinds of source, and how long confd waits after it starts for each to send
/// everything again, in seconds: a daemon in the same box connects again within a
/// second or two.
pub const SOURCE_KINDS: &[(&str, u32)] =
    &[("pppoe", 10), ("dhcp-client", 10), ("dhcpv6-client", 10)];
/// The ICMP error rate limits: IPv4's interval, and ICMPv6's burst and interval.
pub const ICMP_ERRORS: IcmpErrors = IcmpErrors {
    ipv4_interval_ms: 100,
    ipv6_burst: 10,
    ipv6_interval_ms: 10,
};

/// The routing daemon that runs `[bgp]`, `[isis]`, `[ospf]` and `[ospf6]`
/// (`docs/design/router-box.md`, "bird-rs"): one per router.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoutingDaemon {
    /// FRR, through `ruster-frr`.
    #[default]
    #[serde(rename = "frr")]
    Frr,
    /// bird-rs, through `ruster-bird`.
    #[serde(rename = "bird-rs")]
    BirdRs,
}

impl RoutingDaemon {
    fn is_frr(&self) -> bool {
        *self == Self::Frr
    }
}

/// The configuration with every parameter given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Lock {
    pub version: u32,
    /// The routing daemon that runs BGP, IS-IS and OSPF. A lock written before it
    /// was added has none: FRR. Not written for FRR, so that a ruster from before
    /// still reads the lock.
    #[serde(default, skip_serializing_if = "RoutingDaemon::is_frr")]
    pub routing_daemon: RoutingDaemon,
    pub firewall_filtering: String,
    pub firewall_outside: FirewallOutside,
    pub icmp_errors: IcmpErrors,
    pub interface: Vec<Interface>,
    /// None or one.
    pub map_e: Vec<MapE>,
    /// None or one.
    pub nat: Vec<Nat>,
    pub route: Vec<Route>,
    pub firewall: Vec<FirewallRule>,
    /// None or one.
    pub dns: Vec<Dns>,
    /// One per interface.
    pub dhcp: Vec<Dhcp>,
    /// One per interface.
    pub dhcp6: Vec<Dhcp6>,
    /// One per interface.
    pub ra: Vec<Ra>,
    pub source: Vec<Source>,
    /// One per source of kind pppoe at most.
    pub pppoe: Vec<Pppoe>,
    /// One per interface.
    pub dhcp_client: Vec<DhcpClient>,
    /// None or one.
    pub bgp: Vec<Bgp>,
    /// None or one. Lock forms written before IS-IS and OSPF were added have none.
    #[serde(default)]
    pub isis: Vec<Isis>,
    /// None or one.
    #[serde(default)]
    pub ospf: Vec<Ospf>,
    /// None or one.
    #[serde(default)]
    pub ospf6: Vec<Ospf>,
    /// None or one.
    #[serde(default)]
    pub srv6: Vec<Srv6>,
}

/// A PPPoE client (`ruster-pppoed`): the session it sets up for a source. Its
/// `Debug` does not show the password.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Pppoe {
    /// The source it writes the session to.
    pub source: String,
    /// The session interface, which names the source.
    pub interface: String,
    pub vrf: String,
    /// The port or VLAN the session runs on.
    pub parent: String,
    /// The session interface's MAC address.
    pub mac: String,
    pub user: String,
    pub password: String,
    pub service: String,
    /// None or one.
    pub ac_name: Vec<String>,
    pub ipv6: bool,
    /// Seconds; 0 for none.
    pub echo_interval: u32,
    pub echo_failures: u32,
    /// Whether to send ribd the IPv4 default route out of the session.
    pub default_route: bool,
}

impl std::fmt::Debug for Pppoe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Every field by name, so that a new one is not missed.
        let Self {
            source,
            interface,
            vrf,
            parent,
            mac,
            user,
            password: _,
            service,
            ac_name,
            ipv6,
            echo_interval,
            echo_failures,
            default_route,
        } = self;
        f.debug_struct("Pppoe")
            .field("source", source)
            .field("interface", interface)
            .field("vrf", vrf)
            .field("parent", parent)
            .field("mac", mac)
            .field("user", user)
            .field("password", &HIDDEN)
            .field("service", service)
            .field("ac_name", ac_name)
            .field("ipv6", ipv6)
            .field("echo_interval", echo_interval)
            .field("echo_failures", echo_failures)
            .field("default_route", default_route)
            .finish()
    }
}

/// What `Debug` shows in place of a password.
pub const HIDDEN: &str = "(hidden)";

/// A daemon that sends confd values found at run time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Source {
    pub name: String,
    /// One of [`SOURCE_KINDS`].
    pub kind: String,
    /// After confd starts, the most seconds it waits for the source to send
    /// everything again.
    pub sync_wait: u32,
}

/// The DHCP server for one interface: Kea, which `ruster-kea` configures and relays
/// to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Dhcp {
    pub interface: String,
    /// The interface's MAC address.
    pub mac: String,
    /// The interface's IPv4 address and prefix length.
    pub address: String,
    /// The first and last address leased, as `first-last`.
    pub pool: String,
    /// In seconds.
    pub lease_time: u32,
    /// The routers option.
    pub router: Vec<String>,
    /// The DNS servers option.
    pub dns: Vec<String>,
    /// The FE's rate limit on the DHCP it hands over from the interface: packets
    /// per second, and at once.
    pub punt_rate: u32,
    pub punt_burst: u32,
}

/// The DNS server for the LAN: Unbound, which `ruster-unbound` configures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Dns {
    /// The router's addresses it answers on.
    pub listen: Vec<String>,
    /// The prefixes of the clients it answers.
    pub allow: Vec<String>,
    /// The servers it forwards every query to; none: it resolves from the root.
    pub upstream: Vec<String>,
    /// The sources whose DNS servers it also forwards to, found at run time; confd
    /// hands them over beside the part (`upstream-found`, [`dns_part_with`]).
    pub upstream_from: Vec<String>,
}

/// The firewall's outside interfaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "OutsideText", into = "OutsideText")]
pub enum FirewallOutside {
    /// NAT's outside and the interfaces of the default routes, found at run time.
    Derive,
    Interfaces(Vec<String>),
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum OutsideText {
    Word(String),
    List(Vec<String>),
}

impl TryFrom<OutsideText> for FirewallOutside {
    type Error = String;
    fn try_from(text: OutsideText) -> Result<Self, String> {
        match text {
            OutsideText::Word(word) if word == "derive" => Ok(Self::Derive),
            OutsideText::Word(_) => Err("firewall-outside must be \"derive\" or a list".into()),
            OutsideText::List(names) => Ok(Self::Interfaces(names)),
        }
    }
}

impl From<FirewallOutside> for OutsideText {
    fn from(outside: FirewallOutside) -> Self {
        match outside {
            FirewallOutside::Derive => Self::Word("derive".into()),
            FirewallOutside::Interfaces(names) => Self::List(names),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct IcmpErrors {
    pub ipv4_interval_ms: u32,
    pub ipv6_burst: u32,
    pub ipv6_interval_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Interface {
    pub name: String,
    pub mac: String,
    pub mtu: u16,
    pub enabled: bool,
    pub vrf: String,
    /// None or one.
    pub ipv4: Vec<String>,
    /// None or one: the source (of kind `dhcp-client`) whose IPv4 address the
    /// interface has, instead of `ipv4`.
    pub ipv4_from: Vec<String>,
    pub ipv6: Vec<String>,
    /// None or one: a /64 of a delegated prefix, besides `ipv6`.
    pub ipv6_from: Vec<Ipv6From>,
    pub kind: Kind,
    /// A lock written before it was added has none: not lowered.
    #[serde(default)]
    pub tcp_mss: TcpMss,
}

/// Whether the MSS of the TCP connections opened through an interface is lowered:
/// `"off"`, `"auto"` (to what the interface carries) or a number (the MSS for
/// IPv4; IPv6 gets 20 less).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "TcpMssText", into = "TcpMssText")]
pub enum TcpMss {
    #[default]
    Off,
    Auto,
    Limit(u16),
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum TcpMssText {
    Word(String),
    Number(u16),
}

impl TryFrom<TcpMssText> for TcpMss {
    type Error = String;
    fn try_from(text: TcpMssText) -> Result<Self, String> {
        match text {
            TcpMssText::Word(word) if word == "off" => Ok(Self::Off),
            TcpMssText::Word(word) if word == "auto" => Ok(Self::Auto),
            TcpMssText::Word(_) => Err("tcp-mss must be \"auto\", \"off\" or a number".into()),
            TcpMssText::Number(limit) => Ok(Self::Limit(limit)),
        }
    }
}

impl From<TcpMss> for TcpMssText {
    fn from(tcp_mss: TcpMss) -> Self {
        match tcp_mss {
            TcpMss::Off => Self::Word("off".into()),
            TcpMss::Auto => Self::Word("auto".into()),
            TcpMss::Limit(limit) => Self::Number(limit),
        }
    }
}

/// An interface's /64 from the prefix a source (of kind `dhcpv6-client`) has
/// delegated: subnet ID `subnet`, with the router's address ::1 in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Ipv6From {
    pub source: String,
    pub subnet: u32,
}

/// What an interface is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub enum Kind {
    /// An FE port.
    Port,
    /// A VLAN sub-interface of a port.
    Vlan { parent: String, id: u16 },
    /// An IPv4 in IPv6 tunnel (DS-Lite).
    Tunnel { local: String, remote: String },
    /// A PPPoE session on a port or VLAN, whose session and IPv4 address the
    /// source (of kind `pppoe`) sends.
    Pppoe { parent: String, source: String },
    /// An EtherIP tunnel (RFC 3378) from the router's address `local` to `remote`;
    /// only a bridge member.
    #[serde(rename = "etherip")]
    EtherIp { local: String, remote: String },
    /// A VXLAN network (RFC 7348) `vni` from the router's address `local` to the
    /// remote VTEPs `remote`, on UDP port `port`; only a bridge member. A lock
    /// written before the port was added has none: 4789. `remote` may be left out
    /// (none) when EVPN gives the VTEPs.
    Vxlan {
        vni: u32,
        local: String,
        #[serde(default)]
        remote: Vec<String>,
        #[serde(default = "vxlan_port")]
        port: u16,
        /// The VRF the outer packets are routed in and arrive in. A lock written
        /// before it was added has none: the default VRF.
        #[serde(default = "default_vrf", rename = "underlay-vrf")]
        underlay_vrf: String,
    },
    /// Frames over SRv6 (RFC 8986): wrapped toward `segments` (H.Encaps.L2, or
    /// H.Encaps.L2.Red with `reduced`) from `[srv6]`'s source, and brought in by
    /// packets to the router's End.DX2 SID `sid`; only a bridge member.
    #[serde(rename = "srv6-l2")]
    Srv6L2 {
        sid: String,
        segments: Vec<String>,
        reduced: bool,
    },
    /// EVPN over SRv6 (RFC 8986 End.DT2U and End.DT2M, RFC 9252) of the routing
    /// daemon's VNI `vni`: packets to the router's SIDs `unicast-sid` and
    /// `multicast-sid` bring frames in; frames leave from `[srv6]`'s source to the
    /// remote SIDs the routing daemon gives. Only a bridge member.
    #[serde(rename = "srv6-evpn")]
    Srv6Evpn {
        vni: u32,
        #[serde(rename = "unicast-sid")]
        unicast_sid: String,
        #[serde(rename = "multicast-sid")]
        multicast_sid: String,
    },
    /// A bridge, and its own interface (IRB) of the same name.
    Bridge(Bridge),
}

/// A bridge (`docs/design/overlay.md`): its members (ports and VLANs), how long a
/// learned address is used without being seen (seconds), the most addresses it
/// learns, and the addresses fixed to a member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Bridge {
    pub members: Vec<String>,
    pub aging_time: u32,
    pub max_learned: u32,
    pub static_mac: Vec<StaticMac>,
}

/// A MAC address fixed to a member of a bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct StaticMac {
    pub mac: String,
    pub interface: String,
    /// None or one: the remote VTEP the address is behind, on a VXLAN member. A
    /// lock written before it was added has none.
    #[serde(default)]
    pub vtep: Vec<String>,
}

/// A MAP-E CE (RFC 7597): one Basic Mapping Rule, the delegated prefix, the BR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct MapE {
    /// The tunnel interface it makes.
    pub interface: String,
    /// The NAT's inside interface.
    pub inside: String,
    /// None or one: the end-user IPv6 prefix (the one delegated to the CE), given.
    pub prefix: Vec<String>,
    /// None or one: the source (of kind `dhcpv6-client`) whose delegated prefix is
    /// the end-user prefix, found at run time; then `prefix` is empty.
    pub prefix_from: Vec<String>,
    pub rule_ipv6: String,
    pub rule_ipv4: String,
    pub ea_length: u8,
    pub psid_offset: u8,
    pub br: String,
    pub mtu: u16,
    /// The tunnel's MAC address.
    pub mac: String,
    /// The NAT's ports when the address is not shared (no PSID).
    pub ports: String,
    pub filtering: String,
    pub ipv4_id_rate_limit: bool,
    pub ports_per_host: u16,
    pub state_per_host: u16,
    /// The forwarded ports, each one of the CE's ports.
    #[serde(default)]
    pub forward: Vec<NatForward>,
    /// For the tunnel's interface. A lock written before it was added has none:
    /// not lowered.
    #[serde(default)]
    pub tcp_mss: TcpMss,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Nat {
    pub inside: String,
    pub outside: String,
    pub ports: String,
    /// None (the outside's own address) or one.
    pub external: Vec<String>,
    pub filtering: String,
    pub ipv4_id_rate_limit: bool,
    pub ports_per_host: u16,
    pub state_per_host: u16,
    /// The forwarded ports.
    #[serde(default)]
    pub forward: Vec<NatForward>,
}

/// One forwarded port: `port` of the NAT's outside address, for `protocol`,
/// belongs to `to`:`to_port`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct NatForward {
    pub protocol: String,
    pub port: u16,
    pub to: String,
    pub to_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Route {
    pub vrf: String,
    pub prefix: String,
    pub target: Target,
}

/// Where a route sends its packets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub enum Target {
    /// Out of an interface, to `via` (none or one) or on-link.
    Forward { interface: String, via: Vec<String> },
    /// Looked up again in another VRF.
    LookupVrf(String),
    /// Dropped silently.
    Discard,
    /// Dropped with a Destination Unreachable.
    Reject,
}

/// A firewall rule; each match is none (anything) or one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct FirewallRule {
    pub action: String,
    pub protocol: String,
    pub ingress: Vec<String>,
    pub egress: Vec<String>,
    pub source: Vec<String>,
    pub destination: Vec<String>,
    pub source_ports: Vec<String>,
    pub destination_ports: Vec<String>,
}

impl Lock {
    /// The lock form as TOML text.
    pub fn to_text(&self) -> String {
        toml::to_string(self).expect("the lock form is plain TOML")
    }
}

/// A TOML reading error as text that does not quote the configuration: the message
/// and where it is, without the line itself, which may hold a password. On a line that
/// mentions a password the message is left out too, since it may quote the value
/// (`invalid type: integer `1234``).
pub fn toml_error(text: &str, error: &toml::de::Error) -> String {
    let Some(start) = error.span().map(|span| span.start.min(text.len())) else {
        return error.message().to_owned();
    };
    let before = text.get(..start).unwrap_or(text);
    let line_start = before.rfind('\n').map_or(0, |at| at + 1);
    let line_number = before.matches('\n').count() + 1;
    let column = before[line_start..].chars().count() + 1;
    let line = text[line_start..].lines().next().unwrap_or("");
    if line.contains("password") {
        return format!("line {line_number}, column {column}: a value that is not valid (not shown: the line holds a password)");
    }
    format!("line {line_number}, column {column}: {}", error.message())
}

/// Whether the text is the lock form: it has a top-level `version`.
pub fn is_lock(text: &str) -> Result<bool, String> {
    let table: toml::Table = toml::from_str(text).map_err(|e| crate::toml_error(text, &e))?;
    Ok(table.contains_key("version"))
}

/// Reads the lock form. Every key must be there, and the version must be
/// [`VERSION`].
pub fn parse_lock(text: &str) -> Result<Lock, String> {
    check_version(text)?;
    toml::from_str(text).map_err(|e| crate::toml_error(text, &e))
}

fn check_version(text: &str) -> Result<(), String> {
    let table: toml::Table = toml::from_str(text).map_err(|e| crate::toml_error(text, &e))?;
    match table.get("version") {
        None => Err("version is missing: not the lock form".into()),
        Some(toml::Value::Integer(v)) if *v == i64::from(VERSION) => Ok(()),
        Some(v) => Err(format!(
            "version {v} is not one this ruster reads; it reads version {VERSION}"
        )),
    }
}

/// The part of the lock form that the DNS process takes: the version and `dns`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsPart {
    version: u32,
    dns: Vec<Dns>,
    /// Not of the lock form: the DNS servers the sources of `upstream-from` have
    /// now, which confd adds to the part it hands over.
    #[serde(
        default,
        rename = "upstream-found",
        skip_serializing_if = "Vec::is_empty"
    )]
    upstream_found: Vec<String>,
}

/// The DNS process's part of the lock form as TOML text:
/// `version = 1` and `dns`, a list of none or one.
pub fn dns_part(dns: Option<&Dns>) -> String {
    dns_part_with(dns, &[])
}

/// The DNS process's part with `upstream-found`, the DNS servers the sources of
/// `upstream-from` have now (a value found at run time, not of the lock form).
pub fn dns_part_with(dns: Option<&Dns>, found: &[std::net::IpAddr]) -> String {
    let part = DnsPart {
        version: VERSION,
        dns: dns.into_iter().cloned().collect(),
        upstream_found: found.iter().map(ToString::to_string).collect(),
    };
    toml::to_string(&part).expect("the lock form is plain TOML")
}

/// Reads the DNS process's part of the lock form ([`dns_part`]).
pub fn parse_dns_part(text: &str) -> Result<Option<Dns>, String> {
    parse_dns_part_with(text).map(|(dns, _)| dns)
}

/// Reads the DNS process's part ([`dns_part_with`]) with the servers found.
pub fn parse_dns_part_with(text: &str) -> Result<(Option<Dns>, Vec<std::net::IpAddr>), String> {
    check_version(text)?;
    let part: DnsPart = toml::from_str(text).map_err(|e| crate::toml_error(text, &e))?;
    let found = part
        .upstream_found
        .iter()
        .map(|t| {
            t.parse()
                .ok()
                .filter(|a: &std::net::IpAddr| {
                    !a.is_unspecified() && !a.is_multicast() && !a.is_loopback()
                })
                .ok_or_else(|| format!("upstream-found {t:?} is not a unicast address"))
        })
        .collect::<Result<_, _>>()?;
    match <[Dns; 1]>::try_from(part.dns) {
        Ok([dns]) => Ok((Some(dns), found)),
        Err(none) if none.is_empty() => Ok((None, found)),
        Err(_) => Err("dns takes at most one value".into()),
    }
}

/// The part of the lock form that the DHCP process takes: the version, `dhcp` and
/// `dhcp6`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DhcpPart {
    version: u32,
    dhcp: Vec<Dhcp>,
    dhcp6: Vec<Dhcp6>,
}

/// The DHCP process's part of the lock form as TOML text: `version = 1`, `dhcp` and
/// `dhcp6`.
pub fn dhcp_part(dhcp: &[Dhcp], dhcp6: &[Dhcp6]) -> String {
    let part = DhcpPart {
        version: VERSION,
        dhcp: dhcp.to_vec(),
        dhcp6: dhcp6.to_vec(),
    };
    toml::to_string(&part).expect("the lock form is plain TOML")
}

/// Reads the DHCP process's part of the lock form ([`dhcp_part`]).
pub fn parse_dhcp_part(text: &str) -> Result<(Vec<Dhcp>, Vec<Dhcp6>), String> {
    check_version(text)?;
    let part: DhcpPart = toml::from_str(text).map_err(|e| crate::toml_error(text, &e))?;
    Ok((part.dhcp, part.dhcp6))
}

/// The part of the lock form that the PPPoE client takes: the version and `pppoe`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PppoePart {
    version: u32,
    pppoe: Vec<Pppoe>,
}

/// The PPPoE client's part of the lock form as TOML text: `version = 1` and `pppoe`.
pub fn pppoe_part(pppoe: &[Pppoe]) -> String {
    let part = PppoePart {
        version: VERSION,
        pppoe: pppoe.to_vec(),
    };
    toml::to_string(&part).expect("the lock form is plain TOML")
}

/// Reads the PPPoE client's part of the lock form ([`pppoe_part`]).
pub fn parse_pppoe_part(text: &str) -> Result<Vec<Pppoe>, String> {
    check_version(text)?;
    let part: PppoePart = toml::from_str(text).map_err(|e| crate::toml_error(text, &e))?;
    Ok(part.pppoe)
}

//! Checks `[[bgp]]` of the lock form: BGP in the default VRF and, each apart, in
//! the VRFs of `[[bgp.vrf]]`, which the routing daemon speaks. confd hands it to
//! the daemon's bridge in its part ([`crate::part`]) with
//! the prefixes of the default VRF's interfaces ([`connected`]), from which
//! `ruster-frr` finds the interface of each next hop FRR gives.
//!
//! # Standards
//!
//! - RFC 4271 section 4.2 and RFC 6793: AS numbers are 4 octets; 0 (RFC 7607) and
//!   23456 (AS_TRANS, RFC 6793 section 9) and 4294967295 (RFC 7300) are not used as the router's or a
//!   neighbor's.
//! - RFC 6286 section 2.1: the BGP Identifier is a non-zero 32-bit number, written
//!   as an IPv4 address.
//! - RFC 4760: a session carries the unicast routes of its neighbor's address family
//!   (IPv4 or IPv6).
//!
//! Deviations: link-local IPv6 neighbors are not taken, since
//! ribd could not tell the link of their next hops. A neighbor off the links
//! (multihop) is taken; its session settings (`ebgp-multihop`) go in the operator's
//! include file.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use ruster_config::{Bgp, BgpNeighbor, Connected};
use ruster_proto::table::{network, DEFAULT_VRF};

use crate::InterfaceConfig;

/// The most neighbors and announced prefixes.
const NEIGHBORS_MAX: usize = 64;
const NETWORKS_MAX: usize = 256;
/// The most VRFs with BGP, besides the default one.
const VRFS_MAX: usize = 32;
/// The longest description FRR takes.
const DESCRIPTION_MAX: usize = 80;
/// The longest include path.
const PATH_MAX: usize = 4_096;
/// AS_TRANS (RFC 6793).
const AS_TRANS: u32 = 23_456;

/// Checks `bgp` (none or one) against the interfaces: the default VRF's, and
/// each of its VRFs' against that VRF's interfaces.
pub(crate) fn check(
    entries: Vec<Bgp>,
    interfaces: &[InterfaceConfig],
) -> Result<Option<Bgp>, String> {
    if entries.len() > 1 {
        return Err("give at most one bgp".into());
    }
    let Some(bgp) = entries.into_iter().next() else {
        return Ok(None);
    };
    let at = "bgp";
    check_instance(
        at,
        DEFAULT_VRF,
        (bgp.asn, &bgp.router_id, &bgp.networks, &bgp.neighbor),
        interfaces,
    )?;
    if bgp.vrf.len() > VRFS_MAX {
        return Err(format!("{at}: give at most {VRFS_MAX} VRFs"));
    }
    let mut seen = BTreeSet::new();
    for vrf in &bgp.vrf {
        let at = format!("bgp vrf {:?}", vrf.name);
        if vrf.name == DEFAULT_VRF {
            return Err(format!("{at}: the default VRF's BGP is [bgp] itself"));
        }
        if !interfaces.iter().any(|i| i.vrf == vrf.name) {
            return Err(format!("{at}: no interface is in this VRF"));
        }
        if !seen.insert(&vrf.name) {
            return Err(format!("{at}: given twice"));
        }
        // The routing daemon's routes are told apart by the VRF's kernel table.
        let table = ruster_config::vrf_table(&vrf.name);
        if let Some(other) = bgp
            .vrf
            .iter()
            .find(|other| other.name < vrf.name && ruster_config::vrf_table(&other.name) == table)
        {
            return Err(format!(
                "{at}: its kernel table is also that of the VRF {:?}; give one another name",
                other.name
            ));
        }
        if vrf.neighbor.iter().any(|n| n.evpn) {
            return Err(format!(
                "{at}: evpn is for the neighbors of the default VRF"
            ));
        }
        check_instance(
            &at,
            &vrf.name,
            (vrf.asn, &vrf.router_id, &vrf.networks, &vrf.neighbor),
            interfaces,
        )?;
    }
    match bgp.include.as_slice() {
        [] => {}
        [path]
            if path.starts_with('/')
                && !path.ends_with('/')
                && path.len() <= PATH_MAX
                && !has_control(path) => {}
        [_] => {
            return Err(format!(
                "{at}: include must be an absolute file path of at most {PATH_MAX} bytes, \
                 without control characters"
            ))
        }
        _ => return Err(format!("{at}: include takes at most one path")),
    }
    Ok(Some(bgp))
}

/// Checks the AS number, router ID, networks and neighbors of BGP in `vrf`.
fn check_instance(
    at: &str,
    vrf: &str,
    (asn, router_id, networks, neighbors): (u32, &str, &[String], &[BgpNeighbor]),
    interfaces: &[InterfaceConfig],
) -> Result<(), String> {
    check_as(at, "as", asn)?;
    let id: Ipv4Addr = router_id
        .parse()
        .map_err(|_| format!("{at}: router-id must be an IPv4 address"))?;
    if id.is_unspecified() {
        return Err(format!("{at}: router-id must not be 0.0.0.0"));
    }
    if networks.len() > NETWORKS_MAX {
        return Err(format!("{at}: give at most {NETWORKS_MAX} networks"));
    }
    let mut given = BTreeSet::new();
    for text in networks {
        let (address, len) = crate::file::prefix(text)
            .filter(|&(a, len)| network(a, len) == a && unicast(a))
            .ok_or_else(|| {
                format!("{at}: network {text:?} must be a unicast prefix with no host bits")
            })?;
        if !given.insert((address, len)) {
            return Err(format!("{at}: network {text:?} is given twice"));
        }
    }
    if neighbors.len() > NEIGHBORS_MAX {
        return Err(format!("{at}: give at most {NEIGHBORS_MAX} neighbors"));
    }
    let connected = connected_of(interfaces, vrf);
    let mut seen = BTreeSet::new();
    for neighbor in neighbors {
        let at = format!("{at} neighbor {:?}", neighbor.address);
        let address: IpAddr = neighbor
            .address
            .parse()
            .map_err(|_| format!("{at}: not an IP address"))?;
        if !seen.insert(address) {
            return Err(format!("{at}: given twice"));
        }
        check_as(&at, "remote-as", neighbor.remote_as)?;
        if is_own(address, interfaces, vrf) {
            return Err(format!("{at}: it is one of the router's addresses"));
        }
        // A unicast address a session can be set up to; a neighbor off the links
        // (multihop) is reached by the routes ribd has, and its next hops are
        // resolved there.
        let unicast = match address {
            IpAddr::V4(a) => {
                !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast())
            }
            IpAddr::V6(a) => {
                !(a.is_unspecified()
                    || a.is_loopback()
                    || a.is_multicast()
                    || a.is_unicast_link_local())
            }
        };
        if !unicast {
            return Err(format!(
                "{at}: must be a unicast address, not a link-local one"
            ));
        }
        // On a subnet: not its network or (IPv4) broadcast address.
        let not_a_host = connected.iter().any(|c| {
            crate::file::prefix(&c.prefix).is_some_and(|(n, len)| {
                let max = if n.is_ipv4() { 32 } else { 128 };
                let broadcast = match (address, n) {
                    (IpAddr::V4(a), IpAddr::V4(_)) if len < 31 => {
                        u32::from(a) | (u32::MAX >> len) == u32::from(a)
                    }
                    _ => false,
                };
                n.is_ipv4() == address.is_ipv4()
                    && network(address, len) == n
                    && ((address == n && len < max - 1) || broadcast)
            })
        });
        if not_a_host {
            return Err(format!(
                "{at}: is the network or broadcast address of a subnet of the VRF {vrf}"
            ));
        }
        match neighbor.description.as_slice() {
            [] => {}
            [text]
                if !text.starts_with(' ')
                    && !text.ends_with(' ')
                    && !text.is_empty()
                    && text.len() <= DESCRIPTION_MAX
                    && text.bytes().all(|b| (b' '..=b'~').contains(&b)) => {}
            [_] => {
                return Err(format!(
                    "{at}: description must be 1 to {DESCRIPTION_MAX} printable ASCII characters, not starting or ending with a space"
                ))
            }
            _ => return Err(format!("{at}: description takes at most one text")),
        }
    }
    Ok(())
}

fn check_as(at: &str, what: &str, asn: u32) -> Result<(), String> {
    if asn == 0 || asn == AS_TRANS || asn == u32::MAX {
        return Err(format!(
            "{at}: {what} must not be 0, 23456 (AS_TRANS) or 4294967295"
        ));
    }
    Ok(())
}

/// Not multicast, loopback or link-local: a prefix worth announcing.
fn unicast(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => !a.is_multicast() && !a.is_loopback() && !a.is_link_local(),
        IpAddr::V6(a) => !a.is_multicast() && !a.is_loopback() && !a.is_unicast_link_local(),
    }
}

fn has_control(text: &str) -> bool {
    text.chars().any(char::is_control)
}

/// Whether `address` is one of the router's own in `vrf`.
fn is_own(address: IpAddr, interfaces: &[InterfaceConfig], vrf: &str) -> bool {
    interfaces.iter().filter(|i| i.vrf == vrf).any(|i| {
        i.ipv4.is_some_and(|(a, _)| IpAddr::V4(a) == address)
            || i.ipv6.iter().any(|&(a, _)| IpAddr::V6(a) == address)
    })
}

/// The IPv4 and global IPv6 prefixes of the enabled ports, VLANs and tunnels of the
/// default VRF (a PPPoE session's address is found at run time, so it has none
/// here).
pub fn connected(interfaces: &[InterfaceConfig]) -> Vec<Connected> {
    connected_of(interfaces, DEFAULT_VRF)
}

/// The same of the interfaces of `vrf`.
pub fn connected_of(interfaces: &[InterfaceConfig], vrf: &str) -> Vec<Connected> {
    let mut out = Vec::new();
    for interface in interfaces
        .iter()
        .filter(|i| i.enabled && i.vrf == vrf && i.pppoe.is_none())
    {
        let prefixes = interface
            .ipv4
            .map(|(a, len)| (IpAddr::V4(a), len))
            .into_iter()
            .chain(
                interface
                    .ipv6
                    .iter()
                    .filter(|(a, _)| !a.is_unicast_link_local())
                    .map(|&(a, len)| (IpAddr::V6(a), len)),
            );
        for (address, len) in prefixes {
            out.push(Connected {
                interface: interface.name.clone(),
                prefix: format!("{}/{len}", network(address, len)),
                link_local: crate::link_local(interface.mac).to_string(),
            });
        }
    }
    out
}

/// The router's EVPN VNIs: its VXLAN and SRv6 EVPN interfaces that are bridge
/// members, with their bridges (`docs/design/router-box.md`, "bird-rs"). A VXLAN
/// interface whose underlay is not the default VRF is left out and keeps to its
/// configured VTEPs: the routing daemon resolves remote VTEPs in the default VRF
/// only.
pub fn evpn_vnis(
    vxlan: &[crate::vxlan::Vxlan],
    srv6: &crate::srv6::Srv6,
    bridges: &[crate::bridge::Bridge],
) -> Vec<ruster_config::EvpnVni> {
    let bridge_of = |name: &str| {
        bridges
            .iter()
            .find(|b| b.members.iter().any(|m| m == name))
            .map(|b| b.name.clone())
    };
    let mut out = Vec::new();
    for v in vxlan {
        if v.underlay_vrf != ruster_proto::table::DEFAULT_VRF {
            continue;
        }
        if let Some(bridge) = bridge_of(&v.name) {
            out.push(ruster_config::EvpnVni {
                vni: v.vni,
                bridge,
                encapsulation: "vxlan".into(),
                router_address: v.local.to_string(),
                unicast_sid: Vec::new(),
                multicast_sid: Vec::new(),
            });
        }
    }
    for (name, value) in &srv6.l2 {
        if let ruster_proto::table::Value::Srv6Evpn {
            source,
            vni,
            unicast,
            multicast,
        } = value
        {
            if let Some(bridge) = bridge_of(name) {
                out.push(ruster_config::EvpnVni {
                    vni: *vni,
                    bridge,
                    encapsulation: "srv6".into(),
                    router_address: source.to_string(),
                    unicast_sid: vec![unicast.to_string()],
                    multicast_sid: vec![multicast.to_string()],
                });
            }
        }
    }
    out
}

/// Checks the EVPN sessions of `bgp`: bird-rs only; at least one VNI, each with a
/// bridge of its own (bird-rs's `protocol ruster` gives each bridge a VLAN ID of
/// its Ethernet table) and once; over SRv6 one VNI (`protocol ruster` takes one in
/// place of the label); and VNIs of at most 65535: the RD `<router-id>:<VNI>` takes
/// a two-octet number (RFC 4364 section 4.2, type 1), and so the route target
/// `<AS>:<VNI>` fits a four-octet AS too (RFC 5668).
pub(crate) fn check_evpn(
    bgp: Option<&ruster_config::Bgp>,
    daemon: ruster_config::RoutingDaemon,
    vnis: &[ruster_config::EvpnVni],
) -> Result<(), String> {
    if !bgp.is_some_and(|b| b.neighbor.iter().any(|n| n.evpn)) {
        return Ok(());
    }
    if daemon != ruster_config::RoutingDaemon::BirdRs {
        return Err("bgp: a neighbor with evpn needs routing-daemon = \"bird-rs\"".into());
    }
    if vnis.is_empty() {
        return Err("bgp: evpn needs a VXLAN or srv6-evpn bridge member".into());
    }
    for (at, vni) in vnis.iter().enumerate() {
        // The RD `<router-id>:<VNI>` (type 1) takes a two-octet number.
        if vni.vni > 0xffff {
            return Err(format!(
                "bgp: evpn takes a VNI of at most 65535 (the RD's number), not {}",
                vni.vni
            ));
        }
        if let Some(other) = vnis[..at].iter().find(|o| o.bridge == vni.bridge) {
            return Err(format!(
                "bgp: evpn takes one VNI per bridge; {} has {} and {}",
                vni.bridge, other.vni, vni.vni
            ));
        }
        if vnis[..at].iter().any(|o| o.vni == vni.vni) {
            return Err(format!("bgp: evpn VNI {} twice", vni.vni));
        }
    }
    if vnis.len() > 1 && vnis.iter().any(|v| v.encapsulation == "srv6") {
        return Err("bgp: over srv6-evpn, evpn takes one VNI".into());
    }
    Ok(())
}

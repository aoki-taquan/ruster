//! Bridges (`docs/design/overlay.md`): the `bridge` interfaces of the lock form,
//! checked, and the FE's `ruster-bridge` table rows confd writes for them.
//!
//! A bridge interface is the bridge's own interface (IRB): it routes like a port.
//! Its members are ports and VLAN sub-interfaces with no address of their own, each
//! in one bridge; its MTU is at most each member's.
//!
//! # Standards
//!
//! - IEEE 802.1Q 8.8.3: the ageing time is 10 to 1000000 seconds.
//! - IEEE 802.1Q 8.8.1: a static entry names a unicast address and one member.

use std::collections::BTreeMap;

use ruster_proto::table::{Key, Value, BRIDGE_AGING_RANGE};

use crate::InterfaceConfig;

/// One bridge, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bridge {
    /// Its name, which is its own interface's.
    pub name: String,
    pub members: Vec<String>,
    pub aging_s: u32,
    pub max_learned: u32,
    /// Addresses fixed to a member.
    /// Address, member, and the remote VTEP behind it (a VXLAN member's).
    pub statics: Vec<([u8; 6], String, Option<std::net::IpAddr>)>,
}

/// Checks the bridges (the interface's name and its `bridge`) against the
/// interfaces.
pub(crate) fn check(
    entries: Vec<(String, ruster_config::Bridge)>,
    interfaces: &[InterfaceConfig],
) -> Result<Vec<Bridge>, String> {
    let mut bridges = Vec::with_capacity(entries.len());
    let mut taken: BTreeMap<String, String> = BTreeMap::new();
    for (name, entry) in entries {
        let at = format!("interface {name:?}");
        if !BRIDGE_AGING_RANGE.contains(&entry.aging_time) {
            return Err(format!("{at}: aging-time must be 10 to 1000000 seconds"));
        }
        if entry.max_learned == 0 {
            return Err(format!("{at}: max-learned must be at least 1"));
        }
        if entry.members.is_empty() {
            return Err(format!("{at}: a bridge needs a member"));
        }
        let own = interfaces.iter().find(|i| i.name == name);
        for member in &entry.members {
            let Some(interface) = interfaces.iter().find(|i| i.name == *member) else {
                return Err(format!("{at}: member {member:?} is no interface"));
            };
            if *member == name
                || interface.tunnel.is_some()
                || interface.pppoe.is_some()
                || bridges.iter().any(|b: &Bridge| b.name == *member)
            {
                return Err(format!("{at}: member {member:?} must be a port or VLAN"));
            }
            if interface.ipv4.is_some()
                || !interface.ipv6.is_empty()
                || interface.ipv4_from.is_some()
                || interface.ipv6_from.is_some()
            {
                return Err(format!(
                    "{at}: member {member:?} must have no address (the bridge's own interface has them)"
                ));
            }
            // A session's frames would be bridged before they reach the session.
            if interfaces
                .iter()
                .any(|i| i.pppoe.as_ref().is_some_and(|(parent, _)| parent == member))
            {
                return Err(format!(
                    "{at}: member {member:?} is the parent of a PPPoE session"
                ));
            }
            if let Some(other) = taken.insert(member.clone(), name.clone()) {
                if other == name {
                    return Err(format!("{at}: member {member:?} is given twice"));
                }
                return Err(format!(
                    "{at}: member {member:?} is already in bridge {other:?}"
                ));
            }
            // A member routes nothing: its `vrf` would do nothing. The bridge's own
            // interface has the VRF.
            if interface.vrf != ruster_proto::table::DEFAULT_VRF
                && own.is_none_or(|own| own.vrf != interface.vrf)
            {
                return Err(format!(
                    "{at}: member {member:?} has vrf {:?}; give the VRF to the bridge's \
                     own interface",
                    interface.vrf
                ));
            }
            if own.is_some_and(|own| own.mtu > interface.mtu) {
                return Err(format!(
                    "{at}: mtu must be at most member {member:?}'s ({})",
                    interface.mtu
                ));
            }
        }
        let mut statics = Vec::with_capacity(entry.static_mac.len());
        for fixed in entry.static_mac {
            let mac = crate::file::mac(&fixed.mac)
                .filter(|mac| mac[0] & 1 == 0 && *mac != [0; 6])
                .ok_or_else(|| {
                    format!("{at}: static-mac {:?} must be a unicast address", fixed.mac)
                })?;
            if !entry.members.contains(&fixed.interface) {
                return Err(format!(
                    "{at}: static-mac {:?} names {:?}, which is no member",
                    fixed.mac, fixed.interface
                ));
            }
            if statics.iter().any(|(m, _, _)| *m == mac) {
                return Err(format!("{at}: static-mac {:?} is given twice", fixed.mac));
            }
            if fixed.vtep.len() > 1 {
                return Err(format!(
                    "{at}: static-mac {:?} has one vtep at most",
                    fixed.mac
                ));
            }
            let vtep = match fixed.vtep.first() {
                Some(text) => Some(text.parse().map_err(|_| {
                    format!(
                        "{at}: static-mac {:?}: vtep {text:?} is not an IP address",
                        fixed.mac
                    )
                })?),
                None => None,
            };
            statics.push((mac, fixed.interface, vtep));
        }
        bridges.push(Bridge {
            name,
            members: entry.members,
            aging_s: entry.aging_time,
            max_learned: entry.max_learned,
            statics,
        });
    }
    // A bridge's own interface carries no VLAN or PPPoE session (the FE relays only
    // ports' and VLANs' frames), and takes no address from a DHCP client.
    for interface in interfaces {
        let parent = interface
            .vlan
            .as_ref()
            .map(|(parent, _)| parent)
            .or(interface.pppoe.as_ref().map(|(parent, _)| parent));
        if let Some(parent) = parent.filter(|p| bridges.iter().any(|b| b.name == **p)) {
            return Err(format!(
                "interface {:?}: its parent {parent:?} is a bridge; a VLAN or PPPoE session runs on a port or VLAN",
                interface.name
            ));
        }
        // A member's frames are relayed as they are, not routed.
        if interface.tcp_mss != ruster_proto::table::TcpMss::Off
            && taken.contains_key(&interface.name)
        {
            return Err(format!(
                "interface {:?}: a bridge member lowers no MSS; write tcp-mss on the bridge",
                interface.name
            ));
        }
        if interface.ipv4_from.is_some() && bridges.iter().any(|b| b.name == interface.name) {
            return Err(format!(
                "interface {:?}: a bridge takes no ipv4-from",
                interface.name
            ));
        }
    }
    // A bridge's own interface is no member of another.
    if let Some(bridge) = bridges.iter().find(|b| taken.contains_key(&b.name)) {
        return Err(format!(
            "interface {:?}: a bridge is not a member of a bridge",
            bridge.name
        ));
    }
    Ok(bridges)
}

/// Whether `name` is a member of a bridge.
pub(crate) fn is_member(bridges: &[Bridge], name: &str) -> bool {
    bridges.iter().any(|b| b.members.iter().any(|m| m == name))
}

/// The FE's table rows of the bridges.
pub(crate) fn tables(bridges: &[Bridge], out: &mut BTreeMap<Key, Value>) {
    for bridge in bridges {
        out.insert(
            Key::Bridge {
                name: bridge.name.clone(),
            },
            Value::Bridge {
                aging_s: bridge.aging_s,
                max_learned: bridge.max_learned,
            },
        );
        for member in &bridge.members {
            out.insert(
                Key::BridgePort {
                    interface: member.clone(),
                },
                Value::BridgePort {
                    bridge: bridge.name.clone(),
                },
            );
        }
        for (mac, interface, vtep) in &bridge.statics {
            out.insert(
                Key::BridgeMac {
                    bridge: bridge.name.clone(),
                    mac: *mac,
                },
                Value::BridgeMac {
                    interface: interface.clone(),
                    vtep: *vtep,
                },
            );
        }
    }
}

//! The default VRF's NAPT (UDP, TCP and ICMP queries), from the tables' `nat` entry,
//! and its mappings.
//!
//! Every accepted table change makes new configurations for the new tables. The
//! runtimes take them over and keep their mappings when core allows it (see
//! `preflight_reconcile_carrying`: for example the same interfaces, public address
//! and port range, and no new or lower per-host limit), and flush them otherwise. The runtimes' storage is allocated when NAT first
//! appears and kept for the life of the process. Only a port range of another size
//! needs new storage, and then the old one is not given back: a range is resized by
//! hand, rarely.
//!
//! How many mappings the runtimes hold is shown with the FE's counts
//! ([`Nat::counts`]), and a writer that asks about tables before it sends them is
//! told which mappings would end ([`Publication::fate`]).
//!
//! The tables' static mappings (port forwarding, core's `nat44_static`) are put
//! into the UDP and TCP runtimes with every change. When a mapping holds a port
//! that is now forwarded, that protocol's mappings are flushed first, and a line
//! in the log says so.
//!
//! # Standards
//!
//! - RFC 4787 (UDP), RFC 5382 (TCP) and RFC 5508 (ICMP queries and errors), as
//!   core's NAT44 implements them, with its default policies (endpoint-independent
//!   mapping, the filtering the configuration names for UDP and TCP,
//!   endpoint-independent by default, and hairpinning). ICMP queries stay
//!   address-dependent. With endpoint-independent filtering, any outside host may
//!   reach a mapping the router's own traffic made too (its LAN address goes
//!   through NAT); at most 8 TCP sessions are opened from one outside address.
//! - RFC 6888 REQ-4 and REQ-5 a: the tables may limit the public ports and the
//!   state one inside host holds (`ports-per-host`, `state-per-host`). RFC 6864
//!   section 5.2: the IPv4 IDs of translated datagrams are rate limited outbound
//!   unless the tables turn it off.
//!
//! Deviations:
//!
//! - UDP and TCP to the public address on a port outside the pool are the router's
//!   own and are not translated, unless a static mapping forwards the port. The pool must therefore not overlap the ports the
//!   router's kernel picks for its own connections, or their replies are taken for
//!   NAT's.
//! - The per-host limits are off unless the tables set them: then one inside host
//!   may take every mapping. There is no limit on how fast a host makes mappings
//!   or state (RFC 6888 REQ-4 c, REQ-5 b): those ask a carrier-grade NAT to share
//!   its CPU among many subscribers, and the FE already bounds the work of each
//!   batch. With endpoint-independent filtering,
//!   `state-per-host` does not limit UDP's outside endpoints (outside hosts could
//!   use it up).
//! - Fragments whose datagram started before a table change are dropped
//!   (`fragments.rs`).
//! - A fragmented datagram from outside to the public address on a port outside the
//!   pool (a service of the router's on the WAN address) is lost after its first
//!   fragment: the fragments that follow are not passed to the router. The router's
//!   own connections are not affected (their replies come back through NAT).
//! - TCP sessions opened from outside (endpoint-independent filtering lets any
//!   outside host reach a mapping) are limited per outside address (8), not in
//!   total: hosts with many addresses can fill the session table and hold back new
//!   connections from inside. `filtering = "address-dependent"` lets in only those
//!   the inside host has sent to.
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;

use ruster_core::{
    dispatch_nat44_tcp_unsolicited_syns, ipv4_id_rate_limit_storage, port_free_bitmap_words,
    DirectoryBucket, DirectoryNode, FirewallConfig, FirewallRuntime, ForwardingSnapshot,
    Icmpv4ErrorRuntime, MonotonicMillis, Nat44HostCounter, Nat44HostLink, Nat44HostStorage,
    Nat44IcmpConfig, Nat44IcmpHashKey, Nat44IcmpPolicy, Nat44IcmpRuntime, Nat44StaticMappings,
    Nat44TcpConfig, Nat44TcpHashKey, Nat44TcpHostSlot, Nat44TcpIndexStorage, Nat44TcpMappingSlot,
    Nat44TcpPolicy, Nat44TcpRuntime, Nat44TcpSessionHostSlot, Nat44TcpSessionSlot,
    Nat44TcpSynHoldSlot, Nat44UdpConfig, Nat44UdpHashKey, Nat44UdpHostSlot, Nat44UdpIndexStorage,
    Nat44UdpMappingSlot, Nat44UdpPeerSlot, Nat44UdpPolicy, Nat44UdpRuntime, PortOwnerSlot,
    Services, StateCarryConflict, TraceSink,
};

use crate::build;
use crate::StateSizes;

/// Unsolicited inbound SYNs held for their delayed Port Unreachable.
const SYN_HOLDS: usize = 1 << 10;
/// Matured holds answered per batch.
const SYN_ANSWERS_PER_BATCH: usize = 64;

/// The NAT configurations made for one set of tables.
#[derive(Clone, Copy)]
pub(crate) struct Publication {
    udp: Nat44UdpConfig,
    tcp: Nat44TcpConfig,
    icmp: Nat44IcmpConfig,
    ipv4_id_rate_limit: bool,
    /// The static mappings (port forwarding).
    udp_statics: Nat44StaticMappings,
    tcp_statics: Nat44StaticMappings,
}

impl Publication {
    /// Its UDP, TCP and ICMP query configurations.
    pub(crate) fn configs(&self) -> (Nat44UdpConfig, Nat44TcpConfig, Nat44IcmpConfig) {
        (self.udp, self.tcp, self.icmp)
    }

    /// The configurations of `nat` for tables whose default VRF is `snapshot`.
    pub(crate) fn new(snapshot: &ForwardingSnapshot<'_>, nat: build::Nat) -> Result<Self, String> {
        let failed = |error: String| format!("nat: {error}");
        let build::Nat {
            inside,
            outside,
            public,
            ports,
            filtering,
            ipv4_id_rate_limit,
            ports_per_host,
            state_per_host,
            udp_statics,
            tcp_statics,
        } = nat;
        Ok(Self {
            udp: Nat44UdpConfig::with_port_set(
                snapshot,
                inside,
                outside,
                public,
                ports,
                Nat44UdpPolicy::default()
                    .with_filtering(filtering)
                    .with_mappings_per_host(ports_per_host)
                    // With endpoint-independent filtering every outside sender a
                    // host answers counts, so outside hosts could use up its
                    // budget: no peer limit then (core's NAT44-125).
                    .with_peers_per_host(
                        if filtering == ruster_core::Nat44Filtering::EndpointIndependent {
                            0
                        } else {
                            state_per_host
                        },
                    ),
            )
            .map_err(|e| failed(format!("{e:?}")))?,
            tcp: Nat44TcpConfig::with_port_set(
                snapshot,
                inside,
                outside,
                public,
                ports,
                // With filtering that lets other endpoints in, one outside host
                // may open at most 8 sessions (it cannot fill the table alone).
                Nat44TcpPolicy::default()
                    .with_filtering(filtering)
                    .with_mappings_per_host(ports_per_host)
                    .with_sessions_per_host(state_per_host)
                    .with_inbound_sessions_per_remote(8)
                    .expect("8 is within the limit"),
            )
            .map_err(|e| failed(format!("{e:?}")))?,
            icmp: Nat44IcmpConfig::with_port_set(
                snapshot,
                inside,
                outside,
                public,
                ports,
                Nat44IcmpPolicy::default()
                    .with_mappings_per_host(ports_per_host)
                    .with_peers_per_host(state_per_host),
            )
            .map_err(|e| failed(format!("{e:?}")))?,
            ipv4_id_rate_limit,
            udp_statics,
            tcp_statics,
        })
    }

    fn ports(&self) -> usize {
        self.udp.ports().count()
    }

    /// What taking `next` (`None`: tables without NAT) after `self` does to the
    /// mappings, as lines for a person; `held` is how many there are at most
    /// ([`Nat::counts`]). Nothing when nothing of NAT changes. It says what
    /// [`Nat::publish`] does, without the runtimes: whether a mapping holds a
    /// port is not known here, so a newly forwarded port inside the port range is
    /// said as a condition.
    pub(crate) fn fate(&self, next: Option<&Self>, held: &[(&'static str, u64)]) -> String {
        let held = |name: &str| {
            held.iter()
                .find(|(of, _)| *of == name)
                .map_or(0, |(_, count)| *count)
        };
        let Some(next) = next else {
            return format!(
                "NAT is turned off: its mappings are not used any more \
                 (at most {} UDP, {} TCP, {} ICMP)\n",
                held("udp-mappings"),
                held("tcp-mappings"),
                held("icmp-mappings"),
            );
        };
        let resized = self.ports() != next.ports();
        let ended = |conflict: Option<StateCarryConflict>| {
            if resized {
                Some("the port range changes")
            } else {
                conflict.map(why)
            }
        };
        let forwarded = |now: &Nat44StaticMappings, then: &Nat44StaticMappings| {
            let ports = next.udp.ports();
            then.iter().map(|fixed| fixed.external_port).find(|port| {
                !now.reserves(*port) && (0..ports.count()).any(|at| ports.port(at) == *port)
            })
        };
        let now = (
            self.udp.carry_identity(),
            self.tcp.carry_identity(),
            self.icmp.carry_identity(),
        );
        let then = (
            next.udp.carry_identity(),
            next.tcp.carry_identity(),
            next.icmp.carry_identity(),
        );
        let rows = [
            (
                "UDP",
                "udp-mappings",
                ended(now.0.carry_conflict(then.0)),
                forwarded(&self.udp_statics, &next.udp_statics),
            ),
            (
                "TCP",
                "tcp-mappings",
                ended(now.1.carry_conflict(then.1)),
                forwarded(&self.tcp_statics, &next.tcp_statics),
            ),
            (
                "ICMP",
                "icmp-mappings",
                ended(now.2.carry_conflict(then.2)),
                None,
            ),
        ];
        let mut out = String::new();
        for (protocol, count, ended, forwarded) in rows {
            let count = held(count);
            match (ended, forwarded) {
                (Some(why), _) => out.push_str(&format!(
                    "NAT: the {protocol} mappings end (at most {count}): {why}\n"
                )),
                (None, Some(port)) => out.push_str(&format!(
                    "NAT: the {protocol} mappings end (at most {count}) if one of them holds \
                     port {port}, which is forwarded\n"
                )),
                (None, None) => {}
            }
        }
        out
    }
}

/// Why core does not keep the mappings, for a person.
fn why(conflict: StateCarryConflict) -> &'static str {
    match conflict {
        StateCarryConflict::Interfaces => "the inside or outside interface changes",
        StateCarryConflict::PublicAddress => "the public address changes",
        StateCarryConflict::PortRange => "the port range changes",
        StateCarryConflict::Filtering => "the filtering changes",
        StateCarryConflict::Timers => "a timeout changes",
        StateCarryConflict::Quota => "a limit per host is added or lowered",
        _ => "the new configuration does not keep them",
    }
}

/// The NAT in use: its configurations and runtimes.
pub(crate) struct Nat {
    current: Publication,
    /// Off while the tables have no NAT; the runtimes are kept for when it returns.
    on: bool,
    udp: Nat44UdpRuntime<'static>,
    tcp: Nat44TcpRuntime<'static>,
    icmp: Nat44IcmpRuntime<'static>,
}

impl Nat {
    /// The mappings and TCP sessions the runtimes hold; nothing while NAT is off.
    /// An expired one is counted until its place is taken by a new one or the
    /// mappings are flushed, so these are upper bounds of what is in use.
    pub(crate) fn counts(&self) -> Option<[(&'static str, u64); 4]> {
        let (udp, tcp, icmp) = (
            self.udp.occupancy(),
            self.tcp.occupancy(),
            self.icmp.occupancy(),
        );
        self.on.then(|| {
            [
                ("udp-mappings", udp.mappings.occupied() as u64),
                ("tcp-mappings", tcp.mappings.occupied() as u64),
                ("tcp-sessions", tcp.sessions.occupied() as u64),
                ("icmp-mappings", icmp.mappings.occupied() as u64),
            ]
        })
    }

    /// Moves `nat` to `next` (`None` when the tables have no NAT). New storage
    /// is of `sizes`.
    pub(crate) fn publish(
        nat: &mut Option<Self>,
        next: Option<Publication>,
        sizes: StateSizes,
    ) -> Result<(), String> {
        let Some(next) = next else {
            if let Some(this) = nat {
                this.on = false;
            }
            return Ok(());
        };
        match nat {
            Some(this) if this.current.ports() == next.ports() => {
                // On before the move: if it fails, the old configurations stay
                // bound to the old tables and core drops what NAT would take,
                // rather than letting it out untranslated.
                this.on = true;
                let failed = |error: String| format!("nat: {error}");
                // A static mapping whose port a mapping holds needs that
                // protocol's mappings flushed.
                let udp_flush = this.udp.static_mappings_need_flush(&next.udp_statics);
                let tcp_flush = this.tcp.static_mappings_need_flush(&next.tcp_statics);
                // Each is checked before any is committed, so a refusal leaves all
                // three as they were.
                let udp = if udp_flush {
                    this.udp.preflight_reconcile(next.udp, udp_key())
                } else {
                    this.udp.preflight_reconcile_carrying(next.udp, udp_key())
                }
                .map_err(|e| failed(format!("UDP: {e:?}")))?;
                let tcp = if tcp_flush {
                    this.tcp.preflight_reconcile(next.tcp, tcp_key())
                } else {
                    this.tcp.preflight_reconcile_carrying(next.tcp, tcp_key())
                }
                .map_err(|e| failed(format!("TCP: {e:?}")))?;
                let icmp = this
                    .icmp
                    .preflight_reconcile_carrying(next.icmp, icmp_key())
                    .map_err(|e| failed(format!("ICMP: {e:?}")))?;
                udp.commit();
                tcp.commit();
                icmp.commit();
                this.current = next;
                this.limit_ipv4_id_rate();
                for (flushed, protocol) in [(udp_flush, "UDP"), (tcp_flush, "TCP")] {
                    if flushed {
                        eprintln!(
                            "ruster-fe: nat: the {protocol} mappings were flushed: \
                             a forwarded port was in use"
                        );
                    }
                }
                this.install_static_mappings()?;
            }
            _ => *nat = Some(Self::allocate(next, sizes)?),
        }
        Ok(())
    }

    /// Puts the current tables' static mappings into the runtimes. No mapping
    /// holds one of their ports by now: `publish` flushed those that did.
    fn install_static_mappings(&mut self) -> Result<(), String> {
        self.udp
            .install_static_mappings(self.current.udp_statics)
            .map_err(|e| format!("nat: UDP static mappings: {e:?}"))?;
        self.tcp
            .install_static_mappings(self.current.tcp_statics)
            .map_err(|e| format!("nat: TCP static mappings: {e:?}"))
    }

    /// Turns the IPv4 ID rate limit on or off as the current tables say.
    fn limit_ipv4_id_rate(&mut self) {
        let on = self.current.ipv4_id_rate_limit;
        self.udp.set_ipv4_id_rate_limited(on);
        self.tcp.set_ipv4_id_rate_limited(on);
        self.icmp.set_ipv4_id_rate_limited(on);
    }

    /// The NAT services to forward with, or none while the tables have no NAT.
    pub(crate) fn services<'s>(&'s mut self, services: &mut Services<'s, '_, 'static>) {
        if !self.on {
            return;
        }
        services.nat44_udp = Some((&self.current.udp, &mut self.udp));
        services.nat44_tcp = Some((&self.current.tcp, &mut self.tcp));
        services.nat44_icmp = Some((&self.current.icmp, &mut self.icmp));
    }

    /// Answers the unsolicited inbound SYNs whose 6 seconds are over with a Port
    /// Unreachable, queued in `errors` (see `ruster_core::dispatch_nat44_tcp_unsolicited_syns`).
    /// Returns how many holds matured.
    pub(crate) fn answer_unsolicited_syns<T: TraceSink>(
        &mut self,
        errors: &mut Icmpv4ErrorRuntime<'_>,
        snapshot: &ForwardingSnapshot<'_>,
        firewall: Option<(&FirewallConfig<'_>, &mut FirewallRuntime<'_>)>,
        now: MonotonicMillis,
        trace: &mut T,
    ) -> usize {
        if !self.on {
            return 0;
        }
        let (config, runtime) = match firewall {
            Some((config, runtime)) => (Some(config), Some(runtime)),
            None => (None, None),
        };
        dispatch_nat44_tcp_unsolicited_syns(
            &mut self.tcp,
            errors,
            snapshot,
            config,
            runtime,
            now,
            SYN_ANSWERS_PER_BATCH,
            trace,
        )
        .map_or(0, |report| report.matured)
    }

    fn allocate(next: Publication, sizes: StateSizes) -> Result<Self, String> {
        let failed = |error: String| format!("nat: {error}");
        let ports = next.ports();
        // UDP and ICMP mappings have as many peers as mappings.
        let mappings = sizes.nat_mappings;
        let udp = Nat44UdpRuntime::new(
            next.udp,
            leak(mappings, Nat44UdpMappingSlot::default()),
            leak(mappings, Nat44UdpPeerSlot::default()),
            udp_storage(ports, mappings, mappings),
            udp_key(),
        )
        .map_err(|e| failed(format!("UDP: {e:?}")))?
        .with_ipv4_id_rate_limit(Box::leak(ipv4_id_rate_limit_storage()));
        let icmp = Nat44IcmpRuntime::new(
            next.icmp,
            leak(mappings, Nat44UdpMappingSlot::default()),
            leak(mappings, Nat44UdpPeerSlot::default()),
            udp_storage(ports, mappings, mappings),
            icmp_key(),
        )
        .map_err(|e| failed(format!("ICMP: {e:?}")))?
        .with_ipv4_id_rate_limit(Box::leak(ipv4_id_rate_limit_storage()));
        let sessions = sizes.nat_sessions;
        let hosts = Nat44HostStorage::new(
            leak(mappings, Nat44HostLink::EMPTY),
            leak(mappings, Nat44TcpHostSlot::EMPTY),
            buckets(mappings),
            leak(mappings, DirectoryNode::default()),
        );
        let session_hosts = Nat44HostStorage::new(
            leak(sessions, Nat44HostLink::EMPTY),
            leak(sessions, Nat44TcpSessionHostSlot::EMPTY),
            buckets(sessions),
            leak(sessions, DirectoryNode::default()),
        )
        .with_link_words(leak(sessions, 0_u32));
        let tcp = Nat44TcpRuntime::new(
            next.tcp,
            leak(mappings, Nat44TcpMappingSlot::default()),
            leak(sessions, Nat44TcpSessionSlot::default()),
            Nat44TcpIndexStorage::new(
                buckets(mappings),
                leak(mappings, DirectoryNode::default()),
                buckets(sessions),
                leak(sessions, DirectoryNode::default()),
                buckets(sessions),
                leak(sessions, DirectoryNode::default()),
                leak(ports, PortOwnerSlot::default()),
                leak(port_free_bitmap_words(ports), 0_u64),
                hosts,
            )
            .with_session_hosts(session_hosts),
            tcp_key(),
        )
        .map_err(|e| failed(format!("TCP: {e:?}")))?
        .with_unsolicited_syn_holds(leak(SYN_HOLDS, Nat44TcpSynHoldSlot::EMPTY))
        .map_err(|e| failed(format!("TCP SYN holds: {e:?}")))?
        .with_ipv4_id_rate_limit(Box::leak(ipv4_id_rate_limit_storage()));
        let mut nat = Self {
            current: next,
            on: true,
            udp,
            tcp,
            icmp,
        };
        nat.limit_ipv4_id_rate();
        nat.install_static_mappings()?;
        Ok(nat)
    }
}

/// Index storage of a UDP or ICMP runtime.
fn udp_storage(ports: usize, mappings: usize, peers: usize) -> Nat44UdpIndexStorage<'static> {
    Nat44UdpIndexStorage::new(
        buckets(mappings),
        leak(mappings, DirectoryNode::default()),
        buckets(peers),
        leak(peers, DirectoryNode::default()),
        leak(ports, PortOwnerSlot::default()),
        leak(port_free_bitmap_words(ports), 0_u64),
        Nat44HostStorage::new(
            leak(mappings, Nat44HostLink::EMPTY),
            leak(mappings, Nat44UdpHostSlot::EMPTY),
            buckets(mappings),
            leak(mappings, DirectoryNode::default()),
        )
        .with_link_words(leak(mappings, 0_u32))
        .with_host_counters(leak(mappings, Nat44HostCounter::EMPTY)),
    )
}

fn leak<T: Clone>(count: usize, value: T) -> &'static mut [T] {
    Box::leak(vec![value; count].into_boxed_slice())
}

/// The hash buckets for `count` entries.
fn buckets(count: usize) -> &'static mut [DirectoryBucket] {
    leak(count.next_power_of_two(), DirectoryBucket::default())
}

/// Two random words, from the standard library's `RandomState` (seeded from the
/// operating system), for a key that is new for every publication.
pub(crate) fn words() -> (u64, u64) {
    let state = RandomState::new();
    (state.hash_one(1_u8), state.hash_one(2_u8))
}

fn udp_key() -> Nat44UdpHashKey {
    loop {
        let (a, b) = words();
        if let Ok(key) = Nat44UdpHashKey::new(a, b) {
            return key;
        }
    }
}

fn tcp_key() -> Nat44TcpHashKey {
    loop {
        let (a, b) = words();
        if let Ok(key) = Nat44TcpHashKey::new(a, b) {
            return key;
        }
    }
}

fn icmp_key() -> Nat44IcmpHashKey {
    loop {
        let (a, b) = words();
        if let Ok(key) = Nat44IcmpHashKey::new(a, b) {
            return key;
        }
    }
}

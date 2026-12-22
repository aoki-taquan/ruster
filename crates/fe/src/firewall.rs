//! The default VRF's forward firewall, from the tables' firewall rules, and its flow
//! states.
//!
//! Every accepted table change makes a new firewall publication for the new tables,
//! even with no rules, so the flow states can carry across it: core keeps the flows
//! the new rules and routes still allow and drops the others (see
//! `FirewallRuntime::preflight_reconcile_carrying`). The states are allocated when
//! the first rule arrives, and kept for the life of the process; when they cannot
//! move to new rules (which does not happen in practice), the new rules start with
//! new, empty ones.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;

use ruster_core::{
    FirewallConfig, FirewallHashKey, FirewallPolicy, FirewallRule, FirewallRuntime,
    FirewallStateSlot, ForwardingSnapshot, ValidatedFirewallOwner,
};

/// A firewall publication made for one set of tables.
pub(crate) struct Publication {
    owner: ValidatedFirewallOwner,
    /// Whether the firewall applies. Off when the tables have no rule.
    rules: bool,
}

impl Publication {
    /// The publication of `rules` for tables whose default VRF is `snapshot` (the
    /// snapshot of a `ValidatedForwardingOwner`). `generation` grows with each one.
    /// With `on`, the firewall applies even with no rules, and then drops everything.
    pub(crate) fn new(
        snapshot: &ForwardingSnapshot<'_>,
        rules: &[FirewallRule],
        on: bool,
        filtering: ruster_core::FirewallFiltering,
        (inside, outside): (
            ruster_core::FirewallInterfaceSet,
            ruster_core::FirewallInterfaceSet,
        ),
        generation: u64,
    ) -> Result<Self, String> {
        let owner = ValidatedFirewallOwner::new(
            snapshot,
            rules.into(),
            FirewallPolicy::default()
                .with_filtering(filtering)
                .with_interfaces(inside, outside),
            generation,
            hash_key(),
        )
        .map_err(|error| format!("firewall: {error:?}"))?;
        Ok(Self { owner, rules: on })
    }
}

/// The firewall in use and its flow states.
pub(crate) struct Firewall {
    current: Publication,
    runtime: FirewallRuntime<'static>,
}

impl Firewall {
    /// Whether the tables in use have firewall rules.
    pub(crate) fn has_rules(&self) -> bool {
        self.current.rules
    }

    /// What the firewall counted since it was made (with the FE, or when the
    /// first rules came), and the flow states it holds and has room for.
    pub(crate) fn counts(&self) -> [(&'static str, u64); 10] {
        let counters = self.runtime.counters();
        let states = self.runtime.occupancy();
        [
            ("allowed-new", counters.allowed_new),
            ("allowed-established", counters.allowed_established),
            ("denied-by-rule", counters.denied_by_rule),
            ("denied-default", counters.denied_default),
            ("invalid-packets", counters.invalid_packets),
            ("state-full", counters.state_full),
            ("states-expired", counters.states_expired),
            ("states-revoked", counters.states_revoked),
            ("states", states.occupied() as u64),
            ("states-capacity", states.capacity() as u64),
        ]
    }

    /// Moves `firewall` to `next`, made for the tables whose default VRF is
    /// `next_snapshot`; `current_snapshot` is that of the tables in use. Nothing is
    /// allocated until a publication has rules; then `states` flow states.
    pub(crate) fn publish(
        firewall: &mut Option<Self>,
        next: Publication,
        states: usize,
        current_snapshot: ForwardingSnapshot<'_>,
        next_snapshot: ForwardingSnapshot<'_>,
    ) -> Result<(), String> {
        let Some(this) = firewall else {
            if next.rules {
                let endpoints = Box::leak(
                    vec![ruster_core::FirewallEndpointSlot::default(); states].into_boxed_slice(),
                );
                let states =
                    Box::leak(vec![FirewallStateSlot::default(); states].into_boxed_slice());
                let runtime =
                    FirewallRuntime::new(next.owner.config(), states).with_endpoints(endpoints);
                *firewall = Some(Self {
                    current: next,
                    runtime,
                });
            }
            return Ok(());
        };
        match this.runtime.preflight_reconcile_carrying(
            this.current.owner.config(),
            next.owner.config(),
            current_snapshot,
            next_snapshot,
        ) {
            Ok(moved) => {
                moved.commit();
                this.current = next;
                Ok(())
            }
            // The flow states cannot move to the new rules. Keeping the old
            // publication would forward by rules that are gone (none at all, when
            // the old one had no rules): the new rules start without the flows
            // instead, and the old states are left behind.
            Err(error) => {
                eprintln!("ruster-fe: firewall: {error:?}; the new rules start with no flows");
                *firewall = None;
                Self::publish(firewall, next, states, current_snapshot, next_snapshot)
            }
        }
    }

    /// The configuration and runtime to forward with, or `None` with no rules.
    pub(crate) fn service(
        &mut self,
    ) -> Option<(FirewallConfig<'_>, &mut FirewallRuntime<'static>)> {
        self.current
            .rules
            .then(|| (self.current.owner.config(), &mut self.runtime))
    }
}

/// A key for the flow table, different for every publication. The standard
/// library's `RandomState` is seeded from the operating system.
fn hash_key() -> FirewallHashKey {
    loop {
        let state = RandomState::new();
        if let Ok(key) = FirewallHashKey::new(state.hash_one(1_u8), state.hash_one(2_u8)) {
            return key;
        }
    }
}

pub mod bgp_isis;
pub mod firewall_policy;
pub mod mpls_vrf;
pub mod ospf;
pub mod security;
pub mod services;
pub mod stp_lag;
pub mod types;

pub use services::advance_commit_confirmed_timers;
pub use types::*;

use crate::model::Topology;

/// Recomputes all simulated control-plane state deterministically across the topology.
/// Must NEVER call `Topology::recompute_link_states` (no recursion).
pub fn recompute_control_plane(topo: &mut Topology) {
    for dev in topo.devices.values_mut() {
        dev.dynamic_routes.clear();
        dev.ospf_neighbors.clear();
        dev.bgp_peers.clear();
        dev.isis_adjacencies.clear();
        dev.rip_neighbors.clear();
        dev.stp_ports.clear();
        dev.mpls_lfib.clear();
    }

    stp_lag::recompute_lags(topo);
    stp_lag::recompute_stp(topo);
    stp_lag::sync_lldp_tables(topo);
    ospf::recompute_ospf(topo);
    bgp_isis::recompute_isis(topo);
    bgp_isis::recompute_rip(topo);
    bgp_isis::recompute_bgp(topo);
    mpls_vrf::recompute_vrrp(topo);
    mpls_vrf::recompute_ldp_mpls_and_l3vpn(topo);
    security::recompute_ipsec_sas(topo);
}

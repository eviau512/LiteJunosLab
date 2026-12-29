use serde::{Deserialize, Serialize};

use crate::host::HostState;
use crate::junos::apply_junos_config;
use crate::model::Topology;

pub const PROJECT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectFile {
    pub schema_version: u32,
    pub name: String,
    pub topology: Topology,
}

pub fn save_to_string(name: &str, topology: &Topology) -> Result<String, String> {
    let file = ProjectFile {
        schema_version: PROJECT_SCHEMA_VERSION,
        name: name.to_string(),
        topology: topology.clone(),
    };
    serde_json::to_string_pretty(&file).map_err(|e| format!("Failed to serialize lab: {e}"))
}

pub fn load_from_string(json: &str) -> Result<ProjectFile, String> {
    let mut file: ProjectFile =
        serde_json::from_str(json).map_err(|e| format!("Invalid .jlab file: {e}"))?;
    if file.schema_version > PROJECT_SCHEMA_VERSION {
        return Err(format!(
            "Unsupported .jlab schema version {} (max supported: {PROJECT_SCHEMA_VERSION})",
            file.schema_version
        ));
    }
    for dev in file.topology.devices.values_mut() {
        let saved_leases = dev.junos_dhcp_leases.clone();
        let saved_dot1x = dev.dot1x_ports.clone();
        let saved_arp_by_if = dev.arp_cache_by_if.clone();
        if dev.junos.is_some() {
            apply_junos_config(dev);
            if !saved_leases.is_empty() {
                dev.junos_dhcp_leases = saved_leases;
            }
            for (port, saved_st) in saved_dot1x {
                if let Some(st) = dev.dot1x_ports.get_mut(&port) {
                    if st.authenticated_macs.is_empty() {
                        st.authenticated_macs = saved_st.authenticated_macs;
                    }
                }
            }
        }
        if dev.host.is_some() {
            HostState::apply_to_device_interfaces(dev);
        }
        dev.arp_cache_by_if = saved_arp_by_if;
        for (&ip, entry) in &dev.arp_table {
            dev.arp_cache_by_if
                .entry((entry.interface.clone(), ip))
                .or_insert(entry.mac);
        }
    }
    file.topology.recompute_link_states();
    Ok(file)
}

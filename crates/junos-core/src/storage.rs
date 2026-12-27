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
        if dev.junos.is_some() {
            apply_junos_config(dev);
        }
        if dev.host.is_some() {
            HostState::apply_to_device_interfaces(dev);
        }
    }
    file.topology.recompute_link_states();
    Ok(file)
}

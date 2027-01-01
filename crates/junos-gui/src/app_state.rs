use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use junos_core::{
    advance_commit_confirmed_timers, CliSession, ConfigNode, DeviceId, DeviceKind, InFlightPacket,
    JunosConfigState, LinkId, SimEngine, SwitchOsMode, Topology,
};

use crate::icons::IconSet;
use crate::theme::ThemeMode;
use crate::windows::cli_window::{
    append_history_resync_notice, append_rollback_notice, CliWindowState,
};
use crate::windows::inspector::{TraceFilterCache, TraceFilterState};
use crate::windows::pc::terminal_apps::reset_cli_session_ephemeral_state;
use crate::windows::pc::PcWindowState;

const UNDO_COALESCE_WINDOW: Duration = Duration::from_secs(2);
const MAX_UNDO_ENTRIES: usize = 60;
pub const BASE_SIM_STEP_INTERVAL_SECS: f32 = 0.85;

/// Computes the simulation auto-play step interval (seconds) for the given playback speed (`0.2x..=3.0x`).
pub fn sim_auto_step_interval(sim_speed: f32) -> f32 {
    BASE_SIM_STEP_INTERVAL_SECS / sim_speed.clamp(0.2, 3.0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaletteItem {
    pub kind: DeviceKind,
    pub os_mode: SwitchOsMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanvasTool {
    Select,
    ConnectCable,
    SendPdu,
}

#[derive(Debug, Clone)]
pub struct PendingLinkStart {
    pub dev_id: DeviceId,
    pub if_name: String,
}

#[derive(Debug, Clone)]
pub struct PortPickerState {
    pub dev_id: DeviceId,
    pub screen_pos: egui::Pos2,
    pub is_source: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingDiscardAction {
    NewEmpty,
    OpenFile,
    LoadStarterEls,
    LoadStarterWireless,
    LoadStarterPc,
    LoadCuratedLab(String),
    QuitApp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UndoCoalesceKey {
    /// Continuous text-editing bursts in a PC Desktop app (e.g. Local Services HTTP/Email config).
    PcEdit(DeviceId, u8),
}

#[derive(Debug, Clone)]
pub struct UndoEntry {
    pub topology: Topology,
    pub label: String,
    pub coalesce_key: Option<UndoCoalesceKey>,
    pub timestamp: Instant,
}

#[derive(Debug, Default)]
pub struct UndoHistory {
    pub undo_stack: Vec<UndoEntry>,
    pub redo_stack: Vec<UndoEntry>,
}

impl UndoHistory {
    pub fn push_snapshot(&mut self, topo: &Topology) {
        self.push_snapshot_labeled(topo, "Topology change", None);
    }

    pub fn push_snapshot_labeled(
        &mut self,
        topo: &Topology,
        label: impl Into<String>,
        coalesce_key: Option<UndoCoalesceKey>,
    ) {
        self.push_snapshot_at(topo, label, coalesce_key, Instant::now());
    }

    pub fn push_snapshot_at(
        &mut self,
        topo: &Topology,
        label: impl Into<String>,
        coalesce_key: Option<UndoCoalesceKey>,
        now: Instant,
    ) {
        let label = label.into();
        if let Some(key) = coalesce_key {
            if let Some(top) = self.undo_stack.last_mut() {
                if top.coalesce_key == Some(key)
                    && now.saturating_duration_since(top.timestamp) <= UNDO_COALESCE_WINDOW
                {
                    top.timestamp = now;
                    top.label = label;
                    self.redo_stack.clear();
                    return;
                }
            }
        }
        self.undo_stack.push(UndoEntry {
            topology: topo.clone(),
            label,
            coalesce_key,
            timestamp: now,
        });
        if self.undo_stack.len() > MAX_UNDO_ENTRIES {
            self.undo_stack.remove(0);
        }
        self.redo_stack.clear();
    }

    pub fn next_undo_label(&self) -> Option<&str> {
        self.undo_stack.last().map(|e| e.label.as_str())
    }

    pub fn next_redo_label(&self) -> Option<&str> {
        self.redo_stack.last().map(|e| e.label.as_str())
    }

    pub fn undo(&mut self, current: &mut Topology) -> bool {
        self.undo_with_label(current).is_some()
    }

    pub fn undo_with_label(&mut self, current: &mut Topology) -> Option<String> {
        let prev = self.undo_stack.pop()?;
        let label = prev.label.clone();
        self.redo_stack.push(UndoEntry {
            topology: current.clone(),
            label: prev.label,
            coalesce_key: None,
            timestamp: Instant::now(),
        });
        *current = prev.topology;
        current.recompute_link_states();
        Some(label)
    }

    pub fn redo(&mut self, current: &mut Topology) -> bool {
        self.redo_with_label(current).is_some()
    }

    pub fn redo_with_label(&mut self, current: &mut Topology) -> Option<String> {
        let next = self.redo_stack.pop()?;
        let label = next.label.clone();
        self.undo_stack.push(UndoEntry {
            topology: current.clone(),
            label: next.label,
            coalesce_key: None,
            timestamp: Instant::now(),
        });
        *current = next.topology;
        current.recompute_link_states();
        Some(label)
    }

    pub fn clear(&mut self) {
        self.undo_stack.clear();
        self.redo_stack.clear();
    }
}

fn find_commit_rollback_notice<'a>(
    notices: &'a [String],
    expired_name: &str,
    restored_name: Option<&str>,
) -> Option<&'a str> {
    if let Some(restored) = restored_name {
        let exact = format!("{expired_name} (restored {restored}):");
        if let Some(n) = notices.iter().find(|n| n.starts_with(&exact)) {
            return Some(n.as_str());
        }
    }
    let colon = format!("{expired_name}:");
    let paren = format!("{expired_name} (");
    if let Some(n) = notices
        .iter()
        .find(|n| n.starts_with(&colon) || n.starts_with(&paren))
    {
        return Some(n.as_str());
    }
    if let Some(restored) = restored_name {
        let restored_tag = format!("(restored {restored}):");
        let restored_colon = format!("{restored}:");
        let restored_paren = format!("{restored} (");
        if let Some(n) = notices.iter().find(|n| {
            n.contains(&restored_tag)
                || n.starts_with(&restored_colon)
                || n.starts_with(&restored_paren)
        }) {
            return Some(n.as_str());
        }
    }
    None
}

fn migrate_config_node_os_mode(node: &ConfigNode, target: SwitchOsMode) -> ConfigNode {
    let mut tmp = JunosConfigState {
        active: node.clone(),
        candidate: ConfigNode::new(),
        rollbacks: Vec::new(),
        active_commit: None,
        rescue: None,
        commit_confirmed_remaining: None,
        saved_files: BTreeMap::new(),
        exclusive_lock: None,
        active_editors: Vec::new(),
    };
    tmp.migrate_switch_os_mode(target);
    tmp.active
}

pub struct LabApp {
    pub project_name: String,
    pub current_file: Option<PathBuf>,
    pub topology: Topology,
    pub engine: SimEngine,
    pub theme: ThemeMode,
    pub icons: IconSet,

    // Canvas state
    pub pan: egui::Vec2,
    pub zoom: f32,
    pub last_canvas_size: egui::Vec2,
    pub tool: CanvasTool,
    pub selected_device: Option<DeviceId>,
    pub selected_link: Option<LinkId>,
    pub dragging_device: Option<DeviceId>,
    pub pending_link: Option<PendingLinkStart>,
    pub port_picker: Option<PortPickerState>,
    pub pdu_source: Option<DeviceId>,

    // Simulation & timers
    pub sim_auto_play: bool,
    pub sim_speed: f32,
    pub sim_step_accum: f32,
    pub commit_timer_accum: f32,
    pub last_commit_timer_tick: Option<Instant>,

    // Ergonomics: Undo/Redo & Dirty Guard
    pub dirty: bool,
    pub history: UndoHistory,
    pub pending_confirm_action: Option<PendingDiscardAction>,
    pub confirmed_quit: bool,

    // Open windows
    pub cli_windows: BTreeMap<DeviceId, CliWindowState>,
    pub cli_sessions: BTreeMap<DeviceId, CliSession>,
    pub pc_windows: BTreeMap<DeviceId, PcWindowState>,

    // Panels & dialogs
    pub show_inspector: bool,
    pub inspector_dev_id: Option<DeviceId>,
    pub inspector_ac_ip: String,
    pub inspector_ac_gw: String,
    pub inspector_ap_ip: String,
    pub inspector_ap_gw: String,
    pub inspector_ap_ctrl: String,
    pub inspector_msg: Option<(String, bool)>,
    pub selected_trace_id: Option<u64>,
    pub selected_inflight_frame: Option<InFlightPacket>,
    pub inspector_filter: TraceFilterState,
    pub inspector_filter_cache: TraceFilterCache,
    pub inspector_show_decisions: bool,
    pub inspector_selected_output_idx: usize,
    pub show_about: bool,
    pub show_lab_browser: bool,
    pub selected_lab_id: String,
    pub lab_report: Option<junos_core::labs::LabVerificationReport>,
    pub status_banner: String,
}

impl LabApp {
    pub fn new(initial_file: Option<PathBuf>, ctx: &egui::Context) -> Self {
        let mut app = Self {
            project_name: "ELS vs Legacy Lab".to_string(),
            current_file: None,
            topology: Topology::starter_els_legacy_lab(),
            engine: SimEngine::new(),
            theme: ThemeMode::EmeraldDark,
            icons: IconSet::load(ctx),
            pan: egui::vec2(40.0, 40.0),
            zoom: 1.0,
            last_canvas_size: egui::vec2(860.0, 560.0),
            tool: CanvasTool::Select,
            selected_device: None,
            selected_link: None,
            dragging_device: None,
            pending_link: None,
            port_picker: None,
            pdu_source: None,
            sim_auto_play: false,
            sim_speed: 1.0,
            sim_step_accum: 0.0,
            commit_timer_accum: 0.0,
            last_commit_timer_tick: None,
            dirty: false,
            history: UndoHistory::default(),
            pending_confirm_action: None,
            confirmed_quit: false,
            cli_windows: BTreeMap::new(),
            cli_sessions: BTreeMap::new(),
            pc_windows: BTreeMap::new(),
            show_inspector: true,
            inspector_dev_id: None,
            inspector_ac_ip: String::new(),
            inspector_ac_gw: String::new(),
            inspector_ap_ip: String::new(),
            inspector_ap_gw: String::new(),
            inspector_ap_ctrl: String::new(),
            inspector_msg: None,
            selected_trace_id: None,
            selected_inflight_frame: None,
            inspector_filter: TraceFilterState::default(),
            inspector_filter_cache: TraceFilterCache::default(),
            inspector_show_decisions: true,
            inspector_selected_output_idx: 0,
            show_about: false,
            show_lab_browser: false,
            selected_lab_id: "jncia-vlan-svi".to_string(),
            lab_report: None,
            status_banner: "Loaded Starter Lab: ELS vs Legacy (PC1 10.0.10.10 <-> PC2 10.0.20.20)".into(),
        };
        if let Some(path) = initial_file {
            app.load_file(path);
        }
        app
    }

    pub fn push_undo_snapshot(&mut self) {
        self.push_undo_snapshot_labeled("Topology change");
    }

    pub fn push_undo_snapshot_labeled(&mut self, label: impl Into<String>) {
        self.history
            .push_snapshot_labeled(&self.topology, label, None);
        self.dirty = true;
    }

    pub fn record_before_snapshot(
        &mut self,
        before: Topology,
        label: impl Into<String>,
        coalesce_key: Option<UndoCoalesceKey>,
    ) {
        self.history
            .push_snapshot_labeled(&before, label, coalesce_key);
        self.dirty = true;
    }

    pub fn undo(&mut self) {
        if let Some(label) = self.history.undo_with_label(&mut self.topology) {
            self.dirty = true;
            let banner = format!("Undid: {label} (Ctrl+Y to redo)");
            self.resync_after_history_change(&format!("Undo: {label}"));
            self.status_banner = banner;
        }
    }

    pub fn redo(&mut self) {
        if let Some(label) = self.history.redo_with_label(&mut self.topology) {
            self.dirty = true;
            let banner = format!("Redid: {label}");
            self.resync_after_history_change(&format!("Redo: {label}"));
            self.status_banner = banner;
        }
    }

    /// Advances all active `commit confirmed` timers using real wall-clock `Instant` elapsed time,
    /// appending auto-rollback notices to any open CLI / PC remote terminal windows.
    pub fn tick_commit_confirmed_at(&mut self, now: Instant) -> Vec<String> {
        let pending_before: Vec<(DeviceId, String)> = self
            .topology
            .devices
            .iter()
            .filter(|(_, d)| {
                d.junos
                    .as_ref()
                    .is_some_and(|j| j.commit_confirmed_remaining.is_some())
            })
            .map(|(&id, d)| (id, d.name.clone()))
            .collect();

        if pending_before.is_empty() {
            self.last_commit_timer_tick = None;
            self.commit_timer_accum = 0.0;
            return Vec::new();
        }

        let Some(prev) = self.last_commit_timer_tick else {
            self.last_commit_timer_tick = Some(now);
            return Vec::new();
        };

        let elapsed = now.saturating_duration_since(prev).as_secs_f32();
        self.last_commit_timer_tick = Some(now);
        self.commit_timer_accum += elapsed;

        if self.commit_timer_accum < 1.0 {
            return Vec::new();
        }

        let step = self.commit_timer_accum.floor();
        self.commit_timer_accum -= step;
        let notices = advance_commit_confirmed_timers(&mut self.topology, step);
        if !notices.is_empty() {
            for (did, dev_name) in &pending_before {
                let expired = self
                    .topology
                    .devices
                    .get(did)
                    .and_then(|d| d.junos.as_ref())
                    .is_some_and(|j| j.commit_confirmed_remaining.is_none());
                if !expired {
                    continue;
                }
                let restored_name = self.topology.devices.get(did).map(|d| d.name.as_str());
                let notice = find_commit_rollback_notice(&notices, dev_name, restored_name)
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        let restored_suffix = restored_name
                            .map(|r| format!(" (restored {r})"))
                            .unwrap_or_default();
                        format!(
                            "{dev_name}{restored_suffix}: commit confirmed timer expired — automatically rolled back to previous config; unconfirmed config preserved in rollback 1"
                        )
                    });
                if let Some(win) = self.cli_windows.get_mut(did) {
                    if let Some(dev) = self.topology.devices.get(did) {
                        let badge = if dev.kind.is_switch() {
                            format!(" [{}]", dev.os_mode.label())
                        } else {
                            format!(" [{}]", dev.kind.sku_name())
                        };
                        win.title = format!("{}{badge}", dev.name);
                    }
                    append_rollback_notice(win, &notice);
                }
                for pc_win in self.pc_windows.values_mut() {
                    if pc_win
                        .remote_target
                        .as_ref()
                        .is_some_and(|(tid, _, _)| tid == did)
                    {
                        pc_win.term_output.push(format!("*** {notice} ***"));
                    }
                    if pc_win.serial_connected && pc_win.serial_target_dev == Some(*did) {
                        pc_win.serial_output.push(format!("*** {notice} ***"));
                    }
                }
            }
            self.status_banner = notices.join(" | ");
            self.dirty = true;
        }
        if !self.has_active_commit_confirmed() {
            self.last_commit_timer_tick = None;
            self.commit_timer_accum = 0.0;
        }
        notices
    }

    pub fn has_active_commit_confirmed(&self) -> bool {
        self.topology.devices.values().any(|d| {
            d.junos
                .as_ref()
                .is_some_and(|j| j.commit_confirmed_remaining.is_some())
        })
    }

    /// Toggles a switch between Modern ELS and Legacy Non-ELS, migrating active/candidate
    /// AND rollback/active_commit/rescue/private configs cleanly and recomputing link states.
    pub fn toggle_switch_os_mode(&mut self, did: DeviceId, mode: SwitchOsMode) {
        let Some((dev_name, is_switch, cur_mode)) = self
            .topology
            .devices
            .get(&did)
            .map(|d| (d.name.clone(), d.kind.is_switch(), d.os_mode))
        else {
            return;
        };
        if !is_switch || cur_mode == mode {
            return;
        }
        self.push_undo_snapshot_labeled(format!("Switch {dev_name} OS to {}", mode.label()));
        if let Some(dmut) = self.topology.devices.get_mut(&did) {
            dmut.set_switch_os_mode(mode);
            if let Some(junos) = dmut.junos.as_mut() {
                for rb in &mut junos.rollbacks {
                    rb.config = migrate_config_node_os_mode(&rb.config, mode);
                }
                if let Some(ac) = junos.active_commit.as_mut() {
                    ac.config = migrate_config_node_os_mode(&ac.config, mode);
                }
                if let Some(rescue) = junos.rescue.as_mut() {
                    *rescue = migrate_config_node_os_mode(rescue, mode);
                }
            }
        }
        if let Some(sess) = self.cli_sessions.get_mut(&did) {
            if let Some(priv_cand) = sess.private_candidate.as_mut() {
                *priv_cand = migrate_config_node_os_mode(priv_cand, mode);
            }
        }
        self.topology.recompute_link_states();
        self.status_banner = format!("Switched {dev_name} to {}", mode.label());
    }

    fn resync_after_history_change(&mut self, action_desc: &str) {
        self.engine.clear_traces();
        self.inspector_filter_cache.invalidate();
        self.sim_auto_play = false;
        self.sim_step_accum = 0.0;
        self.selected_trace_id = None;
        self.selected_inflight_frame = None;
        self.inspector_filter_cache.invalidate();
        self.inspector_selected_output_idx = 0;
        self.lab_report = None;
        self.last_commit_timer_tick = None;
        self.commit_timer_accum = 0.0;
        self.dragging_device = None;
        self.pending_link = None;
        self.port_picker = None;
        self.cleanup_orphaned_ui_state();

        let valid_ids: BTreeSet<DeviceId> = self.topology.devices.keys().copied().collect();

        // Clear any stale exclusive/editor locks from restored snapshot
        for dev in self.topology.devices.values_mut() {
            if let Some(junos) = dev.junos.as_mut() {
                junos.exclusive_lock = None;
                junos.active_editors.clear();
            }
        }

        // Resync open CLI sessions & windows
        for (&did, sess) in self.cli_sessions.iter_mut() {
            reset_cli_session_ephemeral_state(sess);
            if let Some(win) = self.cli_windows.get_mut(&did) {
                if let Some(dev) = self.topology.devices.get(&did) {
                    let badge = if dev.kind.is_switch() {
                        format!(" [{}]", dev.os_mode.label())
                    } else {
                        format!(" [{}]", dev.kind.sku_name())
                    };
                    win.title = format!("{}{badge}", dev.name);
                }
                if win.open {
                    append_history_resync_notice(win, action_desc);
                }
            }
        }

        // Resync all open PC window buffers & remote sessions
        for (&did, pc_win) in self.pc_windows.iter_mut() {
            if let Some(dev) = self.topology.devices.get(&did) {
                pc_win.sync_all_buffers_from_device(dev, &valid_ids);
            }
        }
    }

    pub fn delete_device(&mut self, did: DeviceId) {
        let label = self
            .topology
            .devices
            .get(&did)
            .map(|d| format!("Delete {}", d.name))
            .unwrap_or_else(|| "Delete device".to_string());
        self.push_undo_snapshot_labeled(label);
        if let Some(mut pc_win) = self.pc_windows.remove(&did) {
            pc_win.release_all_remote_locks(&mut self.topology);
        }
        self.topology.remove_device(did);
        self.cli_windows.remove(&did);
        self.cli_sessions.remove(&did);
        if self.selected_device == Some(did) {
            self.selected_device = None;
        }
        self.sim_auto_play = false;
        self.cleanup_orphaned_ui_state();
    }

    fn cleanup_orphaned_ui_state(&mut self) {
        let valid_ids: std::collections::BTreeSet<DeviceId> =
            self.topology.devices.keys().copied().collect();
        if let Some(d) = self.selected_device {
            if !valid_ids.contains(&d) {
                self.selected_device = None;
            }
        }
        if let Some(l) = self.selected_link {
            if !self.topology.links.contains_key(&l) {
                self.selected_link = None;
            }
        }
        if self
            .dragging_device
            .is_some_and(|d| !valid_ids.contains(&d))
        {
            self.dragging_device = None;
        }
        if self.pdu_source.is_some_and(|d| !valid_ids.contains(&d)) {
            self.pdu_source = None;
        }
        if self
            .pending_link
            .as_ref()
            .is_some_and(|p| !valid_ids.contains(&p.dev_id))
        {
            self.pending_link = None;
        }
        if self
            .port_picker
            .as_ref()
            .is_some_and(|p| !valid_ids.contains(&p.dev_id))
        {
            self.port_picker = None;
        }
        self.inspector_dev_id = None;
        self.inspector_msg = None;
        self.cli_windows.retain(|id, _| valid_ids.contains(id));
        self.cli_sessions.retain(|id, _| valid_ids.contains(id));
        self.pc_windows.retain(|id, _| valid_ids.contains(id));
    }

    fn clear_workspace_ui_state(&mut self) {
        self.engine.clear_traces();
        self.cli_windows.clear();
        self.cli_sessions.clear();
        self.pc_windows.clear();
        self.selected_device = None;
        self.selected_link = None;
        self.dragging_device = None;
        self.pending_link = None;
        self.port_picker = None;
        self.pdu_source = None;
        self.sim_auto_play = false;
        self.sim_step_accum = 0.0;
        self.commit_timer_accum = 0.0;
        self.last_commit_timer_tick = None;
        self.selected_trace_id = None;
        self.selected_inflight_frame = None;
        self.inspector_filter_cache.invalidate();
        self.inspector_selected_output_idx = 0;
        self.inspector_dev_id = None;
        self.inspector_msg = None;
        self.lab_report = None;
        self.history.clear();
        self.dirty = false;
    }

    pub fn zoom_to_fit(&mut self) {
        let (pan, zoom) = crate::canvas::compute_zoom_to_fit(&self.topology, self.last_canvas_size);
        self.pan = pan;
        self.zoom = zoom;
    }

    pub fn open_device_console(&mut self, dev_id: DeviceId) {
        let Some(dev) = self.topology.devices.get(&dev_id) else {
            return;
        };
        if dev.kind == junos_core::DeviceKind::Pc {
            let win = self
                .pc_windows
                .entry(dev_id)
                .or_insert_with(|| PcWindowState::new_for_device(dev));
            win.open = true;
        } else if dev.kind.is_junos() {
            self.cli_sessions.entry(dev_id).or_default();
            let win = self
                .cli_windows
                .entry(dev_id)
                .or_insert_with(|| CliWindowState::new(dev.name.clone()));
            win.open = true;
            win.needs_focus = true;
        }
    }

    pub fn reset_topology(&mut self, name: String, topo: Topology, msg: String) {
        self.project_name = name;
        self.topology = topo;
        self.current_file = None;
        self.clear_workspace_ui_state();
        self.status_banner = msg;
        self.zoom_to_fit();
    }

    pub fn request_action(&mut self, ctx: &egui::Context, action: PendingDiscardAction) {
        if self.dirty {
            self.pending_confirm_action = Some(action);
        } else {
            self.perform_action(ctx, action);
        }
    }

    pub fn perform_action(&mut self, ctx: &egui::Context, action: PendingDiscardAction) {
        match action {
            PendingDiscardAction::NewEmpty => {
                self.reset_topology("Untitled Lab".into(), Topology::new(), "Created new empty lab".into());
            }
            PendingDiscardAction::LoadStarterEls => {
                self.reset_topology(
                    "ELS vs Legacy Lab".into(),
                    Topology::starter_els_legacy_lab(),
                    "Loaded ELS vs Legacy Starter Lab".into(),
                );
            }
            PendingDiscardAction::LoadStarterWireless => {
                self.reset_topology(
                    "Wireless Dual-AC Lab".into(),
                    Topology::starter_wireless_ac_lab(),
                    "Loaded Wireless Dual-AC Starter Lab".into(),
                );
            }
            PendingDiscardAction::LoadStarterPc => {
                self.reset_topology(
                    "PC Services & Firewall Lab".into(),
                    Topology::starter_pc_services_lab(),
                    "Loaded PC Services & Firewall Lab".into(),
                );
            }
            PendingDiscardAction::LoadCuratedLab(id) => {
                if let Some(t) = junos_core::labs::build_lab(&id) {
                    let title = junos_core::labs::all_labs()
                        .into_iter()
                        .find(|l| l.id == id)
                        .map(|l| l.title.to_string())
                        .unwrap_or_else(|| id.clone());
                    self.reset_topology(
                        title.clone(),
                        t,
                        format!("Loaded Curated Lab: {title}"),
                    );
                    self.show_lab_browser = false;
                }
            }
            PendingDiscardAction::OpenFile => {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("LiteJunosLab", &["jlab"])
                    .pick_file()
                {
                    self.load_file(path);
                }
            }
            PendingDiscardAction::QuitApp => {
                self.confirmed_quit = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    pub fn load_file(&mut self, path: PathBuf) {
        match std::fs::read_to_string(&path) {
            Ok(content) => match junos_core::load_from_string(&content) {
                Ok(proj) => {
                    self.project_name = proj.name;
                    self.topology = proj.topology;
                    self.current_file = Some(path.clone());
                    self.clear_workspace_ui_state();
                    self.status_banner = format!("Opened {}", path.display());
                    self.zoom_to_fit();
                }
                Err(e) => {
                    self.status_banner = format!("Error loading file: {e}");
                }
            },
            Err(e) => {
                self.status_banner = format!("Failed to read {}: {e}", path.display());
            }
        }
    }

    pub fn save_current_or_prompt(&mut self) -> bool {
        if let Some(path) = self.current_file.clone() {
            self.save_to_path(path);
            return !self.dirty;
        }
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("LiteJunosLab", &["jlab"])
            .set_file_name("lab.jlab")
            .save_file()
        {
            self.save_to_path(path);
            return !self.dirty;
        }
        false
    }

    pub fn save_to_path(&mut self, path: PathBuf) {
        match junos_core::save_to_string(&self.project_name, &self.topology) {
            Ok(json) => match std::fs::write(&path, json) {
                Ok(()) => {
                    self.current_file = Some(path.clone());
                    self.dirty = false;
                    self.status_banner = format!("Saved {}", path.display());
                }
                Err(e) => {
                    self.status_banner = format!("Write error: {e}");
                }
            },
            Err(e) => {
                self.status_banner = e;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::UndoHistory;
    use junos_core::{DeviceKind, Topology};

    #[test]
    fn test_undo_redo_snapshot_restores_topology() {
        let mut hist = UndoHistory::default();
        let mut topo = Topology::new();
        assert_eq!(topo.devices.len(), 0);

        hist.push_snapshot(&topo);
        let d1 = topo.add_device(DeviceKind::Router, [100.0, 100.0]);
        assert_eq!(topo.devices.len(), 1);

        hist.push_snapshot(&topo);
        let _d2 = topo.add_device(DeviceKind::Pc, [240.0, 100.0]);
        assert_eq!(topo.devices.len(), 2);

        assert!(hist.undo(&mut topo));
        assert_eq!(topo.devices.len(), 1);
        assert!(topo.devices.contains_key(&d1));

        assert!(hist.undo(&mut topo));
        assert_eq!(topo.devices.len(), 0);
        assert!(!hist.undo(&mut topo));

        assert!(hist.redo(&mut topo));
        assert_eq!(topo.devices.len(), 1);
        assert!(hist.redo(&mut topo));
        assert_eq!(topo.devices.len(), 2);
        assert!(!hist.redo(&mut topo));
    }

    #[test]
    fn test_undo_clears_inspector_sync_and_resyncs_ac_buffer() {
        let ctx = egui::Context::default();
        let mut app = super::LabApp::new(None, &ctx);
        app.reset_topology("Test".into(), Topology::new(), "Test".into());
        let ac_id = app.topology.add_device(DeviceKind::WlcClassic, [200.0, 200.0]);
        let orig_ip: junos_core::Ipv4Cidr = "192.168.100.10/24".parse().unwrap();
        let edited_ip: junos_core::Ipv4Cidr = "10.99.0.10/24".parse().unwrap();
        app.topology
            .devices
            .get_mut(&ac_id)
            .unwrap()
            .ac
            .as_mut()
            .unwrap()
            .mgmt_ip = Some(orig_ip);
        app.selected_device = Some(ac_id);

        // Render Inspector once so buffers sync to orig_ip
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                crate::windows::properties::draw_properties_panel(ui, &mut app);
            });
        });
        assert_eq!(app.inspector_dev_id, Some(ac_id));
        assert_eq!(app.inspector_ac_ip, "192.168.100.10/24");

        // Snapshot, apply edit, and sync buffer
        app.push_undo_snapshot();
        app.topology
            .devices
            .get_mut(&ac_id)
            .unwrap()
            .ac
            .as_mut()
            .unwrap()
            .mgmt_ip = Some(edited_ip);
        app.inspector_ac_ip = edited_ip.to_string();

        // Undo must clear inspector_dev_id so next draw refreshes inspector_ac_ip to orig_ip
        app.undo();
        assert_eq!(app.inspector_dev_id, None);

        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                crate::windows::properties::draw_properties_panel(ui, &mut app);
            });
        });
        assert_eq!(app.inspector_dev_id, Some(ac_id));
        assert_eq!(app.inspector_ac_ip, "192.168.100.10/24");
    }

    #[test]
    fn test_delete_and_reset_clear_dangling_interaction_state() {
        let ctx = egui::Context::default();
        let mut app = super::LabApp::new(None, &ctx);
        app.reset_topology("Test".into(), Topology::new(), "Test".into());
        let d1 = app.topology.add_device(DeviceKind::Router, [100.0, 100.0]);
        app.selected_device = Some(d1);
        app.dragging_device = Some(d1);
        app.pdu_source = Some(d1);
        app.pending_link = Some(super::PendingLinkStart {
            dev_id: d1,
            if_name: "ge-0/0/0".into(),
        });
        app.port_picker = Some(super::PortPickerState {
            dev_id: d1,
            screen_pos: egui::Pos2::ZERO,
            is_source: true,
        });
        app.inspector_dev_id = Some(d1);
        app.sim_auto_play = true;

        app.delete_device(d1);
        assert!(app.selected_device.is_none());
        assert!(app.dragging_device.is_none());
        assert!(app.pdu_source.is_none());
        assert!(app.pending_link.is_none());
        assert!(app.port_picker.is_none());
        assert!(app.inspector_dev_id.is_none());
        assert!(!app.sim_auto_play);

        // Also check reset_topology clears selected_trace_id & lab_report
        app.selected_trace_id = Some(42);
        app.sim_auto_play = true;
        app.reset_topology("Fresh".into(), Topology::new(), "Fresh".into());
        assert!(app.selected_trace_id.is_none());
        assert!(!app.sim_auto_play);
        assert!(app.lab_report.is_none());
    }

    #[test]
    fn test_p0_22_wall_clock_commit_confirmed_timer_and_cli_rollback_notice() {
        use junos_core::execute_cli_line;
        use std::time::{Duration, Instant};

        let ctx = egui::Context::default();
        let mut app = super::LabApp::new(None, &ctx);
        app.reset_topology("Timer Test".into(), Topology::new(), "Test".into());
        let r1 = app.topology.add_device(DeviceKind::Router, [100.0, 100.0]);
        app.open_device_console(r1);

        // Initial baseline commit
        let sess = app.cli_sessions.entry(r1).or_default();
        for cmd in ["configure", "set system host-name R1-BASE", "commit"] {
            let out = execute_cli_line(&mut app.topology, &mut app.engine, r1, sess, cmd);
            assert!(!out.is_error, "{cmd}: {}", out.text);
        }
        assert_eq!(app.topology.devices[&r1].name, "R1-BASE");

        // Perform `commit confirmed 1` (60s timer) with new hostname
        for cmd in ["set system host-name R1-TEMP", "commit confirmed 1"] {
            let out = execute_cli_line(&mut app.topology, &mut app.engine, r1, sess, cmd);
            assert!(!out.is_error, "{cmd}: {}", out.text);
        }
        assert_eq!(app.topology.devices[&r1].name, "R1-TEMP");
        assert_eq!(
            app.topology.devices[&r1]
                .junos
                .as_ref()
                .unwrap()
                .commit_confirmed_remaining,
            Some(60)
        );

        // Simulate idle 1-second wall-clock repaints (NOT clamped to 0.1s!)
        let t0 = Instant::now();
        assert!(app.tick_commit_confirmed_at(t0).is_empty());
        for sec in 1..=10 {
            assert!(app
                .tick_commit_confirmed_at(t0 + Duration::from_secs(sec))
                .is_empty());
        }
        assert_eq!(
            app.topology.devices[&r1]
                .junos
                .as_ref()
                .unwrap()
                .commit_confirmed_remaining,
            Some(50),
            "10 wall-clock seconds must decrement timer by 10s (true 1x speed)"
        );

        // Advance remaining 50 wall-clock seconds -> auto-rollback fires and appends CLI notice
        let notices = app.tick_commit_confirmed_at(t0 + Duration::from_secs(60));
        assert_eq!(notices.len(), 1);
        assert_eq!(app.topology.devices[&r1].name, "R1-BASE");
        assert_eq!(
            app.topology.devices[&r1]
                .junos
                .as_ref()
                .unwrap()
                .commit_confirmed_remaining,
            None
        );
        assert!(
            app.status_banner.contains("automatically rolled back"),
            "status_banner: {}",
            app.status_banner
        );
        let cli_scroll = app.cli_windows[&r1]
            .scrollback
            .iter()
            .map(|(s, _)| s.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            cli_scroll.contains("commit confirmed timer expired"),
            "CLI scrollback missing rollback notice: {cli_scroll}"
        );
        assert!(
            cli_scroll.contains("R1-TEMP (restored R1-BASE):"),
            "CLI scrollback must contain exact restored hostname notice: {cli_scroll}"
        );
        assert!(
            cli_scroll.contains("rollback 1"),
            "CLI scrollback must mention rollback 1 preservation: {cli_scroll}"
        );
    }

    #[test]
    fn test_p0_22_renamed_hostname_rollback_notice_reaches_cli_and_pc_remote_terminals() {
        use junos_core::{execute_cli_line, ServiceProto};
        use std::time::{Duration, Instant};

        let ctx = egui::Context::default();
        let mut app = super::LabApp::new(None, &ctx);
        app.reset_topology("P0-22 Rename Test".into(), Topology::new(), "Test".into());
        let r1 = app.topology.add_device(DeviceKind::Router, [100.0, 100.0]);
        let pc1 = app.topology.add_device(DeviceKind::Pc, [260.0, 100.0]);
        app.open_device_console(r1);
        app.open_device_console(pc1);

        // Attach PC SSH and RS-232 Serial sessions to R1
        if let Some(pc_win) = app.pc_windows.get_mut(&pc1) {
            pc_win.remote_target = Some((r1, ServiceProto::Ssh, "lab".into()));
            pc_win.serial_connected = true;
            pc_win.serial_target_dev = Some(r1);
        }

        // Baseline commit with original hostname + comment
        let sess = app.cli_sessions.entry(r1).or_default();
        for cmd in [
            "configure",
            "set system host-name CORE-ORIG",
            "commit comment \"baseline\"",
        ] {
            let out = execute_cli_line(&mut app.topology, &mut app.engine, r1, sess, cmd);
            assert!(!out.is_error, "{cmd}: {}", out.text);
        }

        // Unconfirmed commit changes `system host-name`
        for cmd in [
            "set system host-name CORE-BROKEN",
            "commit confirmed 1",
        ] {
            let out = execute_cli_line(&mut app.topology, &mut app.engine, r1, sess, cmd);
            assert!(!out.is_error, "{cmd}: {}", out.text);
        }
        assert_eq!(app.topology.devices[&r1].name, "CORE-BROKEN");

        // Trigger expiration via real wall-clock timestamps
        let t0 = Instant::now();
        assert!(app.tick_commit_confirmed_at(t0).is_empty());
        let notices = app.tick_commit_confirmed_at(t0 + Duration::from_secs(60));
        assert_eq!(notices.len(), 1);
        assert_eq!(app.topology.devices[&r1].name, "CORE-ORIG");

        // Exact notice from services.rs (including comment, restored hostname, and rollback 1)
        let exact = &notices[0];
        assert!(exact.contains("CORE-BROKEN (restored CORE-ORIG):"), "notice: {exact}");
        assert!(exact.contains("baseline"), "notice should include commit comment: {exact}");
        assert!(exact.contains("rollback 1"), "notice should mention rollback 1: {exact}");

        // Delivered verbatim into open CLI window scrollback
        let cli_scroll = app.cli_windows[&r1]
            .scrollback
            .iter()
            .map(|(s, _)| s.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            cli_scroll.contains(exact),
            "CLI scrollback must receive exact notice '{exact}', got:\n{cli_scroll}"
        );
        assert!(app.cli_windows[&r1].title.starts_with("CORE-ORIG"));

        // Delivered verbatim into open PC SSH and RS-232 Serial terminal outputs too
        let pc_win = &app.pc_windows[&pc1];
        assert!(
            pc_win.term_output.iter().any(|l| l.contains(exact)),
            "PC SSH terminal missing exact notice: {:?}",
            pc_win.term_output
        );
        assert!(
            pc_win.serial_output.iter().any(|l| l.contains(exact)),
            "PC Serial terminal missing exact notice: {:?}",
            pc_win.serial_output
        );
    }

    #[test]
    fn test_p0_23_undo_redo_preserves_cli_and_pc_edits_coalesces_and_resyncs() {
        use junos_core::{execute_cli_line, HostState};
        use std::time::{Duration, Instant};

        let ctx = egui::Context::default();
        let mut app = super::LabApp::new(None, &ctx);
        app.reset_topology("Undo Test".into(), Topology::new(), "Test".into());
        let r1 = app.topology.add_device(DeviceKind::Router, [100.0, 100.0]);
        let pc1 = app.topology.add_device(DeviceKind::Pc, [260.0, 100.0]);
        app.open_device_console(r1);
        app.open_device_console(pc1);

        // Step 1: Canvas move on R1
        app.push_undo_snapshot_labeled("Move R1");
        app.topology.devices.get_mut(&r1).unwrap().pos = [140.0, 120.0];

        // Step 2: CLI config edit + commit on R1 (with pre-mutation snapshot)
        let before_cli = app.topology.clone();
        let sess = app.cli_sessions.entry(r1).or_default();
        for cmd in ["configure exclusive", "set system host-name CORE-R1", "commit"] {
            let out = execute_cli_line(&mut app.topology, &mut app.engine, r1, sess, cmd);
            assert!(!out.is_error, "{cmd}: {}", out.text);
        }
        app.record_before_snapshot(before_cli, "CLI CORE-R1: commit", None);
        assert_eq!(app.topology.devices[&r1].name, "CORE-R1");

        // Step 3: PC IP edit (with pre-mutation snapshot)
        let before_pc = app.topology.clone();
        if let Some(d) = app.topology.devices.get_mut(&pc1) {
            d.host.as_mut().unwrap().eth0_ip = "10.50.0.10/24".parse().ok();
            HostState::apply_to_device_interfaces(d);
            app.pc_windows
                .get_mut(&pc1)
                .unwrap()
                .sync_ip_buffers_from_device(d);
        }
        app.record_before_snapshot(before_pc, "PC1 (IP Configuration)", None);
        assert_eq!(app.pc_windows[&pc1].eth0_ip_buf, "10.50.0.10");

        // Step 4: Rapid coalesced edits in PC Local Services within 2s collapse to 1 undo entry
        let t0 = Instant::now();
        let key = Some(super::UndoCoalesceKey::PcEdit(pc1, 1));
        let before_burst = app.topology.clone();
        app.topology
            .devices
            .get_mut(&pc1)
            .unwrap()
            .host
            .as_mut()
            .unwrap()
            .services
            .http_title = "A".into();
        app.history
            .push_snapshot_at(&before_burst, "PC1 (Local Services)", key, t0);
        let mid_burst = app.topology.clone();
        app.topology
            .devices
            .get_mut(&pc1)
            .unwrap()
            .host
            .as_mut()
            .unwrap()
            .services
            .http_title = "AB".into();
        app.history.push_snapshot_at(
            &mid_burst,
            "PC1 (Local Services)",
            key,
            t0 + Duration::from_millis(200),
        );
        // Should be 4 undo entries total (Move R1, CLI commit, PC IP, coalesced Services burst)
        assert_eq!(app.history.undo_stack.len(), 4);

        // Step 5: Another canvas move AFTER CLI/PC edits
        app.push_undo_snapshot_labeled("Move PC1");
        app.topology.devices.get_mut(&pc1).unwrap().pos = [320.0, 180.0];

        // Undo #1: ONLY undoes "Move PC1" — CLI hostname & PC IP & HTTP title are 100% preserved!
        app.undo();
        assert!(app.status_banner.contains("Undid: Move PC1"));
        assert_eq!(app.topology.devices[&pc1].pos, [260.0, 100.0]);
        assert_eq!(app.topology.devices[&r1].name, "CORE-R1");
        assert_eq!(
            app.topology.devices[&pc1].host.as_ref().unwrap().eth0_ip,
            "10.50.0.10/24".parse().ok()
        );
        assert_eq!(
            app.topology.devices[&pc1]
                .host
                .as_ref()
                .unwrap()
                .services
                .http_title,
            "AB"
        );
        // Exclusive lock & CLI session must be cleanly resynced after undo
        assert!(app.topology.devices[&r1]
            .junos
            .as_ref()
            .unwrap()
            .exclusive_lock
            .is_none());

        // Undo #2: Undoes coalesced HTTP title burst in 1 step
        app.undo();
        assert_eq!(
            app.topology.devices[&pc1]
                .host
                .as_ref()
                .unwrap()
                .services
                .http_title,
            "LiteJunosLab Web Server"
        );
        // CLI hostname and PC IP are STILL intact!
        assert_eq!(app.topology.devices[&r1].name, "CORE-R1");
        assert_eq!(app.pc_windows[&pc1].eth0_ip_buf, "10.50.0.10");

        // Undo #3: Undoes PC IP edit and resyncs open PC window buffer cleanly!
        app.undo();
        assert!(app.topology.devices[&pc1].host.as_ref().unwrap().eth0_ip.is_none());
        assert_eq!(app.pc_windows[&pc1].eth0_ip_buf, "");
        assert_eq!(app.topology.devices[&r1].name, "CORE-R1");

        // Redo restores PC IP and resyncs PC window buffer back!
        app.redo();
        assert!(app.status_banner.contains("Redid: PC1 (IP Configuration)"));
        assert_eq!(app.pc_windows[&pc1].eth0_ip_buf, "10.50.0.10");
    }

    #[test]
    fn test_switch_os_mode_toggle_migrates_rollbacks_rescue_and_recomputes_links() {
        use junos_core::{execute_cli_line, SwitchOsMode};

        let ctx = egui::Context::default();
        let mut app = super::LabApp::new(None, &ctx);
        app.reset_topology("Switch OS Test".into(), Topology::new(), "Test".into());
        let sw = app.topology.add_device(DeviceKind::L3Switch, [100.0, 100.0]);
        let pc = app.topology.add_device(DeviceKind::Pc, [260.0, 100.0]);
        app.topology.connect(sw, "ge-0/0/0", pc, "eth0").unwrap();

        let sess = app.cli_sessions.entry(sw).or_default();
        for cmd in [
            "configure",
            "set vlans CORP vlan-id 10",
            "set vlans CORP l3-interface irb.10",
            "set interfaces irb unit 10 family inet address 10.10.10.1/24",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members CORP",
            "commit",
            "run request system configuration rescue save",
            "set system host-name SW-ELS",
            "commit",
        ] {
            let out = execute_cli_line(&mut app.topology, &mut app.engine, sw, sess, cmd);
            assert!(!out.is_error, "{cmd}: {}", out.text);
        }

        // Toggle ELS -> Legacy
        app.toggle_switch_os_mode(sw, SwitchOsMode::Legacy);
        let dev = &app.topology.devices[&sw];
        assert_eq!(dev.os_mode, SwitchOsMode::Legacy);
        // Connected physical port must still be UP after recompute_link_states()
        assert!(
            dev.interfaces["ge-0/0/0"].is_up(),
            "recompute_link_states must keep connected ge-0/0/0 up"
        );
        let junos = dev.junos.as_ref().unwrap();
        let active_set = junos.active.render_set(&[]).join("\n");
        let rb_set = junos.rollbacks[0].config.render_set(&[]).join("\n");
        let rescue_set = junos.rescue.as_ref().unwrap().render_set(&[]).join("\n");
        assert!(active_set.contains("port-mode access"), "active: {active_set}");
        assert!(active_set.contains("vlan.10"), "active: {active_set}");
        assert!(rb_set.contains("port-mode access"), "rollback 1 not migrated: {rb_set}");
        assert!(rb_set.contains("vlan.10"), "rollback 1 l3-interface not migrated: {rb_set}");
        assert!(rescue_set.contains("port-mode access"), "rescue not migrated: {rescue_set}");
        assert!(rescue_set.contains("vlan.10"), "rescue l3-interface not migrated: {rescue_set}");
    }

    #[test]
    fn test_p0_23_open_pc_window_idle_frames_do_not_clone_or_spam_undo() {
        let ctx = egui::Context::default();
        let mut app = super::LabApp::new(None, &ctx);
        crate::theme::apply_theme(&ctx, app.theme);
        app.reset_topology("Test".into(), Topology::new(), "Test".into());
        let pc1 = app.topology.add_device(DeviceKind::Pc, [200.0, 200.0]);
        app.open_device_console(pc1);
        assert_eq!(app.history.undo_stack.len(), 0);

        for _ in 0..10 {
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::Vec2::new(1280.0, 800.0),
                )),
                ..Default::default()
            };
            let _ = ctx.run(raw, |ctx| {
                let win = app.pc_windows.get_mut(&pc1).unwrap();
                let out = crate::windows::pc::show_pc_window(
                    ctx,
                    pc1,
                    win,
                    &mut app.topology,
                    &mut app.engine,
                );
                assert!(!out.snapshotted, "idle frame must not clone Topology");
                assert!(!out.mutated);
                assert!(out.undo_before.is_none());
            });
        }
        assert_eq!(app.history.undo_stack.len(), 0);
        assert!(!app.dirty);
    }
}

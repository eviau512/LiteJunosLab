use std::collections::BTreeMap;
use std::path::PathBuf;

use junos_core::{CliSession, DeviceId, DeviceKind, LinkId, SimEngine, SwitchOsMode, Topology};

use crate::icons::IconSet;
use crate::theme::ThemeMode;
use crate::windows::cli_window::CliWindowState;
use crate::windows::pc::PcWindowState;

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

#[derive(Debug, Default)]
pub struct UndoHistory {
    pub undo_stack: Vec<Topology>,
    pub redo_stack: Vec<Topology>,
}

impl UndoHistory {
    pub fn push_snapshot(&mut self, topo: &Topology) {
        self.undo_stack.push(topo.clone());
        if self.undo_stack.len() > 40 {
            self.undo_stack.remove(0);
        }
        self.redo_stack.clear();
    }

    pub fn undo(&mut self, current: &mut Topology) -> bool {
        let Some(prev) = self.undo_stack.pop() else {
            return false;
        };
        self.redo_stack.push(current.clone());
        *current = prev;
        current.recompute_link_states();
        true
    }

    pub fn redo(&mut self, current: &mut Topology) -> bool {
        let Some(next) = self.redo_stack.pop() else {
            return false;
        };
        self.undo_stack.push(current.clone());
        *current = next;
        current.recompute_link_states();
        true
    }

    pub fn clear(&mut self) {
        self.undo_stack.clear();
        self.redo_stack.clear();
    }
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
    pub sim_step_accum: f32,
    pub commit_timer_accum: f32,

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
            sim_step_accum: 0.0,
            commit_timer_accum: 0.0,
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
        self.history.push_snapshot(&self.topology);
        self.dirty = true;
    }

    pub fn undo(&mut self) {
        if self.history.undo(&mut self.topology) {
            self.dirty = true;
            self.dragging_device = None;
            self.pending_link = None;
            self.port_picker = None;
            self.cleanup_orphaned_ui_state();
            self.status_banner = "Undo applied".into();
        }
    }

    pub fn redo(&mut self) {
        if self.history.redo(&mut self.topology) {
            self.dirty = true;
            self.dragging_device = None;
            self.pending_link = None;
            self.port_picker = None;
            self.cleanup_orphaned_ui_state();
            self.status_banner = "Redo applied".into();
        }
    }

    pub fn delete_device(&mut self, did: DeviceId) {
        self.push_undo_snapshot();
        self.topology.remove_device(did);
        self.cli_windows.remove(&did);
        self.pc_windows.remove(&did);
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
        self.selected_trace_id = None;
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
}

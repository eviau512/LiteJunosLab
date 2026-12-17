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
            self.cleanup_orphaned_ui_state();
            self.status_banner = "Undo applied".into();
        }
    }

    pub fn redo(&mut self) {
        if self.history.redo(&mut self.topology) {
            self.dirty = true;
            self.cleanup_orphaned_ui_state();
            self.status_banner = "Redo applied".into();
        }
    }

    fn cleanup_orphaned_ui_state(&mut self) {
        if let Some(d) = self.selected_device {
            if !self.topology.devices.contains_key(&d) {
                self.selected_device = None;
            }
        }
        if let Some(l) = self.selected_link {
            if !self.topology.links.contains_key(&l) {
                self.selected_link = None;
            }
        }
        let valid_ids: std::collections::BTreeSet<DeviceId> =
            self.topology.devices.keys().copied().collect();
        self.cli_windows.retain(|id, _| valid_ids.contains(id));
        self.pc_windows.retain(|id, _| valid_ids.contains(id));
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
        self.engine.clear_traces();
        self.cli_windows.clear();
        self.cli_sessions.clear();
        self.pc_windows.clear();
        self.selected_device = None;
        self.selected_link = None;
        self.history.clear();
        self.dirty = false;
        self.lab_report = None;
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
                    self.engine.clear_traces();
                    self.cli_windows.clear();
                    self.cli_sessions.clear();
                    self.pc_windows.clear();
                    self.selected_device = None;
                    self.selected_link = None;
                    self.history.clear();
                    self.dirty = false;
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
}

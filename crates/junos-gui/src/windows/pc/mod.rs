pub mod network_apps;
pub mod productivity_apps;
pub mod terminal_apps;

use std::collections::BTreeSet;

use egui::{Color32, RichText, Stroke};
use junos_core::{CliSession, Device, DeviceId, ServiceProto, SimEngine, Topology};

use crate::app_state::UndoCoalesceKey;
use crate::windows::ac_web_classic::ClassicWlcUiState;
use crate::windows::ac_web_mist::MistAcUiState;
use crate::windows::pc::terminal_apps::{
    release_remote_session_lock, reset_cli_session_ephemeral_state,
};

pub struct PcWindowOutcome {
    pub mutated: bool,
    pub undo_before: Option<(Topology, String)>,
    pub coalesce_key: Option<UndoCoalesceKey>,
    #[cfg(test)]
    pub snapshotted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcApp {
    Desktop,
    IpConfig,
    Wireless,
    CommandPrompt,
    WebBrowser,
    SerialTerminal,
    TextEditor,
    Email,
    Firewall,
    TrafficGenerator,
    TelnetSsh,
    MibBrowser,
    LocalServices,
}

impl PcApp {
    pub fn title(self) -> &'static str {
        match self {
            Self::Desktop => "Desktop",
            Self::IpConfig => "IP Configuration",
            Self::Wireless => "PC Wireless",
            Self::CommandPrompt => "Command Prompt",
            Self::WebBrowser => "Web Browser",
            Self::SerialTerminal => "Terminal (RS-232)",
            Self::TextEditor => "Text Editor",
            Self::Email => "Email Client",
            Self::Firewall => "IPv4 / IPv6 Firewall",
            Self::TrafficGenerator => "Traffic Generator",
            Self::TelnetSsh => "Telnet / SSH Client",
            Self::MibBrowser => "MIB Browser (SNMP)",
            Self::LocalServices => "Local Services",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallTab {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WirelessTab {
    Connect,
    Profiles,
    LinkInfo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailTab {
    Inbox,
    Compose,
    Sent,
    Configure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServicesTab {
    Dhcp,
    Dns,
    Http,
    Mail,
    Files,
}

#[derive(Debug, Clone)]
pub enum BrowserView {
    Home,
    Ac { ac_id: DeviceId },
    WebPage {
        server_name: String,
        title: String,
        body: String,
        status_code: u16,
    },
    Error(String),
}

pub struct PcWindowState {
    pub open: bool,
    pub active_app: PcApp,

    // IP Configuration
    pub ip_adapter_idx: usize,
    pub eth0_ip_buf: String,
    pub eth0_mask_buf: String,
    pub gw_buf: String,
    pub dns_buf: String,
    pub wlan_ip_buf: String,
    pub wlan_ipv6_buf: String,
    pub ipv6_buf: String,
    pub ipv6_gw_buf: String,
    pub ipv6_dns_buf: String,
    pub dot1x_user_buf: String,
    pub dot1x_pass_buf: String,
    pub ip_status_msg: String,

    // PC Wireless
    pub wireless_tab: WirelessTab,
    pub psk_buf: String,
    pub profile_name_buf: String,
    pub profile_ssid_buf: String,
    pub profile_psk_buf: String,
    pub wireless_status: String,

    // Command Prompt & interactive SSH/Telnet
    pub term_input: String,
    pub term_kill_buffer: String,
    pub term_output: Vec<String>,
    pub term_history: Vec<String>,
    pub term_history_idx: Option<usize>,
    pub term_needs_focus: bool,
    pub remote_target: Option<(DeviceId, ServiceProto, String)>,
    pub remote_session: CliSession,

    // Serial Terminal (RS-232)
    pub serial_target_dev: Option<DeviceId>,
    pub serial_connected: bool,
    pub serial_baud: String,
    pub serial_input: String,
    pub serial_kill_buffer: String,
    pub serial_output: Vec<String>,
    pub serial_history: Vec<String>,
    pub serial_history_idx: Option<usize>,
    pub serial_needs_focus: bool,
    pub serial_session: CliSession,

    // Telnet / SSH Client form
    pub client_proto: ServiceProto,
    pub client_host_buf: String,
    pub client_user_buf: String,
    pub client_status: String,

    // Web Browser
    pub browser_url: String,
    pub browser_history: Vec<String>,
    pub browser_hist_pos: usize,
    pub browser_view: BrowserView,
    pub classic_ui: ClassicWlcUiState,
    pub mist_ui: MistAcUiState,

    // Text Editor
    pub editor_filename: String,
    pub editor_new_name: String,
    pub editor_content: String,
    pub editor_status: String,

    // Email
    pub email_tab: EmailTab,
    pub mail_to_buf: String,
    pub mail_subj_buf: String,
    pub mail_body_buf: String,
    pub mail_status: String,
    pub selected_email_idx: Option<usize>,

    // Firewall
    pub fw_tab: FirewallTab,
    pub fw_action_deny: bool,
    pub fw_proto_idx: usize,
    pub fw_remote_ip: String,
    pub fw_wildcard: String,
    pub fw_v6_remote_ip: String,
    pub fw_v6_prefix_len: String,
    pub fw_remote_port: String,
    pub fw_local_port: String,

    // Traffic Generator
    pub tg_proto: String,
    pub tg_dst_ip: String,
    pub tg_src_port: String,
    pub tg_dst_port: String,
    pub tg_ttl: String,
    pub tg_count: String,
    pub tg_log: String,

    // MIB Browser (SNMP)
    pub mib_target: String,
    pub mib_community: String,
    pub mib_oid: String,
    pub mib_results: Vec<(String, String)>,
    pub mib_error: String,

    // Local Services
    pub services_tab: ServicesTab,
    pub dhcp_start_buf: String,
    pub dhcp_prefix_buf: String,
    pub dhcp_gw_buf: String,
    pub dhcp_dns_buf: String,
    pub dhcp_max_buf: String,
    pub dns_new_host: String,
    pub dns_new_v4: String,
    pub dns_new_v6: String,
    pub svc_status: String,
}

impl PcWindowState {
    pub fn new_for_device(dev: &Device) -> Self {
        let host = dev.host.as_ref();
        let (ip_str, mask_str) = host
            .and_then(|h| h.eth0_ip)
            .map(|c| {
                (
                    c.addr.to_string(),
                    std::net::Ipv4Addr::from(c.mask()).to_string(),
                )
            })
            .unwrap_or_default();
        let first_file = host
            .and_then(|h| h.files.keys().next().cloned())
            .unwrap_or_else(|| "readme.txt".into());
        let first_content = host
            .and_then(|h| h.files.get(&first_file).cloned())
            .unwrap_or_default();

        Self {
            open: true,
            active_app: PcApp::Desktop,
            ip_adapter_idx: 0,
            eth0_ip_buf: ip_str,
            eth0_mask_buf: if mask_str.is_empty() {
                "255.255.255.0".into()
            } else {
                mask_str
            },
            gw_buf: host
                .and_then(|h| h.gateway.map(|g| g.to_string()))
                .unwrap_or_default(),
            dns_buf: host
                .and_then(|h| h.dns.map(|d| d.to_string()))
                .unwrap_or_default(),
            wlan_ip_buf: host
                .and_then(|h| h.wlan_ip.map(|c| c.to_string()))
                .unwrap_or_default(),
            wlan_ipv6_buf: host
                .and_then(|h| h.wlan_ipv6.map(|c| c.to_string()))
                .unwrap_or_default(),
            ipv6_buf: host
                .and_then(|h| h.eth0_ipv6.map(|c| c.to_string()))
                .unwrap_or_default(),
            ipv6_gw_buf: host
                .and_then(|h| h.ipv6_gateway.map(|g| g.to_string()))
                .unwrap_or_default(),
            ipv6_dns_buf: host
                .and_then(|h| h.ipv6_dns.map(|d| d.to_string()))
                .unwrap_or_default(),
            dot1x_user_buf: host.map(|h| h.dot1x_user.clone()).unwrap_or_default(),
            dot1x_pass_buf: host.map(|h| h.dot1x_password.clone()).unwrap_or_default(),
            ip_status_msg: String::new(),
            wireless_tab: WirelessTab::Connect,
            psk_buf: String::new(),
            profile_name_buf: "CorpProfile".into(),
            profile_ssid_buf: String::new(),
            profile_psk_buf: String::new(),
            wireless_status: String::new(),
            term_input: String::new(),
            term_kill_buffer: String::new(),
            term_output: vec![format!(
                "{} Command Prompt — type 'help' or 'ipconfig /?'",
                dev.name
            )],
            term_history: Vec::new(),
            term_history_idx: None,
            term_needs_focus: true,
            remote_target: None,
            remote_session: CliSession::default(),
            serial_target_dev: None,
            serial_connected: false,
            serial_baud: "9600-8-N-1".into(),
            serial_input: String::new(),
            serial_kill_buffer: String::new(),
            serial_output: vec!["RS-232 Serial Console Ready.".into()],
            serial_history: Vec::new(),
            serial_history_idx: None,
            serial_needs_focus: true,
            serial_session: CliSession::default(),
            client_proto: ServiceProto::Ssh,
            client_host_buf: "10.10.1.1".into(),
            client_user_buf: "lab".into(),
            client_status: String::new(),
            browser_url: "http://192.168.100.10".into(),
            browser_history: Vec::new(),
            browser_hist_pos: 0,
            browser_view: BrowserView::Home,
            classic_ui: ClassicWlcUiState::default(),
            mist_ui: MistAcUiState::default(),
            editor_filename: first_file,
            editor_new_name: String::new(),
            editor_content: first_content,
            editor_status: String::new(),
            email_tab: EmailTab::Inbox,
            mail_to_buf: String::new(),
            mail_subj_buf: String::new(),
            mail_body_buf: String::new(),
            mail_status: String::new(),
            selected_email_idx: None,
            fw_tab: FirewallTab::Ipv4,
            fw_action_deny: true,
            fw_proto_idx: 1, // ICMP
            fw_remote_ip: "any".into(),
            fw_wildcard: "0.0.0.0".into(),
            fw_v6_remote_ip: "any".into(),
            fw_v6_prefix_len: String::new(),
            fw_remote_port: String::new(),
            fw_local_port: String::new(),
            tg_proto: "ICMP".into(),
            tg_dst_ip: "10.0.20.20".into(),
            tg_src_port: "50000".into(),
            tg_dst_port: "80".into(),
            tg_ttl: "64".into(),
            tg_count: "1".into(),
            tg_log: String::new(),
            mib_target: "10.10.1.1".into(),
            mib_community: "public".into(),
            mib_oid: ".1.3.6.1.2.1.1.5".into(),
            mib_results: Vec::new(),
            mib_error: String::new(),
            services_tab: ServicesTab::Dhcp,
            dhcp_start_buf: host
                .map(|h| h.services.dhcp.start_ip.to_string())
                .unwrap_or_else(|| "192.168.1.100".into()),
            dhcp_prefix_buf: host
                .map(|h| h.services.dhcp.prefix_len.to_string())
                .unwrap_or_else(|| "24".into()),
            dhcp_gw_buf: host
                .and_then(|h| h.services.dhcp.gateway.map(|g| g.to_string()))
                .unwrap_or_default(),
            dhcp_dns_buf: host
                .and_then(|h| h.services.dhcp.dns.map(|d| d.to_string()))
                .unwrap_or_default(),
            dhcp_max_buf: host
                .map(|h| h.services.dhcp.max_users.to_string())
                .unwrap_or_else(|| "50".into()),
            dns_new_host: String::new(),
            dns_new_v4: String::new(),
            dns_new_v6: String::new(),
            svc_status: String::new(),
        }
    }

    pub fn sync_ip_buffers_from_device(&mut self, dev: &Device) {
        if let Some(h) = &dev.host {
            if let Some(c) = h.eth0_ip {
                self.eth0_ip_buf = c.addr.to_string();
                self.eth0_mask_buf = std::net::Ipv4Addr::from(c.mask()).to_string();
            } else {
                self.eth0_ip_buf.clear();
            }
            self.gw_buf = h.gateway.map(|g| g.to_string()).unwrap_or_default();
            self.dns_buf = h.dns.map(|d| d.to_string()).unwrap_or_default();
            self.wlan_ip_buf = h.wlan_ip.map(|c| c.to_string()).unwrap_or_default();
            self.wlan_ipv6_buf = h.wlan_ipv6.map(|c| c.to_string()).unwrap_or_default();
            self.ipv6_buf = h.eth0_ipv6.map(|c| c.to_string()).unwrap_or_default();
            self.ipv6_gw_buf = h.ipv6_gateway.map(|g| g.to_string()).unwrap_or_default();
            self.ipv6_dns_buf = h.ipv6_dns.map(|d| d.to_string()).unwrap_or_default();
        }
    }

    /// Resyncs all PC window UI buffers & active sessions from `dev` after Undo/Redo.
    pub fn sync_all_buffers_from_device(&mut self, dev: &Device, valid_ids: &BTreeSet<DeviceId>) {
        self.sync_ip_buffers_from_device(dev);
        if let Some(h) = &dev.host {
            self.dot1x_user_buf = h.dot1x_user.clone();
            self.dot1x_pass_buf = h.dot1x_password.clone();
            self.dhcp_start_buf = h.services.dhcp.start_ip.to_string();
            self.dhcp_prefix_buf = h.services.dhcp.prefix_len.to_string();
            self.dhcp_gw_buf = h
                .services
                .dhcp
                .gateway
                .map(|g| g.to_string())
                .unwrap_or_default();
            self.dhcp_dns_buf = h
                .services
                .dhcp
                .dns
                .map(|d| d.to_string())
                .unwrap_or_default();
            self.dhcp_max_buf = h.services.dhcp.max_users.to_string();

            if let Some(content) = h.files.get(&self.editor_filename) {
                self.editor_content = content.clone();
            } else if let Some((fname, content)) = h.files.iter().next() {
                self.editor_filename = fname.clone();
                self.editor_content = content.clone();
            } else {
                self.editor_content.clear();
            }
            if self.selected_email_idx.is_some_and(|i| i >= h.inbox.len()) {
                self.selected_email_idx = None;
            }
        }
        if self
            .remote_target
            .as_ref()
            .is_some_and(|(tid, _, _)| !valid_ids.contains(tid))
        {
            self.remote_target = None;
        }
        reset_cli_session_ephemeral_state(&mut self.remote_session);

        if self
            .serial_target_dev
            .is_some_and(|tid| !valid_ids.contains(&tid))
        {
            self.serial_target_dev = None;
            self.serial_connected = false;
        }
        reset_cli_session_ephemeral_state(&mut self.serial_session);

        if matches!(self.browser_view, BrowserView::Ac { ac_id } if !valid_ids.contains(&ac_id)) {
            self.browser_view = BrowserView::Home;
        }
    }

    /// Releases any active remote SSH/Telnet and RS-232 Serial exclusive locks held by this PC.
    pub fn release_all_remote_locks(&mut self, topo: &mut Topology) {
        if let Some((tid, _, _)) = self.remote_target.take() {
            release_remote_session_lock(topo, tid, &mut self.remote_session);
            self.term_output.push("Connection closed.".into());
        } else {
            reset_cli_session_ephemeral_state(&mut self.remote_session);
        }
        if self.serial_connected {
            if let Some(tid) = self.serial_target_dev {
                release_remote_session_lock(topo, tid, &mut self.serial_session);
            } else {
                reset_cli_session_ephemeral_state(&mut self.serial_session);
            }
            self.serial_connected = false;
        } else {
            reset_cli_session_ephemeral_state(&mut self.serial_session);
        }
    }
}

fn pc_host_snapshot(topo: &Topology, dev_id: DeviceId) -> Option<Vec<u8>> {
    topo.devices
        .get(&dev_id)
        .and_then(|d| serde_json::to_vec(&d.host).ok())
}

/// True iff this egui frame contains any user interaction event that could edit a directly-bound
/// text field or activate a button/checkbox/radio widget. Idle frames, mouse hovers, scrolls,
/// and periodic timer repaints return `false` so `show_pc_window` performs ZERO `Topology::clone()`.
fn ctx_has_mutating_input_event(ctx: &egui::Context) -> bool {
    ctx.input(|i| {
        i.events.iter().any(|ev| {
            matches!(
                ev,
                egui::Event::PointerButton { .. }
                    | egui::Event::Touch { .. }
                    | egui::Event::Key { pressed: true, .. }
                    | egui::Event::Text(_)
                    | egui::Event::Paste(_)
                    | egui::Event::Cut
                    | egui::Event::Ime(_)
            )
        })
    })
}

/// True iff this egui frame contains a pointer/touch click or Enter/Space activation event
/// (used for form-buffered PC apps whose text boxes only write into `PcWindowState` buffers
/// and only mutate `Topology` on button/checkbox/radio/Enter interaction).
fn ctx_has_pointer_or_submit_event(ctx: &egui::Context) -> bool {
    ctx.input(|i| {
        i.events.iter().any(|ev| {
            matches!(
                ev,
                egui::Event::PointerButton { .. }
                    | egui::Event::Touch { .. }
                    | egui::Event::Key {
                        key: egui::Key::Enter | egui::Key::Space,
                        pressed: true,
                        ..
                    }
            )
        })
    })
}

pub fn show_pc_window(
    ctx: &egui::Context,
    dev_id: DeviceId,
    win: &mut PcWindowState,
    topo: &mut Topology,
    engine: &mut SimEngine,
) -> PcWindowOutcome {
    if !win.open {
        return PcWindowOutcome {
            mutated: false,
            undo_before: None,
            coalesce_key: None,
            #[cfg(test)]
            snapshotted: false,
        };
    }
    let Some(dev_name) = topo.devices.get(&dev_id).map(|d| d.name.clone()) else {
        win.release_all_remote_locks(topo);
        win.open = false;
        return PcWindowOutcome {
            mutated: false,
            undo_before: None,
            coalesce_key: None,
            #[cfg(test)]
            snapshotted: false,
        };
    };

    // Only snapshot `Topology` lazily on frames that can actually mutate topology for the active app!
    // - Desktop: never mutates Topology.
    // - CommandPrompt / SerialTerminal: handled lazily inside `terminal_apps` on Enter / Ctrl+D only.
    // - LocalServices / Email(Configure): TextEdits bind directly to `host`, so snapshot on any mutating input event.
    // - Other apps (IpConfig, Wireless, Firewall, WebBrowser, etc.): snapshot only on click/touch/Enter/Space.
    let needs_upfront_snapshot = match win.active_app {
        PcApp::Desktop | PcApp::CommandPrompt | PcApp::SerialTerminal => false,
        PcApp::LocalServices => ctx_has_mutating_input_event(ctx),
        PcApp::Email if win.email_tab == EmailTab::Configure => ctx_has_mutating_input_event(ctx),
        _ => ctx_has_pointer_or_submit_event(ctx),
    };

    let (before_topo, before_host) = if needs_upfront_snapshot {
        (Some(topo.clone()), pc_host_snapshot(topo, dev_id))
    } else {
        (None, None)
    };
    #[cfg(test)]
    let mut snapshotted = before_topo.is_some();

    let mut remote_mutated = false;
    let mut terminal_outcome: Option<terminal_apps::TerminalDrawOutcome> = None;

    let mut open = win.open;
    egui::Window::new(format!("PC Desktop — {dev_name}"))
        .id(egui::Id::new(("pc_win", dev_id.0)))
        .open(&mut open)
        .default_size([860.0, 580.0])
        .min_size([620.0, 420.0])
        .resizable(true)
        .show(ctx, |ui| {
            // Top Packet-Tracer style quick bar
            ui.horizontal(|ui| {
                if ui
                    .selectable_label(win.active_app == PcApp::Desktop, "Desktop")
                    .clicked()
                {
                    win.active_app = PcApp::Desktop;
                }
                ui.separator();
                for (app, label) in [
                    (PcApp::IpConfig, "IP Config"),
                    (PcApp::Wireless, "Wi-Fi"),
                    (PcApp::CommandPrompt, "Cmd Prompt"),
                    (PcApp::WebBrowser, "Browser"),
                    (PcApp::Firewall, "Firewall"),
                    (PcApp::LocalServices, "Services"),
                ] {
                    if ui.selectable_label(win.active_app == app, label).clicked() {
                        win.active_app = app;
                        if app == PcApp::CommandPrompt {
                            win.term_needs_focus = true;
                        }
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(win.active_app.title())
                            .small()
                            .color(Color32::from_rgb(56, 189, 248)),
                    );
                });
            });
            ui.separator();

            match win.active_app {
                PcApp::Desktop => draw_desktop_launcher(ui, win),
                PcApp::IpConfig => network_apps::draw_ip_config(ui, dev_id, win, topo, engine),
                PcApp::Wireless => network_apps::draw_wireless(ui, dev_id, win, topo),
                PcApp::Firewall => network_apps::draw_firewall(ui, dev_id, win, topo),
                PcApp::TrafficGenerator => {
                    network_apps::draw_traffic_generator(ui, dev_id, win, topo, engine)
                }
                PcApp::CommandPrompt => {
                    terminal_outcome = Some(terminal_apps::draw_command_prompt(
                        ctx, ui, dev_id, win, topo, engine,
                    ));
                }
                PcApp::SerialTerminal => {
                    terminal_outcome = Some(terminal_apps::draw_serial_terminal(
                        ctx, ui, dev_id, win, topo, engine,
                    ));
                }
                PcApp::TelnetSsh => {
                    terminal_apps::draw_telnet_ssh_client(ui, dev_id, win, topo, engine)
                }
                PcApp::WebBrowser => {
                    remote_mutated =
                        productivity_apps::draw_web_browser(ui, dev_id, win, topo, engine);
                    if remote_mutated {
                        junos_core::sync_ap_adoptions(topo);
                    }
                }
                PcApp::TextEditor => productivity_apps::draw_text_editor(ui, dev_id, win, topo),
                PcApp::Email => productivity_apps::draw_email_client(ui, dev_id, win, topo, engine),
                PcApp::MibBrowser => {
                    productivity_apps::draw_mib_browser(ui, dev_id, win, topo, engine)
                }
                PcApp::LocalServices => {
                    productivity_apps::draw_local_services(ui, dev_id, win, topo)
                }
            }
        });
    if !open {
        win.release_all_remote_locks(topo);
    }
    win.open = open;

    if let Some(term) = terminal_outcome {
        #[cfg(test)]
        {
            snapshotted = snapshotted || term.snapshotted;
        }
        return PcWindowOutcome {
            mutated: term.mutated,
            undo_before: term.undo_before,
            coalesce_key: None,
            #[cfg(test)]
            snapshotted,
        };
    }

    let host_mutated = before_host.is_some() && pc_host_snapshot(topo, dev_id) != before_host;
    let mutated = remote_mutated || host_mutated;
    let coalesce_key = match win.active_app {
        PcApp::LocalServices => Some(UndoCoalesceKey::PcEdit(dev_id, 1)),
        PcApp::Email if win.email_tab == EmailTab::Configure => {
            Some(UndoCoalesceKey::PcEdit(dev_id, 2))
        }
        _ => None,
    };
    let label = format!("{dev_name} ({})", win.active_app.title());
    let undo_before = if mutated {
        before_topo.map(|bt| (bt, label))
    } else {
        None
    };
    PcWindowOutcome {
        mutated,
        undo_before,
        coalesce_key,
        #[cfg(test)]
        snapshotted,
    }
}

fn draw_desktop_launcher(ui: &mut egui::Ui, win: &mut PcWindowState) {
    ui.add_space(6.0);
    ui.label(
        RichText::new("Packet-Tracer Style Workstation Desktop")
            .size(15.0)
            .strong(),
    );
    ui.label(
        RichText::new("Launch any networking tool, client, or local server service.")
            .small()
            .color(Color32::GRAY),
    );
    ui.add_space(10.0);

    let apps: [(PcApp, &str, &str, Color32); 12] = [
        (
            PcApp::IpConfig,
            "IP Configuration",
            "IPv4/IPv6 Static, DHCP, SLAAC, 802.1X",
            Color32::from_rgb(56, 189, 248),
        ),
        (
            PcApp::Wireless,
            "PC Wireless",
            "Scan SSIDs, WPA2 Connect, Profiles",
            Color32::from_rgb(45, 212, 191),
        ),
        (
            PcApp::CommandPrompt,
            "Command Prompt",
            "ipconfig, ping, tracert, arp, ssh, ftp",
            Color32::from_rgb(52, 211, 153),
        ),
        (
            PcApp::WebBrowser,
            "Web Browser",
            "Zero-lag WLC, Mist-AC & HTTP viewer",
            Color32::from_rgb(99, 102, 241),
        ),
        (
            PcApp::SerialTerminal,
            "Terminal (RS-232)",
            "Console cable to any Junos device",
            Color32::from_rgb(245, 158, 11),
        ),
        (
            PcApp::TextEditor,
            "Text Editor",
            "Edit local files, configs & HTML",
            Color32::from_rgb(148, 163, 184),
        ),
        (
            PcApp::Email,
            "Email",
            "SMTP / POP3 mail client",
            Color32::from_rgb(244, 114, 182),
        ),
        (
            PcApp::Firewall,
            "IPv4 / IPv6 Firewall",
            "Inbound ACL rules & Packet Inspector",
            Color32::from_rgb(248, 113, 113),
        ),
        (
            PcApp::TrafficGenerator,
            "Traffic Generator",
            "Craft custom ICMP/TCP/UDP/HTTP/ARP",
            Color32::from_rgb(168, 85, 247),
        ),
        (
            PcApp::TelnetSsh,
            "Telnet / SSH Client",
            "Remote L2/L3 management session",
            Color32::from_rgb(34, 211, 238),
        ),
        (
            PcApp::MibBrowser,
            "MIB Browser",
            "Query SNMP OIDs on routers/hosts",
            Color32::from_rgb(251, 191, 36),
        ),
        (
            PcApp::LocalServices,
            "Local Services",
            "Run DHCP, DNS, HTTP, Mail, TFTP/FTP",
            Color32::from_rgb(129, 140, 248),
        ),
    ];

    egui::Grid::new("pc_desktop_grid")
        .spacing([12.0, 12.0])
        .show(ui, |ui| {
            for (idx, (app, title, desc, accent)) in apps.into_iter().enumerate() {
                let frame = egui::Frame::new()
                    .fill(ui.visuals().widgets.inactive.bg_fill)
                    .stroke(Stroke::new(1.0, Color32::from_rgb(51, 65, 85)))
                    .corner_radius(8)
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        ui.set_width(172.0);
                        ui.set_height(66.0);
                        ui.horizontal(|ui| {
                            ui.colored_label(accent, "■");
                            ui.label(RichText::new(title).strong());
                        });
                        ui.add_space(4.0);
                        ui.add(
                            egui::Label::new(RichText::new(desc).small().color(Color32::GRAY))
                                .wrap(),
                        );
                    });
                let click = ui.interact(
                    frame.response.rect,
                    ui.id().with(("desk_tile", title)),
                    egui::Sense::click(),
                );
                if click.hovered() {
                    ui.painter().rect_stroke(
                        frame.response.rect,
                        8.0,
                        Stroke::new(1.5, accent),
                        egui::StrokeKind::Outside,
                    );
                }
                if click.clicked() {
                    win.active_app = app;
                    if app == PcApp::CommandPrompt {
                        win.term_needs_focus = true;
                    }
                    if app == PcApp::SerialTerminal {
                        win.serial_needs_focus = true;
                    }
                }
                if (idx + 1) % 4 == 0 {
                    ui.end_row();
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, Key, Modifiers, Pos2, RawInput, Rect, Vec2};
    use junos_core::{execute_cli_line, DeviceKind};

    fn run_pc_frame(
        ctx: &egui::Context,
        dev_id: DeviceId,
        win: &mut PcWindowState,
        topo: &mut Topology,
        engine: &mut SimEngine,
        events: Vec<Event>,
    ) -> PcWindowOutcome {
        let mut out = PcWindowOutcome {
            mutated: false,
            undo_before: None,
            coalesce_key: None,
            snapshotted: false,
        };
        let raw = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1024.0, 720.0))),
            events,
            ..Default::default()
        };
        let _ = ctx.run(raw, |ctx| {
            out = show_pc_window(ctx, dev_id, win, topo, engine);
        });
        out
    }

    #[test]
    fn test_p0_23_pc_window_idle_and_hover_frames_do_not_clone_topology() {
        let ctx = egui::Context::default();
        let mut topo = Topology::starter_pc_services_lab();
        let mut engine = SimEngine::new();
        let pc_id = topo
            .devices
            .values()
            .find(|d| d.kind == DeviceKind::Pc)
            .unwrap()
            .id;
        let mut win = PcWindowState::new_for_device(&topo.devices[&pc_id]);

        for app in [
            PcApp::Desktop,
            PcApp::IpConfig,
            PcApp::Wireless,
            PcApp::CommandPrompt,
            PcApp::WebBrowser,
            PcApp::SerialTerminal,
            PcApp::TextEditor,
            PcApp::Email,
            PcApp::Firewall,
            PcApp::TrafficGenerator,
            PcApp::TelnetSsh,
            PcApp::MibBrowser,
            PcApp::LocalServices,
        ] {
            win.active_app = app;
            // Pure idle frame (no events): MUST NOT clone Topology or push Undo
            let idle = run_pc_frame(&ctx, pc_id, &mut win, &mut topo, &mut engine, vec![]);
            assert!(
                !idle.snapshotted,
                "idle frame in {app:?} must NOT clone Topology"
            );
            assert!(!idle.mutated);
            assert!(idle.undo_before.is_none());

            // Mouse hover/move frame: MUST NOT clone Topology or push Undo
            let hover = run_pc_frame(
                &ctx,
                pc_id,
                &mut win,
                &mut topo,
                &mut engine,
                vec![Event::PointerMoved(Pos2::new(120.0, 120.0))],
            );
            assert!(
                !hover.snapshotted,
                "hover frame in {app:?} must NOT clone Topology"
            );
            assert!(!hover.mutated);
            assert!(hover.undo_before.is_none());
        }
    }

    #[test]
    fn test_p0_23_ssh_config_mode_readonly_show_pushes_zero_undo_entries() {
        let ctx = egui::Context::default();
        let mut topo = Topology::new();
        let r1 = topo.add_device(DeviceKind::Router, [0.0, 0.0]);
        let pc1 = topo.add_device(DeviceKind::Pc, [150.0, 0.0]);
        let mut engine = SimEngine::new();

        let mut win = PcWindowState::new_for_device(&topo.devices[&pc1]);
        win.active_app = PcApp::CommandPrompt;
        win.remote_target = Some((r1, ServiceProto::Ssh, "lab".into()));
        // Enter configuration mode on the remote session
        let out = execute_cli_line(&mut topo, &mut engine, r1, &mut win.remote_session, "configure");
        assert!(!out.is_error);

        // Initial layout frame focuses the SSH prompt input
        let init = run_pc_frame(&ctx, pc1, &mut win, &mut topo, &mut engine, vec![]);
        assert!(!init.snapshotted);
        assert!(init.undo_before.is_none());

        // Typing characters does NOT clone Topology
        let typing = run_pc_frame(
            &ctx,
            pc1,
            &mut win,
            &mut topo,
            &mut engine,
            vec![Event::Text("show".into())],
        );
        assert!(!typing.snapshotted, "typing in SSH prompt must NOT clone Topology");
        assert!(typing.undo_before.is_none());

        // Submitting read-only `show` in config mode pushes 0 Undo entries and skips Topology clone
        win.term_input = "show".into();
        let show_res = run_pc_frame(
            &ctx,
            pc1,
            &mut win,
            &mut topo,
            &mut engine,
            vec![Event::Key {
                key: Key::Enter,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
        );
        assert!(
            !show_res.snapshotted,
            "read-only `show` in config mode should skip Topology clone"
        );
        assert!(
            !show_res.mutated && show_res.undo_before.is_none(),
            "read-only `show` in config mode must push 0 Undo entries"
        );

        // Also verify `status`, `commit check`, and `run show version` push 0 Undo entries
        for ro_cmd in ["status", "commit check", "run show version"] {
            win.term_input = ro_cmd.into();
            let ro_res = run_pc_frame(
                &ctx,
                pc1,
                &mut win,
                &mut topo,
                &mut engine,
                vec![Event::Key {
                    key: Key::Enter,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Modifiers::NONE,
                }],
            );
            assert!(
                !ro_res.mutated && ro_res.undo_before.is_none(),
                "read-only config cmd '{ro_cmd}' must push 0 Undo entries"
            );
        }

        // Now submit a real mutating command `set system host-name R1-EDITED` -> MUST push Undo!
        win.term_input = "set system host-name R1-EDITED".into();
        let set_res = run_pc_frame(
            &ctx,
            pc1,
            &mut win,
            &mut topo,
            &mut engine,
            vec![Event::Key {
                key: Key::Enter,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: Modifiers::NONE,
            }],
        );
        assert!(set_res.snapshotted);
        assert!(set_res.mutated);
        assert!(
            set_res.undo_before.is_some(),
            "real config mutation `set` must return a pre-mutation Undo snapshot"
        );
    }
}

use egui::{Color32, RichText};
use junos_core::labs::{all_labs, verify_lab};

use crate::app_state::{LabApp, PendingDiscardAction};

pub fn show_lab_browser_window(ctx: &egui::Context, app: &mut LabApp) {
    if !app.show_lab_browser {
        return;
    }

    let mut open = true;
    egui::Window::new("Lab Library — Curated JNCIA / JNCIS Scenarios")
        .open(&mut open)
        .default_size([760.0, 480.0])
        .min_size([560.0, 360.0])
        .resizable(true)
        .show(ctx, |ui| {
            let labs = all_labs();
            ui.columns(2, |cols| {
                cols[0].heading("Tracks & Labs");
                cols[0].separator();
                egui::ScrollArea::vertical()
                    .id_salt("lab_list_scroll")
                    .show(&mut cols[0], |ui| {
                        for spec in &labs {
                            let selected = app.selected_lab_id == spec.id;
                            let resp = ui.selectable_label(
                                selected,
                                format!("[{}] {}", spec.track, spec.title),
                            );
                            if resp.clicked() {
                                app.selected_lab_id = spec.id.to_string();
                                app.lab_report = None;
                            }
                        }
                    });

                cols[1].heading("Lab Details & Verifier");
                cols[1].separator();
                egui::ScrollArea::vertical()
                    .id_salt("lab_detail_scroll")
                    .auto_shrink([false, false])
                    .show(&mut cols[1], |ui| {
                        if let Some(spec) = labs.iter().find(|l| l.id == app.selected_lab_id) {
                            ui.label(RichText::new(spec.title).strong().size(15.0));
                            ui.label(
                                RichText::new(format!(
                                    "Track: {} · Level: {}",
                                    spec.track, spec.difficulty
                                ))
                                .small()
                                .color(crate::theme::accent_primary(ui.visuals().dark_mode)),
                            );
                            ui.add_space(6.0);
                            ui.label(spec.summary);
                            ui.add_space(6.0);
                            ui.label(RichText::new("Objectives:").strong());
                            for obj in spec.objectives {
                                ui.label(format!("  • {obj}"));
                            }
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                if ui.button("Load This Lab").clicked() {
                                    app.request_action(
                                        ctx,
                                        PendingDiscardAction::LoadCuratedLab(spec.id.to_string()),
                                    );
                                }
                                if ui.button("Verify Active Topology").clicked() {
                                    let prev_mode = app.engine.mode;
                                    app.engine.mode = junos_core::SimMode::Realtime;
                                    app.lab_report = Some(verify_lab(
                                        spec.id,
                                        &mut app.topology,
                                        &mut app.engine,
                                    ));
                                    app.engine.mode = prev_mode;
                                }
                            });

                            if let Some(rep) = &app.lab_report {
                                ui.add_space(8.0);
                                ui.separator();
                                let header_col = if rep.all_passed() {
                                    Color32::from_rgb(16, 185, 129)
                                } else {
                                    Color32::from_rgb(245, 158, 11)
                                };
                                ui.label(
                                    RichText::new(if rep.all_passed() {
                                        "Verification: ALL CHECKS PASSED"
                                    } else {
                                        "Verification Results:"
                                    })
                                    .strong()
                                    .color(header_col),
                                );
                                for chk in &rep.checks {
                                    let (badge, col) = if chk.passed {
                                        ("[PASS]", Color32::from_rgb(52, 211, 153))
                                    } else {
                                        ("[FAIL]", Color32::from_rgb(248, 113, 113))
                                    };
                                    ui.horizontal_wrapped(|ui| {
                                        ui.colored_label(col, badge);
                                        ui.label(RichText::new(&chk.name).strong());
                                        ui.label(
                                            RichText::new(&chk.detail).small().color(Color32::GRAY),
                                        );
                                    });
                                }
                            }
                        }
                    });
            });
        });

    if !open {
        app.show_lab_browser = false;
    }
}

use egui::{Color32, CornerRadius, Stroke, Style, Visuals};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    SlateDark,
    CrispLight,
}

pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let mut style = Style::default();
    let mut visuals = match mode {
        ThemeMode::SlateDark => {
            let mut v = Visuals::dark();
            v.panel_fill = Color32::from_rgb(15, 23, 42); // Slate 900
            v.window_fill = Color32::from_rgb(30, 41, 59); // Slate 800
            v.extreme_bg_color = Color32::from_rgb(10, 15, 28);
            v.faint_bg_color = Color32::from_rgb(24, 33, 50);
            v.widgets.noninteractive.bg_fill = Color32::from_rgb(30, 41, 59);
            v.widgets.noninteractive.bg_stroke =
                Stroke::new(1.0, Color32::from_rgb(51, 65, 85));
            v.widgets.inactive.bg_fill = Color32::from_rgb(38, 50, 70);
            v.widgets.hovered.bg_fill = Color32::from_rgb(51, 65, 85);
            v.widgets.active.bg_fill = Color32::from_rgb(14, 165, 233);
            v.selection.bg_fill = Color32::from_rgba_unmultiplied(56, 189, 248, 70);
            v.selection.stroke = Stroke::new(1.5, Color32::from_rgb(56, 189, 248));
            v
        }
        ThemeMode::CrispLight => {
            let mut v = Visuals::light();
            v.panel_fill = Color32::from_rgb(248, 250, 252);
            v.window_fill = Color32::WHITE;
            v.extreme_bg_color = Color32::from_rgb(241, 245, 249);
            v.faint_bg_color = Color32::from_rgb(241, 245, 249);
            v.widgets.noninteractive.bg_stroke =
                Stroke::new(1.0, Color32::from_rgb(203, 213, 225));
            v.selection.bg_fill = Color32::from_rgba_unmultiplied(14, 165, 233, 45);
            v.selection.stroke = Stroke::new(1.5, Color32::from_rgb(2, 132, 199));
            v
        }
    };

    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    ctx.set_style(style);
}

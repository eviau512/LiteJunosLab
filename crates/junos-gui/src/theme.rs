use egui::{Color32, CornerRadius, Stroke, Style, Visuals};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    EmeraldDark,
    CrispLight,
}

/// Primary brand accent matching the Concept C Enterprise Emerald Hex identity.
pub fn accent_primary(dark_mode: bool) -> Color32 {
    if dark_mode {
        Color32::from_rgb(45, 212, 191) // #2DD4BF
    } else {
        Color32::from_rgb(15, 118, 110) // #0F766E
    }
}

/// Soft translucent accent fill for selection boxes and highlights.
pub fn accent_fill(dark_mode: bool) -> Color32 {
    if dark_mode {
        Color32::from_rgba_unmultiplied(20, 184, 166, 36)
    } else {
        Color32::from_rgba_unmultiplied(13, 148, 136, 30)
    }
}

/// Adaptive card container background that keeps crisp contrast in both Emerald Dark & Crisp Light.
pub fn card_fill(dark_mode: bool) -> Color32 {
    if dark_mode {
        Color32::from_rgb(15, 36, 45)
    } else {
        Color32::from_rgb(233, 243, 243)
    }
}

/// Adaptive sidebar / header container background for AC dashboards and app panels.
pub fn sidebar_fill(dark_mode: bool) -> Color32 {
    if dark_mode {
        Color32::from_rgb(10, 26, 33)
    } else {
        Color32::from_rgb(218, 236, 236)
    }
}

pub fn apply_theme(ctx: &egui::Context, mode: ThemeMode) {
    let mut style = Style::default();
    let mut visuals = match mode {
        ThemeMode::EmeraldDark => {
            let mut v = Visuals::dark();
            v.panel_fill = Color32::from_rgb(10, 26, 33); // #0A1A21 Carbon-Teal
            v.window_fill = Color32::from_rgb(15, 36, 45); // #0F242D Deep Teal Slate
            v.extreme_bg_color = Color32::from_rgb(6, 17, 22); // #061116 Canvas Deep
            v.faint_bg_color = Color32::from_rgb(12, 31, 39);
            v.widgets.noninteractive.bg_fill = Color32::from_rgb(15, 36, 45);
            v.widgets.noninteractive.bg_stroke =
                Stroke::new(1.0, Color32::from_rgb(27, 63, 74)); // #1B3F4A Metallic Teal
            v.widgets.inactive.bg_fill = Color32::from_rgb(20, 47, 58);
            v.widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(27, 63, 74));
            v.widgets.hovered.bg_fill = Color32::from_rgb(27, 63, 74);
            v.widgets.hovered.bg_stroke = Stroke::new(1.0, Color32::from_rgb(45, 212, 191));
            v.widgets.active.bg_fill = Color32::from_rgb(13, 148, 136); // #0D9488 Teal 600
            v.widgets.active.fg_stroke = Stroke::new(1.5, Color32::from_rgb(248, 250, 252));
            v.selection.bg_fill = Color32::from_rgba_unmultiplied(20, 184, 166, 64);
            v.selection.stroke = Stroke::new(1.5, Color32::from_rgb(45, 212, 191));
            v.hyperlink_color = Color32::from_rgb(45, 212, 191);
            v
        }
        ThemeMode::CrispLight => {
            let mut v = Visuals::light();
            v.panel_fill = Color32::from_rgb(242, 248, 248); // #F2F8F8 Mint-Neutral
            v.window_fill = Color32::WHITE;
            v.extreme_bg_color = Color32::from_rgb(233, 243, 243); // #E9F3F3
            v.faint_bg_color = Color32::from_rgb(233, 243, 243);
            v.widgets.noninteractive.bg_stroke =
                Stroke::new(1.0, Color32::from_rgb(186, 214, 214)); // #BAD6D6
            v.widgets.inactive.bg_fill = Color32::from_rgb(225, 239, 239);
            v.widgets.hovered.bg_fill = Color32::from_rgb(209, 233, 232);
            v.widgets.hovered.bg_stroke = Stroke::new(1.0, Color32::from_rgb(13, 148, 136));
            v.widgets.active.bg_fill = Color32::from_rgb(13, 148, 136);
            v.widgets.active.fg_stroke = Stroke::new(1.5, Color32::WHITE);
            v.selection.bg_fill = Color32::from_rgba_unmultiplied(13, 148, 136, 42);
            v.selection.stroke = Stroke::new(1.5, Color32::from_rgb(15, 118, 110));
            v.hyperlink_color = Color32::from_rgb(15, 118, 110);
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

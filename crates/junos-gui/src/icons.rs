use egui::{ColorImage, Context, SizeHint, TextureFilter, TextureHandle, TextureOptions};
use junos_core::{DeviceKind, SwitchOsMode};

const SVG_ROUTER: &[u8] = include_bytes!("../../../assets/icons/router.svg");
const SVG_SRX: &[u8] = include_bytes!("../../../assets/icons/srx.svg");
const SVG_L2SW: &[u8] = include_bytes!("../../../assets/icons/l2sw.svg");
const SVG_L3SW: &[u8] = include_bytes!("../../../assets/icons/l3sw.svg");
const SVG_L3SW_LEGACY: &[u8] = include_bytes!("../../../assets/icons/l3sw_legacy.svg");
const SVG_WLC_CLASSIC: &[u8] = include_bytes!("../../../assets/icons/wlc_classic.svg");
const SVG_MIST_AC: &[u8] = include_bytes!("../../../assets/icons/mist_ac.svg");
const SVG_AP: &[u8] = include_bytes!("../../../assets/icons/ap.svg");
const SVG_PC: &[u8] = include_bytes!("../../../assets/icons/pc.svg");
const PNG_LOGO: &[u8] = include_bytes!("../../../assets/icons/logo.png");

pub struct IconSet {
    pub router: TextureHandle,
    pub srx: TextureHandle,
    pub l2sw: TextureHandle,
    pub l3sw: TextureHandle,
    pub l3sw_legacy: TextureHandle,
    pub wlc_classic: TextureHandle,
    pub mist_ac: TextureHandle,
    pub ap: TextureHandle,
    pub pc: TextureHandle,
    pub logo: TextureHandle,
}

impl IconSet {
    pub fn load(ctx: &Context) -> Self {
        Self {
            router: load_svg_texture(ctx, "icon_router", SVG_ROUTER),
            srx: load_svg_texture(ctx, "icon_srx", SVG_SRX),
            l2sw: load_svg_texture(ctx, "icon_l2sw", SVG_L2SW),
            l3sw: load_svg_texture(ctx, "icon_l3sw", SVG_L3SW),
            l3sw_legacy: load_svg_texture(ctx, "icon_l3sw_legacy", SVG_L3SW_LEGACY),
            wlc_classic: load_svg_texture(ctx, "icon_wlc_classic", SVG_WLC_CLASSIC),
            mist_ac: load_svg_texture(ctx, "icon_mist_ac", SVG_MIST_AC),
            ap: load_svg_texture(ctx, "icon_ap", SVG_AP),
            pc: load_svg_texture(ctx, "icon_pc", SVG_PC),
            logo: load_png_texture(ctx, "icon_logo", PNG_LOGO),
        }
    }

    pub fn for_device(&self, kind: DeviceKind) -> &TextureHandle {
        match kind {
            DeviceKind::Router => &self.router,
            DeviceKind::Srx => &self.srx,
            DeviceKind::L2Switch => &self.l2sw,
            DeviceKind::L3Switch => &self.l3sw,
            DeviceKind::WlcClassic => &self.wlc_classic,
            DeviceKind::MistAc => &self.mist_ac,
            DeviceKind::WirelessAp => &self.ap,
            DeviceKind::Pc => &self.pc,
        }
    }

    pub fn for_device_with_mode(&self, kind: DeviceKind, os_mode: SwitchOsMode) -> &TextureHandle {
        match (kind, os_mode) {
            (DeviceKind::L3Switch, SwitchOsMode::Legacy) => &self.l3sw_legacy,
            _ => self.for_device(kind),
        }
    }

    pub fn logo(&self) -> &TextureHandle {
        &self.logo
    }
}

pub fn load_app_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory_with_format(PNG_LOGO, image::ImageFormat::Png).ok()?;
    let rgba = img.to_rgba8();
    let (width, height) = rgba.dimensions();
    Some(egui::IconData {
        rgba: rgba.into_raw(),
        width,
        height,
    })
}

fn load_png_texture(ctx: &Context, name: &str, bytes: &[u8]) -> TextureHandle {
    let image = image::load_from_memory_with_format(bytes, image::ImageFormat::Png)
        .map(|img| {
            let rgba = img.to_rgba8();
            let (w, h) = rgba.dimensions();
            ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba)
        })
        .unwrap_or_else(|_| ColorImage::example());
    let opts = TextureOptions::LINEAR.with_mipmap_mode(Some(TextureFilter::Linear));
    ctx.load_texture(name, image, opts)
}

fn load_svg_texture(ctx: &Context, name: &str, bytes: &[u8]) -> TextureHandle {
    let image = egui_extras::image::load_svg_bytes_with_size(bytes, Some(SizeHint::Size(256, 256)))
        .unwrap_or_else(|_| ColorImage::example());
    let opts = TextureOptions::LINEAR.with_mipmap_mode(Some(TextureFilter::Linear));
    ctx.load_texture(name, image, opts)
}

#[cfg(test)]
mod tests {
    use super::{load_app_icon, SVG_L3SW, SVG_L3SW_LEGACY, SVG_ROUTER, SVG_SRX};

    #[test]
    fn test_load_app_icon_returns_valid_rgba() {
        let icon = load_app_icon().expect("logo.png should decode to egui::IconData");
        assert_eq!(icon.width, 256);
        assert_eq!(icon.height, 256);
        assert_eq!(icon.rgba.len(), 256 * 256 * 4);
    }

    #[test]
    fn test_l3sw_els_and_legacy_svgs_are_distinct() {
        let els = std::str::from_utf8(SVG_L3SW).expect("valid utf8 SVG");
        let legacy = std::str::from_utf8(SVG_L3SW_LEGACY).expect("valid utf8 SVG");
        assert!(els.contains("<svg"));
        assert!(legacy.contains("<svg"));
        assert_ne!(els, legacy);
    }

    #[test]
    fn test_srx_svg_is_valid_and_distinct() {
        let srx = std::str::from_utf8(SVG_SRX).expect("valid utf8 SVG");
        let router = std::str::from_utf8(SVG_ROUTER).expect("valid utf8 SVG");
        let l3sw = std::str::from_utf8(SVG_L3SW).expect("valid utf8 SVG");
        assert!(srx.contains("<svg"));
        assert_ne!(srx, router);
        assert_ne!(srx, l3sw);
    }
}

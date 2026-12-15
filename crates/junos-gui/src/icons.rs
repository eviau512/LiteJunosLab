use egui::{ColorImage, Context, SizeHint, TextureFilter, TextureHandle, TextureOptions};
use junos_core::DeviceKind;

const SVG_ROUTER: &[u8] = include_bytes!("../../../assets/icons/router.svg");
const SVG_L2SW: &[u8] = include_bytes!("../../../assets/icons/l2sw.svg");
const SVG_L3SW: &[u8] = include_bytes!("../../../assets/icons/l3sw.svg");
const SVG_WLC_CLASSIC: &[u8] = include_bytes!("../../../assets/icons/wlc_classic.svg");
const SVG_MIST_AC: &[u8] = include_bytes!("../../../assets/icons/mist_ac.svg");
const SVG_AP: &[u8] = include_bytes!("../../../assets/icons/ap.svg");
const SVG_PC: &[u8] = include_bytes!("../../../assets/icons/pc.svg");
const SVG_LOGO: &[u8] = include_bytes!("../../../assets/icons/logo.svg");

pub struct IconSet {
    pub router: TextureHandle,
    pub l2sw: TextureHandle,
    pub l3sw: TextureHandle,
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
            l2sw: load_svg_texture(ctx, "icon_l2sw", SVG_L2SW),
            l3sw: load_svg_texture(ctx, "icon_l3sw", SVG_L3SW),
            wlc_classic: load_svg_texture(ctx, "icon_wlc_classic", SVG_WLC_CLASSIC),
            mist_ac: load_svg_texture(ctx, "icon_mist_ac", SVG_MIST_AC),
            ap: load_svg_texture(ctx, "icon_ap", SVG_AP),
            pc: load_svg_texture(ctx, "icon_pc", SVG_PC),
            logo: load_svg_texture(ctx, "icon_logo", SVG_LOGO),
        }
    }

    pub fn for_device(&self, kind: DeviceKind) -> &TextureHandle {
        match kind {
            DeviceKind::Router => &self.router,
            DeviceKind::L2Switch => &self.l2sw,
            DeviceKind::L3Switch => &self.l3sw,
            DeviceKind::WlcClassic => &self.wlc_classic,
            DeviceKind::MistAc => &self.mist_ac,
            DeviceKind::WirelessAp => &self.ap,
            DeviceKind::Pc => &self.pc,
        }
    }

    pub fn logo(&self) -> &TextureHandle {
        &self.logo
    }
}

pub fn load_app_icon() -> Option<egui::IconData> {
    let image = egui_extras::image::load_svg_bytes_with_size(
        SVG_LOGO,
        Some(SizeHint::Size(64, 64)),
    )
    .ok()?;
    Some(egui::IconData {
        rgba: image.as_raw().to_vec(),
        width: image.size[0] as u32,
        height: image.size[1] as u32,
    })
}

fn load_svg_texture(ctx: &Context, name: &str, bytes: &[u8]) -> TextureHandle {
    let image = egui_extras::image::load_svg_bytes_with_size(bytes, Some(SizeHint::Size(256, 256)))
        .unwrap_or_else(|_| ColorImage::example());
    let opts = TextureOptions::LINEAR.with_mipmap_mode(Some(TextureFilter::Linear));
    ctx.load_texture(name, image, opts)
}

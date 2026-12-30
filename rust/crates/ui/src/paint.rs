use crate::theme::{BG_TOP, DipRect, FrostLayout, MINT, TEXT_PRIMARY, TEXT_SUBTLE};
use proxyswitch_core::view::{Dot, Phase, View};
use std::cell::RefCell;
use std::collections::HashMap;
use windows::Win32::Foundation::RECT;
use windows::Win32::Graphics::Direct2D::Common::{
    D2D_RECT_F, D2D1_ALPHA_MODE_PREMULTIPLIED, D2D1_COLOR_F, D2D1_PIXEL_FORMAT,
};
use windows::Win32::Graphics::Direct2D::{
    D2D1_CAP_STYLE_ROUND, D2D1_ELLIPSE, D2D1_FACTORY_TYPE_SINGLE_THREADED,
    D2D1_FEATURE_LEVEL_DEFAULT, D2D1_LINE_JOIN_ROUND, D2D1_RENDER_TARGET_PROPERTIES,
    D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1_RENDER_TARGET_TYPE_SOFTWARE,
    D2D1_RENDER_TARGET_USAGE_NONE, D2D1_ROUNDED_RECT, D2D1_STROKE_STYLE_PROPERTIES,
    D2D1CreateFactory, ID2D1DCRenderTarget, ID2D1Factory, ID2D1PathGeometry, ID2D1SolidColorBrush,
    ID2D1StrokeStyle,
};
use windows::Win32::Graphics::DirectWrite::{
    DWRITE_FACTORY_TYPE_SHARED, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL,
    DWRITE_FONT_WEIGHT_MEDIUM, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_WEIGHT_SEMI_BOLD,
    DWRITE_MEASURING_MODE_NATURAL, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
    DWRITE_PARAGRAPH_ALIGNMENT_NEAR, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_LEADING,
    DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_WORD_WRAPPING_WRAP, DWriteCreateFactory, IDWriteFactory,
    IDWriteTextFormat,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Gdi::HDC;
use windows::core::{HRESULT, w};
use windows_numerics::Vector2;

const RECREATE_TARGET_HRESULT: HRESULT = HRESULT(0x8899_000Cu32 as i32);

const fn make_point(x: f32, y: f32) -> Vector2 {
    Vector2 { X: x, Y: y }
}

pub const ID_MORE: i32 = 102;
pub const ID_POWER: i32 = 103;
pub const ID_PROTOCOL_SWITCH: i32 = 107;
pub const PROXY_BUTTONS: [i32; 3] = [108, 109, 110];
pub const ID_EXCEPTIONS: i32 = 111;

#[derive(Clone, Copy, Default)]
pub struct ButtonVisualState {
    pub hovered: bool,
    pub pressed: bool,
    pub focused: bool,
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct TextFormatCacheKey {
    size_tenths: u32,
    weight_code: u8,
    alignment_code: u8,
    is_wrapped: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct BrushCacheKey {
    rgb_hex: u32,
    alpha_byte: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PowerArcGeometryKey {
    center_x_tenths: i32,
    center_y_tenths: i32,
    scale_thousandths: u32,
}

struct CachedRenderTarget {
    target: ID2D1DCRenderTarget,
    brushes: HashMap<BrushCacheKey, ID2D1SolidColorBrush>,
}

pub struct Renderer {
    factory: ID2D1Factory,
    dwrite: IDWriteFactory,
    is_software: bool,
    render_state: RefCell<CachedRenderTarget>,
    text_formats: RefCell<HashMap<TextFormatCacheKey, IDWriteTextFormat>>,
    power_arc: RefCell<Option<(PowerArcGeometryKey, ID2D1PathGeometry)>>,
    utf16_scratch: RefCell<Vec<u16>>,
    round_stroke: ID2D1StrokeStyle,
}

impl Renderer {
    pub fn new(is_software: bool) -> Result<Self, String> {
        unsafe {
            let factory: ID2D1Factory = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)
                .map_err(|e| format!("D2D1CreateFactory: {e}"))?;
            let dwrite: IDWriteFactory = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)
                .map_err(|e| format!("DWriteCreateFactory: {e}"))?;
            let target = create_dc_render_target(&factory, is_software)?;
            let stroke_props = D2D1_STROKE_STYLE_PROPERTIES {
                startCap: D2D1_CAP_STYLE_ROUND,
                endCap: D2D1_CAP_STYLE_ROUND,
                lineJoin: D2D1_LINE_JOIN_ROUND,
                ..Default::default()
            };
            let round_stroke = factory
                .CreateStrokeStyle(&stroke_props, None)
                .map_err(|e| format!("CreateStrokeStyle: {e}"))?;
            Ok(Self {
                factory,
                dwrite,
                is_software,
                render_state: RefCell::new(CachedRenderTarget {
                    target,
                    brushes: HashMap::with_capacity(24),
                }),
                text_formats: RefCell::new(HashMap::with_capacity(16)),
                power_arc: RefCell::new(None),
                utf16_scratch: RefCell::new(Vec::with_capacity(256)),
                round_stroke,
            })
        }
    }

    pub fn reset_render_target(&self) {
        if let Ok(new_target) = unsafe { create_dc_render_target(&self.factory, self.is_software) }
        {
            let mut state = self.render_state.borrow_mut();
            state.brushes.clear();
            state.target = new_target;
        }
    }

    pub fn paint_window(
        &self,
        hdc: HDC,
        client: RECT,
        dpi: u32,
        layout: &FrostLayout,
        view: &View,
    ) {
        self.paint_window_with_hint(hdc, client, dpi, layout, view, None);
    }

    pub fn paint_window_with_hint(
        &self,
        hdc: HDC,
        client: RECT,
        dpi: u32,
        layout: &FrostLayout,
        view: &View,
        attention_hint: Option<&str>,
    ) {
        let s = layout.scale;
        let label = layout.protection;
        let (signal, protection) = match view.kill_switch {
            (Dot::On, _) => (MINT, "Защита включена"),
            (Dot::Off, "Kill Switch выкл") => (0x90A3B1, "Защита выключена"),
            (Dot::Warn, "Kill Switch") => (0xFFC47E, "Проверяем защиту"),
            (dot, text) => (dot.color(), text),
        };
        let detail = match view.phase {
            Phase::On | Phase::Payment if !view.info.is_empty() => {
                format!("{}\n{}\n{}", view.info, view.uplink, view.detail)
            }
            Phase::On | Phase::Payment => format!("{}\n{}", view.uplink, view.detail),
            Phase::Attention if layout.expanded || view.proxy_profiles.names.is_empty() => {
                match attention_hint
                    .map(str::trim)
                    .filter(|hint| !hint.is_empty())
                {
                    Some(hint) if !view.detail.contains(hint) => format!("{}\n{hint}", view.detail),
                    _ => view.detail.clone(),
                }
            }
            _ => view.detail.clone(),
        };
        unsafe {
            self.draw_dc(hdc, client, dpi, |target, brushes| {
                target.Clear(Some(&rgb(BG_TOP, 1.0)));
                self.fill_ellipse(
                    target,
                    brushes,
                    label.x + 5.0 * s,
                    label.y + label.h / 2.0,
                    3.5 * s,
                    signal,
                    1.0,
                );
                self.draw_text(
                    target,
                    brushes,
                    protection,
                    DipRect {
                        x: label.x + 17.0 * s,
                        w: label.w - 17.0 * s,
                        ..label
                    },
                    12.5 * s,
                    true,
                    false,
                    false,
                    TEXT_SUBTLE,
                    1.0,
                );
                let size = if view.title.chars().count() > 22 {
                    22.0
                } else {
                    28.0
                };
                self.draw_text(
                    target,
                    brushes,
                    &view.title,
                    layout.status_text,
                    size * s,
                    true,
                    false,
                    false,
                    TEXT_PRIMARY,
                    1.0,
                );
                self.draw_text(
                    target,
                    brushes,
                    &detail,
                    if view.proxy_profiles.names.is_empty() {
                        DipRect {
                            h: layout.power.y - layout.detail_text.y - 3.0 * s,
                            ..layout.detail_text
                        }
                    } else {
                        layout.detail_text
                    },
                    13.0 * s,
                    false,
                    false,
                    true,
                    TEXT_SUBTLE,
                    1.0,
                );
                if !view.proxy_profiles.names.is_empty() {
                    self.draw_text(
                        target,
                        brushes,
                        "Профиль прокси",
                        layout.proxy_label,
                        12.5 * s,
                        false,
                        false,
                        false,
                        TEXT_SUBTLE,
                        1.0,
                    );
                }
                self.fill_rounded(target, brushes, layout.divider, 0.0, 0x2B3A46, 1.0);
                for (protocol_label, rect, active) in [
                    (
                        "Обычный",
                        layout.standard_name,
                        view.protocol_switch == Some(false),
                    ),
                    (
                        "Tsubasa",
                        layout.tsubasa_name,
                        view.protocol_switch == Some(true),
                    ),
                ] {
                    self.draw_text(
                        target,
                        brushes,
                        protocol_label,
                        rect,
                        12.5 * s,
                        active,
                        true,
                        false,
                        if active { TEXT_PRIMARY } else { TEXT_SUBTLE },
                        1.0,
                    );
                }
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn paint_button(
        &self,
        hdc: HDC,
        area: RECT,
        dpi: u32,
        layout: &FrostLayout,
        id: i32,
        state: ButtonVisualState,
        view: &View,
    ) {
        let s = layout.scale;
        let rect = DipRect {
            x: 0.0,
            y: 0.0,
            w: (area.right - area.left) as f32 * 96.0 / dpi as f32,
            h: (area.bottom - area.top) as f32 * 96.0 / dpi as f32,
        };
        unsafe {
            self.draw_dc(hdc, area, dpi, |target, brushes| {
                target.Clear(Some(&rgb(BG_TOP, 1.0)));
                let mid = rect.h / 2.0;
                match id {
                    id if PROXY_BUTTONS.contains(&id) => {
                        let profiles = &view.proxy_profiles;
                        let menu = crate::theme::uses_profile_menu(&profiles.names);
                        let index = (id - PROXY_BUTTONS[0]) as usize;
                        let name = if menu {
                            Some(&profiles.active)
                        } else {
                            profiles.names.get(index)
                        };
                        if let Some(name) = name {
                            let selected = name == &profiles.active;
                            let surface = if state.pressed || state.hovered && state.enabled {
                                0x304753
                            } else if selected {
                                0x203D3A
                            } else {
                                crate::theme::INPUT_BG
                            };
                            self.fill_rounded(target, brushes, rect, 6.0 * s, surface, 1.0);
                            let text = rect.inset(if menu { 22.0 } else { 4.0 } * s, 0.0);
                            self.draw_text(
                                target,
                                brushes,
                                name,
                                text,
                                13.0 * s,
                                selected,
                                !menu,
                                false,
                                if selected { MINT } else { TEXT_PRIMARY },
                                if state.enabled || selected { 1.0 } else { 0.6 },
                            );
                            if menu {
                                self.draw_text(
                                    target,
                                    brushes,
                                    "▾",
                                    DipRect {
                                        x: rect.w - 22.0 * s,
                                        w: 18.0 * s,
                                        ..rect
                                    },
                                    13.0 * s,
                                    false,
                                    true,
                                    false,
                                    TEXT_SUBTLE,
                                    1.0,
                                );
                            }
                        }
                    }
                    ID_POWER => {
                        let surface = if !state.enabled {
                            0x33434C
                        } else if state.pressed {
                            0x52CBB1
                        } else if state.hovered {
                            0x9DEEDB
                        } else {
                            MINT
                        };
                        let ink_hex = if state.enabled { 0x0B2C28 } else { TEXT_SUBTLE };
                        self.fill_rounded(target, brushes, rect, 9.0 * s, surface, 1.0);
                        self.draw_power_glyph(target, brushes, 24.0 * s, mid, 0.58 * s, ink_hex);
                        self.draw_text(
                            target,
                            brushes,
                            view.power_label,
                            rect.inset(39.0 * s, 0.0),
                            15.0 * s,
                            true,
                            true,
                            false,
                            ink_hex,
                            1.0,
                        );
                    }
                    ID_EXCEPTIONS => {
                        let surface = if !state.enabled {
                            crate::theme::INPUT_BG
                        } else if state.pressed || state.hovered {
                            0x304753
                        } else {
                            crate::theme::BTN_SECONDARY_BG
                        };
                        self.fill_rounded(target, brushes, rect, 7.0 * s, surface, 1.0);
                        self.stroke_rounded(
                            target,
                            brushes,
                            rect.inset(0.5 * s, 0.5 * s),
                            7.0 * s,
                            crate::theme::BTN_SECONDARY_BORDER,
                            if state.enabled { 0.8 } else { 0.4 },
                            1.0 * s,
                        );
                        let alpha = if state.enabled { 1.0 } else { 0.55 };
                        self.draw_text(
                            target,
                            brushes,
                            "Исключения",
                            DipRect {
                                x: 14.0 * s,
                                y: 0.0,
                                w: rect.w * 0.52,
                                h: rect.h,
                            },
                            13.0 * s,
                            true,
                            false,
                            false,
                            TEXT_PRIMARY,
                            alpha,
                        );
                        let count_label = format!(
                            "{}  ›",
                            crate::exceptions_dlg::format_site_count(view.bypass_domains_count)
                        );
                        let count_color = if view.bypass_domains_count > 0 {
                            MINT
                        } else {
                            TEXT_SUBTLE
                        };
                        self.draw_text_aligned(
                            target,
                            brushes,
                            &count_label,
                            DipRect {
                                x: rect.w * 0.48,
                                y: 0.0,
                                w: rect.w * 0.52 - 14.0 * s,
                                h: rect.h,
                            },
                            12.5 * s,
                            view.bypass_domains_count > 0,
                            2,
                            false,
                            count_color,
                            alpha,
                        );
                    }
                    ID_MORE => {
                        if state.pressed || state.hovered {
                            self.fill_rounded(target, brushes, rect, 8.0 * s, 0x263744, 1.0);
                        }
                        for dx in [-6.0, 0.0, 6.0] {
                            self.fill_ellipse(
                                target,
                                brushes,
                                rect.w / 2.0 + dx * s,
                                mid,
                                1.7 * s,
                                TEXT_SUBTLE,
                                1.0,
                            );
                        }
                    }
                    ID_PROTOCOL_SWITCH => {
                        let track = rect.inset(3.0 * s, 5.0 * s);
                        let position = match view.protocol_switch {
                            Some(true) => track.right() - track.h / 2.0,
                            Some(false) => track.x + track.h / 2.0,
                            None => rect.w / 2.0,
                        };
                        let color = if view.protocol_switch == Some(true) {
                            0x278471
                        } else if state.hovered {
                            0x4D6270
                        } else {
                            0x3B4F5E
                        };
                        self.fill_rounded(target, brushes, track, track.h / 2.0, color, 1.0);
                        self.fill_ellipse(
                            target,
                            brushes,
                            position,
                            mid,
                            track.h / 2.0 - 3.0 * s,
                            TEXT_PRIMARY,
                            if state.enabled { 1.0 } else { 0.55 },
                        );
                    }
                    _ => {}
                }
                if state.focused {
                    let color = if id == ID_POWER { 0x144D44 } else { MINT };
                    self.stroke_rounded(
                        target,
                        brushes,
                        rect.inset(2.5 * s, 2.5 * s),
                        7.0 * s,
                        color,
                        1.0,
                        1.5 * s,
                    );
                }
            });
        }
    }

    unsafe fn draw_dc(
        &self,
        hdc: HDC,
        rect: RECT,
        dpi: u32,
        mut body: impl FnMut(&ID2D1DCRenderTarget, &mut HashMap<BrushCacheKey, ID2D1SolidColorBrush>),
    ) -> bool {
        for attempt in 0..2 {
            let draw_result = {
                let mut state = self.render_state.borrow_mut();
                let state_ref = &mut *state;
                unsafe {
                    if let Err(err) = state_ref.target.BindDC(hdc, &rect) {
                        Err(err)
                    } else {
                        state_ref.target.SetDpi(dpi as f32, dpi as f32);
                        state_ref.target.BeginDraw();
                        body(&state_ref.target, &mut state_ref.brushes);
                        state_ref.target.EndDraw(None, None)
                    }
                }
            };
            match draw_result {
                Ok(()) => return true,
                Err(err) if attempt == 0 && err.code() == RECREATE_TARGET_HRESULT => {
                    self.reset_render_target();
                }
                Err(_) => return false,
            }
        }
        false
    }

    unsafe fn cached_brush(
        target: &ID2D1DCRenderTarget,
        brushes: &mut HashMap<BrushCacheKey, ID2D1SolidColorBrush>,
        rgb_hex: u32,
        alpha: f32,
    ) -> Option<ID2D1SolidColorBrush> {
        let key = BrushCacheKey {
            rgb_hex,
            alpha_byte: (alpha.clamp(0.0, 1.0) * 255.0).round() as u8,
        };
        if let Some(existing) = brushes.get(&key) {
            return Some(existing.clone());
        }
        let color = rgb(rgb_hex, alpha);
        let created = unsafe { target.CreateSolidColorBrush(&color, None) }.ok()?;
        brushes.insert(key, created.clone());
        Some(created)
    }

    unsafe fn fill_rounded(
        &self,
        target: &ID2D1DCRenderTarget,
        brushes: &mut HashMap<BrushCacheKey, ID2D1SolidColorBrush>,
        rect: DipRect,
        radius: f32,
        rgb_hex: u32,
        alpha: f32,
    ) {
        unsafe {
            if let Some(brush) = Self::cached_brush(target, brushes, rgb_hex, alpha) {
                target.FillRoundedRectangle(
                    &D2D1_ROUNDED_RECT {
                        rect: d2d_rect(rect),
                        radiusX: radius,
                        radiusY: radius,
                    },
                    &brush,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn stroke_rounded(
        &self,
        target: &ID2D1DCRenderTarget,
        brushes: &mut HashMap<BrushCacheKey, ID2D1SolidColorBrush>,
        rect: DipRect,
        radius: f32,
        rgb_hex: u32,
        alpha: f32,
        width: f32,
    ) {
        unsafe {
            if let Some(brush) = Self::cached_brush(target, brushes, rgb_hex, alpha) {
                let inset = rect.inset(width * 0.5, width * 0.5);
                target.DrawRoundedRectangle(
                    &D2D1_ROUNDED_RECT {
                        rect: d2d_rect(inset),
                        radiusX: radius,
                        radiusY: radius,
                    },
                    &brush,
                    width,
                    None,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn fill_ellipse(
        &self,
        target: &ID2D1DCRenderTarget,
        brushes: &mut HashMap<BrushCacheKey, ID2D1SolidColorBrush>,
        cx: f32,
        cy: f32,
        radius: f32,
        rgb_hex: u32,
        alpha: f32,
    ) {
        unsafe {
            if let Some(brush) = Self::cached_brush(target, brushes, rgb_hex, alpha) {
                target.FillEllipse(
                    &D2D1_ELLIPSE {
                        point: make_point(cx, cy),
                        radiusX: radius,
                        radiusY: radius,
                    },
                    &brush,
                );
            }
        }
    }

    unsafe fn draw_power_glyph(
        &self,
        target: &ID2D1DCRenderTarget,
        brushes: &mut HashMap<BrushCacheKey, ID2D1SolidColorBrush>,
        cx: f32,
        cy: f32,
        scale: f32,
        rgb_hex: u32,
    ) {
        unsafe {
            let Some(brush) = Self::cached_brush(target, brushes, rgb_hex, 1.0) else {
                return;
            };
            let s = 1.3 * scale;
            let stroke_width = 2.6 * scale;
            target.DrawLine(
                make_point(cx, cy - 13.5 * s),
                make_point(cx, cy - 2.0 * s),
                &brush,
                stroke_width,
                Some(&self.round_stroke),
            );
            if let Some(geometry) = self.cached_power_arc(cx, cy, scale) {
                target.DrawGeometry(&geometry, &brush, stroke_width, Some(&self.round_stroke));
            }
        }
    }

    unsafe fn cached_power_arc(&self, cx: f32, cy: f32, scale: f32) -> Option<ID2D1PathGeometry> {
        let key = PowerArcGeometryKey {
            center_x_tenths: (cx * 10.0).round() as i32,
            center_y_tenths: (cy * 10.0).round() as i32,
            scale_thousandths: (scale * 1000.0).round().max(1.0) as u32,
        };
        let mut cache = self.power_arc.borrow_mut();
        if let Some((cached_key, geometry)) = cache.as_ref()
            && *cached_key == key
        {
            return Some(geometry.clone());
        }
        unsafe {
            let geometry = self.factory.CreatePathGeometry().ok()?;
            let sink = geometry.Open().ok()?;
            let s = 1.3 * scale;
            let radius = 11.5 * s;
            let start_angle = (-50.0f32).to_radians();
            let end_angle = (230.0f32).to_radians();
            let start_point = make_point(
                cx + radius * start_angle.cos(),
                cy + 1.5 * s + radius * start_angle.sin(),
            );
            let end_point = make_point(
                cx + radius * end_angle.cos(),
                cy + 1.5 * s + radius * end_angle.sin(),
            );
            sink.BeginFigure(
                start_point,
                windows::Win32::Graphics::Direct2D::Common::D2D1_FIGURE_BEGIN_HOLLOW,
            );
            sink.AddArc(&windows::Win32::Graphics::Direct2D::D2D1_ARC_SEGMENT {
                point: end_point,
                size: windows::Win32::Graphics::Direct2D::Common::D2D_SIZE_F {
                    width: radius,
                    height: radius,
                },
                rotationAngle: 0.0,
                sweepDirection: windows::Win32::Graphics::Direct2D::D2D1_SWEEP_DIRECTION_CLOCKWISE,
                arcSize: windows::Win32::Graphics::Direct2D::D2D1_ARC_SIZE_LARGE,
            });
            sink.EndFigure(windows::Win32::Graphics::Direct2D::Common::D2D1_FIGURE_END_OPEN);
            sink.Close().ok()?;
            *cache = Some((key, geometry.clone()));
            Some(geometry)
        }
    }

    unsafe fn cached_text_format(
        &self,
        size: f32,
        is_semibold: bool,
        alignment_code: u8,
        is_wrapped: bool,
    ) -> Option<IDWriteTextFormat> {
        let clamped_size = size.max(6.0);
        let weight_code = if is_semibold {
            2
        } else if (clamped_size - 12.0).abs() < 0.2 {
            1
        } else {
            0
        };
        let key = TextFormatCacheKey {
            size_tenths: (clamped_size * 10.0).round() as u32,
            weight_code,
            alignment_code,
            is_wrapped,
        };
        let mut cache = self.text_formats.borrow_mut();
        if let Some(existing) = cache.get(&key) {
            return Some(existing.clone());
        }
        let weight = match weight_code {
            2 => DWRITE_FONT_WEIGHT_SEMI_BOLD,
            1 => DWRITE_FONT_WEIGHT_MEDIUM,
            _ => DWRITE_FONT_WEIGHT_NORMAL,
        };
        unsafe {
            let format = self
                .dwrite
                .CreateTextFormat(
                    w!("Segoe UI"),
                    None,
                    weight,
                    DWRITE_FONT_STYLE_NORMAL,
                    DWRITE_FONT_STRETCH_NORMAL,
                    clamped_size,
                    w!("ru-RU"),
                )
                .ok()?;
            let _ = format.SetTextAlignment(match alignment_code {
                1 => DWRITE_TEXT_ALIGNMENT_CENTER,
                2 => DWRITE_TEXT_ALIGNMENT_TRAILING,
                _ => DWRITE_TEXT_ALIGNMENT_LEADING,
            });
            let _ = format.SetParagraphAlignment(if is_wrapped {
                DWRITE_PARAGRAPH_ALIGNMENT_NEAR
            } else {
                DWRITE_PARAGRAPH_ALIGNMENT_CENTER
            });
            if is_wrapped {
                let _ = format.SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
            }
            cache.insert(key, format.clone());
            Some(format)
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn draw_text(
        &self,
        target: &ID2D1DCRenderTarget,
        brushes: &mut HashMap<BrushCacheKey, ID2D1SolidColorBrush>,
        text: &str,
        rect: DipRect,
        size: f32,
        is_semibold: bool,
        is_centered: bool,
        is_wrapped: bool,
        rgb_hex: u32,
        alpha: f32,
    ) {
        unsafe {
            self.draw_text_aligned(
                target,
                brushes,
                text,
                rect,
                size,
                is_semibold,
                u8::from(is_centered),
                is_wrapped,
                rgb_hex,
                alpha,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    unsafe fn draw_text_aligned(
        &self,
        target: &ID2D1DCRenderTarget,
        brushes: &mut HashMap<BrushCacheKey, ID2D1SolidColorBrush>,
        text: &str,
        rect: DipRect,
        size: f32,
        is_semibold: bool,
        alignment_code: u8,
        is_wrapped: bool,
        rgb_hex: u32,
        alpha: f32,
    ) {
        unsafe {
            let Some(format) =
                self.cached_text_format(size, is_semibold, alignment_code, is_wrapped)
            else {
                return;
            };
            if let Some(brush) = Self::cached_brush(target, brushes, rgb_hex, alpha) {
                let mut wide = self.utf16_scratch.borrow_mut();
                wide.clear();
                wide.extend(text.encode_utf16());
                target.DrawText(
                    &wide,
                    &format,
                    &d2d_rect(rect),
                    &brush,
                    windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_CLIP,
                    DWRITE_MEASURING_MODE_NATURAL,
                );
            }
        }
    }
}

unsafe fn create_dc_render_target(
    factory: &ID2D1Factory,
    is_software: bool,
) -> Result<ID2D1DCRenderTarget, String> {
    let props = D2D1_RENDER_TARGET_PROPERTIES {
        r#type: if is_software {
            D2D1_RENDER_TARGET_TYPE_SOFTWARE
        } else {
            D2D1_RENDER_TARGET_TYPE_DEFAULT
        },
        pixelFormat: D2D1_PIXEL_FORMAT {
            format: DXGI_FORMAT_B8G8R8A8_UNORM,
            alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
        },
        dpiX: 96.0,
        dpiY: 96.0,
        usage: D2D1_RENDER_TARGET_USAGE_NONE,
        minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
    };
    unsafe { factory.CreateDCRenderTarget(&props) }
        .map_err(|e| format!("CreateDCRenderTarget: {e}"))
}

pub fn d2d_rect(r: DipRect) -> D2D_RECT_F {
    D2D_RECT_F {
        left: r.x,
        top: r.y,
        right: r.right(),
        bottom: r.bottom(),
    }
}

pub fn rgb(hex: u32, a: f32) -> D2D1_COLOR_F {
    D2D1_COLOR_F {
        r: ((hex >> 16) & 0xFF) as f32 / 255.0,
        g: ((hex >> 8) & 0xFF) as f32 / 255.0,
        b: (hex & 0xFF) as f32 / 255.0,
        a,
    }
}

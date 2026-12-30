//! Native Frost window layout in device-independent pixels.

pub const DESIGN_W: f32 = 352.0;
pub const DESIGN_H: f32 = 366.0;
pub const BG_TOP: u32 = 0x101923;
pub const DWM_CAPTION: u32 = 0x00231910;
pub const TEXT_PRIMARY: u32 = 0xF1F6F7;
pub const TEXT_BRIGHT: u32 = 0xF6FAFB;
pub const TEXT_SUBTLE: u32 = 0xA6B7C3;
pub const TEXT_BUTTON: u32 = 0xCBD5E1;
pub const INPUT_BG: u32 = 0x182734;
pub const JOURNAL_BG: u32 = 0x111E29;
pub const BTN_SECONDARY_BG: u32 = 0x1E2E3C;
pub const BTN_SECONDARY_BORDER: u32 = 0x394D5A;
pub const BTN_SECONDARY_FG: u32 = 0xE2E8F0;
pub const MINT: u32 = 0x79E7CB;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DipRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl DipRect {
    pub fn right(self) -> f32 {
        self.x + self.w
    }

    pub fn bottom(self) -> f32 {
        self.y + self.h
    }

    pub fn inset(self, dx: f32, dy: f32) -> Self {
        Self {
            x: self.x + dx,
            y: self.y + dy,
            w: (self.w - 2.0 * dx).max(0.0),
            h: (self.h - 2.0 * dy).max(0.0),
        }
    }

    pub fn to_px(self, dpi: u32) -> (i32, i32, i32, i32) {
        let s = dpi as f32 / 96.0;
        let x = (self.x * s).round() as i32;
        let y = (self.y * s).round() as i32;
        let r = (self.right() * s).round() as i32;
        let b = (self.bottom() * s).round() as i32;
        (x, y, (r - x).max(1), (b - y).max(1))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct FrostLayout {
    pub expanded: bool,
    pub proxy_label: DipRect,
    pub proxy_row: DipRect,
    pub scale: f32,
    pub protection: DipRect,
    pub more: DipRect,
    pub status_text: DipRect,
    pub detail_text: DipRect,
    pub power: DipRect,
    pub exceptions: DipRect,
    pub divider: DipRect,
    pub standard_name: DipRect,
    pub protocol_switch: DipRect,
    pub tsubasa_name: DipRect,
}

impl FrostLayout {
    pub fn compute(w: f32, h: f32) -> Self {
        Self::with_details(w, h, false)
    }

    pub fn height(expanded: bool) -> f32 {
        DESIGN_H + if expanded { 76.0 } else { 0.0 }
    }

    pub fn with_details(w: f32, h: f32, expanded: bool) -> Self {
        let height = Self::height(expanded);
        let offset = height - DESIGN_H;
        let scale = (w / DESIGN_W).min(h / height).clamp(0.25, 1.0);
        let left = ((w - DESIGN_W * scale) / 2.0).max(0.0);
        let top = ((h - height * scale) / 2.0).max(0.0);
        let rect = |x: f32, y: f32, w: f32, h: f32| DipRect {
            x: left + x * scale,
            y: top + y * scale,
            w: w * scale,
            h: h * scale,
        };
        Self {
            expanded,
            proxy_label: rect(22.0, 141.0 + offset, 308.0, 16.0),
            proxy_row: rect(20.0, 162.0 + offset, 312.0, 34.0),
            scale,
            protection: rect(22.0, 14.0, 260.0, 32.0),
            more: rect(290.0, 12.0, 42.0, 36.0),
            status_text: rect(20.0, 60.0, 312.0, 36.0),
            detail_text: rect(22.0, 104.0, 308.0, 36.0 + offset),
            power: rect(20.0, 211.0 + offset, 312.0, 44.0),
            exceptions: rect(20.0, 265.0 + offset, 312.0, 34.0),
            divider: rect(20.0, 313.0 + offset, 312.0, 1.0),
            standard_name: rect(52.0, 323.0 + offset, 99.0, 32.0),
            protocol_switch: rect(153.0, 323.0 + offset, 46.0, 32.0),
            tsubasa_name: rect(201.0, 323.0 + offset, 99.0, 32.0),
        }
    }

    pub fn proxy_button(&self, names: &[String], index: usize) -> Option<DipRect> {
        if uses_profile_menu(names) {
            return (index == 0).then_some(self.proxy_row);
        }
        names.get(index)?;
        let weight = |name: &String| name.encode_utf16().count() as f32 + 6.0;
        let gap = 4.0 * self.scale;
        let unit = (self.proxy_row.w - gap * (names.len() - 1) as f32)
            / names.iter().map(weight).sum::<f32>();
        Some(DipRect {
            x: self.proxy_row.x
                + unit * names[..index].iter().map(weight).sum::<f32>()
                + gap * index as f32,
            w: unit * weight(&names[index]),
            ..self.proxy_row
        })
    }
}

pub fn uses_profile_menu(names: &[String]) -> bool {
    names.len() > 3
        || names
            .iter()
            .map(|name| name.encode_utf16().count() + 3)
            .sum::<usize>()
            > 34
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controls_stay_inside_bounds_and_non_overlapping_across_scales() {
        for (w, h) in [
            (DESIGN_W, DESIGN_H),
            (528.0, 411.0),
            (704.0, 548.0),
            (239.0, 211.0),
        ] {
            let l = FrostLayout::compute(w, h);
            let controls = [
                l.protection,
                l.more,
                l.status_text,
                l.detail_text,
                l.power,
                l.exceptions,
                l.divider,
                l.standard_name,
                l.protocol_switch,
                l.tsubasa_name,
            ];
            for r in controls {
                assert!(r.x >= 0.0 && r.y >= 0.0 && r.right() <= w && r.bottom() <= h);
            }
            assert!(l.protection.right() < l.more.x && l.more.bottom() < l.status_text.y);
            assert!(l.status_text.bottom() < l.detail_text.y && l.detail_text.bottom() < l.power.y);
            assert!(
                l.power.bottom() < l.exceptions.y
                    && l.exceptions.bottom() < l.divider.y
                    && l.divider.bottom() < l.protocol_switch.y
            );
            assert!(
                l.standard_name.right() < l.protocol_switch.x
                    && l.protocol_switch.right() < l.tsubasa_name.x
            );
            for dpi in [96, 120, 144, 192] {
                let (_, _, px, _) = l.power.to_px(dpi);
                assert!((px as f32 - l.power.w * dpi as f32 / 96.0).abs() <= 1.0);
            }
        }
    }
}

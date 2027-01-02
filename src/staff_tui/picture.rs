//! Pictures in the terminal: real ones where it can show them, else cells in TrueColor, 256-color
//! and NO_COLOR modes.

use std::{borrow::Cow, cell::RefCell, sync::Arc};

use image::{
    DynamicImage, Rgb, RgbImage,
    imageops::{FilterType, resize},
};
use ratatui::{
    Frame,
    layout::{Rect, Size},
    style::Color,
};
use ratatui_image::{
    Image, Resize,
    picker::{Picker, ProtocolType, cap_parser::QueryStdioOptions},
    protocol::Protocol,
};

/// Real pictures, in the protocol that the terminal has for them.
pub struct Pixels {
    picker: Picker,
    drawn: RefCell<Option<Drawn>>,
}

/// The picture on the screen, encoded for its area.
struct Drawn {
    of: Arc<RgbImage>,
    /// Of the terminal, as a change of it clears the screen, and of the area.
    sizes: (Size, Size),
    protocol: Protocol,
}

impl Pixels {
    /// Asks the terminal, which writes to the screen and reads the answer from the input.
    pub fn detect(colours: Colours) -> Option<Self> {
        if colours == Colours::None {
            return None;
        }
        let options = QueryStdioOptions {
            kitty_compression: true, // for SSH
            ..QueryStdioOptions::default()
        };
        let picker = Picker::from_query_stdio_with_options(options).ok()?;
        (picker.protocol_type() != ProtocolType::Halfblocks).then(|| Self::new(picker))
    }

    pub fn new(picker: Picker) -> Self {
        Self {
            picker,
            drawn: RefCell::default(),
        }
    }

    pub fn forget(&self) {
        self.drawn.take();
    }

    /// Whether it drew the picture.
    pub fn draw(&self, rgb: &Arc<RgbImage>, area: Rect, frame: &mut Frame) -> bool {
        let sizes = (frame.area().as_size(), area.as_size());
        let mut drawn = self.drawn.borrow_mut();
        if !drawn
            .as_ref()
            .is_some_and(|last| Arc::ptr_eq(&last.of, rgb) && last.sizes == sizes)
        {
            let picture = DynamicImage::ImageRgb8(RgbImage::clone(rgb));
            let fit = Resize::Fit(Some(FilterType::Triangle));
            *drawn = self
                .picker
                .new_protocol(picture, area.as_size(), fit)
                .ok()
                .map(|protocol| Drawn {
                    of: Arc::clone(rgb),
                    sizes,
                    protocol,
                });
        }
        let Some(drawn) = &*drawn else { return false };
        frame.render_widget(Image::new(&drawn.protocol), area);
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Colours {
    True,
    Indexed,
    None,
}

impl Colours {
    pub fn detect() -> Self {
        Self::from_env(
            std::env::var("NO_COLOR").ok().as_deref(),
            std::env::var("COLORTERM").ok().as_deref(),
            std::env::var("TERM").ok().as_deref(),
        )
    }

    pub fn from_env(no_color: Option<&str>, colorterm: Option<&str>, term: Option<&str>) -> Self {
        if matches!(no_color, Some(value) if !value.is_empty()) {
            return Self::None;
        }
        if matches!(term, Some(t) if t.eq_ignore_ascii_case("dumb")) {
            return Self::None;
        }
        let has_true = |val: Option<&str>| {
            val.is_some_and(|s| {
                let lower = s.to_ascii_lowercase();
                lower.contains("truecolor") || lower.contains("24bit") || lower.contains("-direct")
            })
        };
        if has_true(colorterm) || has_true(term) {
            Self::True
        } else {
            Self::Indexed
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cell {
    pub ch: char,
    pub fg: Color,
    pub bg: Color,
}

const GREY_RAMP: &[char] = &[' ', '.', ':', '-', '=', '+', '*', '#', '%', '@'];

pub fn cells(rgb: &RgbImage, columns: u16, rows: u16, colours: Colours) -> Vec<Vec<Cell>> {
    if columns == 0 || rows == 0 || rgb.width() == 0 || rgb.height() == 0 {
        return Vec::new();
    }

    let src_w = f64::from(rgb.width());
    let src_h = f64::from(rgb.height());
    let max_w = f64::from(columns);
    let max_h = f64::from(rows) * 2.0;
    let scale = (max_w / src_w).min(max_h / src_h);
    let target_w = (src_w * scale).round().clamp(1.0, max_w) as u32;
    let target_h = (src_h * scale).round().clamp(1.0, max_h) as u32;

    let scaled: Cow<'_, RgbImage> = if target_w == rgb.width() && target_h == rgb.height() {
        Cow::Borrowed(rgb)
    } else {
        Cow::Owned(resize(rgb, target_w, target_h, FilterType::Triangle))
    };

    let cell_rows = target_h.div_ceil(2);
    let mut grid = Vec::with_capacity(cell_rows as usize);
    for cell_y in 0..cell_rows {
        let y_top = cell_y * 2;
        let y_bot = y_top + 1;
        let mut row = Vec::with_capacity(target_w as usize);
        for x in 0..target_w {
            let top = *scaled.get_pixel(x, y_top);
            let bot = (y_bot < target_h).then(|| *scaled.get_pixel(x, y_bot));
            row.push(match colours {
                Colours::True => Cell {
                    ch: '▀',
                    fg: Color::Rgb(top[0], top[1], top[2]),
                    bg: bot.map_or(Color::Reset, |b| Color::Rgb(b[0], b[1], b[2])),
                },
                Colours::Indexed => Cell {
                    ch: '▀',
                    fg: Color::Indexed(xterm_256(top)),
                    bg: bot.map_or(Color::Reset, |b| Color::Indexed(xterm_256(b))),
                },
                Colours::None => {
                    let lum = match bot {
                        Some(b) => (u32::from(luminance(top)) + u32::from(luminance(b))) / 2,
                        None => u32::from(luminance(top)),
                    };
                    let idx = ((lum * (GREY_RAMP.len() as u32 - 1) + 127) / 255) as usize;
                    Cell {
                        ch: GREY_RAMP[idx.min(GREY_RAMP.len() - 1)],
                        fg: Color::Reset,
                        bg: Color::Reset,
                    }
                }
            });
        }
        grid.push(row);
    }
    grid
}

fn luminance(Rgb([r, g, b]): Rgb<u8>) -> u8 {
    ((2126 * u32::from(r) + 7152 * u32::from(g) + 722 * u32::from(b)) / 10000) as u8
}

fn xterm_256(Rgb([r, g, b]): Rgb<u8>) -> u8 {
    const CUBE: [u8; 6] = [0, 95, 135, 175, 215, 255];

    let nearest_cube = |v: u8| -> usize {
        let mut best = 0;
        let mut best_d = u8::MAX;
        for (i, &c) in CUBE.iter().enumerate() {
            let d = v.abs_diff(c);
            if d < best_d {
                best_d = d;
                best = i;
            }
        }
        best
    };

    let ri = nearest_cube(r);
    let gi = nearest_cube(g);
    let bi = nearest_cube(b);
    let cube_rgb = [CUBE[ri], CUBE[gi], CUBE[bi]];
    let cube_dist = dist_sq([r, g, b], cube_rgb);
    let cube_idx = 16 + 36 * (ri as u8) + 6 * (gi as u8) + (bi as u8);

    let avg = (u16::from(r) + u16::from(g) + u16::from(b)) / 3;
    let gray_step = ((avg.saturating_sub(8) + 5) / 10).min(23) as u8;
    let gray_val = 8 + 10 * gray_step;
    let gray_dist = dist_sq([r, g, b], [gray_val, gray_val, gray_val]);
    let gray_idx = 232 + gray_step;

    if gray_dist < cube_dist {
        gray_idx
    } else {
        cube_idx
    }
}

fn dist_sq(a: [u8; 3], b: [u8; 3]) -> u32 {
    let dr = i32::from(a[0]) - i32::from(b[0]);
    let dg = i32::from(a[1]) - i32::from(b[1]);
    let db = i32::from(a[2]) - i32::from(b[2]);
    (dr * dr + dg * dg + db * db) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn red_and_blue_image() -> RgbImage {
        let mut img = RgbImage::new(4, 4);
        for y in 0..2 {
            for x in 0..4 {
                img.put_pixel(x, y, Rgb([255, 0, 0]));
            }
        }
        for y in 2..4 {
            for x in 0..4 {
                img.put_pixel(x, y, Rgb([0, 0, 255]));
            }
        }
        img
    }

    #[test]
    fn detects_colour_modes_from_env() {
        assert_eq!(
            Colours::from_env(Some("1"), Some("truecolor"), Some("xterm-256color")),
            Colours::None
        );
        assert_eq!(
            Colours::from_env(Some(""), Some("truecolor"), Some("xterm-256color")),
            Colours::True
        );
        assert_eq!(
            Colours::from_env(None, Some("24bit"), Some("xterm")),
            Colours::True
        );
        assert_eq!(
            Colours::from_env(None, None, Some("xterm-256color")),
            Colours::Indexed
        );
        assert_eq!(Colours::from_env(None, None, Some("dumb")), Colours::None);
    }

    #[test]
    fn renders_red_and_blue_in_all_three_colour_modes() {
        let img = red_and_blue_image();

        let true_cells = cells(&img, 4, 2, Colours::True);
        assert_eq!(true_cells.len(), 2);
        assert_eq!(true_cells[0].len(), 4);
        assert_eq!(true_cells[0][0].ch, '▀');
        assert_eq!(true_cells[0][0].fg, Color::Rgb(255, 0, 0));
        assert_eq!(true_cells[1][0].fg, Color::Rgb(0, 0, 255));

        let idx_cells = cells(&img, 4, 2, Colours::Indexed);
        assert_eq!(idx_cells.len(), 2);
        assert_eq!(idx_cells[0][0].ch, '▀');
        assert!(matches!(idx_cells[0][0].fg, Color::Indexed(196)));
        assert!(matches!(idx_cells[1][0].fg, Color::Indexed(21)));
        assert_ne!(idx_cells[0][0].fg, idx_cells[1][0].fg);

        let none_cells = cells(&img, 4, 2, Colours::None);
        assert_eq!(none_cells.len(), 2);
        for row in &none_cells {
            for cell in row {
                assert_eq!(cell.fg, Color::Reset);
                assert_eq!(cell.bg, Color::Reset);
            }
        }
        assert_ne!(none_cells[0][0].ch, none_cells[1][0].ch);
    }
}

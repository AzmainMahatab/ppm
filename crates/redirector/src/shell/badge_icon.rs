//! The picture of a taskbar badge: a coloured disc with one or two characters, or the user's own
//! icon file.

use std::ffi::c_void;
use std::io;
use std::path::Path;

use portable_profile::Badge;
use windows_sys::Win32::Foundation::{SIZE, TRUE};
use windows_sys::Win32::Graphics::Gdi::{
    ANTIALIASED_QUALITY, BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CLIP_DEFAULT_PRECIS, CreateBitmap,
    CreateCompatibleDC, CreateDIBSection, CreateFontW, DEFAULT_CHARSET, DEFAULT_PITCH, DIB_RGB_COLORS,
    DeleteDC, DeleteObject, FF_DONTCARE, FW_BOLD, GdiFlush, GetTextExtentPoint32W, HBITMAP, HDC, HFONT,
    HGDIOBJ, OUT_DEFAULT_PRECIS, SelectObject, SetBkMode, SetTextColor, TRANSPARENT, TextOutW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconFromResourceEx, CreateIconIndirect, GetSystemMetrics, HICON, ICONINFO, IMAGE_ICON,
    LR_DEFAULTCOLOR, LR_LOADFROMFILE, LoadImageW, SM_CXSMICON,
};
use windows_sys::core::w;

use crate::winstr::to_wide;

/// The icon of `badge`, in the size the taskbar shows. It lives as long as the process.
pub(super) fn create(badge: &Badge) -> io::Result<HICON> {
    // SAFETY: a pure lookup.
    let size = unsafe { GetSystemMetrics(SM_CXSMICON) };
    match badge {
        Badge::Disc { color, label } => draw(*color, label, size),
        Badge::Icon(path) => load(path, size),
    }
}

fn load(path: &Path, size: i32) -> io::Result<HICON> {
    let is_png = path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("png"));
    let icon = match is_png {
        true => icon_of_png(&std::fs::read(path)?, size),
        false => {
            let path = to_wide(&path.to_string_lossy());
            // SAFETY: the path is NUL-terminated and outlives the call.
            unsafe {
                LoadImageW(
                    std::ptr::null_mut(),
                    path.as_ptr(),
                    IMAGE_ICON,
                    size,
                    size,
                    LR_LOADFROMFILE | LR_DEFAULTCOLOR,
                )
            }
        }
    };
    or_last_error(icon)
}

/// Windows reads a PNG file as it reads the PNG images inside an icon file.
fn icon_of_png(png: &[u8], size: i32) -> HICON {
    // The version every icon resource names.
    const ICON_VERSION: u32 = 0x0003_0000;
    // SAFETY: the slice is readable for its whole length, and the call copies what it needs.
    unsafe {
        CreateIconFromResourceEx(
            png.as_ptr(),
            png.len() as u32,
            TRUE,
            ICON_VERSION,
            size,
            size,
            LR_DEFAULTCOLOR,
        )
    }
}

fn or_last_error<T>(handle: *mut T) -> io::Result<*mut T> {
    match handle.is_null() {
        true => Err(io::Error::last_os_error()),
        false => Ok(handle),
    }
}

fn draw(color: [u8; 3], label: &str, size: i32) -> io::Result<HICON> {
    let canvas = Canvas::new(size)?;
    let ink = canvas.ink_of(label)?;
    canvas.fill(&paint(size as usize, color, &ink));
    canvas.into_icon()
}

/// The disc, its white ring and the label, as premultiplied `0xAARRGGBB` rows from the top.
/// `ink` holds how much of each pixel the label covers.
fn paint(size: usize, color: [u8; 3], ink: &[u8]) -> Vec<u32> {
    let radius = size as f32 / 2.0;
    let ring = ring_width(size);
    let label = match is_light(color) {
        true => [0.0; 3],
        false => [255.0; 3],
    };
    let coverage = |radius: f32, distance: f32| (radius - distance + 0.5).clamp(0.0, 1.0);
    (0..size * size)
        .map(|index| {
            let distance = distance_from_center(index, size);
            let outside = coverage(radius - 0.5, distance);
            let inside = coverage(radius - 0.5 - ring, distance);
            let ink = f32::from(ink[index]) / 255.0;
            let channel = |at: usize| {
                let disc = f32::from(color[at]) * (1.0 - ink) + label[at] * ink;
                ((disc * inside + 255.0 * (1.0 - inside)) * outside).round() as u32
            };
            let alpha = (outside * 255.0).round() as u32;
            alpha << 24 | channel(0) << 16 | channel(1) << 8 | channel(2)
        })
        .collect()
}

/// One and a half of 16 pixels: the ring then fills a whole one on every side.
fn ring_width(size: usize) -> f32 {
    size as f32 * 1.5 / 16.0
}

/// How far the middle of the pixel at `index` is from the middle of a picture `size` pixels wide.
fn distance_from_center(index: usize, size: usize) -> f32 {
    let from_center = |at: usize| at as f32 + 0.5 - size as f32 / 2.0;
    from_center(index % size).hypot(from_center(index / size))
}

/// Moves what is drawn to the middle.
///
/// # Why by its pixels
/// A font keeps room above and below its letters that most of them do not use, so a capital
/// centred by the font's measures sits too low.
fn centered(ink: &[u8], size: usize) -> Vec<u8> {
    let covered = || (0..ink.len()).filter(|&index| ink[index] != 0);
    let shift = |position: fn(usize, usize) -> usize| {
        let first = covered().map(|index| position(index, size)).min().unwrap_or(0);
        let last = covered().map(|index| position(index, size)).max().unwrap_or(0);
        (size as isize - 1 - (first + last) as isize).div_euclid(2)
    };
    let (right, down) = (
        shift(|index, size| index % size),
        shift(|index, size| index / size),
    );
    let mut moved = vec![0; ink.len()];
    for index in covered() {
        // Both ends of what is covered move by the same amount towards the middle, so no pixel
        // leaves the picture.
        let target = index as isize + right + down * size as isize;
        moved[target as usize] = ink[index];
    }
    moved
}

/// Whether `color` is too light for white letters.
///
/// White has the contrast of 3 to 1 that WCAG 2 asks of graphics up to this relative luminance:
/// `1.05 / (0.3 + 0.05) = 3`. The ring is white as well, so black is only for what is lighter.
fn is_light(color: [u8; 3]) -> bool {
    const LIGHTEST_FOR_WHITE: f32 = 0.3;
    let linear = |channel: u8| {
        let value = f32::from(channel) / 255.0;
        match value <= 0.040_45 {
            true => value / 12.92,
            false => ((value + 0.055) / 1.055).powf(2.4),
        }
    };
    let [red, green, blue] = color.map(linear);
    0.2126 * red + 0.7152 * green + 0.0722 * blue > LIGHTEST_FOR_WHITE
}

/// A square picture GDI can write on. It starts black and transparent.
struct Canvas {
    context: HDC,
    bitmap: HBITMAP,
    /// What the context held before the bitmap.
    replaced: HGDIOBJ,
    bits: *mut u32,
    size: i32,
}

impl Canvas {
    fn new(size: i32) -> io::Result<Self> {
        // SAFETY: a zeroed description is valid; the fields that count are set below.
        let mut info: BITMAPINFO = unsafe { std::mem::zeroed() };
        info.bmiHeader = BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: size,
            // Negative: the first row is the top one.
            biHeight: -size,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..info.bmiHeader
        };
        let mut bits: *mut c_void = std::ptr::null_mut();
        // SAFETY: the description and the out-pointer outlive the calls; each handle is checked, and
        // released when a later step fails.
        unsafe {
            let context = or_last_error(CreateCompatibleDC(std::ptr::null_mut()))?;
            let bitmap = CreateDIBSection(context, &info, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
            if bitmap.is_null() {
                let error = io::Error::last_os_error();
                DeleteDC(context);
                return Err(error);
            }
            Ok(Self {
                context,
                bitmap,
                replaced: SelectObject(context, bitmap),
                bits: bits.cast(),
                size,
            })
        }
    }

    fn length(&self) -> usize {
        (self.size * self.size) as usize
    }

    fn pixels(&self) -> Vec<u32> {
        // SAFETY: the bitmap holds `size * size` pixels of 32 bits for as long as `self`; after the
        // flush GDI no longer writes to them.
        unsafe {
            GdiFlush();
            std::slice::from_raw_parts(self.bits, self.length()).to_vec()
        }
    }

    fn fill(&self, pixels: &[u32]) {
        assert_eq!(pixels.len(), self.length(), "invariant: one value for each pixel");
        // SAFETY: as in `pixels`, and the lengths are equal.
        unsafe {
            GdiFlush();
            std::ptr::copy_nonoverlapping(pixels.as_ptr(), self.bits, pixels.len());
        }
    }

    /// How much of each pixel `label` covers, written in the middle as large as the ring leaves
    /// room for.
    fn ink_of(&self, label: &str) -> io::Result<Vec<u8>> {
        let size = self.size as usize;
        // A gap of one in 16 pixels keeps white letters apart from the white ring.
        let room = size as f32 / 2.0 - ring_width(size) - size as f32 / 16.0;
        let mut height = self.size;
        loop {
            let (ink, width) = self.write(label, height)?;
            let ink = centered(&ink, size);
            // Wider than the picture, a label is cut off, and what is left of it may fit.
            let fits = width <= self.size
                && (0..ink.len()).all(|index| ink[index] == 0 || distance_from_center(index, size) <= room);
            if fits || height <= SMALLEST_TEXT {
                return Ok(ink);
            }
            height -= 1;
        }
    }

    /// Writes `text` in letters of the em size `height`. Returns what it covers, and its width.
    fn write(&self, text: &str, height: i32) -> io::Result<(Vec<u8>, i32)> {
        self.fill(&vec![0; self.length()]);
        let text: Vec<u16> = text.encode_utf16().collect();
        let length = text.len() as i32;
        let font = Font::new(height)?;
        let mut extent = SIZE { cx: 0, cy: 0 };
        // SAFETY: the context and the font are alive, the text's length is its own, and the font
        // leaves the context before it is released.
        let is_written = unsafe {
            let replaced = SelectObject(self.context, font.0);
            SetTextColor(self.context, 0x00FF_FFFF);
            SetBkMode(self.context, TRANSPARENT as i32);
            let is_written = GetTextExtentPoint32W(self.context, text.as_ptr(), length, &mut extent) != 0
                && TextOutW(
                    self.context,
                    (self.size - extent.cx) / 2,
                    (self.size - extent.cy) / 2,
                    text.as_ptr(),
                    length,
                ) != 0;
            SelectObject(self.context, replaced);
            is_written
        };
        if !is_written {
            return Err(io::Error::last_os_error());
        }
        let ink = self.pixels().iter().map(|pixel| pixel.to_le_bytes()[0]).collect();
        Ok((ink, extent.cx))
    }

    fn into_icon(self) -> io::Result<HICON> {
        // An icon with an alpha channel ignores its mask, which still has to be there. Rows of one
        // bit per pixel fill whole words.
        let mask = vec![0u8; (self.size as usize).div_ceil(16) * 2 * self.size as usize];
        // SAFETY: the mask's rows are as long as `CreateBitmap` reads; the icon gets copies of both
        // bitmaps, and the mask is released here, the picture with `self`.
        unsafe {
            GdiFlush();
            let mask = or_last_error(CreateBitmap(self.size, self.size, 1, 1, mask.as_ptr().cast()))?;
            let description = ICONINFO {
                fIcon: TRUE,
                xHotspot: 0,
                yHotspot: 0,
                hbmMask: mask,
                hbmColor: self.bitmap,
            };
            let icon = or_last_error(CreateIconIndirect(&description));
            DeleteObject(mask);
            icon
        }
    }
}

impl Drop for Canvas {
    fn drop(&mut self) {
        // SAFETY: all three belong to `self`; the bitmap leaves the context before it is released.
        unsafe {
            SelectObject(self.context, self.replaced);
            DeleteObject(self.bitmap);
            DeleteDC(self.context);
        }
    }
}

/// Below this em size letters are no longer readable, whether they fit or not.
const SMALLEST_TEXT: i32 = 7;

struct Font(HFONT);

impl Font {
    /// A font whose em size is `height` pixels.
    fn new(height: i32) -> io::Result<Self> {
        // SAFETY: the name is a static NUL-terminated string.
        let font = unsafe {
            CreateFontW(
                -height,
                0,
                0,
                0,
                FW_BOLD as i32,
                0,
                0,
                0,
                u32::from(DEFAULT_CHARSET),
                u32::from(OUT_DEFAULT_PRECIS),
                u32::from(CLIP_DEFAULT_PRECIS),
                // Not ClearType: its colours would be read as different amounts of ink.
                u32::from(ANTIALIASED_QUALITY),
                u32::from(DEFAULT_PITCH | FF_DONTCARE),
                w!("Segoe UI"),
            )
        };
        or_last_error(font).map(Self)
    }
}

impl Drop for Font {
    fn drop(&mut self) {
        // SAFETY: the font is owned here and no context holds it any more.
        unsafe { DeleteObject(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: usize = 16;
    const BLUE: [u8; 3] = [0x25, 0x63, 0xeb];
    const YELLOW: [u8; 3] = [0xfa, 0xcc, 0x15];

    /// Paints a disc whose label covers the one pixel at its middle.
    fn painted(color: [u8; 3]) -> impl Fn(usize, usize) -> u32 {
        let mut ink = [0; SIZE * SIZE];
        ink[8 * SIZE + 8] = 0xFF;
        let pixels = paint(SIZE, color, &ink);
        move |x, y| pixels[y * SIZE + x]
    }

    #[test]
    fn the_disc_has_its_colour_a_white_ring_and_nothing_around_it() {
        let pixel = painted(BLUE);

        assert_eq!(pixel(0, 0), 0, "the corner is transparent");
        assert_eq!(pixel(8, 4), 0xFF25_63EB, "inside");
        assert_eq!(pixel(8, 1), 0xFFFF_FFFF, "the ring");
    }

    #[test]
    fn the_label_is_readable_on_dark_and_on_light_colours() {
        assert_eq!(painted(BLUE)(8, 8), 0xFFFF_FFFF);
        assert_eq!(painted([0x0D, 0x94, 0x88])(8, 8), 0xFFFF_FFFF, "the usual badge");
        assert_eq!(painted(YELLOW)(8, 8), 0xFF00_0000);
    }

    #[test]
    fn what_is_drawn_moves_to_the_middle() {
        // Two pixels of the lowest row of four.
        let low = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 9, 0, 0];

        assert_eq!(
            centered(&low, 4),
            [0, 0, 0, 0, 0, 7, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(centered(&[0; 16], 4), [0; 16]);
    }

    #[test]
    fn a_label_leaves_ink_inside_the_disc_only() {
        for label in ["P", "WM", "\u{1F600}"] {
            let canvas = Canvas::new(SIZE as i32).expect("canvas");
            let ink = canvas.ink_of(label).expect("label");

            assert!(ink.iter().any(|&amount| amount != 0), "{label} is not empty");
            assert!(
                (0..ink.len()).all(|index| ink[index] == 0 || distance_from_center(index, SIZE) <= 8.0),
                "{label} stays inside the disc"
            );
        }
    }

    #[test]
    fn an_icon_file_that_is_missing_or_no_picture_is_an_error() {
        let folder = tempfile::tempdir().expect("folder");
        for name in ["absent.ico", "absent.png", "text.ico", "text.png"] {
            let path = folder.path().join(name);
            if name.starts_with("text") {
                std::fs::write(&path, "no picture").expect("file");
            }
            assert!(create(&Badge::Icon(path)).is_err(), "{name}");
        }
    }
}

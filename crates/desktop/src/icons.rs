//! The icons of installed applications, taken from their executables.

use std::collections::HashMap;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{Context, Result, ensure};
use gpui_kit::RenderImage;
use image::imageops::{self, FilterType};
use image::{Frame, RgbaImage};
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteObject, GetDC, GetDIBits, GetObjectW,
    HBITMAP, ReleaseDC,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, GetIconInfo, HICON, ICONINFO, PrivateExtractIconsW,
};

/// Why 256: the largest picture an icon holds. Scaling it down here keeps edges smooth at every
/// display scale, where Windows would pick a smaller picture and stretch it.
const SOURCE_SIZE: i32 = 256;

/// The icons read so far. Each is read again only when its executable changes.
#[derive(Clone, Default)]
pub(crate) struct IconCache {
    icons: HashMap<IconKey, Option<Arc<RenderImage>>>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct IconKey {
    executable: PathBuf,
    modified: Option<SystemTime>,
    size: u32,
}

impl IconCache {
    /// The executable's icon, `size` physical pixels wide, or `None` when it has none.
    pub(crate) fn icon(&mut self, executable: &Path, size: u32) -> Option<Arc<RenderImage>> {
        let key = IconKey {
            executable: executable.to_path_buf(),
            modified: executable
                .metadata()
                .and_then(|metadata| metadata.modified())
                .ok(),
            size,
        };
        self.icons
            .entry(key)
            .or_insert_with(|| {
                read_icon(executable, size).unwrap_or_else(|error| {
                    tracing::warn!("No icon for '{}': {error:#}", executable.display());
                    None
                })
            })
            .clone()
    }
}

fn read_icon(executable: &Path, size: u32) -> Result<Option<Arc<RenderImage>>> {
    let Some(icon) = Icon::extract(executable)? else {
        return Ok(None);
    };
    let mut pixels = icon.pixels()?;
    // Why premultiplied while scaling: a transparent pixel still has a colour, and averaging it in
    //      would leave a dark or light seam around the icon.
    for pixel in pixels.pixels_mut() {
        let alpha = u16::from(pixel[3]);
        for channel in &mut pixel.0[..3] {
            *channel = (u16::from(*channel) * alpha / 255) as u8;
        }
    }
    let mut scaled = imageops::resize(&pixels, size, size, FilterType::Lanczos3);
    for pixel in scaled.pixels_mut() {
        let alpha = u16::from(pixel[3]).max(1);
        for channel in &mut pixel.0[..3] {
            *channel = (u16::from(*channel) * 255 / alpha).min(255) as u8;
        }
    }
    Ok(Some(Arc::new(RenderImage::new(vec![Frame::new(scaled)]))))
}

/// An icon handle this program owns.
struct Icon(HICON);

impl Icon {
    fn extract(executable: &Path) -> Result<Option<Self>> {
        // Why this size: PrivateExtractIconsW reads the name from a buffer of MAX_PATH characters.
        const NAME_LENGTH: usize = 260;

        let mut name = [0u16; NAME_LENGTH];
        let encoded: Vec<u16> = executable.as_os_str().encode_wide().collect();
        ensure!(encoded.len() < NAME_LENGTH, "the path is too long");
        name[..encoded.len()].copy_from_slice(&encoded);

        let mut icon: HICON = std::ptr::null_mut();
        // SAFETY: the name is NUL-terminated and `icon` has room for the one icon asked for.
        let found = unsafe {
            PrivateExtractIconsW(
                name.as_ptr(),
                0,
                SOURCE_SIZE,
                SOURCE_SIZE,
                &mut icon,
                std::ptr::null_mut(),
                1,
                0,
            )
        };
        ensure!(found != u32::MAX, "the file could not be read");
        Ok((!icon.is_null()).then_some(Self(icon)))
    }

    /// The picture in blue, green, red, alpha order, which is what gpui draws.
    fn pixels(&self) -> Result<RgbaImage> {
        // SAFETY: zeroed is a valid value to be filled in; the handle is live.
        let mut info: ICONINFO = unsafe { std::mem::zeroed() };
        if unsafe { GetIconInfo(self.0, &mut info) } == 0 {
            return Err(io::Error::last_os_error()).context("GetIconInfo failed");
        }
        let (mask, color) = (Bitmap(info.hbmMask), Bitmap(info.hbmColor));
        ensure!(!color.0.is_null(), "a black and white icon is not supported");

        let mut pixels = color.pixels()?;
        // An icon from before Windows XP has no transparency of its own, only a mask, whose white
        // areas are the transparent ones.
        if pixels.pixels().all(|pixel| pixel[3] == 0) {
            let mask = mask.pixels()?;
            for (pixel, mask) in pixels.pixels_mut().zip(mask.pixels()) {
                pixel[3] = 255 - mask[0];
            }
        }
        Ok(pixels)
    }
}

impl Drop for Icon {
    fn drop(&mut self) {
        // SAFETY: this value owns the handle.
        unsafe { DestroyIcon(self.0) };
    }
}

/// A bitmap handle this program owns; null when the icon has no such bitmap.
struct Bitmap(HBITMAP);

impl Bitmap {
    fn pixels(&self) -> Result<RgbaImage> {
        // SAFETY: zeroed is a valid value to be filled in, and the size passed is its own.
        let mut shape: BITMAP = unsafe { std::mem::zeroed() };
        let read = unsafe { GetObjectW(self.0, size_of::<BITMAP>() as i32, (&raw mut shape).cast()) };
        ensure!(read != 0, "GetObjectW failed");

        let (width, height) = (shape.bmWidth, shape.bmHeight);
        let mut format = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width,
                // Negative asks for the rows from top to bottom.
                biHeight: -height,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                // SAFETY: the remaining fields are plain numbers, zero meaning "not given".
                ..unsafe { std::mem::zeroed() }
            },
            // SAFETY: unused with 32 bits per pixel.
            bmiColors: unsafe { std::mem::zeroed() },
        };
        let mut bytes = vec![0u8; width as usize * height as usize * 4];
        // SAFETY: the buffer holds `height` rows of `width` four-byte pixels, as `format` says,
        // and the screen's device context is released right after.
        let rows = unsafe {
            let screen = GetDC(std::ptr::null_mut());
            let rows = GetDIBits(
                screen,
                self.0,
                0,
                height as u32,
                bytes.as_mut_ptr().cast(),
                &mut format,
                DIB_RGB_COLORS,
            );
            ReleaseDC(std::ptr::null_mut(), screen);
            rows
        };
        ensure!(rows == height, "GetDIBits failed");
        Ok(RgbaImage::from_raw(width as u32, height as u32, bytes)
            .expect("invariant: the buffer was sized for these dimensions"))
    }
}

impl Drop for Bitmap {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this value owns the handle.
            unsafe { DeleteObject(self.0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_executables_icon_is_read_with_its_transparency() {
        let explorer =
            PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot")).join("explorer.exe");

        let icon = read_icon(&explorer, 48)
            .expect("readable")
            .expect("explorer has an icon");

        assert_eq!((icon.size(0).width.0, icon.size(0).height.0), (48, 48));
        let alphas: Vec<u8> = icon
            .as_bytes(0)
            .expect("one frame")
            .as_chunks::<4>()
            .0
            .iter()
            .map(|pixel| pixel[3])
            .collect();
        assert_eq!(alphas[0], 0, "the corner is transparent");
        assert!(alphas.contains(&255), "the folder is opaque");
    }
}

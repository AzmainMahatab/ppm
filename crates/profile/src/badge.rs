//! The mark on the taskbar buttons of a profile's applications, as ppm hands it to the engine.

use std::path::PathBuf;

/// Holds the badge of the profile an application runs in.
pub const BADGE_VARIABLE: &str = "PPM_BADGE";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Badge {
    /// A disc in this colour (red, green, blue) with up to two characters on it.
    Disc { color: [u8; 3], label: String },
    /// An `.ico` or `.png` file.
    Icon(PathBuf),
}

/// The badge of a profile that names none.
impl Default for Badge {
    fn default() -> Self {
        Self::Disc {
            color: [0x0D, 0x94, 0x88],
            label: "P".to_string(),
        }
    }
}

impl Badge {
    /// The value of [`BADGE_VARIABLE`].
    ///
    /// # Ex
    /// A blue disc with `W` -> `#2563ebW`; an icon file -> its full path
    pub fn to_value(&self) -> String {
        match self {
            Self::Disc {
                color: [red, green, blue],
                label,
            } => format!("#{red:02x}{green:02x}{blue:02x}{label}"),
            Self::Icon(path) => path.to_string_lossy().into_owned(),
        }
    }

    /// Reads what [`Self::to_value`] wrote, or `None` when `value` is something else.
    pub fn from_value(value: &str) -> Option<Self> {
        let Some(disc) = value.strip_prefix('#') else {
            let path = PathBuf::from(value);
            return path.is_absolute().then_some(Self::Icon(path));
        };
        let (color, label) = disc.split_at_checked(6)?;
        Some(Self::Disc {
            color: color_of(color)?,
            label: label.to_string(),
        })
    }
}

/// The colour of six hexadecimal digits.
///
/// # Ex
/// `2563eb` -> `[0x25, 0x63, 0xeb]`
pub fn color_of(digits: &str) -> Option<[u8; 3]> {
    if digits.len() != 6 || !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return None;
    }
    let [_, red, green, blue] = u32::from_str_radix(digits, 16).ok()?.to_be_bytes();
    Some([red, green, blue])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_badge_reaches_the_engine_as_it_was_configured() {
        let disc = |label: &str| Badge::Disc {
            color: [0x25, 0x63, 0xeb],
            label: label.to_string(),
        };
        for (badge, value) in [
            (disc("W"), "#2563ebW"),
            (disc("é1"), "#2563ebé1"),
            (disc(""), "#2563eb"),
            (
                Badge::Icon(PathBuf::from(r"E:\Portable\a b.ico")),
                r"E:\Portable\a b.ico",
            ),
        ] {
            assert_eq!(badge.to_value(), value);
            assert_eq!(Badge::from_value(value), Some(badge));
        }
    }

    #[test]
    fn a_value_ppm_did_not_write_is_no_badge() {
        for value in ["", "W", "relative.ico", "#25", "#25zzebW", "#+563ebW", "#25é3ebW"] {
            assert_eq!(Badge::from_value(value), None, "{value}");
        }
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: Copyright Rafael Vuijk, Dave Murphy, Alexei Karpenko
//! The banner: the icon and the title that the menu of the console shows.

use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use crate::crc::crc16;
use crate::image::Image;
use crate::{Error, Result};

pub const SIZE: usize = 0x840;
pub const LANGUAGES: [&str; 6] = [
    "Japanese", "English", "French", "German", "Italian", "Spanish",
];
const TILES: usize = 0x20;
const TILE_BYTES: usize = 512;
const PALETTE: usize = 0x220;
const COLORS: usize = 16;
pub const TITLES: usize = 0x240;
pub const TITLE_UNITS: usize = 128;

struct Icon {
    tiles: [u8; TILE_BYTES],
    palette: [u16; COLORS],
}

pub fn crc(banner: &[u8; SIZE]) -> u16 {
    crc16(&banner[0x20..])
}

/// The version of a banner decides its size.
pub fn size_of_version(version: u16) -> u32 {
    match version {
        2 => 0x940,
        3 => 0xA40,
        0x103 => 0x23C0,
        _ => SIZE as u32,
    }
}

/// `;` separates the lines of the title.
fn title(text: &OsStr) -> Result<Vec<u16>> {
    let bytes = text.as_encoded_bytes();
    let mut units: Vec<u16> = match std::str::from_utf8(bytes) {
        Ok(text) => text.encode_utf16().collect(),
        Err(_) => bytes.iter().map(|&b| u16::from(b)).collect(),
    };
    for unit in &mut units {
        if *unit == u16::from(b';') {
            *unit = u16::from(b'\n');
        }
    }
    if units.len() >= TITLE_UNITS {
        return Err(Error::new("The banner text is longer than 127 characters."));
    }
    Ok(units)
}

/// A version 1 banner with the same title in all languages.
fn build(icon: &Icon, text: &OsStr) -> Result<[u8; SIZE]> {
    let mut banner = [0; SIZE];
    banner[0] = 1;
    banner[TILES..TILES + TILE_BYTES].copy_from_slice(&icon.tiles);
    for (at, color) in banner[PALETTE..]
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(icon.palette)
    {
        at.copy_from_slice(&color.to_le_bytes());
    }
    let title: Vec<u8> = title(text)?.iter().flat_map(|u| u.to_le_bytes()).collect();
    for language in 0..LANGUAGES.len() {
        let at = TITLES + language * TITLE_UNITS * 2;
        banner[at..at + title.len()].copy_from_slice(&title);
    }
    let crc = crc(&banner);
    banner[2..4].copy_from_slice(&crc.to_le_bytes());
    Ok(banner)
}

fn icon_from_image(image: &Image) -> Result<Icon> {
    if (image.width, image.height) != (32, 32) {
        return Err(Error::new("Image should be 32 x 32."));
    }
    // 4 by 4 tiles of 8 by 8 pixels, two pixels per byte.
    let mut tiles = [0; TILE_BYTES];
    for (index, byte) in tiles.iter_mut().enumerate() {
        let (tile, row, column) = (index / 32, index % 32 / 4, index % 4);
        let at = (tile / 4 * 8 + row) * 32 + tile % 4 * 8 + column * 2;
        *byte = image.pixels[at + 1] << 4 | image.pixels[at];
    }
    let mut palette = [0; COLORS];
    for (color, [r, g, b]) in palette.iter_mut().zip(image.palette) {
        *color = u16::from(r >> 3) | u16::from(g >> 3) << 5 | u16::from(b >> 3) << 10;
    }
    Ok(Icon { tiles, palette })
}

/// The icon of a GRF file from `grit -gt -gB4 -m!`.
fn icon_from_grf(data: &[u8]) -> Result<Icon> {
    let fail = |message: &str| Error::new(format!("Banner File Error: {message}"));
    let word = |data: &[u8]| u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if data.len() < 12
        || !data.starts_with(b"RIFF")
        || word(&data[4..]) as usize != data.len() - 8
        || &data[8..12] != b"GRF "
    {
        return Err(fail("File is no GRF File!"));
    }

    let (mut header, mut graphics, mut palette) = (None, None, None);
    let mut rest = &data[12..];
    while rest.len() >= 8 {
        let size = word(&rest[4..]) as usize;
        let chunk = rest[8..]
            .get(..size)
            .ok_or_else(|| fail("GRF File is incomplete!"))?;
        match &rest[..4] {
            b"HDR " => header = Some(chunk),
            b"GFX " => graphics = Some(chunk),
            b"PAL " => palette = Some(chunk),
            _ => {}
        }
        rest = &rest[8 + size..];
    }
    let (Some(header), Some(graphics), Some(palette)) = (header, graphics, palette) else {
        return Err(fail("GRF File is incomplete!"));
    };
    if header.len() < 16 {
        return Err(fail("GRF File is incomplete!"));
    }
    if word(&header[8..]) != 32 && word(&header[12..]) != 32 {
        return Err(fail("Image must be 32x32pixels!"));
    }
    if header[0] != 4 {
        return Err(fail("Image must have 16 colors!"));
    }
    if header[4] != 8 && header[5] != 8 {
        return Err(fail("Image must consist of 8x8 pixel tiles!"));
    }
    // Each block starts with the compression type and the size.
    let uncompressed = |block: &[u8]| block.first().is_some_and(|kind| kind & 0xF0 == 0);
    if !uncompressed(graphics) || !uncompressed(palette) {
        return Err(fail("Image must be uncompressed!"));
    }

    let mut icon = Icon {
        tiles: [0; TILE_BYTES],
        palette: [0; COLORS],
    };
    let tiles = graphics
        .get(4..4 + TILE_BYTES)
        .ok_or_else(|| fail("Image must be 32x32pixels!"))?;
    icon.tiles.copy_from_slice(tiles);
    for (color, &bytes) in icon.palette.iter_mut().zip(palette[4..].as_chunks::<2>().0) {
        *color = u16::from_le_bytes(bytes);
    }
    Ok(icon)
}

/// Builds the banner from a BMP, PNG or GRF icon.
pub fn from_image(path: &Path, text: &OsStr) -> Result<[u8; SIZE]> {
    let extension = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase());
    let icon = match extension.as_deref() {
        Some("bmp") => icon_from_image(&Image::read_bmp(path)?)?,
        Some("png") => icon_from_image(&Image::read_png(path)?)?,
        Some("grf") => {
            let data =
                fs::read(path).map_err(|e| Error::new(format!("Cannot open Banner File: {e}")))?;
            icon_from_grf(&data)?
        }
        _ => {
            return Err(Error::new(format!(
                "Banner File Error: Unknown extension '{}'!",
                extension.map_or_else(String::new, |e| format!(".{e}"))
            )));
        }
    };
    build(&icon, text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::tests::bmp;

    #[test]
    fn icon_tiles_and_titles() {
        let mut pixels = [0; 1024];
        // Second tile of the first row, and second row of the first tile.
        pixels[8] = 1;
        pixels[9] = 2;
        pixels[32 + 2] = 3;
        let dir = std::env::temp_dir().join(format!("ndstool-banner-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("icon.BMP");
        fs::write(&file, bmp(32, 32, 4, &pixels)).unwrap();
        let banner = from_image(&file, OsStr::new("a;é")).unwrap();
        fs::remove_dir_all(&dir).unwrap();

        assert_eq!(banner[TILES + 32], 0x21);
        assert_eq!(banner[TILES + 4 + 1], 0x03);
        assert_eq!(
            banner[TITLES..TITLES + 8],
            [b'a', 0, b'\n', 0, 0xE9, 0, 0, 0]
        );
        assert_eq!(banner[TITLES + 5 * 256], b'a');
        assert_eq!(u16::from_le_bytes([banner[2], banner[3]]), crc(&banner));
    }

    #[test]
    fn broken_grf_files_are_errors() {
        for data in [
            &b""[..],
            b"RIFF",
            b"RIFF\x04\0\0\0GRF ",
            b"RIFF\x0C\0\0\0GRF GFX \xFF\xFF\xFF\xFF",
        ] {
            assert!(icon_from_grf(data).is_err());
        }
    }
}

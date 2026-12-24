// SPDX-License-Identifier: GPL-3.0-or-later
//! Images with a palette, read from BMP and PNG files.

use std::fs::{self, File};
use std::io::BufReader;
use std::path::Path;

use crate::{Error, Result};

const FILE_HEADER: usize = 14;
const INFO_HEADER: usize = 40;
const LARGEST_SIDE: usize = 4096;

pub struct Image {
    pub width: usize,
    pub height: usize,
    /// One palette index per pixel, from the top row down.
    pub pixels: Vec<u8>,
    /// Red, green, blue. Colors that the file does not have are black.
    pub palette: [[u8; 3]; 256],
}

impl Image {
    pub fn read_bmp(path: &Path) -> Result<Self> {
        let data = fs::read(path)
            .map_err(|_| Error::new(format!("Could not open '{}'.", path.display())))?;
        Self::from_bmp(&data)
    }

    fn from_bmp(data: &[u8]) -> Result<Self> {
        if !data.starts_with(b"BM") || data.len() < FILE_HEADER + INFO_HEADER {
            return Err(Error::new("Not a bitmap file."));
        }
        let word =
            |at: usize| u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
        let start = word(10) as usize;
        let width = word(18) as i32;
        let height = word(22) as i32;
        let depth = u16::from_le_bytes([data[28], data[29]]);
        if !matches!(depth, 1 | 2 | 4 | 8) {
            return Err(Error::new("Bitmap must have a palette."));
        }
        let bottom_up = height > 0;
        let width = usize::try_from(width).ok().filter(|&w| w <= LARGEST_SIDE);
        let height = Some(height.unsigned_abs() as usize).filter(|&h| h <= LARGEST_SIDE);
        let (Some(width), Some(height)) = (width, height) else {
            return Err(Error::new("The bitmap has an unusable size."));
        };

        let mut palette = [[0; 3]; 256];
        let colors = data[FILE_HEADER + INFO_HEADER..].as_chunks::<4>().0;
        for (color, &[blue, green, red, _]) in palette.iter_mut().zip(colors) {
            *color = [red, green, blue];
        }

        let depth = usize::from(depth);
        let per_byte = 8 / depth;
        let pitch = (width * depth / 8).next_multiple_of(4);
        let mut pixels = vec![0; width * height];
        for (y, row) in pixels.chunks_exact_mut(width.max(1)).enumerate() {
            let line = if bottom_up { height - 1 - y } else { y };
            let line = start.saturating_add(pitch * line);
            for (x, group) in row.chunks_mut(per_byte).enumerate() {
                let byte = *data
                    .get(line.saturating_add(x))
                    .ok_or_else(|| Error::new("The bitmap is truncated."))?;
                for (i, pixel) in group.iter_mut().enumerate() {
                    *pixel = byte >> (8 - depth * (i + 1)) & ((1u16 << depth) - 1) as u8;
                }
            }
        }
        Ok(Self {
            width,
            height,
            pixels,
            palette,
        })
    }

    pub fn read_png(path: &Path) -> Result<Self> {
        let file = File::open(path).map_err(Error::open(path))?;
        let fail = |e: png::DecodingError| Error::new(format!("{}: {e}", path.display()));
        let mut reader = png::Decoder::new(BufReader::new(file))
            .read_info()
            .map_err(fail)?;
        let info = reader.info();
        let (width, height) = (info.width as usize, info.height as usize);
        let Some(colors) = info
            .palette
            .as_deref()
            .filter(|_| info.color_type == png::ColorType::Indexed)
        else {
            return Err(Error::new("PNG must have a palette."));
        };
        if width > LARGEST_SIDE || height > LARGEST_SIDE {
            return Err(Error::new("The PNG has an unusable size."));
        }
        let mut palette = [[0; 3]; 256];
        for (color, &rgb) in palette.iter_mut().zip(colors.as_chunks::<3>().0) {
            *color = rgb;
        }
        let depth = info.bit_depth as usize;
        let size = reader
            .output_buffer_size()
            .ok_or_else(|| Error::new("The PNG has an unusable size."))?;
        let mut data = vec![0; size];
        let line = reader.next_frame(&mut data).map_err(fail)?.line_size;

        let per_byte = 8 / depth;
        let mut pixels = vec![0; width * height];
        for (row, bytes) in pixels.chunks_exact_mut(width).zip(data.chunks_exact(line)) {
            for (group, &byte) in row.chunks_mut(per_byte).zip(bytes) {
                for (i, pixel) in group.iter_mut().enumerate() {
                    *pixel = byte >> (8 - depth * (i + 1)) & ((1u16 << depth) - 1) as u8;
                }
            }
        }
        Ok(Self {
            width,
            height,
            pixels,
            palette,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A bottom-up BMP with a palette.
    pub(crate) fn bmp(width: usize, height: usize, depth: u16, pixels: &[u8]) -> Vec<u8> {
        let colors = 1usize << depth;
        let start = FILE_HEADER + INFO_HEADER + colors * 4;
        let pitch = (width * usize::from(depth) / 8).next_multiple_of(4);
        let mut data = vec![0; start + pitch * height];
        data[..2].copy_from_slice(b"BM");
        data[10..14].copy_from_slice(&(start as u32).to_le_bytes());
        data[18..22].copy_from_slice(&(width as u32).to_le_bytes());
        data[22..26].copy_from_slice(&(height as u32).to_le_bytes());
        data[28..30].copy_from_slice(&depth.to_le_bytes());
        for color in 0..colors {
            data[54 + color * 4..][..3].fill((color * 8) as u8);
        }
        let per_byte = 8 / usize::from(depth);
        for y in 0..height {
            for x in 0..width {
                let at = start + pitch * (height - 1 - y) + x / per_byte;
                data[at] |= pixels[y * width + x] << (8 - usize::from(depth) * (x % per_byte + 1));
            }
        }
        data
    }

    #[test]
    fn reads_rows_from_the_top() {
        let pixels = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let image = Image::from_bmp(&bmp(4, 3, 4, &pixels)).unwrap();
        assert_eq!((image.width, image.height), (4, 3));
        assert_eq!(image.pixels, pixels);
        assert_eq!(image.palette[2], [16, 16, 16]);
    }

    #[test]
    fn broken_files_are_errors() {
        let good = bmp(32, 32, 4, &[0; 1024]);
        assert!(Image::from_bmp(&good[..200]).is_err());
        assert!(Image::from_bmp(b"BM").is_err());
        let mut huge = good.clone();
        huge[18..22].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Image::from_bmp(&huge).is_err());
        let mut deep = good;
        deep[28] = 0;
        assert!(Image::from_bmp(&deep).is_err());
    }
}

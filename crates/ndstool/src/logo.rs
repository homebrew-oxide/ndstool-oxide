// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: Copyright Rafael Vuijk, Dave Murphy, Alexei Karpenko
//! What goes into the logo field of the header: a picture in the compressed form that the BIOS
//! reads, or a small loader.

use std::path::Path;

use crate::header::LOGO_SIZE;
use crate::image::Image;
use crate::{Error, Result};

const WIDTH: usize = 104;
const HEIGHT: usize = 16;
/// Compression header: differences of 16 bit units, 0xD0 bytes.
const DIFF_HEADER: u32 = 0x0000_D082;
/// The code of each 4 bit value and its length.
const CODES: [(u32, u32); 16] = [
    (0x01, 1),
    (0x06, 4),
    (0x0A, 5),
    (0x04, 4),
    (0x02, 5),
    (0x1E, 6),
    (0x16, 6),
    (0x06, 6),
    (0x06, 5),
    (0x1F, 6),
    (0x17, 6),
    (0x07, 6),
    (0x02, 4),
    (0x0E, 5),
    (0x07, 5),
    (0x00, 4),
];

/// The homebrew loader for flash carts that start a card program from GBA mode. It sits where
/// the logo would be, at offset 0xC0, and copies both binaries to their addresses.
pub const PASSME_LOADER: [u32; 27] = [
    0xE24F_60C8, // adr r6, header
    0xE28F_7001, // adr r7, thumb_code + 1
    0xE12F_FF17, // bx r7
    0x4811_4F12, // ldr r7, =ram_header        ; ldr r0, new_loop
    0x6020_4C12, // ldr r4, =new_loop_address  ; str r0, [r4]
    0x627C_6064, // str r4, [r4, #4]           ; str r4, [r7, #0x24]
    0x1C39_1C30, // mov r0, r6                 ; mov r1, r7
    0xF000_4A10, // ldr r2, =0x1F0             ; bl copy
    0x6A30_F814, //                              ldr r0, [r6, #0x20]
    0x6AB1_1980, // add r0, r0, r6             ; ldr r1, [r6, #0x28]
    0xF000_6AF2, // ldr r2, [r6, #0x2C]        ; bl copy_aligned
    0x6B30_F80B, //                              ldr r0, [r6, #0x30]
    0x6BB1_1980, // add r0, r0, r6             ; ldr r1, [r6, #0x38]
    0xF000_6BF2, // ldr r2, [r6, #0x3C]        ; bl copy
    0x6A70_F808, //                              ldr r0, [r6, #0x24]
    0x4C07_6B77, // ldr r7, [r6, #0x34]        ; ldr r4, =new_loop_address
    0x4738_6060, // str r0, [r4, #4]           ; bx r7
    0x18D2_4B07, // copy_aligned: ldr r3, =0x1FF ; add r2, r2, r3
    0x4B07_439A, // bic r2, r3                 ; copy: ldr r3, =1 << 26
    0x18D2_0892, // lsr r2, r2, #2             ; add r2, r2, r3
    0x46F7_DF0C, // swi 0x0C (CpuFastSet)      ; mov pc, lr
    0xE51F_F004, // new_loop: ldr pc, new_loop + 4
    0x027F_FE00, // ram_header
    0x027F_FFF0, // new_loop_address
    0x0000_01F0,
    0x0000_01FF,
    0x0400_0000,
];

/// `pixels` has one value per pixel, true for the dark ones.
fn compress(pixels: &[bool]) -> Result<[u8; LOGO_SIZE]> {
    // 13 by 2 tiles of 8 by 8 pixels, one bit per pixel.
    let mut bits = [0u8; WIDTH * HEIGHT / 8];
    for (index, &set) in pixels.iter().enumerate() {
        let (x, y) = (index % WIDTH, index / WIDTH);
        let bit = ((y / 8 * (WIDTH / 8) + x / 8) * 64) + y % 8 * 8 + x % 8;
        bits[bit / 8] |= u8::from(set) << (bit % 8);
    }

    let mut data = DIFF_HEADER.to_le_bytes().to_vec();
    let mut previous = 0u16;
    for &unit in bits.as_chunks::<2>().0 {
        let unit = u16::from_le_bytes(unit);
        data.extend(unit.wrapping_sub(previous).to_le_bytes());
        previous = unit;
    }

    let mut logo = Vec::with_capacity(LOGO_SIZE);
    let (mut word, mut free, mut length) = (0u32, 32, 0);
    for nibble in data.iter().flat_map(|&byte| [byte & 0xF, byte >> 4]) {
        let (code, size) = CODES[usize::from(nibble)];
        length += size;
        for bit in (0..size).rev() {
            free -= 1;
            word |= (code >> bit & 1) << free;
            if free == 0 {
                logo.extend(word.to_le_bytes());
                (word, free) = (0, 32);
            }
        }
    }
    if free != 32 {
        logo.extend(word.to_le_bytes());
    }

    let limit = 8 * LOGO_SIZE as u32;
    if length > limit {
        return Err(Error::new(format!(
            "Compressed logo is {} bit(s) too big. Please simplify.",
            length - limit
        )));
    }
    let mut out = [0; LOGO_SIZE];
    out[..logo.len()].copy_from_slice(&logo);
    Ok(out)
}

/// Converts a 104 by 16 bitmap. The lighter of black and white is the background.
pub fn from_bmp(path: &Path) -> Result<[u8; LOGO_SIZE]> {
    let image = Image::read_bmp(path)?;
    if (image.width, image.height) != (WIDTH, HEIGHT) {
        return Err(Error::new("The logo must be 104 x 16."));
    }
    let white = u8::from(image.palette[0][1] < 128);
    let pixels: Vec<bool> = image.pixels.iter().map(|&p| p != white).collect();
    compress(&pixels)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blank_picture_compresses_and_noise_does_not() {
        let blank = compress(&[false; WIDTH * HEIGHT]).unwrap();
        // The header 82 D0 00 00 in codes of 5, 6 and 1 bits, then zeros only.
        assert_ne!(blank[..4], [0; 4]);
        assert_eq!(blank[LOGO_SIZE - 4..], [0; 4]);

        let mut state = 1u32;
        let noise: Vec<bool> = (0..WIDTH * HEIGHT)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                state >> 31 != 0
            })
            .collect();
        assert!(compress(&noise).is_err());
    }
}

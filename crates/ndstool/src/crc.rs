// SPDX-License-Identifier: GPL-3.0-or-later
//! The checksums of the header, the banner and the reports.

const fn reflected(polynomial: u32) -> [u32; 256] {
    let mut table = [0; 256];
    let mut index = 0;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 != 0 {
                value >> 1 ^ polynomial
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

const CRC16: [u32; 256] = reflected(0xA001);
pub(crate) const CRC32: [u32; 256] = reflected(0xEDB8_8320);

/// CRC-16 with the initial value 0xFFFF and no final inversion.
pub fn crc16(data: &[u8]) -> u16 {
    data.iter().fold(0xFFFF, |crc, &byte| {
        crc >> 8 ^ CRC16[usize::from(crc as u8 ^ byte)] as u16
    })
}

/// CRC-16/CCITT with the initial value 0.
pub fn ccitt16(data: &[u8]) -> u16 {
    data.iter().fold(0, |mut crc: u16, &byte| {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                crc << 1 ^ 0x1021
            } else {
                crc << 1
            };
        }
        crc
    })
}

/// One step of CRC-32 without the initial and final inversion.
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    data.iter().fold(crc, |crc, &byte| {
        crc >> 8 ^ CRC32[usize::from(crc as u8 ^ byte)]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_values() {
        let data = b"123456789";
        assert_eq!(crc16(data), 0x4B37);
        assert_eq!(ccitt16(data), 0x31C3);
        assert_eq!(!crc32_update(!0, data), 0xCBF4_3926);
    }
}

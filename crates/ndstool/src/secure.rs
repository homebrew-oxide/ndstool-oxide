// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: Copyright Rafael Vuijk, Dave Murphy, Alexei Karpenko
//! The secure area of card programs: a Blowfish variant keyed with the game code and a table
//! from the BIOS.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

use crate::crc::crc16;
use crate::header::{self, Header};
use crate::info::RomType;
use crate::keys::{self, KEY1_TABLE_SIZE, Keys};
use crate::stream;
use crate::{Error, Result};

const DUMMY: u32 = 0xE7FF_DEFF;
const MAGIC: [u32; 2] = [0x7263_6E65, 0x6A62_4F79];
/// The part of the secure area that is encrypted.
const ENCRYPTED: usize = 0x800;
pub const SECURE_AREA: usize = 0x4000;

struct Key1 {
    table: Box<[u32; KEY1_TABLE_SIZE / 4]>,
    code: [u32; 3],
}

impl Key1 {
    fn new(table: &[u8; KEY1_TABLE_SIZE], gamecode: u32) -> Self {
        let mut words = Box::new([0; KEY1_TABLE_SIZE / 4]);
        for (word, bytes) in words.iter_mut().zip(table.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*bytes);
        }
        let mut key = Self {
            table: words,
            code: [gamecode, gamecode >> 1, gamecode << 1],
        };
        key.apply_code();
        key.apply_code();
        key
    }

    /// The third key level, used for the secure area itself.
    fn deepen(&mut self) {
        self.code[1] <<= 1;
        self.code[2] >>= 1;
        self.apply_code();
    }

    fn feistel(&self, value: u32) -> u32 {
        let [a, b, c, d] = value.to_be_bytes().map(usize::from);
        let sbox = |n: usize, index: usize| self.table[18 + n * 256 + index];
        sbox(3, d).wrapping_add(sbox(2, c) ^ sbox(1, b).wrapping_add(sbox(0, a)))
    }

    /// Encrypts a block of two words. The first word of the block is the low half.
    fn encrypt(&self, block: [u32; 2]) -> [u32; 2] {
        let [mut b, mut a] = block;
        for &subkey in &self.table[..16] {
            let c = subkey ^ a;
            a = b ^ self.feistel(c);
            b = c;
        }
        [a ^ self.table[16], b ^ self.table[17]]
    }

    fn decrypt(&self, block: [u32; 2]) -> [u32; 2] {
        let [mut b, mut a] = block;
        for &subkey in self.table[2..18].iter().rev() {
            let c = subkey ^ a;
            a = b ^ self.feistel(c);
            b = c;
        }
        [a ^ self.table[1], b ^ self.table[0]]
    }

    fn apply_code(&mut self) {
        let [c0, c1, c2] = self.code;
        let [c1, c2] = self.encrypt([c1, c2]);
        let [c0, c1] = self.encrypt([c0, c1]);
        self.code = [c0, c1, c2];

        let key: Vec<u8> = [c0, c1].iter().flat_map(|w| w.to_le_bytes()).collect();
        for index in 0..18 {
            let mut word = [0; 4];
            for (i, byte) in word.iter_mut().enumerate() {
                *byte = key[(index * 4 + i) % 8];
            }
            self.table[index] ^= u32::from_be_bytes(word);
        }
        let mut block = [0, 0];
        for index in (0..self.table.len()).step_by(2) {
            block = self.encrypt(block);
            self.table[index] = block[1];
            self.table[index + 1] = block[0];
        }
    }

    fn table_bytes(&self) -> Vec<u8> {
        self.table.iter().flat_map(|w| w.to_le_bytes()).collect()
    }
}

fn word(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

fn put(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn transform(data: &mut [u8], range: std::ops::Range<usize>, f: impl Fn([u32; 2]) -> [u32; 2]) {
    for block in data[range].as_chunks_mut::<8>().0 {
        let [low, high] = f([word(block, 0), word(block, 4)]);
        put(block, 0, low);
        put(block, 4, high);
    }
}

fn decrypt_area(table: &[u8; KEY1_TABLE_SIZE], gamecode: u32, data: &mut [u8]) -> Result<()> {
    let mut key = Key1::new(table, gamecode);
    transform(data, 0..8, |block| key.decrypt(block));
    key.deepen();
    transform(data, 0..8, |block| key.decrypt(block));
    if [word(data, 0), word(data, 4)] != MAGIC {
        return Err(Error::new("Decryption failed!"));
    }
    put(data, 0, DUMMY);
    put(data, 4, DUMMY);
    transform(data, 8..ENCRYPTED, |block| key.decrypt(block));
    Ok(())
}

/// Encrypts the start of a decrypted secure area.
pub(crate) fn encrypt_area(
    table: &[u8; KEY1_TABLE_SIZE],
    gamecode: u32,
    data: &mut [u8],
) -> Result<()> {
    if word(data, 0) != DUMMY || word(data, 4) != DUMMY {
        return Err(Error::new("Encryption failed!"));
    }
    let mut key = Key1::new(table, gamecode);
    key.deepen();
    transform(data, 8..ENCRYPTED, |block| key.encrypt(block));
    put(data, 0, MAGIC[0]);
    put(data, 4, MAGIC[1]);
    transform(data, 0..8, |block| key.encrypt(block));
    let key = Key1::new(table, gamecode);
    transform(data, 0..8, |block| key.encrypt(block));
    Ok(())
}

/// The bytes that a card has between the tables and the secure area.
fn test_patterns() -> Vec<u8> {
    let mut patterns = vec![0xFF, 0x00, 0xFF, 0x00, 0xAA, 0x55, 0xAA, 0x55];
    patterns.extend((0x3008..0x3200).map(|i| i as u8));
    patterns.extend((0x3200..0x3400).map(|i| (0xFF - i) as u8));
    for value in [0x00, 0xFF, 0x0F, 0xF0, 0x55, 0xAA] {
        patterns.resize(patterns.len() + 0x200, value);
    }
    *patterns.last_mut().expect("not empty") = 0;
    patterns
}

/// `-s`: `option` is `d` to decrypt, `e` or `E` to encrypt, and without it the other state.
pub fn run(path: &Path, option: Option<u8>, keys: &Keys, out: &mut dyn Write) -> Result<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(Error::open(path))?;
    let mut header = Header::read(&mut file, header::NTR_SIZE)?;
    let rom_type = RomType::detect(&mut file, &header)?;
    match rom_type {
        RomType::Homebrew | RomType::Multiboot => {
            return Err(Error::new("File doesn't appear to have a secure area!"));
        }
        RomType::Decrypted if option == Some(b'd') => {
            writeln!(out, "Already decrypted.")?;
            return Ok(());
        }
        RomType::Encrypted | RomType::MaskRom if matches!(option, Some(b'e' | b'E')) => {
            writeln!(out, "Already encrypted.")?;
            return Ok(());
        }
        _ => {}
    }

    let table = keys.key1_table.as_deref().ok_or_else(|| {
        Error::new(format!(
            "The secure area needs a table of the ARM7 BIOS. Set {} to a dump of the BIOS.",
            keys::BIOS7_VARIABLE
        ))
    })?;
    let gamecode = header.u32(header::GAMECODE);
    let mut area = vec![0; SECURE_AREA];
    stream::read_at(&mut file, SECURE_AREA as u64, &mut area)?;

    if rom_type == RomType::Decrypted {
        encrypt_area(table, gamecode, &mut area)?;
        encrypted_layout(&mut file, table, gamecode, &area, option == Some(b'E'))?;
        stream::read_at(&mut file, SECURE_AREA as u64, &mut area)?;
        header.set_u16(header::SECURE_CRC, crc16(&area));
        header.set_u16(header::LOGO_CRC, header.logo_crc());
        header.set_u16(header::HEADER_CRC, header.header_crc());
        stream::write_at(&mut file, 0, header.bytes(0, header::NTR_SIZE))?;
        writeln!(out, "Encrypted.")?;
    } else {
        decrypt_area(table, gamecode, &mut area)?;
        stream::write_at(&mut file, 0x200, &vec![0; SECURE_AREA - 0x200])?;
        stream::write_at(&mut file, SECURE_AREA as u64, &area[..ENCRYPTED])?;
        writeln!(out, "Decrypted.")?;
    }
    Ok(())
}

/// Writes everything between the header and the end of the encrypted part.
fn encrypted_layout(
    file: &mut File,
    table: &[u8; KEY1_TABLE_SIZE],
    gamecode: u32,
    area: &[u8],
    other_offsets: bool,
) -> Result<()> {
    let (rounds, sboxes) = if other_offsets {
        (0x2000, 0x2400)
    } else {
        (0x1600, 0x1C00)
    };
    let tables = Key1::new(table, gamecode).table_bytes();
    stream::write_at(file, 0x200, &[0; 0x1000 - 0x200])?;
    stream::write_at(file, rounds, &tables[..18 * 4])?;
    stream::write_at(file, sboxes, &tables[18 * 4..])?;
    stream::write_at(file, 0x3000, &test_patterns())?;
    stream::write_at(file, SECURE_AREA as u64, &area[..ENCRYPTED])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A table that is made up, so that nothing of the BIOS is needed.
    fn table() -> Box<[u8; KEY1_TABLE_SIZE]> {
        let mut table = Box::new([0; KEY1_TABLE_SIZE]);
        let mut state = 0x1234_5678u32;
        for byte in table.iter_mut() {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8;
        }
        table
    }

    #[test]
    fn blocks_round_trip() {
        let key = Key1::new(&table(), 0x4142_4344);
        let block = [0x0011_2233, 0x4455_6677];
        assert_ne!(key.encrypt(block), block);
        assert_eq!(key.decrypt(key.encrypt(block)), block);
    }

    #[test]
    fn area_round_trips() {
        let table = table();
        let mut plain: Vec<u8> = (0..ENCRYPTED).map(|i| i as u8).collect();
        put(&mut plain, 0, DUMMY);
        put(&mut plain, 4, DUMMY);
        let mut data = plain.clone();
        encrypt_area(&table, 1, &mut data).unwrap();
        assert_ne!(data, plain);
        decrypt_area(&table, 1, &mut data).unwrap();
        assert_eq!(data, plain);
        assert!(decrypt_area(&table, 1, &mut data).is_err());
    }

    #[test]
    fn patterns_fill_one_page() {
        assert_eq!(test_patterns().len(), 0x1000);
    }
}

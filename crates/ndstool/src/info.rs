// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: Copyright Rafael Vuijk, Dave Murphy, Alexei Karpenko
//! `-i` reports what a program's header and banner say, `-f` repairs the checksums.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

use num_bigint::BigUint;
use sha1::{Digest, Sha1};

use crate::cli::Options;
use crate::codes::{COUNTRIES, MAKERS};
use crate::crc::{ccitt16, crc16, crc32_update};
use crate::create::NITRO_CODE;
use crate::header::{self, DSI_SIZE, Header, NTR_SIZE};
use crate::keys::{self, Keys};
use crate::secure::{self, SECURE_AREA};
use crate::stream;
use crate::{Error, Result, banner};

/// Precedes the Download Play signature that follows a program.
const SIGNATURE_ID: u32 = 0x0001_6361;
/// The CRC of the block at 0x7E00 of a ROM that a certain dumper broke.
const BAD_DUMP_CRC: u32 = 0x7E8B_456F;
const SEGMENT3_CRC: u16 = 0x0254;
/// More than a DS has of main memory.
const LARGEST_BINARY: u32 = 0x400_0000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RomType {
    Homebrew,
    Multiboot,
    Decrypted,
    Encrypted,
    MaskRom,
}

impl RomType {
    pub(crate) fn detect(file: &mut File, header: &Header) -> Result<Self> {
        if header.u32(header::ARM9_OFFSET) < SECURE_AREA as u32 {
            return Ok(Self::Homebrew);
        }
        let mut start = [0; 8];
        stream::read_at(file, SECURE_AREA as u64, &mut start)?;
        if start == [0; 8] {
            return Ok(Self::Multiboot);
        }
        if start == [0xFF, 0xDE, 0xFF, 0xE7, 0xFF, 0xDE, 0xFF, 0xE7] {
            return Ok(Self::Decrypted);
        }
        let mut gap = [0; SECURE_AREA - NTR_SIZE];
        stream::read_at(file, NTR_SIZE as u64, &mut gap)?;
        Ok(if gap.iter().any(|&b| b != 0) {
            Self::MaskRom
        } else {
            Self::Encrypted
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::Homebrew => "homebrew",
            Self::Multiboot => "multiboot",
            Self::Decrypted => "decrypted",
            Self::Encrypted => "encrypted",
            Self::MaskRom => "mask ROM",
        }
    }
}

struct Report<'a> {
    file: File,
    header: Header,
    rom_type: RomType,
    keys: &'a Keys,
    verbose: u32,
    out: &'a mut dyn Write,
}

fn verdict(good: bool) -> &'static str {
    if good { "OK" } else { "INVALID" }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

impl Report<'_> {
    fn line(&mut self, at: usize, name: &str, value: impl std::fmt::Display) -> Result<()> {
        writeln!(self.out, "0x{at:02X}\t{name:<25}\t{value}")?;
        Ok(())
    }

    /// The words in a range that the format has no name for.
    fn unknown(&mut self, header: &Header, range: std::ops::Range<usize>) -> Result<()> {
        for at in range.step_by(4) {
            if header.u32(at) != 0 {
                self.line(at, "?", format_args!("0x{:08X}", header.u32(at)))?;
            }
        }
        Ok(())
    }

    fn secure_crc(&mut self) -> Result<Option<u16>> {
        let mut area = vec![0; SECURE_AREA];
        stream::read_at(&mut self.file, SECURE_AREA as u64, &mut area)?;
        if self.rom_type == RomType::Decrypted {
            // The checksum is taken over the encrypted form.
            let Some(table) = &self.keys.key1_table else {
                return Ok(None);
            };
            let gamecode = self.header.u32(header::GAMECODE);
            secure::encrypt_area(table, gamecode, &mut area)?;
        }
        Ok(Some(crc16(&area)))
    }

    fn text(&mut self, at: usize, name: &str, field: &[u8]) -> Result<()> {
        write!(self.out, "0x{at:02X}\t{name:<25}\t")?;
        let text: Vec<u8> = field.iter().copied().filter(|&b| b != 0).collect();
        self.out.write_all(&text)?;
        Ok(())
    }

    fn header_info(&mut self, header: &Header, length: usize) -> Result<()> {
        self.text(0x00, "Game title", header.bytes(header::TITLE, 12))?;
        writeln!(self.out)?;

        let gamecode = header.bytes(header::GAMECODE, 4);
        self.text(0x0C, "Game code", gamecode)?;
        if let Some((_, country)) = COUNTRIES.iter().find(|(code, _)| *code == gamecode[3]) {
            write!(self.out, " (NTR-")?;
            let text: Vec<u8> = gamecode.iter().copied().filter(|&b| b != 0).collect();
            self.out.write_all(&text)?;
            write!(self.out, "-{country})")?;
        }
        writeln!(self.out)?;

        let makercode = header.bytes(header::MAKERCODE, 2);
        self.text(0x10, "Maker code", makercode)?;
        if let Some((_, maker)) = MAKERS.iter().find(|(code, _)| code[..] == *makercode) {
            write!(self.out, " ({maker})")?;
        }
        writeln!(self.out)?;

        let byte = |at| format!("0x{:02X}", header.u8(at));
        let number = |at| format!("0x{:X}", header.u32(at));
        let word = |at| format!("0x{:08X}", header.u32(at));
        self.line(0x12, "Unit code", byte(header::UNITCODE))?;
        self.line(0x13, "Device type", byte(header::DEVICETYPE))?;
        let capacity = header.u8(header::DEVICECAP);
        let megabits = 1i32.wrapping_shl(capacity.into());
        let value = format!("0x{capacity:02X} ({megabits} Mbit)");
        self.line(0x14, "Device capacity", value)?;
        self.line(0x15, "reserved 1", hex(header.bytes(0x15, 7)))?;
        self.line(0x1E, "ROM version", byte(header::ROMVERSION))?;
        self.line(0x1F, "reserved 2", byte(header::FLAGS))?;
        for (at, name) in [
            (header::ARM9_OFFSET, "ARM9 ROM offset"),
            (header::ARM9_ENTRY, "ARM9 entry address"),
            (header::ARM9_RAM, "ARM9 RAM address"),
            (header::ARM9_SIZE, "ARM9 code size"),
            (header::ARM7_OFFSET, "ARM7 ROM offset"),
            (header::ARM7_ENTRY, "ARM7 entry address"),
            (header::ARM7_RAM, "ARM7 RAM address"),
            (header::ARM7_SIZE, "ARM7 code size"),
            (header::FNT_OFFSET, "File name table offset"),
            (header::FNT_SIZE, "File name table size"),
            (header::FAT_OFFSET, "FAT offset"),
            (header::FAT_SIZE, "FAT size"),
            (header::ARM9_OVERLAY_OFFSET, "ARM9 overlay offset"),
            (header::ARM9_OVERLAY_SIZE, "ARM9 overlay size"),
            (header::ARM7_OVERLAY_OFFSET, "ARM7 overlay offset"),
            (header::ARM7_OVERLAY_SIZE, "ARM7 overlay size"),
        ] {
            self.line(at, name, number(at))?;
        }
        self.line(0x60, "ROM control info 1", word(header::ROM_CONTROL_1))?;
        self.line(0x64, "ROM control info 2", word(header::ROM_CONTROL_2))?;
        self.line(0x68, "Icon/title offset", number(header::BANNER_OFFSET))?;

        let stored = header.u16(header::SECURE_CRC);
        let state = match self.secure_crc()? {
            _ if self.rom_type == RomType::Homebrew => "-",
            Some(crc) => verdict(crc == stored),
            None => "not checked",
        };
        let value = format!("0x{stored:04X} ({state}, {})", self.rom_type.name());
        self.line(0x6C, "Secure area CRC", value)?;
        let value = format!("0x{:04X}", header.u16(header::ROM_CONTROL_3));
        self.line(0x6E, "ROM control info 3", value)?;
        self.line(0x70, "ARM9 ?", number(0x70))?;
        self.line(0x74, "ARM7 ?", number(0x74))?;
        self.line(0x78, "Magic 1", word(0x78))?;
        self.line(0x7C, "Magic 2", word(0x7C))?;
        self.line(
            0x80,
            "Application end offset",
            word(header::APPLICATION_END),
        )?;
        self.line(0x84, "ROM header size", word(header::HEADER_SIZE))?;
        self.unknown(header, 0x88..0xC0)?;

        let stored = header.u16(header::LOGO_CRC);
        let value = format!("0x{stored:04X} ({})", verdict(stored == header.logo_crc()));
        self.line(0x15C, "Logo CRC", value)?;
        let stored = header.u16(header::HEADER_CRC);
        let value = format!(
            "0x{stored:04X} ({})",
            verdict(stored == header.header_crc())
        );
        self.line(0x15E, "Header CRC", value)?;
        self.unknown(header, 0x160..0x1C0)?;

        let mut rest = 0x1C0;
        if header.is_dsi() {
            for (at, name) in [
                (header::DSI9_OFFSET, "DSi9 ROM offset"),
                (header::DSI9_RAM, "DSi9 RAM address"),
                (header::DSI9_SIZE, "DSi9 code size"),
                (header::DSI7_OFFSET, "DSi7 ROM offset"),
                (header::DSI7_RAM, "DSi7 RAM address"),
                (header::DSI7_SIZE, "DSi7 code size"),
            ] {
                self.line(at, name, number(at))?;
            }
            rest = 0x1E0;
        }
        self.unknown(header, rest..length.max(rest))
    }

    fn banner_info(&mut self) -> Result<()> {
        let offset = self.header.u32(header::BANNER_OFFSET);
        if offset == 0 {
            return Ok(());
        }
        let mut data = [0; banner::SIZE];
        if stream::read_at(&mut self.file, offset.into(), &mut data)? == 0 {
            return Ok(());
        }
        let stored = u16::from_le_bytes([data[2], data[3]]);
        writeln!(self.out)?;
        writeln!(
            self.out,
            "Banner CRC:                     \t0x{stored:04X} ({})",
            verdict(stored == banner::crc(&data))
        )?;

        // Only the English title is shown.
        let language = 1;
        let title =
            &data[banner::TITLES + language * banner::TITLE_UNITS * 2..][..banner::TITLE_UNITS * 2];
        let mut line = 1;
        let mut start_of_line = true;
        for &unit in title.as_chunks::<2>().0 {
            let c = match u16::from_le_bytes(unit) {
                0 => {
                    writeln!(self.out)?;
                    break;
                }
                0x0A => {
                    start_of_line = true;
                    continue;
                }
                c => u8::try_from(c).ok().filter(u8::is_ascii).unwrap_or(b'_'),
            };
            if start_of_line {
                if line != 1 {
                    writeln!(self.out)?;
                }
                let name = banner::LANGUAGES[language];
                let pad = 11 - name.len();
                write!(self.out, "{name} banner text, line {line}:{:pad$}\t", "")?;
                start_of_line = false;
                line += 1;
            }
            self.out.write_all(&[c])?;
        }
        Ok(())
    }

    /// The hash of the header as Download Play signs it.
    fn header_hash(&mut self) -> Result<[u8; 20]> {
        let mut block = [0; 0x20 + NTR_SIZE];
        stream::read_at(&mut self.file, NTR_SIZE as u64, &mut block)?;
        // A second header for Download Play may follow the first one.
        if block.starts_with(b"DS DOWNLOAD PLAY") {
            if self.verbose >= 2 {
                writeln!(
                    self.out,
                    "{{ DS Download Play(TM) / Wireless MultiBoot header information:"
                )?;
                let mut other = Header::default();
                other.0[..NTR_SIZE].copy_from_slice(&block[0x20..]);
                self.header_info(&other, 0x160)?;
                writeln!(self.out, "}}")?;
            }
            Ok(Sha1::digest(&block[0x20..0x180]).into())
        } else {
            stream::read_at(&mut self.file, 0, &mut block)?;
            Ok(Sha1::digest(&block[..0x160]).into())
        }
    }

    /// The hash of a binary. `clear` is a range of the file that counts as zeros.
    fn binary_hash(
        &mut self,
        offset_at: usize,
        size_at: usize,
        clear: std::ops::Range<u64>,
    ) -> Result<[u8; 20]> {
        let mut at = u64::from(self.header.u32(offset_at));
        let size = self.header.u32(size_at);
        if size > LARGEST_BINARY {
            return Err(Error::new("A binary of the program is too large."));
        }
        let mut hash = Sha1::new();
        stream::for_each_chunk(&mut self.file, at, size.into(), |chunk| {
            let mut chunk = chunk.to_vec();
            for (position, byte) in (at..).zip(&mut chunk) {
                if clear.contains(&position) {
                    *byte = 0;
                }
            }
            at += chunk.len() as u64;
            hash.update(&chunk);
            Ok(())
        })?;
        Ok(hash.finalize().into())
    }

    fn signature(&mut self) -> Result<()> {
        let end = u64::from(self.header.u32(header::APPLICATION_END));
        let mut at = end;
        if stream::read_u32(&mut self.file, at)? != SIGNATURE_ID {
            let Some(before) = end.checked_sub(136) else {
                return Ok(());
            };
            at = before;
            if stream::read_u32(&mut self.file, at)? != SIGNATURE_ID {
                return Ok(());
            }
        }
        writeln!(self.out)?;
        let mut signature = [0; 128 + 4];
        stream::read_at(&mut self.file, at + 4, &mut signature)?;
        let (signature, number) = signature.split_at(128);
        let Some(modulus) = self.keys.multiboot_modulus else {
            writeln!(
                self.out,
                "DS Download Play(TM) / Wireless MultiBoot signature: not checked, set {}",
                keys::MULTIBOOT_KEY_VARIABLE
            )?;
            return Ok(());
        };

        let header_hash = self.header_hash()?;
        let cleared = if self.rom_type == RomType::Multiboot {
            0..0
        } else {
            0x5000..0x7000
        };
        let arm9 = self.binary_hash(header::ARM9_OFFSET, header::ARM9_SIZE, cleared)?;
        let arm7 = self.binary_hash(header::ARM7_OFFSET, header::ARM7_SIZE, 0..0)?;
        let combined: [u8; 20] =
            Sha1::digest([&header_hash[..], &arm9, &arm7, number].concat()).into();

        let modulus = BigUint::from_bytes_be(&modulus);
        if modulus == BigUint::ZERO {
            return Err(Error::new("The Download Play key is zero."));
        }
        let signed = BigUint::from_bytes_be(signature)
            .modpow(&BigUint::from(65537u32), &modulus)
            .to_bytes_be();
        let mut signed_hash = [0; 20];
        let length = signed.len().min(20);
        signed_hash[20 - length..].copy_from_slice(&signed[signed.len() - length..]);

        let good = signed_hash == combined;
        writeln!(
            self.out,
            "DS Download Play(TM) / Wireless MultiBoot signature: {}",
            verdict(good)
        )?;
        if !good {
            for (name, hash) in [
                ("header hash:    ", header_hash),
                ("ARM9 hash:      ", arm9),
                ("ARM7 hash:      ", arm7),
                ("combined hash:  ", combined),
                ("signature hash: ", signed_hash),
            ] {
                writeln!(self.out, "{name}\t{}", hex(&hash))?;
            }
        }
        Ok(())
    }

    fn details(&mut self, rom_list: Option<&Path>) -> Result<()> {
        self.signature()?;

        let mut crc = !0;
        let size = self.file.metadata()?.len();
        stream::for_each_chunk(&mut self.file, 0, size, |chunk| {
            crc = crc32_update(crc, chunk);
            Ok(())
        })?;
        writeln!(self.out, "\nFile CRC32:    \t{:08X}", !crc)?;
        if let Some(path) = rom_list {
            release_info(&fs::read(path).map_err(Error::open(path))?, !crc, self.out)?;
        }

        let mut block = [0; 0x200];
        stream::read_at(&mut self.file, 0x7E00, &mut block)?;
        writeln!(
            self.out,
            "\nSMT dumper v1.0 corruption check: \t{}",
            if !crc32_update(!0, &block) == BAD_DUMP_CRC {
                "CORRUPTED"
            } else {
                "OK"
            }
        )?;

        let entry = u64::from(self.header.u32(header::ARM7_ENTRY));
        let ram = u64::from(self.header.u32(header::ARM7_RAM));
        if entry < ram || entry > ram + u64::from(self.header.u32(header::ARM7_SIZE)) {
            writeln!(
                self.out,
                "\nWARNING! ARM7 entry address points outside of ARM7 binary!"
            )?;
        }
        Ok(())
    }
}

/// Looks up the CRC in a release list, whose fields are separated by the byte 0xAC.
fn release_info(list: &[u8], crc: u32, out: &mut dyn Write) -> Result<()> {
    for line in list.split(|&b| b == b'\n') {
        let fields: Vec<&[u8]> = line.split(|&b| b == 0xAC).collect();
        let [first, title, _, _, _, _, checksum, ..] = fields[..] else {
            continue;
        };
        let checksum = crate::cli::digits(checksum, 16);
        if !first.is_empty() || checksum != u64::from(crc) {
            continue;
        }
        let index = crate::cli::digits(title, 10);
        // The number and two spaces come before the name.
        let title = title.get(7..).unwrap_or_default();
        let find = |from: usize, c: u8| {
            title[from..]
                .iter()
                .position(|&b| b == c)
                .map(|at| at + from)
        };
        let group = find(0, b'(').and_then(|open| {
            let close = find(open + 1, b')')?;
            let group_open = find(close + 1, b'(')?;
            let group_close = find(group_open + 1, b')')?;
            (open + 2 == close).then_some((group_open, group_close))
        });
        let (name, group) = match group {
            Some((open, close)) => (&title[..open], &title[open + 1..close]),
            None => (title, &[][..]),
        };
        writeln!(out, "Release index: \t{index}")?;
        out.write_all(b"Release title: \t")?;
        out.write_all(name)?;
        out.write_all(b"\nRelease group: \t")?;
        out.write_all(group)?;
        writeln!(out)?;
    }
    Ok(())
}

/// `-i`
pub fn show(path: &Path, options: &Options, keys: &Keys, out: &mut dyn Write) -> Result<()> {
    let mut file = File::open(path).map_err(Error::open(path))?;
    let header = Header::read(&mut file, NTR_SIZE)?;
    let rom_type = RomType::detect(&mut file, &header)?;
    let mut report = Report {
        file,
        header: header.clone(),
        rom_type,
        keys,
        verbose: options.verbose,
        out,
    };

    writeln!(report.out, "Header information:")?;
    report.header_info(&header, NTR_SIZE)?;
    report.banner_info()?;

    let footer_at =
        u64::from(header.u32(header::ARM9_OFFSET)) + u64::from(header.u32(header::ARM9_SIZE));
    if stream::read_u32(&mut report.file, footer_at)? == NITRO_CODE {
        writeln!(report.out, "\nARM9 footer found.")?;
    }

    if matches!(
        rom_type,
        RomType::Decrypted | RomType::Encrypted | RomType::MaskRom
    ) {
        writeln!(report.out)?;
        let mut data = [0; 0x2000];
        stream::read_at(&mut report.file, 0x1000, &mut data)?;
        writeln!(
            report.out,
            "Security data CRC (0x1000-0x2FFF)  0x{:04X}",
            crc16(&data)
        )?;
        let segment = &mut data[..0x1000];
        stream::read_at(&mut report.file, 0x3000, segment)?;
        for pair in segment.as_chunks_mut::<2>().0 {
            pair.swap(0, 1);
        }
        let crc = ccitt16(segment);
        writeln!(
            report.out,
            "Segment3 CRC (0x3000-0x3FFF)       0x{crc:04X} ({})",
            verdict(crc == SEGMENT3_CRC)
        )?;
    }

    if options.verbose > 0 {
        report.details(options.rom_list.as_deref())?;
    }
    Ok(())
}

/// `-f`
pub fn fix_checksums(path: &Path) -> Result<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(Error::open(path))?;
    let mut header = Header::read(&mut file, DSI_SIZE)?;
    header.set_u16(header::LOGO_CRC, header.logo_crc());
    header.set_u16(header::HEADER_CRC, header.header_crc());
    let size = if header.is_dsi() {
        header.sign();
        DSI_SIZE
    } else {
        NTR_SIZE
    };
    stream::write_at(&mut file, 0, header.bytes(0, size))?;
    Ok(())
}

// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: Copyright Rafael Vuijk, Dave Murphy, Alexei Karpenko
//! `-c`: builds a program from the executables, the banner and the files.

mod tree;

use std::env;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha1::{Digest, Sha1};

use crate::cli::{Banner, Options};
use crate::crc::crc16;
use crate::elf::Elf;
use crate::header::{self, DSI_SIZE, Header, NTR_SIZE};
use crate::keys::Keys;
use crate::stream::{self, align};
use crate::{Error, Result, banner, logo};

const SECTOR: u64 = 0x200;
const ARM7_FIRST_OFFSET: u64 = 0x8000;
/// DSi binaries start on a boundary of this size.
const DSI_SECTOR: u64 = 0x400;
const LARGEST_HEADER: u32 = 0x100_0000;
const ARM9_DEFAULT: u32 = 0x0200_0000;
const ARM7_DEFAULT: u32 = 0x037F_8000;
const DSI9_EMPTY: u32 = 0x0240_0000;
const DSI7_EMPTY: u32 = 0x02E8_0000;
/// Cartridge timing for commands and for data.
const ROM_CONTROL: (u32, u32) = (0x0058_6000, 0x0018_08F8);
const SECURE_DUMMY: u32 = 0xE7FF_DEFF;
/// The footer that the SDK puts behind an ARM9 binary.
pub(crate) const NITRO_CODE: u32 = 0xDEC0_0621;

/// Which WRAM banks each slot of the DSi memory controller starts with.
const GLOBAL_MBK: [u8; 20] = [
    0x81, 0x85, 0x89, 0x8D, 0x80, 0x84, 0x88, 0x8C, 0x90, 0x94, 0x98, 0x9C, 0x80, 0x84, 0x88, 0x8C,
    0x90, 0x94, 0x98, 0x9C,
];

/// An executable: an ELF file, or the plain contents of memory.
enum Binary {
    Elf(Elf),
    Plain(PathBuf),
}

impl Binary {
    fn open(path: &Path) -> Result<Self> {
        let mut magic = [0; 4];
        let is_elf = path.extension() == Some(OsStr::new("elf"))
            || File::open(path)
                .is_ok_and(|mut file| file.read_exact(&mut magic).is_ok() && &magic == b"\x7fELF");
        Ok(if is_elf {
            Self::Elf(Elf::read(path)?)
        } else {
            Self::Plain(path.to_owned())
        })
    }
}

/// Appends a whole file and returns its size.
fn append(out: &mut File, path: &Path) -> Result<u64> {
    let mut file = File::open(path).map_err(Error::open(path))?;
    Ok(io::copy(&mut file, out)?)
}

fn position(out: &mut File) -> Result<u32> {
    u32::try_from(out.stream_position()?).map_err(|_| Error::new("The program exceeds 4 GiB."))
}

fn seek_aligned(out: &mut File, to: u64) -> Result<u32> {
    let offset = align(out.stream_position()?, to);
    out.seek(SeekFrom::Start(offset))?;
    position(out)
}

/// Fills in the address that is not given from the other one.
fn addresses(entry: u32, ram: u32, default: u32) -> (u32, u32) {
    match (entry, ram) {
        (0, 0) => (default, default),
        (0, ram) => (ram, ram),
        (entry, 0) => (entry, entry),
        both => both,
    }
}

fn or_template(option: u32, header: &Header, at: usize) -> u32 {
    if option != 0 { option } else { header.u32(at) }
}

fn set_text(header: &mut Header, at: usize, size: usize, text: Option<&OsStr>) {
    if let Some(text) = text {
        let text = text.as_encoded_bytes();
        let mut field = [0; 12];
        let length = text.len().min(size);
        field[..length].copy_from_slice(&text[..length]);
        header.set(at, &field[..size]);
    }
}

/// The header before any binary is in place, and whether the ARM9 starts with a secure area.
fn initial_header(options: &Options, both_elf: bool) -> Result<(Header, bool)> {
    let mut header = Header::default();
    let text = options.header.as_deref();
    let number = text.map(|t| crate::cli::number(t, 0));
    let template = text.filter(|_| number == Some(0));
    let size = number.map_or(if both_elf { 0x4000 } else { NTR_SIZE as u32 }, |n| {
        n as u32
    });
    let secure;

    if let Some(path) = template.map(Path::new) {
        let mut file = File::open(path).map_err(Error::open(path))?;
        stream::read_at(&mut file, 0, &mut header.0[..NTR_SIZE])?;
        secure = header.u32(header::ARM9_RAM).wrapping_add(0x800) == header.u32(header::ARM9_ENTRY)
            || header.u32(header::HEADER_SIZE) > NTR_SIZE as u32;
    } else {
        header.set(header::GAMECODE, b"####");
        secure = options.arm9_ram.wrapping_add(0x800) == options.arm9_entry;
        if !secure && size == NTR_SIZE as u32 {
            // Start without a button press, and jump over the header when started as GBA ROM.
            header.set_u8(header::FLAGS, 0x04);
            header.set_u32(header::TITLE, 0xEA00_002E);
        } else if !secure && options.title.is_none() {
            header.set(header::TITLE, b"HOMEBREW");
        }
        header.set_u16(header::ROM_CONTROL_3, 0x051E);
    }
    if size != 0 {
        header.set_u32(header::HEADER_SIZE, size);
    }
    if header.u32(header::HEADER_SIZE) == 0 {
        header.set_u32(header::HEADER_SIZE, if secure { 0x4000 } else { 0x200 });
    }
    if header.u32(header::HEADER_SIZE) > LARGEST_HEADER {
        return Err(Error::new("The header size is too large."));
    }
    Ok((header, secure))
}

fn set_logo(header: &mut Header, options: &Options) -> Result<()> {
    if let Some(path) = &options.logo {
        let logo = if path.extension() == Some(OsStr::new("bmp")) {
            logo::from_bmp(path)?
        } else {
            let mut logo = [0; header::LOGO_SIZE];
            logo.copy_from_slice(header.bytes(header::LOGO, header::LOGO_SIZE));
            let data = fs::read(path).map_err(Error::open(path))?;
            let length = data.len().min(header::LOGO_SIZE);
            logo[..length].copy_from_slice(&data[..length]);
            logo
        };
        header.set(header::LOGO, &logo);
    } else if header.u32(header::HEADER_SIZE) > NTR_SIZE as u32 {
        if header
            .bytes(header::LOGO, header::LOGO_SIZE)
            .iter()
            .all(|&b| b == 0)
        {
            eprintln!(
                "Note: the logo of the header stays empty, -o or a header template provide one."
            );
        }
    } else {
        for (i, word) in logo::PASSME_LOADER.iter().enumerate() {
            header.set_u32(header::LOGO + i * 4, *word);
        }
        header.0[header::LOGO + logo::PASSME_LOADER.len() * 4..header::LOGO_CRC].fill(0);
        // What flash carts look for in a GBA ROM: SRAM for backups, and an automatic start.
        header.set(0xA0, b"SRAM_V110");
        header.set(0xAC, b"PASS01\x96");
    }
    Ok(())
}

fn default_arm7() -> Result<PathBuf> {
    let devkitpro = env::var_os("DEVKITPRO")
        .ok_or_else(|| Error::new("No arm7 specified and DEVKITPRO missing from environment!"))?;
    Ok(Path::new(&devkitpro).join("libnds/default.elf"))
}

/// Writes the ARM9 binary at the next sector.
fn write_arm9(
    out: &mut File,
    header: &mut Header,
    binary: &Binary,
    path: &Path,
    secure: bool,
    options: &Options,
    fat: &mut Vec<(u32, u32)>,
) -> Result<()> {
    let offset = seek_aligned(out, SECTOR)?;
    header.set_u32(header::ARM9_OFFSET, offset);
    let (mut entry, mut ram) = addresses(
        or_template(options.arm9_entry, header, header::ARM9_ENTRY),
        or_template(options.arm9_ram, header, header::ARM9_RAM),
        ARM9_DEFAULT,
    );

    let mut size = 0;
    if secure {
        let mut file = File::open(path).map_err(Error::open(path))?;
        if stream::read_u32(&mut file, 0)? != SECURE_DUMMY {
            out.write_all(&SECURE_DUMMY.to_le_bytes().repeat(0x200))?;
            size = 0x800;
        }
    }

    let binary_size = match binary {
        Binary::Elf(elf) => {
            let loaded = elf.copy(false, out)?;
            (entry, ram) = (loaded.entry, loaded.ram_address);
            loaded.size
        }
        Binary::Plain(path) => {
            let length = append(out, path)?;
            let mut file = File::open(path)?;
            let footer = length
                .checked_sub(12)
                .map(|at| stream::read_u32(&mut file, at))
                .transpose()?;
            let length = if footer == Some(NITRO_CODE) {
                length - 12
            } else {
                length
            };
            u32::try_from(length).map_err(|_| Error::new("The ARM9 binary is too large."))?
        }
    };
    size = binary_size
        .checked_next_multiple_of(4)
        .and_then(|s| s.checked_add(size))
        .ok_or_else(|| Error::new("The ARM9 binary is too large."))?;

    // The secure area of a card program is at least 16 KiB long.
    if header.u32(header::HEADER_SIZE) > NTR_SIZE as u32
        && entry.wrapping_sub(ram) == 0x800
        && size < 0x4000
    {
        out.seek(SeekFrom::Current(i64::from(0x4000 - size) - 1))?;
        out.write_all(&[0])?;
        size = 0x4000;
    }
    header.set_u32(header::ARM9_ENTRY, entry);
    header.set_u32(header::ARM9_RAM, ram);
    header.set_u32(header::ARM9_SIZE, size);

    if let Binary::Elf(elf) = binary
        && elf.has_overlays()
    {
        if options.arm9_overlay_table.is_some() {
            return Err(Error::new(
                "cannot specify both ARM9 ELF overlay sections and external overlay table",
            ));
        }
        elf.copy_overlays(true, out, header, fat)?;
    }
    Ok(())
}

fn write_arm7(
    out: &mut File,
    header: &mut Header,
    binary: &Binary,
    options: &Options,
    fat: &mut Vec<(u32, u32)>,
) -> Result<()> {
    let offset = align(out.stream_position()?, SECTOR).max(ARM7_FIRST_OFFSET);
    out.seek(SeekFrom::Start(offset))?;
    header.set_u32(header::ARM7_OFFSET, position(out)?);
    let (mut entry, mut ram) = addresses(
        or_template(options.arm7_entry, header, header::ARM7_ENTRY),
        or_template(options.arm7_ram, header, header::ARM7_RAM),
        ARM7_DEFAULT,
    );
    let size = match binary {
        Binary::Elf(elf) => {
            let loaded = elf.copy(false, out)?;
            (entry, ram) = (loaded.entry, loaded.ram_address);
            loaded.size
        }
        Binary::Plain(path) => u32::try_from(append(out, path)?)
            .map_err(|_| Error::new("The ARM7 binary is too large."))?,
    };
    header.set_u32(header::ARM7_ENTRY, entry);
    header.set_u32(header::ARM7_RAM, ram);
    header.set_u32(
        header::ARM7_SIZE,
        size.checked_next_multiple_of(4)
            .ok_or_else(|| Error::new("The ARM7 binary is too large."))?,
    );

    if let Binary::Elf(elf) = binary
        && elf.has_overlays()
    {
        if options.arm7_overlay_table.is_some() {
            return Err(Error::new(
                "cannot specify both ARM7 ELF overlay sections and external overlay table",
            ));
        }
        elf.copy_overlays(false, out, header, fat)?;
    }
    Ok(())
}

/// Appends an overlay table of the user and returns how many overlays it lists.
fn write_overlay_table(
    out: &mut File,
    header: &mut Header,
    path: &Path,
    (offset_at, size_at): (usize, usize),
) -> Result<u32> {
    let offset = seek_aligned(out, SECTOR)?;
    let size = u32::try_from(append(out, path)?)
        .map_err(|_| Error::new("The overlay table is too large."))?;
    header.set_u32(offset_at, if size == 0 { 0 } else { offset });
    header.set_u32(size_at, size);
    Ok(size / 32)
}

/// Appends one DSi binary and returns its address and size. Without TWL segments, a marker
/// stands in its place.
fn write_dsi_binary(
    out: &mut File,
    binary: &Binary,
    empty_address: u32,
    marker: &[u8; 12],
) -> Result<(u32, u32, bool)> {
    let start = out.stream_position()?;
    let Binary::Elf(elf) = binary else {
        unreachable!("DSi sections are only written for two ELF files");
    };
    let loaded = elf.copy(true, out)?;
    if loaded.size != 0 {
        let size = loaded
            .size
            .checked_next_multiple_of(4)
            .ok_or_else(|| Error::new("The DSi binary is too large."))?;
        return Ok((loaded.ram_address, size, true));
    }
    out.write_all(marker)?;
    stream::write_at(out, start + 0x1FF, &[0])?;
    Ok((empty_address, 0x200, false))
}

/// Appends the DSi binaries behind the file data, or removes them again if both are empty.
fn write_dsi_binaries(
    out: &mut File,
    header: &mut Header,
    (arm9, arm7): (&Binary, &Binary),
    end: u64,
    options: &Options,
) -> Result<()> {
    let offset = seek_aligned(out, DSI_SECTOR)?;
    header.set_u32(header::DSI9_OFFSET, offset);
    let after_arm9 = header
        .u32(header::ARM9_RAM)
        .wrapping_add(header.u32(header::ARM9_SIZE))
        .wrapping_add(3)
        & !3;
    let (address, size, has_arm9) =
        write_dsi_binary(out, arm9, after_arm9.max(DSI9_EMPTY), b"----DSi9----")?;
    header.set_u32(header::DSI9_RAM, address);
    header.set_u32(header::DSI9_SIZE, size);

    let offset = seek_aligned(out, SECTOR)?;
    header.set_u32(header::DSI7_OFFSET, offset);
    let (address, size, has_arm7) = write_dsi_binary(out, arm7, DSI7_EMPTY, b"----DSi7----")?;
    header.set_u32(header::DSI7_RAM, address);
    header.set_u32(header::DSI7_SIZE, size);

    if !has_arm9 && !has_arm7 {
        out.seek(SeekFrom::Start(end))?;
        out.set_len(end)?;
        return Ok(());
    }

    let mut unitcode = 2;
    // Only a DSi can run a program with another title ID or a very large ARM9 binary.
    if options.title_id_high != 0x0003_0000 || header.u32(header::ARM9_SIZE) > 0x3B_FE00 {
        unitcode |= 1;
    }
    let arm9_end = header
        .u32(header::ARM9_RAM)
        .wrapping_add(header.u32(header::ARM9_SIZE));
    let arm7_ram = header.u32(header::ARM7_RAM);
    if arm7_ram < arm9_end {
        let moved = arm9_end.wrapping_add(3) & !3;
        let entry = header
            .u32(header::ARM7_ENTRY)
            .wrapping_add(moved)
            .wrapping_sub(arm7_ram);
        header.set_u32(header::ARM7_ENTRY, entry);
        header.set_u32(header::ARM7_RAM, moved);
        unitcode |= 1;
        let arm7_end = moved.wrapping_add(header.u32(header::ARM7_SIZE));
        if header.u32(header::DSI9_RAM) < arm7_end {
            header.set_u32(header::DSI9_RAM, arm7_end.wrapping_add(3) & !3);
        }
    }
    header.set_u8(header::UNITCODE, unitcode);
    Ok(())
}

fn hmac(file: &mut File, key: &[u8; 64], offset: u32, size: u32) -> io::Result<[u8; 20]> {
    let mut inner = Sha1::new_with_prefix(key.map(|b| b ^ 0x36));
    stream::for_each_chunk(file, offset.into(), size.into(), |chunk| {
        inner.update(chunk);
        Ok(())
    })?;
    let mut outer = Sha1::new_with_prefix(key.map(|b| b ^ 0x5C));
    outer.update(inner.finalize());
    Ok(outer.finalize().into())
}

/// The fields that only DSi programs have.
fn finish_dsi_header(
    out: &mut File,
    header: &mut Header,
    (arm7, options, keys): (&Binary, &Options, &Keys),
) -> Result<()> {
    header.set_u8(header::DSI_FLAGS, 0x01);
    header.set_u16(header::ROM_CONTROL_3, 0x051E);
    header.set(header::GLOBAL_MBK, &GLOBAL_MBK);
    for (i, value) in [0, 0x07C0_3740, 0x0740_3700].into_iter().enumerate() {
        header.set_u32(header::ARM9_MBK + i * 4, value);
    }

    let mut wram = options.arm7_wram_address;
    let mut device_list = 0x0380_0000;
    if let Binary::Elf(elf) = arm7 {
        if wram == 0 {
            wram = elf.dsi_wram_address().unwrap_or(0);
        }
        device_list = elf.device_list_address(device_list);
    }
    let arm7_mbk = if wram != 0 {
        // 256 KiB of WRAM_A from that address on.
        let slot = wram.wrapping_sub(0x0300_0000) / 0x1_0000;
        slot << 4 | 3 << 12 | slot.wrapping_add(4) << 20
    } else if header.u8(header::UNITCODE) & 1 != 0 {
        0x0800_37C0
    } else {
        0x0040_3000
    };
    for (i, value) in [arm7_mbk, 0x07C0_3740, 0x0740_3700].into_iter().enumerate() {
        header.set_u32(header::ARM7_MBK + i * 4, value);
    }
    header.set_u32(header::MBK9_WRAMCNT, 0x0300_000F);
    header.set_u32(header::REGION_FLAGS, 0xFFFF_FFFF);
    header.set_u32(header::ACCESS_CONTROL, options.access_control);
    header.set_u32(header::SCFG_EXT_MASK, options.scfg_ext_mask);
    header.set_u8(header::APP_FLAGS, options.app_flags);
    header.set_u32(header::DEVICE_LIST_RAM, device_list);
    header.set_u32(header::UNKNOWN_20C, 0x0001_0000);
    let title_id = header
        .bytes(header::GAMECODE, 4)
        .iter()
        .enumerate()
        // The original extends the sign of each character.
        .fold(0, |id, (i, &c)| id | (c as i8 as u32) << (24 - 8 * i));
    header.set_u32(header::TID_LOW, title_id);
    header.set_u32(header::TID_HIGH, options.title_id_high);
    header.set(header::AGE_RATINGS, &[0x80; 16]);

    if let Some(key) = &keys.dsi_hmac {
        for (at, offset, size) in [
            (header::HMAC_ARM9, header::ARM9_OFFSET, header::ARM9_SIZE),
            (header::HMAC_ARM7, header::ARM7_OFFSET, header::ARM7_SIZE),
            (
                header::HMAC_BANNER,
                header::BANNER_OFFSET,
                header::BANNER_SIZE,
            ),
            (header::HMAC_ARM9I, header::DSI9_OFFSET, header::DSI9_SIZE),
            (header::HMAC_ARM7I, header::DSI7_OFFSET, header::DSI7_SIZE),
        ] {
            let digest = hmac(out, key, header.u32(offset), header.u32(size))?;
            header.set(at, &digest);
        }
    }
    header.0[header::RSA_SIGNATURE..].fill(0xFF);
    Ok(())
}

/// The size of the card as a power of two of 128 KiB.
fn capacity(size: u32) -> u8 {
    let bits = u32::BITS - size.leading_zeros();
    let next = 1u64 << bits;
    (next.max(0x2_0000).ilog2() - 17) as u8
}

pub fn run(path: &Path, options: &Options, keys: &Keys, out: &mut dyn Write) -> Result<()> {
    let arm9_path = options
        .arm9
        .clone()
        .ok_or_else(|| Error::new("ARM9 binary file required."))?;
    let arm7_path = match &options.arm7 {
        Some(path) => path.clone(),
        None => default_arm7()?,
    };
    let arm9 = Binary::open(&arm9_path)?;
    let arm7 = Binary::open(&arm7_path)?;
    let both_elf = matches!((&arm9, &arm7), (Binary::Elf(_), Binary::Elf(_)));

    let (mut header, secure) = initial_header(options, both_elf)?;
    set_logo(&mut header, options)?;
    set_text(&mut header, header::TITLE, 12, options.title.as_deref());
    set_text(
        &mut header,
        header::GAMECODE,
        4,
        options.gamecode.as_deref(),
    );
    set_text(
        &mut header,
        header::MAKERCODE,
        2,
        options.makercode.as_deref(),
    );
    header.set_u8(header::ROMVERSION, options.rom_version as u8);

    let mut rom = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(Error::open(path))?;
    rom.seek(SeekFrom::Start(header.u32(header::HEADER_SIZE).into()))?;

    let mut overlays_in_elf = Vec::new();
    write_arm9(
        &mut rom,
        &mut header,
        &arm9,
        &arm9_path,
        secure,
        options,
        &mut overlays_in_elf,
    )?;
    let mut overlay_count = 0;
    if let Some(table) = &options.arm9_overlay_table {
        let fields = (header::ARM9_OVERLAY_OFFSET, header::ARM9_OVERLAY_SIZE);
        overlay_count += write_overlay_table(&mut rom, &mut header, table, fields)?;
    }
    write_arm7(&mut rom, &mut header, &arm7, options, &mut overlays_in_elf)?;
    if let Some(table) = &options.arm7_overlay_table {
        let fields = (header::ARM7_OVERLAY_OFFSET, header::ARM7_OVERLAY_SIZE);
        overlay_count += write_overlay_table(&mut rom, &mut header, table, fields)?;
    }
    if overlay_count == 0 {
        overlay_count = overlays_in_elf.len() as u32;
    } else if options.overlay_dir.is_none() {
        return Err(Error::new("Overlay directory required!."));
    }

    let files = tree::Tree::read(options.data_dir.as_deref(), overlay_count)?;
    let fnt_offset = seek_aligned(&mut rom, SECTOR)?;
    let fnt_size = files.name_table_size();
    let fat_offset = align(u64::from(fnt_offset) + u64::from(fnt_size), SECTOR) as u32;
    let fat_size = files.entry_count().wrapping_mul(8);
    header.set_u32(header::FNT_OFFSET, fnt_offset);
    header.set_u32(header::FNT_SIZE, fnt_size);
    header.set_u32(header::FAT_OFFSET, fat_offset);
    header.set_u32(header::FAT_SIZE, fat_size);

    let fat_end = u64::from(fat_offset) + u64::from(fat_size);
    let (banner_offset, banner_size) = match &options.banner {
        Some(banner) => {
            let offset = align(fat_end, SECTOR);
            rom.seek(SeekFrom::Start(offset))?;
            let size = match banner {
                Banner::Image { path, text } => {
                    let data = banner::from_image(path, text)?;
                    rom.write_all(&data)?;
                    data.len() as u64
                }
                Banner::Binary(path) => append(&mut rom, path)?,
            };
            (offset, size)
        }
        None => (0, 0),
    };
    header.set_u32(header::BANNER_OFFSET, banner_offset as u32);
    header.set_u32(header::BANNER_SIZE, banner_size as u32);
    let data_start = if options.banner.is_some() {
        banner_offset + banner_size
    } else {
        fat_end
    };

    let end = files.write(
        &mut rom,
        tree::Layout {
            fnt_offset,
            fat_offset,
            data_start,
        },
        options,
        &overlays_in_elf,
        out,
    )?;
    let end_aligned = align(end, 4);
    let mut size =
        u32::try_from(end_aligned).map_err(|_| Error::new("The program exceeds 4 GiB."))?;
    header.set_u32(header::APPLICATION_END, size);
    rom.seek(SeekFrom::Start(end))?;
    if end_aligned != end {
        stream::write_at(&mut rom, end_aligned - 1, &[0])?;
    }

    if header.u32(header::HEADER_SIZE) > NTR_SIZE as u32 && both_elf {
        write_dsi_binaries(&mut rom, &mut header, (&arm9, &arm7), end_aligned, options)?;
    }
    header.set_u32(header::ROM_CONTROL_1, ROM_CONTROL.0);
    header.set_u32(header::ROM_CONTROL_2, ROM_CONTROL.1);

    if header.is_dsi() {
        if header.u32(header::HEADER_SIZE) < DSI_SIZE as u32 {
            return Err(Error::new(
                "DSi programs need a header of at least 0x1000 bytes.",
            ));
        }
        let position = rom.stream_position()?;
        let total = align(position.max(banner_offset + 0x23C0), SECTOR);
        size = u32::try_from(total).map_err(|_| Error::new("The program exceeds 4 GiB."))?;
        header.set_u32(header::TOTAL_ROM_SIZE, size);
        if total != position {
            stream::write_at(&mut rom, total - 1, &[0])?;
        }
        finish_dsi_header(&mut rom, &mut header, (&arm7, options, keys))?;
    }

    header.set_u8(header::DEVICECAP, capacity(size));
    header.set_u16(header::LOGO_CRC, header.logo_crc());
    let arm9_offset = header.u32(header::ARM9_OFFSET);
    if arm9_offset < 0x8000 {
        let mut area = vec![0; 0x8000 - arm9_offset as usize];
        stream::read_at_or(&mut rom, arm9_offset.into(), &mut area, 0xFF)?;
        header.set_u16(header::SECURE_CRC, crc16(&area));
    }
    header.set_u16(header::HEADER_CRC, header.header_crc());
    let header_size = if header.is_dsi() {
        header.sign();
        DSI_SIZE
    } else {
        NTR_SIZE
    };
    stream::write_at(&mut rom, 0, header.bytes(0, header_size))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capacities() {
        assert_eq!(capacity(0), 0);
        assert_eq!(capacity(0x1_FFFF), 0);
        assert_eq!(capacity(0x2_0000), 1);
        assert_eq!(capacity(0x20_0000), 5);
        assert_eq!(capacity(u32::MAX), 15);
    }
}

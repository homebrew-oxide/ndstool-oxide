// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: Copyright (c) 2009 Forest Belton
//! The loadable segments of an ELF file, with the flags of the DS linker scripts.

use std::fs::{self, File};
use std::io::{Seek, Write};
use std::ops::Range;
use std::path::Path;

use crate::header::{self, Header};
use crate::stream::{self, align};
use crate::{Error, Result};

/// The segment is only used in DSi mode.
const FLAG_TWL: u32 = 0x10_0000;
const FLAG_OVERLAY: u32 = 0x20_0000;
const PT_LOAD: u32 = 1;
const EHDR_SIZE: usize = 52;
const PHDR_SIZE: usize = 32;
const OVERLAY_ENTRY_SIZE: usize = 32;
const SHORT_OVERLAY_ENTRY_SIZE: usize = 12;
/// ARM7 WRAM that only DSi programs can map.
const DSI_WRAM: Range<u32> = 0x0300_0000..0x037F_8000;
const DEVICE_LIST_END: u32 = 0x0380_F000;

pub struct Elf {
    data: Vec<u8>,
    entry: u32,
    segments: Vec<Segment>,
}

struct Segment {
    contents: Range<usize>,
    vaddr: u32,
    paddr: u32,
    memsz: u32,
    flags: u32,
}

/// What a copy of the NTR or TWL segments found.
#[derive(Default)]
pub struct Loaded {
    /// Where the first byte goes, 0 without any.
    pub ram_address: u32,
    pub size: u32,
    pub entry: u32,
}

impl Elf {
    pub fn read(path: &Path) -> Result<Self> {
        let data = fs::read(path).map_err(Error::open(path))?;
        Self::parse(data).map_err(|e| Error::new(format!("{}: {e}", path.display())))
    }

    fn parse(data: Vec<u8>) -> Result<Self> {
        if data.len() < EHDR_SIZE {
            return Err(Error::new("failed to read ELF header"));
        }
        let half = |at: usize| u16::from_le_bytes([data[at], data[at + 1]]);
        let word =
            |at: usize| u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
        let check = |good: bool, message: &str| {
            if good {
                Ok(())
            } else {
                Err(Error::new(message))
            }
        };
        check(data.starts_with(b"\x7fELF"), "invalid ELF file")?;
        check(half(16) == 2, "object type not executable")?;
        check(half(18) == 40, "machine type not ARM")?;
        check(word(20) == 1, "invalid ELF version")?;
        check(
            usize::from(half(40)) == EHDR_SIZE,
            "invalid ELF header size",
        )?;
        let count = usize::from(half(44));
        check(count != 0, "no program headers")?;

        let table = word(28) as usize;
        check(
            table
                .checked_add(count * PHDR_SIZE)
                .is_some_and(|end| end <= data.len()),
            "failed to read program header table",
        )?;
        let mut segments = Vec::new();
        for index in 0..count {
            let at = table + index * PHDR_SIZE;
            if word(at) != PT_LOAD {
                continue;
            }
            let offset = word(at + 4) as usize;
            let size = word(at + 16) as usize;
            let contents = offset
                .checked_add(size)
                .filter(|&end| size == 0 || end <= data.len())
                .map(|end| offset..end)
                .ok_or_else(|| Error::new("failed to read from input file"))?;
            segments.push(Segment {
                contents,
                vaddr: word(at + 8),
                paddr: word(at + 12),
                memsz: word(at + 20),
                flags: word(at + 24),
            });
        }
        Ok(Self {
            entry: word(24),
            data,
            segments,
        })
    }

    pub fn has_overlays(&self) -> bool {
        self.segments.iter().any(|s| s.flags & FLAG_OVERLAY != 0)
    }

    /// The entry point as a load address.
    fn entry(&self) -> u32 {
        self.segments
            .iter()
            .filter(|s| s.flags & FLAG_OVERLAY == 0)
            .find(|s| {
                let size = s.contents.len() as u32;
                self.entry >= s.vaddr && self.entry <= s.vaddr.wrapping_add(size).wrapping_sub(1)
            })
            .map_or(self.entry, |s| (self.entry - s.vaddr).wrapping_add(s.paddr))
    }

    /// Appends the segments for one of the two modes to `out`.
    pub fn copy(&self, twl: bool, out: &mut impl Write) -> Result<Loaded> {
        let mut loaded = Loaded {
            entry: self.entry(),
            ..Loaded::default()
        };
        let mut expected = 0;
        for (index, segment) in self.segments.iter().enumerate() {
            if segment.flags & FLAG_OVERLAY != 0 || twl != (segment.flags & FLAG_TWL != 0) {
                continue;
            }
            let size = segment.contents.len() as u32;
            if size == 0 {
                continue;
            }
            if loaded.ram_address == 0 {
                loaded.ram_address = segment.paddr;
            } else if segment.paddr != expected {
                return Err(Error::new(format!(
                    "PHDR {index} paddr expected at 0x{expected:08X}, got 0x{:08X}",
                    segment.paddr
                )));
            }
            out.write_all(&self.data[segment.contents.clone()])?;
            loaded.size = loaded.size.wrapping_add(size);
            expected = segment.paddr.wrapping_add(size);
        }
        Ok(loaded)
    }

    /// Where DSi programs map WRAM for the ARM7, taken from its TWL segments.
    pub fn dsi_wram_address(&self) -> Option<u32> {
        self.segments
            .iter()
            .filter(|s| s.flags & (FLAG_OVERLAY | FLAG_TWL) == FLAG_TWL)
            .map(|s| s.vaddr)
            .find(|address| DSI_WRAM.contains(address))
    }

    /// The device list of a DSi goes behind the ARM7 segments in WRAM.
    pub fn device_list_address(&self, default: u32) -> u32 {
        self.segments
            .iter()
            .filter(|s| s.flags & (FLAG_OVERLAY | FLAG_TWL) == 0)
            .fold(default, |address, s| {
                let end = s.vaddr.wrapping_add(s.memsz).wrapping_add(3) & !3;
                if end > address && end <= DEVICE_LIST_END - 0x400 {
                    end
                } else {
                    address
                }
            })
    }

    /// Writes the overlays behind the current position of `out`, and their table before them.
    /// `fat` collects where each one is in the file.
    pub fn copy_overlays(
        &self,
        arm9: bool,
        out: &mut File,
        header: &mut Header,
        fat: &mut Vec<(u32, u32)>,
    ) -> Result<()> {
        let mut overlays = self.segments.iter().filter(|s| s.flags & FLAG_OVERLAY != 0);
        let Some(first) = overlays.next() else {
            return Ok(());
        };
        let count = first.contents.len() / SHORT_OVERLAY_ENTRY_SIZE;
        if count == 0 {
            return Err(Error::new("overlay table is empty!"));
        }
        let table_offset = align(out.stream_position()?, 0x200);
        let mut table = vec![0; count * OVERLAY_ENTRY_SIZE];
        let short = self.data[first.contents.clone()].as_chunks::<SHORT_OVERLAY_ENTRY_SIZE>();
        for (id, (entry, short)) in table
            .as_chunks_mut::<OVERLAY_ENTRY_SIZE>()
            .0
            .iter_mut()
            .zip(short.0)
            .enumerate()
        {
            entry[..4].copy_from_slice(&(id as u32).to_le_bytes());
            entry[16..24].copy_from_slice(&short[..8]);
            entry[28..32].copy_from_slice(&short[8..]);
        }
        let (at, size) = if arm9 {
            (header::ARM9_OVERLAY_OFFSET, header::ARM9_OVERLAY_SIZE)
        } else {
            (header::ARM7_OVERLAY_OFFSET, header::ARM7_OVERLAY_SIZE)
        };
        header.set_u32(at, table_offset as u32);
        header.set_u32(size, table.len() as u32);

        let mut offset = align(table_offset + table.len() as u64, 0x200);
        let mut entries = table.as_chunks_mut::<OVERLAY_ENTRY_SIZE>().0.iter_mut();
        for segment in overlays {
            let entry = entries
                .next()
                .ok_or_else(|| Error::new("too many overlay PHDRs"))?;
            let size = segment.contents.len() as u32;
            let mut set = |at: usize, value: u32| {
                entry[at..at + 4].copy_from_slice(&value.to_le_bytes());
            };
            set(4, segment.vaddr);
            set(8, size);
            set(12, segment.memsz.wrapping_sub(size));
            if size != 0 {
                set(24, fat.len() as u32);
                fat.push((offset as u32, offset as u32 + size));
                stream::write_at(out, offset, &self.data[segment.contents.clone()])?;
                offset = align(offset + u64::from(size), 0x200);
            }
        }
        stream::write_at(out, table_offset, &table)?;
        out.seek(std::io::SeekFrom::Start(offset))?;
        Ok(())
    }
}

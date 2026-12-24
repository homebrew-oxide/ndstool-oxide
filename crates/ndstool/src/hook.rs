// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: Copyright Rafael Vuijk, Dave Murphy, Alexei Karpenko
//! `-k`: puts more ARM7 code behind a program and points the header at it. Each write is
//! followed by four bytes that restore the CRC-32 up to that point.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

use crate::crc::{CRC32, crc32_update};
use crate::header::{self, Header, NTR_SIZE};
use crate::stream;
use crate::{Error, Result};

/// Where the hooked program starts: the loop that the original leaves in the header.
const HOOK_ARM9_ENTRY: u32 = 0x027F_FE18;
/// `ldr pc, [pc, #4]`
const HOOK_INSTRUCTION: u32 = 0xE59F_F004;
const LARGEST_ARM7: u32 = 0x100_0000;

/// The CRC-32 of a range, without inversion, with 0xFF behind the end of the file.
fn crc_of(file: &mut File, offset: u64, size: usize) -> io::Result<u32> {
    let mut data = vec![0; size];
    stream::read_at_or(file, offset, &mut data, 0xFF)?;
    Ok(crc32_update(!0, &data))
}

/// The four bytes which, behind the new data, give the CRC that the old data had there.
fn fix(before: u32, after: u32) -> [u8; 4] {
    let mut bytes = [0; 8];
    bytes[..4].copy_from_slice(&before.to_le_bytes());
    bytes[4..].copy_from_slice(&after.to_le_bytes());
    for i in (1..=4).rev() {
        let top = bytes[i + 3];
        let index = CRC32
            .iter()
            .position(|&v| (v >> 24) as u8 == top)
            .expect("each top byte is in the table once");
        let word = u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        bytes[i..i + 4].copy_from_slice(&(word ^ CRC32[index]).to_le_bytes());
        bytes[i - 1] ^= index as u8;
    }
    [bytes[0], bytes[1], bytes[2], bytes[3]]
}

/// Writes `data` at `offset` and the fix at `fix_offset` behind it.
fn patch(file: &mut File, offset: u64, data: &[u8], fix_offset: u64) -> io::Result<()> {
    let length = (fix_offset - offset) as usize;
    let before = crc_of(file, offset, length)?;
    stream::write_at(file, offset, data)?;
    let after = crc_of(file, offset, length + 4)?;
    stream::write_at(file, fix_offset, &fix(before, after))
}

fn patch_and_follow(file: &mut File, offset: u32, data: &[u8]) -> io::Result<()> {
    let offset = u64::from(offset);
    patch(file, offset, data, offset + data.len() as u64)
}

pub fn run(path: &Path, arm7: &Path) -> Result<()> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(Error::open(path))?;
    let mut header = Header::read(&mut file, NTR_SIZE)?;
    let mut added = fs::read(arm7).map_err(Error::open(arm7))?;
    added.resize(added.len().next_multiple_of(4), 0);

    // A program that was hooked before has its first header behind the code.
    if header.u32(header::DEBUG_ROM_OFFSET) != 0 {
        let backup = header.u32(header::HOOK_BACKUP_OFFSET);
        let mut original = Header::default();
        stream::read_at(&mut file, backup.into(), &mut original.0[..NTR_SIZE])?;
        if original.bytes(header::GAMECODE, 4) == header.bytes(header::GAMECODE, 4) {
            header = original;
        }
    }

    let arm7_size = header.u32(header::ARM7_SIZE);
    let application_end = header.u32(header::APPLICATION_END);
    if arm7_size > LARGEST_ARM7
        || added.len() > LARGEST_ARM7 as usize
        || application_end > u32::MAX - 4 * LARGEST_ARM7
    {
        return Err(Error::new("The program is too large to hook."));
    }
    // The end of the last sector does not have to be in the file.
    if u64::from(application_end) > file.metadata()?.len() + 0x200 {
        return Err(Error::new("The program ends behind the file."));
    }
    let added_size = added.len() as u32;
    let new_arm7_offset = (application_end + 0x100).next_multiple_of(0x200);
    let added_offset = new_arm7_offset + arm7_size;
    let backup_offset = added_offset + added_size;
    let new_end = backup_offset + 0x200;

    let mut original_arm7 = vec![0; arm7_size as usize];
    stream::read_at(
        &mut file,
        header.u32(header::ARM7_OFFSET).into(),
        &mut original_arm7,
    )?;
    patch_and_follow(&mut file, new_arm7_offset, &original_arm7)?;
    patch_and_follow(&mut file, added_offset, &added)?;
    patch_and_follow(&mut file, backup_offset, header.bytes(0, NTR_SIZE))?;

    let ram = header.u32(header::ARM7_RAM);
    header.set_u32(header::HOOK_BACKUP_OFFSET, backup_offset);
    header.set_u32(
        header::HOOK_BACKUP_RAM,
        ram.wrapping_add(arm7_size).wrapping_add(added_size),
    );
    let entry = header.u32(header::ARM7_ENTRY).wrapping_add(arm7_size);
    header.set_u32(header::ARM7_ENTRY, entry);
    header.set_u32(header::ARM9_ENTRY, HOOK_ARM9_ENTRY);
    header.set_u32(0x18, HOOK_INSTRUCTION);
    header.set_u32(header::ARM7_OFFSET, new_arm7_offset);
    header.set_u32(header::ARM7_SIZE, arm7_size + added_size + 0x200);
    header.set_u32(header::APPLICATION_END, new_end);
    header.set_u16(header::HEADER_CRC, header.header_crc());
    patch(&mut file, 0, header.bytes(0, NTR_SIZE), new_end.into())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fix_restores_the_checksum() {
        let old = *b"some old contents!!!";
        let mut new = *b"and the new contents";
        let before = crc32_update(!0, &old[..16]);
        let mut with_old_tail = new;
        with_old_tail[16..].copy_from_slice(&old[16..]);
        let after = crc32_update(!0, &with_old_tail);
        new[16..].copy_from_slice(&fix(before, after));
        assert_eq!(crc32_update(!0, &new), crc32_update(!0, &old));
    }
}

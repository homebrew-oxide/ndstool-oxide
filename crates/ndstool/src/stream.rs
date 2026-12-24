// SPDX-License-Identifier: GPL-3.0-or-later
//! Positioned access to a program file.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

/// Reads from `offset` and fills what lies behind the end of the file with `fill`.
pub fn read_at_or(file: &mut File, offset: u64, out: &mut [u8], fill: u8) -> io::Result<usize> {
    file.seek(SeekFrom::Start(offset))?;
    let mut done = 0;
    while done < out.len() {
        match file.read(&mut out[done..]) {
            Ok(0) => break,
            Ok(count) => done += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    out[done..].fill(fill);
    Ok(done)
}

/// Reads from `offset`, with zeros behind the end of the file.
pub fn read_at(file: &mut File, offset: u64, out: &mut [u8]) -> io::Result<usize> {
    read_at_or(file, offset, out, 0)
}

pub fn read_u32(file: &mut File, offset: u64) -> io::Result<u32> {
    let mut word = [0; 4];
    read_at(file, offset, &mut word)?;
    Ok(u32::from_le_bytes(word))
}

pub fn write_at(file: &mut File, offset: u64, data: &[u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)
}

/// Passes the `size` bytes at `offset` to `sink` in pieces, with zeros behind the end.
pub fn for_each_chunk(
    file: &mut File,
    offset: u64,
    size: u64,
    mut sink: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut buffer = vec![0; 0x10000];
    let mut done = 0;
    while done < size {
        let count = (size - done).min(buffer.len() as u64) as usize;
        read_at(file, offset + done, &mut buffer[..count])?;
        sink(&buffer[..count])?;
        done += count as u64;
    }
    Ok(())
}

pub fn align(value: u64, to: u64) -> u64 {
    value.next_multiple_of(to)
}

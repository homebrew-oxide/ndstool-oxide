// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: Copyright Rafael Vuijk, Dave Murphy, Alexei Karpenko
//! `-l` and `-x`: what is in a program.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::cli::Options;
use crate::create::NITRO_CODE;
use crate::header::{self, Header};
use crate::stream;
use crate::{Error, Result, banner};

const OVERLAY_ENTRY_SIZE: u32 = 32;

struct Rom {
    file: File,
    header: Header,
    size: u64,
}

impl Rom {
    fn open(path: &Path) -> Result<Self> {
        let mut file = File::open(path).map_err(Error::open(path))?;
        let header = Header::read(&mut file, header::NTR_SIZE)?;
        let size = file.metadata()?.len();
        Ok(Self { file, header, size })
    }

    /// Writes a part of the program to a new file.
    fn save(&mut self, path: &Path, offset: u32, size: u32) -> Result<File> {
        if u64::from(offset) + u64::from(size) > self.size {
            return Err(Error::new(format!(
                "Cannot write '{}': the program ends before 0x{size:X} bytes at 0x{offset:X}.",
                path.display()
            )));
        }
        let mut out = File::create(path).map_err(Error::create(path))?;
        stream::for_each_chunk(&mut self.file, offset.into(), size.into(), |chunk| {
            out.write_all(chunk)
        })?;
        Ok(out)
    }

    /// An executable, with the SDK footer if it has one.
    fn save_binary(&mut self, path: &Path, offset: u32, size: u32) -> Result<()> {
        let mut out = self.save(path, offset, size)?;
        let at = u64::from(offset) + u64::from(size);
        if stream::read_u32(&mut self.file, at)? == NITRO_CODE {
            let mut footer = [0; 12];
            stream::read_at(&mut self.file, at, &mut footer)?;
            out.write_all(&footer)?;
        }
        Ok(())
    }

    /// Where the file with this ID starts and ends.
    fn file_position(&mut self, id: u32) -> Result<(u32, u32)> {
        let at = self
            .header
            .u32(header::FAT_OFFSET)
            .wrapping_add(id.wrapping_mul(8));
        let top = stream::read_u32(&mut self.file, at.into())?;
        let bottom = stream::read_u32(&mut self.file, u64::from(at) + 4)?;
        let size = bottom.wrapping_sub(top);
        // The device capacity is the largest size that the header allows.
        let limit = 1u64 << (17 + u32::from(self.header.u8(header::DEVICECAP)).min(32));
        if bottom < top || u64::from(size) > limit || u64::from(bottom) > self.size {
            return Err(Error::new(format!(
                "File {id}: Size is too big. FAT offset 0x{at:X} contains invalid data."
            )));
        }
        Ok((top, size))
    }
}

struct Walker<'a> {
    rom: Rom,
    /// Where to extract to. Without it, the files are only listed.
    target: Option<&'a Path>,
    options: &'a Options,
    seen: HashSet<u16>,
    out: &'a mut dyn Write,
}

impl Walker<'_> {
    fn extract_file(
        &mut self,
        directory: Option<&Path>,
        prefix: &[u8],
        name: &[u8],
        id: u32,
    ) -> Result<()> {
        let (top, size) = self.rom.file_position(id)?;
        if directory.is_none() || self.options.verbose > 0 {
            write!(
                self.out,
                "{id:5} 0x{top:08X} 0x{:08X} {size:9} ",
                top + size
            )?;
            self.out.write_all(prefix)?;
            self.out.write_all(name)?;
            writeln!(self.out)?;
        }
        if let Some(directory) = directory {
            self.rom
                .save(&directory.join(os_string(name)?), top, size)?;
        }
        Ok(())
    }

    fn directory(&mut self, id: u16, prefix: &[u8], path: Option<&Path>) -> Result<()> {
        if !self.seen.insert(id & 0xFFF) {
            return Err(Error::new("The directories of the program form a loop."));
        }
        let fnt = u64::from(self.rom.header.u32(header::FNT_OFFSET));
        let mut table = [0; 8];
        stream::read_at(
            &mut self.rom.file,
            fnt + 8 * u64::from(id & 0xFFF),
            &mut table,
        )?;
        let mut at = fnt + u64::from(u32::from_le_bytes([table[0], table[1], table[2], table[3]]));
        let mut file_id = u32::from(u16::from_le_bytes([table[4], table[5]]));

        if path.is_none() || self.options.verbose > 0 {
            self.out.write_all(prefix)?;
            writeln!(self.out)?;
        }

        loop {
            // Length, name of up to 127 bytes and, for a directory, its ID.
            let mut entry = [0; 130];
            stream::read_at(&mut self.rom.file, at, &mut entry)?;
            let length = usize::from(entry[0] & 0x7F);
            if length == 0 {
                return Ok(());
            }
            let name = &entry[1..1 + length];
            at += 1 + length as u64;
            if entry[0] & 0x80 != 0 {
                let child = u16::from_le_bytes([entry[1 + length], entry[2 + length]]);
                at += 2;
                let child_path = match path {
                    Some(path) => {
                        let path = path.join(os_string(name)?);
                        make_directory(&path)?;
                        Some(path)
                    }
                    None => None,
                };
                let child_prefix = [prefix, name, b"/"].concat();
                self.directory(child, &child_prefix, child_path.as_deref())?;
            } else {
                let masks = &self.options.masks;
                if masks.is_empty() || masks.iter().any(|m| matches(m.as_encoded_bytes(), name)) {
                    self.extract_file(path, prefix, name, file_id)?;
                }
                file_id += 1;
            }
        }
    }

    fn overlays(&mut self, directory: &Path, offset: u32, size: u32) -> Result<()> {
        if u64::from(offset) + u64::from(size) > self.rom.size {
            return Err(Error::new("The overlay table lies outside the program."));
        }
        for at in (0..size).step_by(OVERLAY_ENTRY_SIZE as usize) {
            let id = stream::read_u32(&mut self.rom.file, u64::from(offset) + u64::from(at))?;
            let name = format!("overlay_{id:04}.bin");
            self.extract_file(Some(directory), b"/", name.as_bytes(), id)?;
        }
        Ok(())
    }
}

/// A name from the program, checked to stay in its directory.
fn os_string(name: &[u8]) -> Result<OsString> {
    if matches!(name, b"" | b"." | b"..") || name.iter().any(|b| matches!(b, b'/' | b'\\' | 0)) {
        return Err(Error::new(format!(
            "The program has a file with the unsafe name '{}'.",
            name.escape_ascii()
        )));
    }
    #[cfg(unix)]
    let name = <OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(name).to_owned();
    #[cfg(not(unix))]
    let name = OsString::from(&*String::from_utf8_lossy(name));
    Ok(name)
}

fn make_directory(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    match builder.create(path) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => Err(Error::new(format!(
            "Cannot create directory '{}'.",
            path.display()
        ))),
        _ => Ok(()),
    }
}

/// `*` stands for any text, `?` for one character.
fn matches(mask: &[u8], name: &[u8]) -> bool {
    // Where to go on after a mismatch: behind the last `*`, one character further in the name.
    let mut retry: Option<(usize, usize)> = None;
    let (mut m, mut n) = (0, 0);
    while n < name.len() {
        match mask.get(m) {
            Some(b'*') => {
                m += 1;
                retry = Some((m, n));
            }
            Some(&c) if c == b'?' || c == name[n] => {
                m += 1;
                n += 1;
            }
            _ => {
                let Some((after_star, start)) = retry else {
                    return false;
                };
                (m, n) = (after_star, start + 1);
                retry = Some((m, n));
            }
        }
    }
    mask[m..].iter().all(|&c| c == b'*')
}

/// `-l`
pub fn list(path: &Path, options: &Options, out: &mut dyn Write) -> Result<()> {
    Walker {
        rom: Rom::open(path)?,
        target: None,
        options,
        seen: HashSet::new(),
        out,
    }
    .run()
}

impl Walker<'_> {
    fn run(mut self) -> Result<()> {
        if let Some(target) = self.target {
            make_directory(target)?;
        }
        self.directory(0xF000, b"/", self.target)
    }
}

/// The size of the banner, which the header of DSi programs states.
fn banner_size(rom: &mut Rom) -> Result<u32> {
    if rom.header.is_dsi() {
        let header = Header::read(&mut rom.file, header::DSI_SIZE)?;
        Ok(header.u32(header::BANNER_SIZE))
    } else {
        let offset = rom.header.u32(header::BANNER_OFFSET);
        let version = stream::read_u32(&mut rom.file, offset.into())? as u16;
        Ok(banner::size_of_version(version))
    }
}

/// `-x`: writes each part that an option names a file or directory for.
pub fn run(path: &Path, options: &Options, out: &mut dyn Write) -> Result<()> {
    let mut rom = Rom::open(path)?;
    let header = rom.header.clone();
    let part = |at: usize| header.u32(at);

    if let Some(file) = &options.arm9 {
        rom.save_binary(file, part(header::ARM9_OFFSET), part(header::ARM9_SIZE))?;
    }
    if let Some(file) = &options.arm7 {
        rom.save(file, part(header::ARM7_OFFSET), part(header::ARM7_SIZE))?;
    }
    if header.is_dsi() {
        if let Some(file) = &options.arm9i {
            rom.save_binary(file, part(header::DSI9_OFFSET), part(header::DSI9_SIZE))?;
        }
        if let Some(file) = &options.arm7i {
            rom.save(file, part(header::DSI7_OFFSET), part(header::DSI7_SIZE))?;
        }
    }
    if let Some(banner) = &options.banner {
        let size = banner_size(&mut rom)?;
        rom.save(banner.path(), part(header::BANNER_OFFSET), size)?;
    }
    if let Some(file) = &options.header {
        let size = if header.is_dsi() {
            header::DSI_SIZE
        } else {
            header::NTR_SIZE
        };
        rom.save(Path::new(file), 0, size as u32)?;
    }
    let parts: [(&Option<PathBuf>, u32, u32); 3] = [
        (&options.logo, header::LOGO as u32, header::LOGO_SIZE as u32),
        (
            &options.arm9_overlay_table,
            part(header::ARM9_OVERLAY_OFFSET),
            part(header::ARM9_OVERLAY_SIZE),
        ),
        (
            &options.arm7_overlay_table,
            part(header::ARM7_OVERLAY_OFFSET),
            part(header::ARM7_OVERLAY_SIZE),
        ),
    ];
    for (file, offset, size) in parts {
        if let Some(file) = file {
            rom.save(file, offset, size)?;
        }
    }

    let mut walker = Walker {
        rom,
        target: options.data_dir.as_deref(),
        options,
        seen: HashSet::new(),
        out,
    };
    if let Some(directory) = &options.overlay_dir {
        make_directory(directory)?;
        for (offset, size) in [
            (header::ARM9_OVERLAY_OFFSET, header::ARM9_OVERLAY_SIZE),
            (header::ARM7_OVERLAY_OFFSET, header::ARM7_OVERLAY_SIZE),
        ] {
            walker.overlays(directory, part(offset), part(size))?;
        }
    }
    if walker.target.is_some() {
        walker.run()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        for (mask, name, expected) in [
            ("*", "", true),
            ("*.txt", "a.txt", true),
            ("*.txt", "a.txt.bak", false),
            ("h*el*lo", "hello", true),
            ("h*el*lo", "helxxlo", true),
            ("a?c", "abc", true),
            ("a?c", "ac", false),
            ("", "a", false),
        ] {
            assert_eq!(
                matches(mask.as_bytes(), name.as_bytes()),
                expected,
                "{mask} {name}"
            );
        }
    }

    #[test]
    fn unsafe_names() {
        for name in [&b".."[..], b"", b"a/b", b"a\\b", b"."] {
            assert!(os_string(name).is_err());
        }
        assert!(os_string(b".hidden").is_ok());
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: Copyright Rafael Vuijk, Dave Murphy, Alexei Karpenko
//! The file system of a program: a table of names, a table of positions and the file data.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::cli::Options;
use crate::stream::{self, align};
use crate::{Error, Result};

const ROOT_ID: u16 = 0xF000;
/// Directory IDs go from the root ID to 0xFFFF, file IDs end below them.
const MOST_DIRECTORIES: u32 = 0x1000;
const MOST_FILES: u32 = 0xF000;
const LONGEST_NAME: usize = 127;

struct Entry {
    name: OsString,
    path: PathBuf,
    /// For a directory, its ID and contents.
    directory: Option<(u16, Vec<Entry>)>,
}

pub struct Tree {
    root: Vec<Entry>,
    directories: u32,
    files: u32,
    overlays: u32,
    name_bytes: u32,
}

/// Where the tables and the data go.
pub struct Layout {
    pub fnt_offset: u32,
    pub fat_offset: u32,
    pub data_start: u64,
}

impl Tree {
    /// `overlays` is the number of files at the start of the position table that have no name.
    pub fn read(root: Option<&Path>, overlays: u32) -> Result<Self> {
        let mut tree = Self {
            root: Vec::new(),
            directories: 1,
            files: 0,
            overlays,
            name_bytes: 0,
        };
        if let Some(root) = root {
            tree.root = tree.read_directory(root)?;
        }
        if tree.entry_count() > MOST_FILES {
            return Err(Error::new("Too many files."));
        }
        Ok(tree)
    }

    fn read_directory(&mut self, path: &Path) -> Result<Vec<Entry>> {
        let cannot =
            |_: io::Error| Error::new(format!("Cannot open directory '{}'.", path.display()));
        let mut entries = Vec::new();
        for entry in fs::read_dir(path).map_err(cannot)? {
            let name = entry.map_err(cannot)?.file_name();
            let bytes = name.as_encoded_bytes();
            if bytes.starts_with(b".") {
                continue;
            }
            let path = path.join(&name);
            if bytes.len() > LONGEST_NAME {
                return Err(Error::new(format!(
                    "The name of '{}' is too long.",
                    path.display()
                )));
            }
            let metadata = fs::metadata(&path)
                .map_err(|_| Error::new(format!("Cannot get stat of '{}'.", path.display())))?;
            self.name_bytes += bytes.len() as u32;
            let directory = if metadata.is_dir() {
                if self.directories == MOST_DIRECTORIES {
                    return Err(Error::new("Too many directories."));
                }
                let id = ROOT_ID + self.directories as u16;
                self.directories += 1;
                Some((id, self.read_directory(&path)?))
            } else if metadata.is_file() {
                self.files += 1;
                if self.files > MOST_FILES {
                    return Err(Error::new("Too many files."));
                }
                None
            } else {
                return Err(Error::new(format!(
                    "'{}' is not a file or directory!",
                    path.display()
                )));
            };
            entries.push(Entry {
                name,
                path,
                directory,
            });
        }
        entries.sort_by(|a, b| a.name.as_encoded_bytes().cmp(b.name.as_encoded_bytes()));
        Ok(entries)
    }

    pub fn name_table_size(&self) -> u32 {
        // Per directory: 8 bytes in the directory table, and the length, ID and end marker of
        // its name list. The root has only the end marker.
        12 * self.directories + self.name_bytes + self.files - 3
    }

    pub fn entry_count(&self) -> u32 {
        self.files.saturating_add(self.overlays)
    }

    /// Writes the tables and files, and returns where the data ends.
    pub fn write(
        &self,
        rom: &mut File,
        layout: Layout,
        options: &Options,
        overlays_in_elf: &[(u32, u32)],
        out: &mut dyn Write,
    ) -> Result<u64> {
        let mut writer = Writer {
            rom,
            names: 8 * self.directories,
            top: layout.data_start,
            end: layout.data_start,
            next_id: self.overlays,
            layout,
            verbose: options.verbose > 0,
            out,
        };
        if !overlays_in_elf.is_empty() {
            let entries: Vec<u8> = overlays_in_elf
                .iter()
                .flat_map(|&(top, bottom)| [top.to_le_bytes(), bottom.to_le_bytes()])
                .flatten()
                .collect();
            stream::write_at(writer.rom, writer.layout.fat_offset.into(), &entries)?;
        } else if let Some(directory) = &options.overlay_dir {
            for id in 0..self.overlays {
                let name = format!("overlay_{id:04}.bin");
                writer.add_file(&directory.join(&name), b"/", OsStr::new(&name), id)?;
            }
        }
        writer.add_directory(&self.root, b"/", ROOT_ID, self.directories as u16)?;
        let end = writer.end;
        if writer.verbose {
            writeln!(writer.out, "{} directories.", self.directories)?;
            writeln!(writer.out, "{} normal files.", self.files)?;
            writeln!(writer.out, "{} overlay files.", self.overlays)?;
        }
        Ok(end)
    }
}

struct Writer<'a> {
    rom: &'a mut File,
    layout: Layout,
    /// The end of the name lists so far, from the start of the name table.
    names: u32,
    /// Where the next file goes.
    top: u64,
    end: u64,
    next_id: u32,
    verbose: bool,
    out: &'a mut dyn Write,
}

impl Writer<'_> {
    fn add_file(&mut self, path: &Path, prefix: &[u8], name: &OsStr, id: u32) -> Result<()> {
        let top = align(self.top, 0x200);
        self.rom.seek(SeekFrom::Start(top))?;
        let mut file = File::open(path).map_err(Error::open(path))?;
        let size = io::copy(&mut file, self.rom)?;
        let bottom = top + size;
        let too_large = |_| Error::new("The program exceeds 4 GiB.");
        let entry = [
            u32::try_from(top).map_err(too_large)?,
            u32::try_from(bottom).map_err(too_large)?,
        ];
        if self.verbose {
            write!(
                self.out,
                "{id:5} 0x{:08X} 0x{:08X} {size:9} ",
                entry[0], entry[1]
            )?;
            self.out.write_all(prefix)?;
            self.out.write_all(name.as_encoded_bytes())?;
            writeln!(self.out)?;
        }
        self.end = self.end.max(bottom);
        let at = u64::from(self.layout.fat_offset) + 8 * u64::from(id);
        let entry: Vec<u8> = entry.iter().flat_map(|v| v.to_le_bytes()).collect();
        stream::write_at(self.rom, at, &entry)?;
        self.top = bottom;
        Ok(())
    }

    fn add_directory(
        &mut self,
        entries: &[Entry],
        prefix: &[u8],
        id: u16,
        parent: u16,
    ) -> Result<()> {
        if self.verbose {
            self.out.write_all(prefix)?;
            writeln!(self.out)?;
        }
        let first_file = self.next_id;
        let mut table = [0; 8];
        table[..4].copy_from_slice(&self.names.to_le_bytes());
        table[4..6].copy_from_slice(&(first_file as u16).to_le_bytes());
        table[6..].copy_from_slice(&parent.to_le_bytes());
        let fnt = u64::from(self.layout.fnt_offset);
        stream::write_at(self.rom, fnt + 8 * u64::from(id & 0xFFF), &table)?;

        let mut list = Vec::new();
        for entry in entries.iter().filter(|e| e.directory.is_none()) {
            let name = entry.name.as_encoded_bytes();
            list.push(name.len() as u8);
            list.extend_from_slice(name);
            self.next_id += 1;
        }
        for entry in entries {
            if let Some((id, _)) = &entry.directory {
                let name = entry.name.as_encoded_bytes();
                list.push(name.len() as u8 | 0x80);
                list.extend_from_slice(name);
                list.extend_from_slice(&id.to_le_bytes());
            }
        }
        list.push(0);
        stream::write_at(self.rom, fnt + u64::from(self.names), &list)?;
        self.names += list.len() as u32;

        let files = entries.iter().filter(|e| e.directory.is_none());
        for (file_id, entry) in (first_file..).zip(files) {
            self.add_file(&entry.path, prefix, &entry.name, file_id)?;
        }
        for entry in entries {
            if let Some((child, contents)) = &entry.directory {
                let mut path = prefix.to_vec();
                path.extend_from_slice(entry.name.as_encoded_bytes());
                path.push(b'/');
                self.add_directory(contents, &path, *child, id)?;
            }
        }
        Ok(())
    }
}

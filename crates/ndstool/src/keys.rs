// SPDX-License-Identifier: GPL-3.0-or-later
//! Data of the console maker that this tool does not contain. The user names files that hold it.

use std::env;
use std::fs;
use std::path::PathBuf;

use crate::{Error, Result};

/// The ARM7 BIOS of a DS, or only the table for the secure area that it contains.
pub const BIOS7_VARIABLE: &str = "NDSTOOL_BIOS7";
/// The HMAC key of the DSi header, 64 bytes.
pub const DSI_KEY_VARIABLE: &str = "NDSTOOL_DSI_KEY";
/// The public RSA modulus of DS Download Play, 128 bytes.
pub const MULTIBOOT_KEY_VARIABLE: &str = "NDSTOOL_MULTIBOOT_KEY";

pub const KEY1_TABLE_SIZE: usize = 0x1048;
const BIOS7_SIZE: usize = 0x4000;
const KEY1_TABLE_IN_BIOS7: usize = 0x30;

#[derive(Default)]
pub struct Keys {
    pub key1_table: Option<Box<[u8; KEY1_TABLE_SIZE]>>,
    pub dsi_hmac: Option<[u8; 64]>,
    pub multiboot_modulus: Option<[u8; 128]>,
}

impl Keys {
    /// Reads the files named by the environment variables that are set.
    pub fn from_env() -> Result<Self> {
        Ok(Self {
            key1_table: match read(BIOS7_VARIABLE)? {
                Some((path, data)) => Some(key1_table(&data).ok_or_else(|| {
                    Error::new(format!(
                        "'{}' is neither an ARM7 BIOS ({BIOS7_SIZE} bytes) nor its table \
                         ({KEY1_TABLE_SIZE} bytes).",
                        path.display()
                    ))
                })?),
                None => None,
            },
            dsi_hmac: exact(DSI_KEY_VARIABLE)?,
            multiboot_modulus: exact(MULTIBOOT_KEY_VARIABLE)?,
        })
    }
}

fn read(variable: &str) -> Result<Option<(PathBuf, Vec<u8>)>> {
    let Some(path) = env::var_os(variable).filter(|p| !p.is_empty()) else {
        return Ok(None);
    };
    let path = PathBuf::from(path);
    let data = fs::read(&path).map_err(Error::open(&path))?;
    Ok(Some((path, data)))
}

fn exact<const N: usize>(variable: &str) -> Result<Option<[u8; N]>> {
    let Some((path, data)) = read(variable)? else {
        return Ok(None);
    };
    data.try_into()
        .map(Some)
        .map_err(|_| Error::new(format!("'{}' must have {N} bytes.", path.display())))
}

fn key1_table(data: &[u8]) -> Option<Box<[u8; KEY1_TABLE_SIZE]>> {
    let table = match data.len() {
        BIOS7_SIZE => &data[KEY1_TABLE_IN_BIOS7..KEY1_TABLE_IN_BIOS7 + KEY1_TABLE_SIZE],
        KEY1_TABLE_SIZE => data,
        _ => return None,
    };
    table.to_vec().into_boxed_slice().try_into().ok()
}

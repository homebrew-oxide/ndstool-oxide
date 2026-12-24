// SPDX-License-Identifier: GPL-3.0-or-later
//! The header of a program. It has 0x200 bytes, and 0x1000 for DSi programs.

use std::fs::File;
use std::io;

use crate::crc::crc16;
use crate::stream;

pub const NTR_SIZE: usize = 0x200;
pub const DSI_SIZE: usize = 0x1000;

pub const TITLE: usize = 0x00;
pub const GAMECODE: usize = 0x0C;
pub const MAKERCODE: usize = 0x10;
pub const UNITCODE: usize = 0x12;
pub const DEVICETYPE: usize = 0x13;
pub const DEVICECAP: usize = 0x14;
pub const DSI_FLAGS: usize = 0x1C;
pub const ROMVERSION: usize = 0x1E;
pub const FLAGS: usize = 0x1F;
pub const ARM9_OFFSET: usize = 0x20;
pub const ARM9_ENTRY: usize = 0x24;
pub const ARM9_RAM: usize = 0x28;
pub const ARM9_SIZE: usize = 0x2C;
pub const ARM7_OFFSET: usize = 0x30;
pub const ARM7_ENTRY: usize = 0x34;
pub const ARM7_RAM: usize = 0x38;
pub const ARM7_SIZE: usize = 0x3C;
pub const FNT_OFFSET: usize = 0x40;
pub const FNT_SIZE: usize = 0x44;
pub const FAT_OFFSET: usize = 0x48;
pub const FAT_SIZE: usize = 0x4C;
pub const ARM9_OVERLAY_OFFSET: usize = 0x50;
pub const ARM9_OVERLAY_SIZE: usize = 0x54;
pub const ARM7_OVERLAY_OFFSET: usize = 0x58;
pub const ARM7_OVERLAY_SIZE: usize = 0x5C;
pub const ROM_CONTROL_1: usize = 0x60;
pub const ROM_CONTROL_2: usize = 0x64;
pub const BANNER_OFFSET: usize = 0x68;
pub const SECURE_CRC: usize = 0x6C;
pub const ROM_CONTROL_3: usize = 0x6E;
pub const HOOK_BACKUP_OFFSET: usize = 0x78;
pub const HOOK_BACKUP_RAM: usize = 0x7C;
pub const APPLICATION_END: usize = 0x80;
pub const HEADER_SIZE: usize = 0x84;
pub const LOGO: usize = 0xC0;
pub const LOGO_SIZE: usize = 156;
pub const LOGO_CRC: usize = 0x15C;
pub const HEADER_CRC: usize = 0x15E;
pub const DEBUG_ROM_OFFSET: usize = 0x160;
pub const GLOBAL_MBK: usize = 0x180;
pub const ARM9_MBK: usize = 0x194;
pub const ARM7_MBK: usize = 0x1A0;
pub const MBK9_WRAMCNT: usize = 0x1AC;
pub const REGION_FLAGS: usize = 0x1B0;
pub const ACCESS_CONTROL: usize = 0x1B4;
pub const SCFG_EXT_MASK: usize = 0x1B8;
pub const APP_FLAGS: usize = 0x1BF;
pub const DSI9_OFFSET: usize = 0x1C0;
pub const DSI9_RAM: usize = 0x1C8;
pub const DSI9_SIZE: usize = 0x1CC;
pub const DSI7_OFFSET: usize = 0x1D0;
pub const DEVICE_LIST_RAM: usize = 0x1D4;
pub const DSI7_RAM: usize = 0x1D8;
pub const DSI7_SIZE: usize = 0x1DC;
pub const BANNER_SIZE: usize = 0x208;
pub const UNKNOWN_20C: usize = 0x20C;
pub const TOTAL_ROM_SIZE: usize = 0x210;
pub const TID_LOW: usize = 0x230;
pub const TID_HIGH: usize = 0x234;
pub const AGE_RATINGS: usize = 0x2F0;
pub const HMAC_ARM9: usize = 0x300;
pub const HMAC_ARM7: usize = 0x314;
pub const HMAC_BANNER: usize = 0x33C;
pub const HMAC_ARM9I: usize = 0x350;
pub const HMAC_ARM7I: usize = 0x364;
pub const RSA_SIGNATURE: usize = 0xF80;

#[derive(Clone)]
pub struct Header(pub Box<[u8; DSI_SIZE]>);

impl Default for Header {
    fn default() -> Self {
        Self(Box::new([0; DSI_SIZE]))
    }
}

impl Header {
    /// The first `size` bytes of a file, the rest is zero. A file must hold at least a header.
    pub fn read(file: &mut File, size: usize) -> io::Result<Self> {
        let mut header = Self::default();
        if stream::read_at(file, 0, &mut header.0[..size])? < NTR_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "The file is too short for a header.",
            ));
        }
        Ok(header)
    }

    pub fn u8(&self, at: usize) -> u8 {
        self.0[at]
    }

    pub fn u16(&self, at: usize) -> u16 {
        u16::from_le_bytes([self.0[at], self.0[at + 1]])
    }

    pub fn u32(&self, at: usize) -> u32 {
        u32::from_le_bytes([self.0[at], self.0[at + 1], self.0[at + 2], self.0[at + 3]])
    }

    pub fn set_u8(&mut self, at: usize, value: u8) {
        self.0[at] = value;
    }

    pub fn set_u16(&mut self, at: usize, value: u16) {
        self.set(at, &value.to_le_bytes());
    }

    pub fn set_u32(&mut self, at: usize, value: u32) {
        self.set(at, &value.to_le_bytes());
    }

    pub fn set(&mut self, at: usize, bytes: &[u8]) {
        self.0[at..at + bytes.len()].copy_from_slice(bytes);
    }

    pub fn bytes(&self, at: usize, size: usize) -> &[u8] {
        &self.0[at..at + size]
    }

    pub fn is_dsi(&self) -> bool {
        self.u8(UNITCODE) & 2 != 0
    }

    pub fn logo_crc(&self) -> u16 {
        crc16(self.bytes(LOGO, LOGO_SIZE))
    }

    pub fn header_crc(&self) -> u16 {
        crc16(self.bytes(0, HEADER_CRC))
    }

    /// The placeholder for the signature of a DSi header: a hash that emulators accept.
    pub fn sign(&mut self) {
        use sha1::{Digest, Sha1};
        self.0[RSA_SIGNATURE] = 0;
        self.0[RSA_SIGNATURE + 1] = 1;
        self.0[RSA_SIGNATURE + 0x6B] = 0;
        let hash = Sha1::digest(&self.0[..0xE00]);
        self.set(RSA_SIGNATURE + 0x6C, &hash);
    }
}

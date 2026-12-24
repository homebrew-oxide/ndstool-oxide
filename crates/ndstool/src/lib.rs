// SPDX-License-Identifier: GPL-3.0-or-later
//! Builds, reads and changes Nintendo DS programs, as `ndstool` does.

pub mod banner;
pub mod cli;
mod codes;
pub mod crc;
pub mod create;
mod elf;
mod error;
pub mod extract;
pub mod header;
pub mod hook;
mod image;
pub mod info;
pub mod keys;
pub mod logo;
pub mod secure;
mod stream;

pub use error::{Error, Result};

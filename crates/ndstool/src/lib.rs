// SPDX-License-Identifier: GPL-3.0-or-later
//! Builds, reads and changes Nintendo DS programs, as `ndstool` does.

pub mod banner;
pub mod cli;
pub mod crc;
pub mod create;
mod elf;
mod error;
pub mod header;
mod image;
pub mod keys;
pub mod logo;
mod stream;

pub use error::{Error, Result};

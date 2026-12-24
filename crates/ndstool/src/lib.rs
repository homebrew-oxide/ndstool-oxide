// SPDX-License-Identifier: GPL-3.0-or-later
//! Builds, reads and changes Nintendo DS programs, as `ndstool` does.

pub mod crc;
mod error;
pub mod header;
pub mod keys;
mod stream;

pub use error::{Error, Result};

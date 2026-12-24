// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt;
use std::io;
use std::path::Path;

/// A message for the user. The tool stops at the first one.
#[derive(Debug)]
pub struct Error(String);

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    pub(crate) fn open(path: &Path) -> impl FnOnce(io::Error) -> Self + '_ {
        move |_| Self(format!("Cannot open file '{}'.", path.display()))
    }

    pub(crate) fn create(path: &Path) -> impl FnOnce(io::Error) -> Self + '_ {
        move |_| Self(format!("Cannot create file '{}'.", path.display()))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self(error.to_string())
    }
}

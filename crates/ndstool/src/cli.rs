// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: Copyright Rafael Vuijk, Dave Murphy, Alexei Karpenko
//! The command line of `ndstool`.

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::{Error, Result};

pub const VERSION: &str = "2.3.1";
const MOST_MASKS: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Info,
    FixChecksums,
    /// The letter behind `-s`.
    SecureArea(Option<u8>),
    List,
    Extract,
    Create,
    Hook,
}

#[derive(PartialEq, Eq, Debug)]
pub enum Banner {
    /// `-b`: an icon and a title.
    Image { path: PathBuf, text: OsString },
    /// `-t`: a finished banner.
    Binary(PathBuf),
}

impl Banner {
    pub fn path(&self) -> &Path {
        match self {
            Self::Image { path, .. } | Self::Binary(path) => path,
        }
    }
}

#[derive(Debug)]
pub struct Options {
    pub actions: Vec<Action>,
    pub program: Option<PathBuf>,
    pub verbose: u32,
    pub rom_list: Option<PathBuf>,
    pub masks: Vec<OsString>,
    pub arm9: Option<PathBuf>,
    pub arm7: Option<PathBuf>,
    pub arm9i: Option<PathBuf>,
    pub arm7i: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
    pub overlay_dir: Option<PathBuf>,
    pub arm9_overlay_table: Option<PathBuf>,
    pub arm7_overlay_table: Option<PathBuf>,
    pub banner: Option<Banner>,
    /// `-h`: a header size, or a file whose header is the template.
    pub header: Option<OsString>,
    pub logo: Option<PathBuf>,
    pub title: Option<OsString>,
    pub gamecode: Option<OsString>,
    pub makercode: Option<OsString>,
    pub rom_version: u64,
    pub arm9_ram: u32,
    pub arm7_ram: u32,
    pub arm9_entry: u32,
    pub arm7_entry: u32,
    pub title_id_high: u32,
    pub scfg_ext_mask: u32,
    pub access_control: u32,
    pub app_flags: u8,
    pub arm7_wram_address: u32,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            actions: Vec::new(),
            program: None,
            verbose: 0,
            rom_list: None,
            masks: Vec::new(),
            arm9: None,
            arm7: None,
            arm9i: None,
            arm7i: None,
            data_dir: None,
            overlay_dir: None,
            arm9_overlay_table: None,
            arm7_overlay_table: None,
            banner: None,
            header: None,
            logo: None,
            title: None,
            gamecode: None,
            makercode: None,
            rom_version: 0,
            arm9_ram: 0,
            arm7_ram: 0,
            arm9_entry: 0,
            arm7_entry: 0,
            // A DSi-enhanced card.
            title_id_high: 0x0003_0000,
            // Access to all of the DSi hardware.
            scfg_ext_mask: 0x8004_0407,
            access_control: 0x138,
            app_flags: 0x01,
            arm7_wram_address: 0,
        }
    }
}

#[derive(Debug)]
pub enum Command {
    Run(Box<Options>),
    /// Show the help for all options or one, and end with success or not.
    Help {
        option: Option<OsString>,
        success: bool,
    },
}

/// The leading digits of a text in `base`, at most `u64::MAX`.
pub(crate) fn digits(text: &[u8], base: u32) -> u64 {
    text.iter()
        .map_while(|&c| char::from(c).to_digit(base))
        .fold(0u64, |value, digit| {
            value
                .saturating_mul(base.into())
                .saturating_add(digit.into())
        })
}

/// A number as `strtoul` reads it. With base 0, the prefix selects it.
pub(crate) fn number(text: &OsStr, base: u32) -> u64 {
    let mut text = text.as_encoded_bytes().trim_ascii_start();
    let negative = text.first() == Some(&b'-');
    if matches!(text.first(), Some(b'+' | b'-')) {
        text = &text[1..];
    }
    let hex = text
        .strip_prefix(b"0x")
        .or_else(|| text.strip_prefix(b"0X"));
    let value = match (base, hex) {
        (0 | 16, Some(rest)) => digits(rest, 16),
        (0, None) if text.starts_with(b"0") => digits(text, 8),
        (0, None) => digits(text, 10),
        _ => digits(text, base),
    };
    if negative {
        value.wrapping_neg()
    } else {
        value
    }
}

struct Arguments<I: Iterator<Item = OsString>>(std::iter::Peekable<I>);

impl<I: Iterator<Item = OsString>> Arguments<I> {
    /// The next argument, whatever it is.
    fn required(&mut self) -> Option<OsString> {
        self.0.next()
    }

    /// The next argument, if it is not an option.
    fn optional(&mut self) -> Option<OsString> {
        self.0.next_if(|a| !a.as_encoded_bytes().starts_with(b"-"))
    }

    fn value_of(&mut self, option: &str) -> Result<OsString> {
        self.0
            .next()
            .ok_or_else(|| Error::new(format!("{option} requires a value.")))
    }

    /// Fills `slot` with an optional argument, if it is still empty.
    fn fill<T: From<OsString>>(&mut self, slot: &mut Option<T>, name: &str) {
        if let Some(value) = self.optional() {
            if slot.is_none() {
                *slot = Some(value.into());
            } else {
                eprintln!("{name} is already specified!");
            }
        }
    }
}

pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command> {
    let mut args = Arguments(args.into_iter().peekable());
    if args.0.peek().is_none() {
        return Ok(Command::Help {
            option: None,
            success: true,
        });
    }
    let mut options = Box::new(Options::default());
    let mut banner_path = None;
    let mut banner_is_image = false;
    let mut banner_text = OsString::new();

    while let Some(arg) = args.0.next() {
        let bytes = arg.as_encoded_bytes();
        let Some(rest) = bytes.strip_prefix(b"-") else {
            if options.program.is_some() {
                return Err(Error::new("NDS filename is already given!"));
            }
            options.program = Some(arg.into());
            break;
        };
        let unknown = || {
            Ok(Command::Help {
                option: Some(arg.clone()),
                success: false,
            })
        };
        let letter = rest.first().copied().unwrap_or(0);
        let suffix = rest.get(1).copied();
        match letter {
            b'i' | b'f' | b's' | b'l' | b'x' | b'c' | b'k' => {
                options.actions.push(match letter {
                    b'i' => Action::Info,
                    b'f' => Action::FixChecksums,
                    b's' => Action::SecureArea(suffix),
                    b'l' => Action::List,
                    b'x' => Action::Extract,
                    b'c' => Action::Create,
                    _ => Action::Hook,
                });
                args.fill(&mut options.program, "ndsfilename");
            }
            b'w' => {
                while let Some(mask) = args.optional() {
                    options.masks.push(mask);
                    if options.masks.len() >= MOST_MASKS {
                        return Err(Error::new("Too many file masks."));
                    }
                }
            }
            b'd' => options.data_dir = args.required().map(Into::into),
            b'7' if suffix == Some(b'i') => options.arm7i = args.required().map(Into::into),
            b'7' => options.arm7 = args.required().map(Into::into),
            b'9' if suffix == Some(b'i') => options.arm9i = args.required().map(Into::into),
            b'9' => options.arm9 = args.required().map(Into::into),
            b't' => {
                banner_path = args.required();
                banner_is_image = false;
            }
            b'b' => {
                banner_is_image = true;
                banner_path = args.required();
                banner_text = args.required().unwrap_or_default();
            }
            b'o' => options.logo = args.required().map(Into::into),
            b'h' => options.header = args.required(),
            b'u' => options.title_id_high = number(&args.value_of("-u")?, 16) as u32,
            b'z' => options.scfg_ext_mask = number(&args.value_of("-z")?, 16) as u32,
            b'a' => options.access_control = number(&args.value_of("-a")?, 16) as u32,
            b'p' => options.app_flags = number(&args.value_of("-p")?, 16) as u8,
            b'q' => options.arm7_wram_address = number(&args.value_of("-q")?, 16) as u32,
            b'v' => {
                options.verbose += bytes.iter().filter(|&&c| c == b'v').count() as u32;
                args.fill(&mut options.rom_list, "romlistfilename");
            }
            // The latencies of older cards. Every program gets the same timing.
            b'n' => {
                args.optional();
                args.optional();
            }
            b'r' | b'e' => {
                let slot = match (letter, suffix) {
                    (b'r', Some(b'7')) => &mut options.arm7_ram,
                    (b'r', Some(b'9')) => &mut options.arm9_ram,
                    (b'e', Some(b'7')) => &mut options.arm7_entry,
                    (b'e', Some(b'9')) => &mut options.arm9_entry,
                    _ => return unknown(),
                };
                let name = arg.to_string_lossy();
                *slot = number(&args.value_of(&name)?, 0) as u32;
            }
            b'm' => options.makercode = args.required(),
            b'g' => {
                options.gamecode = args.required();
                args.fill(&mut options.makercode, "makercode");
                args.fill(&mut options.title, "title");
                if let Some(version) = args.optional() {
                    options.rom_version = number(&version, 0);
                }
            }
            b'y' => {
                let slot = match suffix {
                    Some(b'7') => &mut options.arm7_overlay_table,
                    Some(b'9') => &mut options.arm9_overlay_table,
                    None => &mut options.overlay_dir,
                    _ => return unknown(),
                };
                *slot = args.required().map(Into::into);
            }
            b'?' => {
                let option = arg.to_string_lossy();
                return Ok(Command::Help {
                    option: Some(&option[2..])
                        .filter(|o| !o.is_empty())
                        .map(OsString::from),
                    success: true,
                });
            }
            _ => return unknown(),
        }
    }

    options.banner = banner_path.map(|path| {
        if banner_is_image {
            Banner::Image {
                path: path.into(),
                text: banner_text,
            }
        } else {
            Banner::Binary(path.into())
        }
    });
    Ok(Command::Run(options))
}

/// The checks of the game information, in the order and words of the original.
pub fn check(options: &Options) -> Result<()> {
    if let Some(gamecode) = &options.gamecode {
        let gamecode = gamecode.as_encoded_bytes();
        if gamecode.len() != 4 {
            return Err(Error::new("Game code must be 4 characters!"));
        }
        if gamecode.iter().any(u8::is_ascii_lowercase) {
            eprintln!("Warning: Gamecode contains lowercase characters.");
        }
        if gamecode[0] == b'A' {
            eprintln!(
                "Warning: Gamecode starts with 'A', which might be used for another commercial \
                 product."
            );
        }
    }
    if options.makercode.as_ref().is_some_and(|m| m.len() != 2) {
        return Err(Error::new("Maker code must be 2 characters!"));
    }
    if options.title.as_ref().is_some_and(|t| t.len() > 12) {
        return Err(Error::new("Title can be no more than 12 characters!"));
    }
    if options.rom_version > 255 {
        return Err(Error::new("romversion can only be 0 - 255!"));
    }
    Ok(())
}

pub fn title(out: &mut dyn Write) -> io::Result<()> {
    writeln!(
        out,
        "Nintendo DS rom tool {VERSION} - Rust\nby Rafael Vuijk, Dave Murphy, Alexei Karpenko"
    )
}

/// Option letter, then up to three or more columns separated by line feeds.
const HELP: &[(&str, &str)] = &[
    ("", "Parameter\nSyntax\nComments"),
    ("", "---------\n------\n--------"),
    (
        "?",
        "Show this help:\n-?[option]\nAll or single help for an option.",
    ),
    ("i", "Show information:\n-i [file.nds]\nHeader information."),
    (
        "v",
        "  Show more info\n-v [roms_rc.dat]\nChecksums, warnings, release info",
    ),
    (
        "k",
        "Hook ARM7 executable\n-k [file.nds]\nCurrently not tested.",
    ),
    (
        "f",
        "Fix header CRC\n-f [file.nds]\nYou only need this after manual editing.",
    ),
    (
        "s",
        "En/decrypt secure area\n-s[e|E|d] [file.nds]\nEn/decrypt the secure area and\nput/remove card encryption tables and test patterns.\nOptionally add: d for decryption, e/E for encryption.\n(e: Nintendo offsets, E: others)",
    ),
    (
        "l",
        "List files:\n-l [file.nds]\nGive a list of contained files.",
    ),
    ("v", "  Show offsets/sizes\n-v"),
    ("c", "Create\n-c [file.nds]"),
    ("x", "Extract\n-x [file.nds]"),
    (
        "v",
        "  Show more info\n-v[v...]\nShow filenames and more header info.\nUse multiple v's for more information.",
    ),
    ("9", "  ARM9 executable\n-9 file.bin"),
    ("7", "  ARM7 executable\n-7 file.bin"),
    ("y9", "  ARM9 overlay table\n-y9 file.bin"),
    ("y7", "  ARM7 overlay table\n-y7 file.bin"),
    ("d", "  Data files\n-d directory"),
    ("y", "  Overlay files\n-y directory"),
    (
        "b",
        "  Banner bitmap/text\n-b file.[bmp|png|grf] \"text;text;text\"\nThe three lines are shown at different sizes.",
    ),
    ("t", "  Banner binary\n-t file.bin"),
    (
        "h",
        "  Header template\n-h file.bin\nUse the header from another ROM as a template.",
    ),
    (
        "h",
        "  Header size\n-h size\nA header size of 0x4000 is default for real cards and newer homebrew, 0x200 for older homebrew.",
    ),
    ("n", "  Latency\n-n [L1] [L2]\ndefault=maximum"),
    ("o", "  Logo bitmap/binary\n-o file.bmp/file.bin"),
    (
        "g",
        "  Game info\n-g gamecode [makercode] [title] [rom ver]\nSets game-specific information.\nGame code is 4 characters. Maker code is 2 characters.\nTitle can be up to 12 characters.",
    ),
    ("r", "  ARM9 RAM address\n-r9 address"),
    ("r", "  ARM7 RAM address\n-r7 address"),
    ("e", "  ARM9 RAM entry\n-e9 address"),
    ("e", "  ARM7 RAM entry\n-e7 address"),
    (
        "w",
        "  Wildcard filemask(s)\n-w [filemask]...\n* and ? are wildcard characters.",
    ),
    ("u", "  DSi high title ID\n-u tidhigh  (32-bit hex)"),
    ("z", "  ARM7 SCFG EXT mask\n-z scfgmask (32-bit hex)"),
    ("a", "  DSi access flags\n-a accessflags (32-bit hex)"),
    ("p", "  DSi application flags\n-p appflags (8-bit hex)"),
    (
        "q",
        "  DSi ARM7 WRAM_A map address\n-m address (32-bit hex)",
    ),
];

fn help_line(text: &str, out: &mut dyn Write) -> io::Result<()> {
    let mut columns = text.split('\n');
    write!(out, "{:<22} ", columns.next().unwrap_or_default())?;
    if let Some(syntax) = columns.next() {
        write!(out, "{syntax:<30} ")?;
    }
    for (i, comment) in columns.enumerate() {
        if i > 0 {
            write!(out, "\n{:54}", "")?;
        }
        write!(out, "{comment}")?;
    }
    writeln!(out)
}

/// The help, for all options or for the ones that start with the first letter of `option`.
pub fn help(option: Option<&OsStr>, out: &mut dyn Write) -> io::Result<()> {
    title(out)?;
    writeln!(out)?;
    let Some(option) = option else {
        for (_, text) in HELP {
            help_line(text, out)?;
        }
        writeln!(out)?;
        writeln!(
            out,
            "You only need to specify the NDS filename once if you want to perform multiple actions."
        )?;
        writeln!(out, "Actions are performed in the specified order.")?;
        return writeln!(
            out,
            "Addresses can be prefixed with '0x' to use hexadecimal format."
        );
    };
    let letter = option.as_encoded_bytes().first().copied();
    let mut found = false;
    for (letters, text) in HELP {
        if letter.is_some_and(|l| letters.as_bytes().contains(&l)) {
            help_line(text, out)?;
            found = true;
        }
    }
    if !found {
        writeln!(out, "Unknown option: {}\n", option.to_string_lossy())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(line: &str) -> Options {
        match parse(line.split(' ').map(OsString::from)).unwrap() {
            Command::Run(options) => *options,
            help => panic!("{help:?}"),
        }
    }

    #[test]
    fn numbers() {
        let read = |text: &str, base| number(OsStr::new(text), base);
        assert_eq!(read("0x200", 0), 0x200);
        assert_eq!(read("010", 0), 8);
        assert_eq!(read("42z", 0), 42);
        assert_eq!(read("header.bin", 0), 0);
        assert_eq!(read("30004", 16), 0x30004);
        assert_eq!(read("-1", 0), u64::MAX);
    }

    #[test]
    fn options_and_names() {
        let o = options("-c a.nds -9 arm9.elf -g ABCD 01 NAME 3 -b i.bmp text -v -r9 0x2000000");
        assert_eq!(o.actions, [Action::Create]);
        assert_eq!(o.program.as_deref(), Some(Path::new("a.nds")));
        assert_eq!(o.title.as_deref(), Some(OsStr::new("NAME")));
        assert_eq!((o.rom_version, o.verbose, o.arm9_ram), (3, 1, 0x200_0000));
        assert!(matches!(o.banner, Some(Banner::Image { .. })));

        let o = options("-i -se a.nds -x");
        assert_eq!(
            o.actions,
            [
                Action::Info,
                Action::SecureArea(Some(b'e')),
                Action::Extract
            ]
        );

        // A bare argument that no option takes is the program and ends the list.
        let o = options("-n 1 2 a.nds -x");
        assert_eq!(o.program.as_deref(), Some(Path::new("a.nds")));
        assert_eq!(o.actions, []);
    }

    #[test]
    fn unknown_options_show_the_help() {
        let help = parse([OsString::from("-r5")]).unwrap();
        assert!(matches!(help, Command::Help { success: false, .. }));
        assert!(parse([OsString::from("-u")]).is_err());
    }
}

# ndstool-oxide

[![Sponsor](https://img.shields.io/badge/Sponsor-DevYukine-EA4AAA?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/DevYukine)

ndstool-oxide builds and reads Nintendo DS and DSi programs (`.nds` files), a Rust rewrite of [ndstool](https://github.com/devkitPro/ndstool).

[Install](#install) · [Quick start](#quick-start) · [Options](#options) · [Data you supply](#data-you-supply)

| Feature | What is there |
| --- | --- |
| Build | From ELF or plain ARM9 and ARM7 binaries, with files, overlays and a header template |
| Banner | Icon from BMP, PNG or GRF with a title, or a finished banner file |
| DSi | Extended header and DSi binaries from ELF files |
| Extract | Binaries, banner, header, logo, overlays and files |
| Report | Header and banner information, checksums, Download Play signature |
| Change | Header checksums, secure area encryption, ARM7 hook |

The command is `ndstool`, with the same options and the same output files as the original.

## Install

You need [rustup](https://rustup.rs), which reads `rust-toolchain.toml` and gets the toolchain.

```sh
# get the repository
git clone https://github.com/homebrew-oxide/ndstool-oxide
# install ndstool
cargo install --locked --path ndstool-oxide/crates/ndstool
```

## Quick start

```sh
# pack a program from the two executables of its processors
ndstool -c hello.nds -9 hello-arm9.elf -7 hello-arm7.elf
# add an icon, a title and the files of a directory
ndstool -c hello.nds -9 hello-arm9.elf -7 hello-arm7.elf -b icon.png "Hello;Example" -d files
# show the header and the checksums
ndstool -v -i hello.nds
# extract the files
ndstool -x hello.nds -d extracted
```

Without `-7`, the ARM7 binary is `libnds/default.elf` in the directory that `DEVKITPRO` names.

An icon is 32 by 32 pixels with a palette of 16 colors, and the first color is transparent. A GRF icon comes from `grit icon.png -gt -gB4 -m! -ftr`.

## Options

| Option | Use it to |
| --- | --- |
| `-c file.nds` | Build a program |
| `-9`, `-7` | Name the ARM9 and ARM7 binaries |
| `-d directory` | Add the files of a directory, or extract to it |
| `-b image "a;b;c"` | Set the icon and the lines of the title |
| `-t file` | Use a finished banner |
| `-g code [maker] [title] [version]` | Set the game information |
| `-h size` or `-h file` | Set the header size or take a header as a template |
| `-o file` | Set the logo from a 104 by 16 BMP or a logo file |
| `-i`, `-l`, `-x` | Show information, list files, extract |
| `-f`, `-s`, `-k` | Fix checksums, encrypt or decrypt the secure area, add ARM7 code |
| `-?` | Show all options |

## Data you supply

This repository has no data of Nintendo. Homebrew needs none of it on a flash card that starts `.nds` files or in the melonDS emulator. The parts that depend on it take it from you:

| What | Needed for | How to give it |
| --- | --- | --- |
| Logo | Programs that check the logo in the header | `-o logo.bin`, or `-h` with a program that has it. `ndstool -x program.nds -o logo.bin` extracts it |
| ARM7 BIOS | `-s`, and the secure area checksum of decrypted card programs in `-i` | `NDSTOOL_BIOS7`: a dump of the BIOS |
| DSi HMAC key | The hashes in a DSi header, which stay zero without it | `NDSTOOL_DSI_KEY`: a file with the 64 bytes |
| Download Play key | The signature check of `-v -i` | `NDSTOOL_MULTIBOOT_KEY`: a file with the 128 bytes of the public modulus |

With a header of more than 0x200 bytes and no logo given, `ndstool` leaves the field empty and says so.

## Differences from the original

- PNG icons work.
- Titles with characters outside ASCII are stored correctly.
- GRF icons are not shifted by three bytes.
- `-f` leaves the data behind the header of large and DSi headers alone.
- `-v -i` prints the right CRC32 on 64-bit computers, so release lists match.
- `-k` restores the checksum on 64-bit computers.
- Broken input files end with an error.

Built programs match those of the original byte for byte, apart from the points above and the data you supply. Programs built here start in melonDS. They are not tested on a console, and DSi programs are not tested in an emulator.

## Development

```sh
cargo test
```

The tests use made-up data only.

## Built with

- **[sha1](https://crates.io/crates/sha1)**: header and Download Play hashes
- **[png](https://crates.io/crates/png)**: PNG icons
- **[num-bigint](https://crates.io/crates/num-bigint)**: Download Play signature

## Contributing

Issues and changes are welcome. Use [Conventional Commits](https://www.conventionalcommits.org), and run `cargo test`, `cargo clippy` and `cargo fmt` first.

## License

[GPL-3.0-or-later](LICENSE). [NOTICE](NOTICE) names the upstream version.

## Acknowledgments

[ndstool](https://github.com/devkitPro/ndstool) by Rafael Vuijk (Dark Fader), Dave Murphy (WinterMute), Alexei Karpenko and devkitPro.

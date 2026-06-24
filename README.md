# DRMLibre

A standalone, single-binary command-line tool (written in Rust, no runtime
dependencies) for removing DRM from **Amazon Kindle** and **Adobe Digital
Editions** ebooks. The decryption logic is ported from
[DeDRM_tools](https://github.com/noDRM/DeDRM_tools); DRMLibre is therefore
licensed **GPL-3.0-or-later**. See [CREDITS.md](CREDITS.md).

> Use DRMLibre only on books you own, to exercise your own rights (format
> shifting, backup, accessibility). Respect the law in your jurisdiction.

## Status

Under active development. Supported / planned formats:

| Format | Status |
|---|---|
| Adobe ADEPT EPUB (+ B&N PassHash) | in progress (phase 1) |
| Kindle MOBI / AZW / AZW3 | planned (phase 2) |
| Local key auto-extraction (Windows/macOS) | planned (phase 3) |
| Kindle KFX-ZIP | planned (phase 4) |
| Adobe PDF, Kindle Topaz, eReader, Kobo, LCP | out of scope |

## Usage

```
drmlibre remove <files...> [options]   # remove DRM
drmlibre passhash ...                   # generate/extract Adobe/B&N PassHashes
drmlibre config                         # summarize keys in the config file
```

Common `remove` options: `-o/--output`, `--outputdir`, `-f/--force`,
`--overwrite`, `--serial`, `--pid`, `--key`, `--passphrase`, `--android-backup`,
`--config` (default `./drmlibre.toml`).

Examples:

```
# Adobe EPUB, using an exported Adobe key:
drmlibre remove "My Book.epub" --key adobe.der -o "My Book (no DRM).epub"

# Kindle eInk book, using the device serial:
drmlibre remove "My Book.azw" --serial 0123456789ABCDEF
```

## Architecture

A Cargo workspace:

- `crates/drmlibre-core` — the UI-agnostic engine (format detection, key
  management, decryptors). No printing or process exits; everything is a
  `Result` and progress goes through `tracing`. This is what a future GUI links.
- `crates/drmlibre-cli` — the `drmlibre` binary (argument parsing, file I/O
  policy, exit codes).

## Building

```
cargo build --release      # binary at target/release/drmlibre
cargo test                 # run the test suite
```

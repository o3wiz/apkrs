# apkrs

[![CI](https://github.com/o3wiz/apkrs/actions/workflows/ci.yml/badge.svg)](https://github.com/o3wiz/apkrs/actions/workflows/ci.yml)
[![Release](https://github.com/o3wiz/apkrs/actions/workflows/release.yml/badge.svg)](https://github.com/o3wiz/apkrs/actions/workflows/release.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

A fast, full-featured, pure-Rust tool for decoding and rebuilding Android APK files without requiring a JVM — inspired by and CLI-compatible with [Apktool](https://github.com/iBotPeaches/Apktool).

- **Single self-contained binary**: Bundles `aapt2` (macOS universal, Linux `x86_64`, Windows `x86_64`) and Android framework resources out of the box.
- **Native Rust DEX & resource engines**: Pure-Rust Baksmali/Smali disassembler and assembler, binary `resources.arsc` & AXML parser/serializer, 9-patch PNG decoder, and `apktool.yml` parser/writer.
- **Parallel by default**: Multi-threaded decoding, Smali assembly, and ZIP compression using memory-mapped I/O and Rayon.
- **Drop-in Apktool CLI compatibility**: Supports `decode` (`d`), `build` (`b`), `install-framework` (`if`), `list-frameworks` (`lf`), `clean-frameworks` (`cf`), and `publicize-resources` (`pr`).

```sh
apkrs d app.apk -o app-decoded
apkrs b app-decoded -o app-rebuilt.apk
apkrs if framework-res.apk
```

## Installation

### Homebrew (macOS / Linux)

```sh
brew install o3wiz/tap/apkrs
```

### Pre-built releases

Download the latest archive for your platform from [GitHub Releases](https://github.com/o3wiz/apkrs/releases) (checksums are in `SHA256SUMS.txt`):

- **macOS (`aarch64` / `x86_64`)**: Extract `apkrs-v<version>-<target>.tar.gz` and place `apkrs` on your `PATH`.
- **Linux (`x86_64`)**: Extract `apkrs-v<version>-x86_64-unknown-linux-gnu.tar.gz` and place `apkrs` on your `PATH` (e.g. `~/.local/bin/apkrs`).
- **Windows (`x86_64`)**: Extract `apkrs-v<version>-x86_64-pc-windows-msvc.zip` and add its folder to `PATH`.

### Build from source

Requires Rust `1.95+` (edition 2024):

```sh
# Install directly with Cargo
cargo install --git https://github.com/o3wiz/apkrs --locked

# Or build from a local clone
cargo build --release --locked
```

On platforms without an embedded `aapt2` binary (such as Linux `aarch64`), `apkrs` falls back to `aapt2` on your `PATH` or the binary passed via `--aapt`.

## Usage

### Common commands

| Command | Description |
| --- | --- |
| `apkrs d\|decode [options] <apk-file>` | Decode an APK or JAR into Smali sources, XML resources, and `apktool.yml` |
| `apkrs b\|build [options] [apk-dir]` | Rebuild a decoded project directory back into an APK (defaults to `.`) |
| `apkrs if\|install-framework [options] <apk-file>` | Install an Android framework APK into the framework cache |
| `apkrs lf\|list-frameworks [options]` | List installed framework APKs |
| `apkrs cf\|clean-frameworks [options]` | Remove installed framework APKs |
| `apkrs pr\|publicize-resources <arsc-file>` | Mark all resource entries in a `resources.arsc` file as public |
| `apkrs v\|version` / `apkrs --version` | Print the `apkrs` version |
| `apkrs h\|help` / `apkrs <cmd> --help` | Show general or per-command usage |

<details>
<summary>Common decode & build flags</summary>

**Decode (`apkrs d`)**
- `-o, --output <dir>`: Output directory (defaults to `<apk-name>` or `<file>.out`).
- `-f, --force`: Overwrite an existing destination directory.
- `-s, --no-src` / `-a, --all-src`: Skip DEX disassembly or decode all `.dex` files.
- `-r, --no-res` / `--only-manifest`: Skip resource decoding or decode only `AndroidManifest.xml`.
- `--no-debug-info`: Omit `.local`, `.param`, and `.line` debug directives from Smali output.
- `-p, --frame-path <dir>` / `-t, --frame-tag <tag>`: Override framework directory or tag.
- `-l, --lib <package:file>`: Supply shared library APK(s) for resource resolution.
- `-j, --jobs <num>`: Set parallelism (defaults to available CPUs, capped at 8).

**Build (`apkrs b`)**
- `-o, --output <file>`: Output APK path (defaults to `<apk-dir>/dist/<apkFileName>`).
- `-f, --force`: Force a clean rebuild of all sources and resources.
- `--debuggable`: Inject `android:debuggable="true"` into `AndroidManifest.xml`.
- `--net-sec-conf`: Inject a permissive network security configuration.
- `--copy-original`: Copy original `AndroidManifest.xml` and `META-INF` signatures.
- `--no-apk` / `--no-crunch`: Skip final APK zipping or PNG crunching.
- `--aapt <file>`: Use a custom `aapt2` binary instead of the embedded one.

</details>

## Development & releases

Run the full check suite (formatting, Clippy, tests, docs, and CLI smoke checks):

```sh
make check
```

To also run the ignored parity test against a full external Apktool test corpus:

```sh
APKTOOL_TEST_RESOURCES=/path/to/Apktool/brut.apktool/apktool-lib/src/test/resources make test-external
```

Build local release archives into `dist/`:

```sh
make package-macos   # CLI .tar.gz and SHA256SUMS.txt
make package-linux   # CLI .tar.gz and SHA256SUMS.txt
```

To cut a GitHub release, bump `version` in `Cargo.toml`, update `Cargo.lock`, verify `make check`, push to the default branch, and push a matching `vX.Y.Z` tag.

## License

`apkrs` is licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for third-party attributions.

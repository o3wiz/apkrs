# Repository Guidelines

## Project Structure & Module Organization

`apkrs` is a pure-Rust (edition 2024, MSRV 1.95) tool for decoding and rebuilding Android APK files, inspired by and CLI-compatible with Apktool.

- `src/lib.rs`: public library exports (`ApkDecoder`, `ApkBuilder`, `ApkFile`, `ApkInfo`, `Config`, `Framework`, `VERSION` derived from `Cargo.toml`).
- `src/main.rs`: CLI argument parsing and subcommand dispatch (`d`, `b`, `if`, `cf`, `lf`, `pr`, `h`, `v`).
- `src/apk_decoder.rs`, `src/apk_builder.rs`, `src/apk_file.rs`: high-level APK decode/build pipelines and archive wrappers.
- `src/dex/`: DEX reader/writer, MUTF-8 codec, Dalvik opcodes, Baksmali disassembler, and Smali parser/AST.
- `src/res/`: ARSC/AXML binary parsers, resource table and value decoding, XML serializer, 9-patch PNG decoder, framework manager, and `aapt2` invoker.
- `src/zip/`, `src/meta/`, `src/util/`: memory-mapped ZIP reader, parallel ZIP writer, `apktool.yml` metadata model (`serde-saphyr`), and binary/text/IO helpers.
- `prebuilt/`: embedded Apache-2.0 `android-framework.jar` and platform `aapt2` binaries (`macosx`, `linux`, `windows`).
- `packaging/homebrew/render-formula.sh`: Homebrew Formula generator validated in CI and run on tag releases.
- `tests/`: self-contained integration suites (`tests/apktool_parity.rs`, `tests/cli_e2e.rs`, shared helpers in `tests/common/mod.rs`, and bundled Apache-2.0 fixtures under `tests/fixtures/`).
- `.github/`: GitHub Actions CI, multi-platform release CD, security audit, and Dependabot configuration.
- `Makefile`: local quality gate and packaging targets (`make check`, `make package-macos`, `make package-linux`).

Build artifacts belong in the ignored `target/` and `dist/` directories.

## Build, Test, and Development Commands

Use Rust `1.95+` (edition 2024) from the repository root:

- `make check`: run the full CI check suite (format, Clippy, tests, docs, CLI smoke checks).
- `cargo build --release --locked`: compile the optimized release executable in `target/release/apkrs`.
- `cargo test --locked`: run unit, parity, and CLI E2E tests using bundled fixtures.
- `APKTOOL_TEST_RESOURCES=/path/to/resources make test-external`: run ignored large-APK parity tests against an external Apktool test corpus.
- `cargo fmt --all -- --check`: verify formatting; use `cargo fmt --all` to apply it.
- `cargo clippy --all-targets --locked -- -D warnings`: lint all targets and treat warnings as errors.
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked`: verify documentation builds without warnings.

## Coding Style & Naming Conventions

Follow standard Rust formatting with `rustfmt` (four-space indentation). Use `snake_case` for modules, files, and functions; `UpperCamelCase` for types and traits; and `SCREAMING_SNAKE_CASE` for constants. Keep `main.rs` focused on CLI argument parsing and delegate core behavior to library modules.

Follow the DRY (Don't Repeat Yourself) principle: keep a single source of truth for version metadata (`Cargo.toml` via `env!("CARGO_PKG_VERSION")`), shared test helpers (`tests/common/mod.rs`), and common utilities. Avoid hardcoded machine-specific paths anywhere in source code or tests.

## Testing Guidelines

Place unit tests in `#[cfg(test)] mod tests` blocks alongside implementations and end-to-end/parity tests under `tests/`. All default tests must run offline and cross-platform (macOS, Linux, Windows) using only repository-bundled fixtures (`tests/fixtures/`) and temporary directories (`tempfile::TempDir`). Gate external corpus tests with `#[ignore]` and resolve paths via environment variables.

## Documentation Guidelines

Keep `README.md` concise and user-focused: prefer scannable tables, bullet points, and collapsible `<details>` blocks for secondary CLI flags.

## Commit & Pull Request Guidelines

Use concise, imperative commit subjects and keep commits focused. Before opening a PR or tagging a release, verify `make check` passes cleanly. To cut a release, bump `version` in `Cargo.toml`, update `Cargo.lock`, push to the default branch, and push a matching `vX.Y.Z` tag.
